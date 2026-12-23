package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
	"github.com/wafio/wafio-cp-backend/shared/telemetrygz"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

const (
	telemetryCommandID = "ebpf:telemetry:v2"
	receiptCommandID   = "ebpf:telemetry:receipt"
	demandCommandID    = "telemetry:demand"
	demandFeature      = "telemetry_demand"
)

// server is the stream side of the fake control plane. It does what a control
// plane does for a host agent that is connected and has nothing configured:
// welcome, telemetry demand, forward filter, default policy, receipts.
type server struct {
	agentv1.UnimplementedAgentControlServer
	hostKey string
	// filter is the forward filter message sent to an agent that handles it.
	filter []byte
	counts *counters
	hub    *hub
	gen    atomic.Int64
	// profile is the firewall profile pushed on the next connect.
	profile atomic.Value
	// desired is the last bundle of /push/raw; it replaces the profile on connect.
	desired atomic.Value
}

func (s *server) Stream(stream agentv1.AgentControl_StreamServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "first message is not a hello")
	}
	if hello.GetHostKey() != s.hostKey {
		return status.Error(codes.PermissionDenied, "unknown host key")
	}
	s.counts.hello()
	s.counts.message("hello", proto.Size(first))
	s.hub.attach(stream)
	defer s.hub.detach(stream)
	if err := s.greet(hello); err != nil {
		return err
	}
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.handle(stream.Context(), msg); err != nil {
			return err
		}
	}
}

// greet sends what a control plane sends once on connect.
func (s *server) greet(hello *agentv1.Hello) error {
	welcome := &agentv1.ServerMessage{Kind: &agentv1.ServerMessage_Welcome{Welcome: &agentv1.Welcome{
		AgentId: "bench-agent", ServerTimeUnix: time.Now().Unix(), HeartbeatSeconds: 30,
	}}}
	if _, err := s.hub.send(welcome); err != nil {
		return err
	}
	features := hello.GetFeatures()
	if slices.Contains(features, demandFeature) {
		demand := `{"live_for_sec":0,"telemetry_gzip":true,"status_on_demand":true,"status_live_for_sec":0}`
		if _, err := s.hub.send(bundle(demandCommandID, 0, []byte(demand))); err != nil {
			return err
		}
	}
	if slices.Contains(features, tracefilter.TraceForwardFilterFeature) {
		if _, err := s.hub.send(bundle(tracefilter.TraceForwardFilterCommandID, 0, s.filter)); err != nil {
			return err
		}
	}
	if body, ok := s.desired.Load().([]byte); ok {
		_, err := s.pushBundle("lab", body, true)
		return err
	}
	profile, _ := s.profile.Load().(string)
	_, err := s.pushState(profile, nil)
	return err
}

// pushRaw sends body as it is and keeps it for later connections, as a control
// plane keeps the desired state of a host.
func (s *server) pushRaw(body []byte) (cpadmin.Sent, error) {
	s.desired.Store(body)
	return s.pushBundle("lab", body, true)
}

// pushState sends a firewall state and returns the time it was handed over
// and the command id the agent acknowledges it by.
func (s *server) pushState(profile string, block []string) (cpadmin.Sent, error) {
	body, err := stateBundle(profile, block)
	if err != nil {
		return cpadmin.Sent{}, err
	}
	return s.pushBundle("ebpf-state", body, true)
}

func (s *server) pushPolicies(set string) (cpadmin.Sent, error) {
	body, err := policySet(set)
	if err != nil {
		return cpadmin.Sent{}, err
	}
	return s.pushBundle("trace-policy-push", body, false)
}

func (s *server) pushBundle(prefix string, body []byte, isState bool) (cpadmin.Sent, error) {
	gen := s.gen.Add(1)
	id := fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	if isState {
		s.counts.expectState(id)
	}
	at, err := s.hub.send(bundle(id, gen, body))
	return cpadmin.Sent{SentNs: at, CommandID: id}, err
}

func (s *server) handle(ctx context.Context, msg *agentv1.AgentMessage) error {
	size := proto.Size(msg)
	switch k := msg.GetKind().(type) {
	case *agentv1.AgentMessage_Heartbeat:
		s.counts.message("heartbeat", size)
	case *agentv1.AgentMessage_Ack:
		ack := k.Ack
		if ack.GetCommandId() == telemetryCommandID {
			s.counts.message("ack:"+telemetryCommandID, size)
			return s.telemetry(ack)
		}
		s.counts.message("ack:"+ack.GetCommandId(), size)
		s.counts.ack(ack.GetCommandId(), ack.GetOk(), ack.GetError())
	default:
		s.counts.message(fmt.Sprintf("other:%T", k), size)
	}
	return ctx.Err()
}

// telemetry inflates one batch, counts what it carries and sends the receipt.
func (s *server) telemetry(ack *agentv1.CommandAck) error {
	body := []byte(ack.GetError())
	gz := len(ack.GetPayload())
	if gz > 0 {
		n, ok := telemetrygz.DeclaredSize(ack.GetPayload())
		if !ok {
			return status.Error(codes.InvalidArgument, "telemetry member declares an unacceptable size")
		}
		var err error
		if body, err = telemetrygz.Inflate(ack.GetPayload(), n); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}
	id := batchID(body)
	var doc struct {
		Events      []json.RawMessage `json:"events"`
		TraceEvents []json.RawMessage `json:"trace_events"`
		Enforcement []json.RawMessage `json:"enforcement"`
		TraceStatus *struct {
			ForwardFilter string `json:"forward_filter"`
			Suppressed    uint64 `json:"forward_filtered_suppressed"`
			Unstored      uint64 `json:"forward_filtered_unstored"`
		} `json:"trace_status"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return status.Error(codes.InvalidArgument, "telemetry is not JSON: "+err.Error())
	}
	byType := map[string]int{}
	for _, info := range hostpolicy.TraceEventTypes {
		needle := `"event_name":"` + info.Name + `"`
		if n := bytes.Count(body, []byte(needle)); n > 0 {
			byType[info.Name] += n
		}
	}
	if st := doc.TraceStatus; st != nil {
		s.counts.filter(st.ForwardFilter, st.Suppressed+st.Unstored)
	}
	s.counts.batch(id, gz, len(body), len(doc.Events), len(doc.TraceEvents), len(doc.Enforcement), byType)
	receipt, err := json.Marshal(map[string]any{"batch_id": id, "process_accepted": true, "persisted": false})
	if err != nil {
		return err
	}
	if _, err := s.hub.send(bundle(receiptCommandID, 0, receipt)); err != nil {
		log.Printf("receipt not sent: %v", err)
		return err
	}
	s.counts.receipt()
	return nil
}

// batchID reads the id the agent writes first in every batch.
func batchID(body []byte) string {
	const key = `"batch_id":"`
	i := bytes.Index(body, []byte(key))
	if i < 0 {
		return ""
	}
	rest := body[i+len(key):]
	end := bytes.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return string(rest[:end])
}
