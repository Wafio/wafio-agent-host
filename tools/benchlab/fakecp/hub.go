package main

import (
	"errors"
	"sync"

	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

var errNoStream = errors.New("no agent stream is open")

// hub owns the one open stream: gRPC allows a single sender per stream, and
// the admin listener and the receive loop both send.
type hub struct {
	mu     sync.Mutex
	stream agentv1.AgentControl_StreamServer
}

func (h *hub) attach(s agentv1.AgentControl_StreamServer) {
	h.mu.Lock()
	h.stream = s
	h.mu.Unlock()
}

func (h *hub) detach(s agentv1.AgentControl_StreamServer) {
	h.mu.Lock()
	if h.stream == s {
		h.stream = nil
	}
	h.mu.Unlock()
}

// send writes one message and returns the monotonic time just before the
// write, the start of every push-to-effect latency.
func (h *hub) send(msg *agentv1.ServerMessage) (int64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stream == nil {
		return 0, errNoStream
	}
	at := clock.Now()
	return at, h.stream.Send(msg)
}

func bundle(commandID string, generation int64, body []byte) *agentv1.ServerMessage {
	return &agentv1.ServerMessage{Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
		CommandId: commandID, Generation: generation, BundleJson: body,
	}}}
}
