package agent

import (
	"encoding/json"
	"log"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// applyCorrelationEnforcement installs the control plane's kill chains
// (tracefilter.CorrelationEnforcementCommandID). A chain this agent cannot
// read is left out and logged; a message that does not parse at all stops
// the enforcement, since an unreadable rule set must kill nothing.
func applyCorrelationEnforcement(msg []byte) {
	tm := ebpfGRPCTraceMgr
	if tm == nil {
		return
	}
	rules, dropped, err := tracefilter.ParseCorrelationEnforcement(msg)
	if err != nil {
		log.Printf("[ebpf-grpc] correlation enforcement refused, no kill chain runs: %v", err)
		rules = nil
	} else if dropped > 0 {
		log.Printf("[ebpf-grpc] correlation enforcement: %d kill chains this agent cannot read left out, %d run", dropped, len(rules))
	}
	tm.SetCorrelationClassifier(classifyForCorrelation)
	tm.SetCorrelationRules(rules)
}

// classifyForCorrelation classifies an event as ingest does before it
// correlates, with the detection rules of the stream's forward filter (none
// without one). Fields the agent adds only when it sends the event (container
// details) are missing here, so a rule on them does not apply.
func classifyForCorrelation(evt *wafebpf.TraceEvent) (tracefilter.CorrelationEvent, bool, bool) {
	b, err := json.Marshal(evt)
	if err != nil {
		return tracefilter.CorrelationEvent{}, false, false
	}
	var filter *tracefilter.TraceForwardFilter
	if f := traceForwardCurrent.Load(); f != nil {
		f.mu.Lock()
		filter = f.filter
		f.mu.Unlock()
	}
	return filter.CorrelationView(b, time.Unix(0, evt.TimestampNs))
}
