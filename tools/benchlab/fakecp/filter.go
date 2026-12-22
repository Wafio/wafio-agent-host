package main

import (
	_ "embed"
	"fmt"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// Filter kinds of the --filter flag.
const (
	filterBuiltin = "builtin"
	filterEmpty   = "empty"
)

// newHostFilter is the forward filter message a new host gets from the real
// control plane: its built-in rules and chains. A test in wafio-cp-backend
// records it; copy the file here when that test says the rules changed.
//
//go:embed new_host_trace_forward_filter.json
var newHostFilter []byte

// forwardFilter returns the filter message the fake control plane sends: what a
// new host gets, or a filter with no rules and no chains, which makes the agent
// skip its classification of every event.
func forwardFilter(kind string) ([]byte, error) {
	switch kind {
	case filterBuiltin:
		return newHostFilter, nil
	case filterEmpty:
		msg, _ := tracefilter.BuildTraceForwardFilter(nil, nil)
		return msg, nil
	}
	return nil, fmt.Errorf("--filter %q: want %s or %s", kind, filterBuiltin, filterEmpty)
}
