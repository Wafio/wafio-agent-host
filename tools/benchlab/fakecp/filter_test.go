package main

import (
	"testing"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// A stale record fails here: the agent applies only a filter of its own
// revision, so after a revision bump the lab would silently send every event.
func TestForwardFiltersParse(t *testing.T) {
	digests := map[string]string{}
	for _, kind := range []string{filterBuiltin, filterEmpty} {
		msg, err := forwardFilter(kind)
		if err != nil {
			t.Fatal(err)
		}
		f, digest, err := tracefilter.ParseTraceForwardFilter(msg)
		if err != nil {
			t.Fatalf("%s filter: %v", kind, err)
		}
		digests[kind] = f.Digest()
		if digest != f.Digest() {
			t.Fatalf("%s filter: digest %q, parsed %q", kind, digest, f.Digest())
		}
	}
	if digests[filterBuiltin] == digests[filterEmpty] {
		t.Fatal("the built-in filter is as empty as the empty one")
	}
}

func TestForwardFilterRejectsUnknownKind(t *testing.T) {
	if _, err := forwardFilter("full"); err == nil {
		t.Fatal("an unknown filter kind was accepted")
	}
}
