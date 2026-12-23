package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
)

func TestStampIsTakenWhileTheCallerIsBusy(t *testing.T) {
	var on atomic.Bool
	on.Store(true)
	at := stampWhen(context.Background(), on.Load)
	time.Sleep(200 * time.Millisecond)
	read := clock.Now()
	if ahead := read - <-at; ahead < (100 * time.Millisecond).Nanoseconds() {
		t.Fatalf("stamped %d ns before the read", ahead)
	}
}
