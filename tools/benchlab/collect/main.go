// Command collect samples one agent process once a second and writes a line of
// JSON for each reading: CPU time, memory, cgroup accounting and the counters
// of the agent's local API and metrics listener.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/agentapi"
	"github.com/wafio/wafio-agent-host/internal/benchlab/sampler"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "collect:", err)
		os.Exit(1)
	}
}

func run() error {
	pid := flag.Int("pid", 0, "agent process id")
	cgroup := flag.String("cgroup", "", "cgroup v2 directory of the agent")
	api := flag.String("api", "http://127.0.0.1:18089", "agent local API")
	metrics := flag.String("metrics", "", "agent metrics listener, empty for none")
	token := flag.String("token-file", "", "local API token file")
	out := flag.String("out", "", "file for the samples, one JSON line each")
	every := flag.Duration("interval", time.Second, "time between samples")
	flag.Parse()
	if *pid == 0 || *out == "" {
		return errors.New("--pid and --out are required")
	}
	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	s := &sampler.Sampler{PID: *pid, Cgroup: *cgroup, API: agentapi.New(*api, *metrics, *token)}
	enc := json.NewEncoder(f)
	t := time.NewTicker(*every)
	defer t.Stop()
	for {
		if err := enc.Encode(s.Snap(ctx)); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
