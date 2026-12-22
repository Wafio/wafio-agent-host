package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
)

// toolJSON runs a lab tool and decodes the JSON line it prints.
func toolJSON[T any](ctx context.Context, bin string, args ...string) (T, error) {
	var v T
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return v, fmt.Errorf("%s %v: %w: %s", bin, args, err, bytes.TrimSpace(stderr.Bytes()))
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return v, fmt.Errorf("%s output: %w", bin, err)
	}
	return v, nil
}

func (r *rig) counts(ctx context.Context) (cpadmin.Counts, error) {
	var c cpadmin.Counts
	err := r.cp.Counts(ctx, &c)
	return c, err
}

// pushed waits for the agent to acknowledge a pushed command and fails when
// it refused it.
func (r *rig) pushed(ctx context.Context, s cpadmin.Sent, err error) error {
	if err != nil {
		return err
	}
	var lastErr error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, err := r.counts(ctx)
		if err != nil {
			lastErr = err
		} else if msg, bad := c.AckErrors[s.CommandID]; bad {
			return fmt.Errorf("the agent refused %s: %s", s.CommandID, msg)
		} else if _, ok := c.Acks[s.CommandID]; ok {
			time.Sleep(300 * time.Millisecond)
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.Join(fmt.Errorf("no acknowledgement of %s", s.CommandID), lastErr)
}

func (r *rig) pushState(ctx context.Context, profile string) error {
	s, err := r.cp.State(ctx, profile)
	return r.pushed(ctx, s, err)
}

func (r *rig) pushPolicies(ctx context.Context, set string) error {
	s, err := r.cp.Policies(ctx, set)
	return r.pushed(ctx, s, err)
}
