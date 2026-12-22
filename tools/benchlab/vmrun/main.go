// Command vmrun is the lab's runner inside the VM. It builds the rig, runs the
// phases one after another and prints each result on the console as a line
// LAB-<kind> <name> <json>, the last being the whole result.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

func main() {
	cfg, err := parseConfig(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "vmrun:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	r := &rig{cfg: cfg}
	defer r.down()
	if err := run(ctx, r); err != nil {
		fmt.Fprintln(os.Stderr, "vmrun:", err)
		for _, line := range r.agentLogTail(40) {
			fmt.Println(lab.Prefix + "LOG " + line)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, r *rig) error {
	var res lab.Result
	var err error
	if res.Startup, err = r.up(ctx); err != nil {
		return err
	}
	res.Meta = r.meta(ctx)
	res.KernelOnly = lab.KernelOnlyDrops
	emit("startup", res.Startup)
	r.phases(ctx, &res)
	if c, err := r.counts(ctx); err == nil {
		res.Meta.CPFilterState, res.Meta.CPFilterKeptBack = c.FilterState, c.FilterKeptBack
	} else {
		res.Notes = append(res.Notes, "filter state: "+err.Error())
	}
	fmt.Println()
	return lab.Emit(os.Stdout, "RESULT", "all", res)
}

func emit(name string, v any) {
	if err := lab.Emit(os.Stdout, lab.Phase, name, v); err != nil {
		fmt.Fprintln(os.Stderr, "vmrun:", err)
	}
}
