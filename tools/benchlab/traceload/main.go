// Command traceload makes traced syscalls at a set rate, in the mix the demo
// host shows, and measures how long a Kill policy takes to kill a process.
//
//	traceload load -rate 2000 -secs 30
//	traceload kill -kind userspace -n 60
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "traceload:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: traceload load|kill|child [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	rate := fs.Float64("rate", 2000, "operations per second (load)")
	secs := fs.Float64("secs", 30, "seconds to run (load)")
	kind := fs.String("kind", killUser, "userspace or kernel (kill, child)")
	n := fs.Int("n", 60, "samples (kill)")
	gap := fs.Duration("gap", 100*time.Millisecond, "pause between samples (kill)")
	slot := fs.Int("slot", 0, "slot in the shared page (child)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "load":
		g, err := runLoad(*rate, time.Duration(*secs*float64(time.Second)))
		return printJSON(g, err)
	case "kill":
		l, err := runKill(*kind, *n, *gap)
		return printJSON(l, err)
	case "child":
		return runChild(*kind, *slot)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func printJSON(v any, err error) error {
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(v)
}
