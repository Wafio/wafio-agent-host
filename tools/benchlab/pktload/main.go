// Command pktload makes the packet side of the bench lab: a veth pair with
// its peer end in a namespace of its own, spoofed floods from that namespace,
// and the timing of blocks handed to the agent.
//
//	pktload hold                       keep a namespace alive (run with CLONE_NEWNET)
//	pktload setup -peer-pid P          make the pair
//	pktload send -peer-pid P -kind mix -pps 10000 -secs 20
//	pktload block -peer-pid P -via jail -n 20
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/agentapi"
	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pktload:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: pktload hold|setup|send|block [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	pid := fs.Int("peer-pid", 0, "process that holds the peer namespace")
	hostIf := fs.String("host-if", "wlh0", "host end of the pair")
	peerIf := fs.String("peer-if", "wlp0", "peer end of the pair")
	probes := fs.Int("probes", 64, "probe source addresses to put on the peer end (setup)")
	kind := fs.String("kind", kindMix, "syn, ack, udp or mix (send)")
	pps := fs.Float64("pps", 10000, "packets per second (send)")
	secs := fs.Float64("secs", 20, "seconds to send (send)")
	sources := fs.Int("sources", 256, "spoofed source addresses (send)")
	via := fs.String("via", "jail", "jail or cp (block)")
	n := fs.Int("n", 20, "samples (block)")
	first := fs.Int("first", 0, "number of the first probe source, so paths do not share one (block)")
	api := fs.String("api", "http://127.0.0.1:18089", "agent local API (block)")
	tokenFile := fs.String("token-file", "", "local API token file (block)")
	cp := fs.String("cp", "http://127.0.0.1:9091", "fake control plane admin (block)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "hold":
		return runHold()
	case "setup":
		return runSetup(*pid, *hostIf, *peerIf, *probes)
	case "send":
		g, err := runSend(*pid, *kind, *pps, time.Duration(*secs*float64(time.Second)), *sources)
		return printJSON(g, err)
	case "block":
		return blockCommand(*pid, *via, *n, *first, agentapi.New(*api, *tokenFile), cpadmin.New(*cp))
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func blockCommand(pid int, via string, n, first int, api *agentapi.Client, cp *cpadmin.Client) error {
	switch via {
	case "jail":
		r, call, err := runBlock(pid, n, first, jailBlocker(api))
		r.APIP50Us = call
		return printJSON(r, err)
	case "cp":
		r, call, err := runBlock(pid, n, first, cpBlocker(cp))
		r.AdminP50Us = call
		return printJSON(r, err)
	}
	return fmt.Errorf("unknown path %q: want jail or cp", via)
}

func printJSON(v any, err error) error {
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(v)
}
