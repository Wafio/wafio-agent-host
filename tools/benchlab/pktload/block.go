package main

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/benchlab/agentapi"
	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

const (
	probePPS     = 20000
	probePort    = 9999
	probeWarm    = 200 // packets seen before the block is handed over
	probeQuiet   = 100 * time.Millisecond
	probeTimeout = 3 * time.Second
	jailTTL      = time.Minute
)

// blockProbe is what the receiver learns about the sample in flight.
type blockProbe struct {
	sample  atomic.Int64
	lastSeq atomic.Int64
	lastAt  atomic.Int64
	seen    atomic.Int64
}

// blocker hands one source address to the agent over one path.
type blocker func(ctx context.Context, ips []string) error

// runBlock times n blocks over one path. Each sample blocks a source of its
// own, so nothing needs undoing. A sender in the peer namespace sends numbered
// UDP probes at 20 kpps from the source; the receiver on this side of the pair
// sees them stop. The first probe that did not arrive was the first dropped,
// and its send time minus the moment the block was handed over is the latency.
func runBlock(pid, n, first int, block blocker) (lab.BlockPath, error) {
	rx, p, err := listenProbe()
	if err != nil {
		return lab.BlockPath{}, err
	}
	defer func() { _ = unix.Close(rx) }()
	var spans, apis []int64
	var blocked []string
	var firstErr error
	failed := 0
	for i := first; i < first+n; i++ {
		ip := net.IP(probeAddrBytes(i)).String()
		blocked = append(blocked, ip)
		span, api, err := blockOne(pid, p, i, ip, blocked, block)
		if err != nil {
			failed++
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		spans, apis = append(spans, span), append(apis, api)
	}
	out := lab.BlockPath{Latency: lab.Summarize(spans, failed)}
	if firstErr != nil {
		out.FirstError = firstErr.Error()
	}
	out.APIP50Us = lab.Summarize(apis, 0).P50Us
	return out, nil
}

func probeAddrBytes(i int) []byte { a := probeAddr(i); return a[:] }

func listenProbe() (int, *blockProbe, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return 0, nil, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: probePort, Addr: [4]byte{198, 18, 50, 1}}); err != nil {
		_ = unix.Close(fd)
		return 0, nil, err
	}
	p := &blockProbe{}
	go p.receive(fd)
	return fd, p, nil
}

func (p *blockProbe) receive(fd int) {
	buf := make([]byte, 64)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return
		}
		if n < udpPayload || int64(binary.BigEndian.Uint64(buf[8:])) != p.sample.Load() {
			continue
		}
		p.lastSeq.Store(int64(binary.BigEndian.Uint64(buf)))
		p.lastAt.Store(clock.Now())
		p.seen.Add(1)
	}
}

// blockOne runs one sample and returns the latency and the hand-over time.
func blockOne(pid int, p *blockProbe, i int, ip string, blocked []string, block blocker) (int64, int64, error) {
	p.sample.Store(int64(i + 1))
	p.lastSeq.Store(-1)
	p.lastAt.Store(0)
	p.seen.Store(0)
	sendNs := make([]int64, probePPS*int(probeTimeout/time.Second+1))
	stop := make(chan struct{})
	senderDone := make(chan error, 1)
	go func() { senderDone <- inPeerNS(pid, func() error { return sendProbes(i, stop, sendNs) }) }()
	first, api, err := awaitDrop(p, blocked, block)
	close(stop)
	if serr := <-senderDone; err == nil {
		err = serr
	}
	if err != nil {
		return 0, 0, fmt.Errorf("source %s: %w", ip, err)
	}
	if first <= 0 || int(first) >= len(sendNs) || sendNs[first] == 0 {
		return 0, 0, errors.New("no send time for the first dropped probe")
	}
	return max(sendNs[first]-api.t0, 0), api.took, nil
}

type handOver struct{ t0, took int64 }

// awaitDrop waits for the probes to flow, hands the block over and waits for
// them to stop. It returns the number of the first probe that did not arrive.
func awaitDrop(p *blockProbe, blocked []string, block blocker) (int64, handOver, error) {
	warm := clock.Now() + 2*time.Second.Nanoseconds()
	for p.seen.Load() < probeWarm {
		if clock.Now() > warm {
			return 0, handOver{}, errors.New("probe packets never arrived")
		}
		time.Sleep(time.Millisecond)
	}
	h := handOver{t0: clock.Now()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := block(ctx, blocked); err != nil {
		return 0, h, err
	}
	h.took = clock.Now() - h.t0
	for clock.Now()-h.t0 < probeTimeout.Nanoseconds() {
		if clock.Now()-max(p.lastAt.Load(), h.t0) > probeQuiet.Nanoseconds() {
			return p.lastSeq.Load() + 1, h, nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	return 0, h, errors.New("the source was never blocked")
}

// sendProbes sends numbered datagrams from probe source i until stop closes,
// writing the send time of each into sendNs by number.
func sendProbes(i int, stop <-chan struct{}, sendNs []int64) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: probeAddr(i)}); err != nil {
		return err
	}
	to := &unix.SockaddrInet4{Port: probePort, Addr: [4]byte{198, 18, 50, 1}}
	payload := make([]byte, udpPayload)
	binary.BigEndian.PutUint64(payload[8:], uint64(i+1))
	start := clock.Now()
	t := time.NewTicker(sendTick)
	defer t.Stop()
	var seq int
	for {
		due := int(float64(clock.Now()-start) / 1e9 * probePPS)
		for ; seq < due && seq < len(sendNs); seq++ {
			binary.BigEndian.PutUint64(payload, uint64(seq))
			sendNs[seq] = clock.Now()
			_ = unix.Sendto(fd, payload, 0, to)
		}
		select {
		case <-stop:
			return nil
		case <-t.C:
		}
	}
}

// jailBlocker hands the source to the agent's local API, the path the WAF
// agent takes when it jails an address.
func jailBlocker(api *agentapi.Client) blocker {
	return func(ctx context.Context, ips []string) error {
		return api.Jail(ctx, ips[len(ips)-1], jailTTL)
	}
}

// cpBlocker has the fake control plane push a state whose blocklist holds all
// sources blocked so far.
func cpBlocker(cp *cpadmin.Client) blocker {
	return func(ctx context.Context, ips []string) error {
		_, err := cp.Block(ctx, slices.Clone(ips))
		return err
	}
}
