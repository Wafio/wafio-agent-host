package main

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
)

// counters is everything the fake control plane counts. One mutex guards the
// lot: a stream has one reader and the admin listener reads rarely.
type counters struct {
	mu    sync.Mutex
	c     cpadmin.Counts
	seen  map[string]struct{}
	state map[string]bool // command ids of pushed firewall states

	tcpIn, tcpOut atomic.Uint64
}

func newCounters() *counters {
	return &counters{
		c:     cpadmin.Counts{Messages: map[string]cpadmin.MsgCount{}, ByType: map[string]uint64{}, Acks: map[string]int64{}, AckErrors: map[string]string{}},
		seen:  map[string]struct{}{},
		state: map[string]bool{},
	}
}

// message counts one received message of a kind.
func (k *counters) message(kind string, size int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	m := k.c.Messages[kind]
	m.Count++
	m.Bytes += uint64(size)
	k.c.Messages[kind] = m
}

func (k *counters) hello() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c.HelloNs == 0 {
		k.c.HelloNs = clock.Now()
	}
}

// expectState remembers that id is a pushed firewall state, so its ack can
// stamp the time of the first applied policy.
func (k *counters) expectState(id string) {
	k.mu.Lock()
	k.state[id] = true
	k.mu.Unlock()
}

// ack records the time an acknowledgement of a pushed command arrived.
func (k *counters) ack(id string, ok bool, errText string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := clock.Now()
	k.c.Acks[id] = now
	if !ok {
		k.c.AckErrors[id] = errText
	}
	if ok && k.state[id] && k.c.FirstStateAckNs == 0 {
		k.c.FirstStateAckNs = now
	}
}

// batch counts one telemetry batch. fresh is false for a batch id seen before.
func (k *counters) batch(id string, gz, raw int, fw, trace, enf int, byType map[string]int) (fresh bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.c.Batches++
	k.c.GzipBytes += uint64(gz)
	k.c.JSONBytes += uint64(raw)
	if _, dup := k.seen[id]; dup {
		k.c.Resends++
		return false
	}
	if len(k.seen) > 1<<17 {
		clear(k.seen)
	}
	k.seen[id] = struct{}{}
	k.c.Firewall += uint64(fw)
	k.c.TraceEvents += uint64(trace)
	k.c.Enforcement += uint64(enf)
	for t, n := range byType {
		k.c.ByType[t] += uint64(n)
	}
	return true
}

// filter records what the agent reports of its forward filter.
func (k *counters) filter(state string, keptBack uint64) {
	k.mu.Lock()
	k.c.FilterState, k.c.FilterKeptBack = state, keptBack
	k.mu.Unlock()
}

func (k *counters) receipt() {
	k.mu.Lock()
	k.c.Receipts++
	k.mu.Unlock()
}

// snapshot returns a copy of the counts, with the TCP totals.
func (k *counters) snapshot() cpadmin.Counts {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := k.c
	out.Messages = copyMap(k.c.Messages)
	out.ByType = copyMap(k.c.ByType)
	out.Acks = copyMap(k.c.Acks)
	out.AckErrors = copyMap(k.c.AckErrors)
	out.TCPIn, out.TCPOut = k.tcpIn.Load(), k.tcpOut.Load()
	return out
}

func copyMap[V any](m map[string]V) map[string]V {
	out := make(map[string]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// countListener counts the bytes of every accepted connection as they cross
// the socket, so TLS and HTTP/2 framing are included.
type countListener struct {
	net.Listener
	k *counters
}

func (l countListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return countConn{Conn: c, k: l.k}, nil
}

type countConn struct {
	net.Conn
	k *counters
}

func (c countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.k.tcpIn.Add(uint64(n))
	return n, err
}

func (c countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.k.tcpOut.Add(uint64(n))
	return n, err
}
