//go:build linux && amd64

package ebpf

import (
	"slices"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// A raw message leaves one event through the program that takes the place of a refused
// probe on raw_sendmsg.
func TestKernelRawSendInstead(t *testing.T) {
	coll, events := enabledTrace(t)
	i := slices.IndexFunc(traceProbes, func(p traceProbe) bool { return p.name == "raw_sendmsg" })
	probe := traceProbes[i]
	probe.name = "do_syscall_64" // the kernel allows no probe on it
	l, err := attachFunction(probe, coll.Programs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	to := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	checkCall(t, events, tracedCall{name: "sendmsg on a raw socket", typ: TraceSendto, call: 17, do: func() {
		_ = unix.Sendmsg(fd, []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}, nil, to, 0)
	}})
}

type countedLink struct {
	link.Link
	closed int
}

func (l *countedLink) Close() error {
	l.closed++
	return nil
}

func TestCloseLinksTakesTheDemandProbeOff(t *testing.T) {
	started, demanded := &countedLink{}, &countedLink{}
	tm := &TraceManager{links: []link.Link{started}}
	tm.acceptProbe.link, tm.acceptProbe.progs = demanded, map[string]*cebpf.Program{}
	tm.closeLinks()
	if started.closed != 1 || demanded.closed != 1 || tm.acceptProbe.progs != nil {
		t.Errorf("closed %d and %d times, programs %v", started.closed, demanded.closed, tm.acceptProbe.progs)
	}
}
