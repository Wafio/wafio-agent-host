//go:build linux

package ebpf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

// cEvent mirrors struct wafio_event (bpf/wafio_trace.h) field by field; the C struct has no padding.
type cEvent struct {
	TimestampNs, CgroupID                                uint64
	PID, TID, PPID, UID, GID, EventType, Severity, Flags uint32
	RetVal                                               int64
	Detail                                               uint32
	Port, AddrFamily                                     uint16
	Addr                                                 [16]byte
	Comm                                                 [16]byte
	Filename                                             [256]byte
	Args                                                 [1024]byte
	ParentComm, GrandparentComm                          [16]byte
	Action, PolicyID                                     uint32
	SignalResult                                         int32
	SignalAttempted                                      uint32
	ProcessStartNs                                       uint64
	ProcFlags, Aux                                       uint32
}

// recordSpec is one ring record and what /proc answers for its relative paths.
type recordSpec struct {
	name   string
	event  uint32
	set    func(*cEvent)
	length int // 0: the whole record
	cwd    string
	fds    map[uint32]string
	// differs makes the event of the Rust agent from the one of this decoder.
	differs func(*TraceEvent) (reason string)
}

type recordInput struct {
	Record        string            `json:"record"`
	BootOffsetNs  int64             `json:"boot_offset_ns"`
	EventIDPrefix string            `json:"event_id_prefix"`
	Cwd           *string           `json:"cwd"` // null: /proc/<pid>/cwd cannot be read
	Fds           map[string]string `json:"fds"` // /proc/<pid>/fd targets
}

type recordExpected struct {
	MonotonicNs uint64     `json:"monotonic_ns"`
	Event       TraceEvent `json:"event"`
}

const (
	goldenBootOffset  = 1_700_000_000 * time.Second
	goldenEventPrefix = "host-a"
)

func (s recordSpec) record(t *testing.T) []byte {
	t.Helper()
	e := cEvent{
		TimestampNs: 5_123_456_789, CgroupID: 7001, PID: 4242, TID: 4243, PPID: 1000, UID: 1000, GID: 1000,
		EventType: s.event, ProcessStartNs: 1_234_567_890,
	}
	copy(e.Comm[:], "bash")
	copy(e.ParentComm[:], "sshd")
	copy(e.GrandparentComm[:], "systemd")
	if _, ok := fileEventDirfd(s.event, 0); ok {
		e.Detail = atFDCWDDetail
	}
	if s.set != nil {
		s.set(&e)
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, e); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	if len(raw) != TraceEventSizeWithIdentity {
		t.Fatalf("cEvent is %d bytes, the C struct %d", len(raw), TraceEventSizeWithIdentity)
	}
	switch {
	case s.length < 0:
		return raw[:0]
	case s.length > len(raw):
		return append(raw, bytes.Repeat([]byte{0xff}, s.length-len(raw))...)
	case s.length > 0:
		return raw[:s.length]
	}
	return raw
}

// decode runs the ring reader's decoder with /proc answering as the spec says.
func (s recordSpec) decode(t *testing.T) golden.Case {
	t.Helper()
	missing := errors.New("no such file or directory")
	procCWDFn = func(uint32) (string, error) {
		if s.cwd == "" {
			return "", missing
		}
		return s.cwd, nil
	}
	procFDFn = func(_, fd uint32) (string, error) {
		if target, ok := s.fds[fd]; ok {
			return target, nil
		}
		return "", missing
	}
	raw := s.record(t)
	in := recordInput{Record: hex.EncodeToString(raw), BootOffsetNs: int64(goldenBootOffset),
		EventIDPrefix: goldenEventPrefix, Fds: map[string]string{}}
	if s.cwd != "" {
		in.Cwd = &s.cwd
	}
	for fd, target := range s.fds {
		in.Fds[strconv.FormatUint(uint64(fd), 10)] = target
	}
	event, err := decodeTraceRecord(raw, goldenBootOffset, goldenEventPrefix)
	if err != nil {
		return golden.Case{Name: s.name, Input: in, Expected: goldenError{err.Error()}}
	}
	// The decoder writes the host's zone offset; the file holds UTC so it does not depend on the machine.
	at, err := time.Parse(time.RFC3339Nano, event.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	event.Timestamp = at.UTC().Format(time.RFC3339Nano)
	c := golden.Case{Name: s.name, Input: in, Expected: recordExpected{event.MonotonicNs, event}}
	if s.differs != nil {
		reason := s.differs(&event)
		c.Differs = &golden.Difference{Reason: reason, Expected: recordExpected{event.MonotonicNs, event}}
	}
	return c
}

func checkRecords(t *testing.T, file string, specs []recordSpec) {
	t.Helper()
	cwd, fd := procCWDFn, procFDFn
	t.Cleanup(func() { procCWDFn, procFDFn = cwd, fd })
	cases := make([]golden.Case, 0, len(specs))
	for _, s := range specs {
		cases = append(cases, s.decode(t))
	}
	golden.Check(t, "trace", file, cases)
}
