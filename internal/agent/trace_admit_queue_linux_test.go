//go:build linux

package agent

import (
	"bytes"
	"encoding/json"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// The queue holds a batch of events before the hook is asked (see
// traceAdmitBacklog); these tests fill it with events no rule decides.
const admitTestBacklog = 500

const (
	admitContainerCgroup = 11 // a container the enricher knows
	admitHostCgroup      = 12 // a cgroup a rescan found outside every container
	admitUnknownCgroup   = 13 // a cgroup the enricher has not met
	admitLateCgroup      = 14 // the cgroup of a container that starts after its first event
)

// admitContainerFilter holds back an info-level file read, as ingest does,
// unless it comes from the image evil:latest: that read is stored.
func admitContainerFilter(t *testing.T) []byte {
	t.Helper()
	sev := 3
	msg, _ := tracefilter.BuildTraceForwardFilter([]tracefilter.DetectionRule{{
		ID: "evil-image", Enabled: true, Action: tracefilter.RuleActionEscalate, SeverityOverride: &sev,
		Conditions: []tracefilter.RuleCondition{{Field: "container_image", Op: "eq", Value: "evil:latest"}},
	}}, nil)
	if msg == nil {
		t.Fatal("no filter built")
	}
	return msg
}

func admitContainer(cgroup uint64, id string) *ContainerInfo {
	return &ContainerInfo{
		ContainerID: id, ContainerImage: "evil:latest", ContainerName: "evil", IsPrivileged: true,
		CgroupIDs: []uint64{cgroup}, CgroupRoot: "/system.slice/docker-" + id + ".scope",
	}
}

// admitEnricher knows one container and one host cgroup, as an enricher does
// after a refresh and one rescan.
func admitEnricher(t *testing.T) *ContainerEnricher {
	t.Helper()
	e := NewContainerEnricher()
	e.cgroupFS = t.TempDir()
	e.applySnapshot([]*ContainerInfo{admitContainer(admitContainerCgroup, testContainerID)})
	e.mu.Lock()
	e.unmatched[admitHostCgroup] = time.Now().Add(-time.Minute)
	e.mu.Unlock()
	return e
}

func admitFileRead(cgroup uint64) wafebpf.TraceEvent {
	return wafebpf.TraceEvent{EventName: "openat", Category: "file", Comm: "sh", Filename: "/etc/hosts", CgroupID: cgroup}
}

// The hook adds the container fields before the filter sees the event, so a
// rule on them applies at admit; an event of a cgroup outside every container
// is decided without them.
func TestAdmitTraceDecidesWithContainerFields(t *testing.T) {
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(admitContainerFilter(t))
	pc := &PushClient{containerEnricher: admitEnricher(t)}
	admit := pc.admitTrace(f)

	b, hold := admit(admitFileRead(admitContainerCgroup), nil)
	if hold || !bytes.Contains(b, []byte(`"container_image":"evil:latest"`)) || !bytes.Contains(b, []byte(`"is_container":true`)) {
		t.Fatalf("container event: bytes=%s hold=%v, want it kept with its container fields", b, hold)
	}
	if b, hold := admit(admitFileRead(admitHostCgroup), nil); !hold || b != nil {
		t.Fatalf("host event: bytes=%s hold=%v, want held back", b, hold)
	}
}

// An event whose cgroup the enricher cannot place yet is left to the drain,
// whatever the reason: the cgroup is new while containers run, or no container
// runs yet and one may start. An enricher that is not available will not
// place it later, so the hook decides.
func TestAdmitTraceLeavesUnplacedCgroupsToTheDrain(t *testing.T) {
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(admitContainerFilter(t))

	empty := NewContainerEnricher()
	empty.applySnapshot(nil) // runtime reachable, no container running
	unavailable := NewContainerEnricher()
	for name, tc := range map[string]struct {
		enricher *ContainerEnricher
		decides  bool
	}{
		"new cgroup while containers run": {admitEnricher(t), false},
		"runtime up, no container":        {empty, false},
		"enricher unavailable":            {unavailable, true},
	} {
		admit := (&PushClient{containerEnricher: tc.enricher}).admitTrace(f)
		before := traceForwardSuppressed.Load() + traceForwardUnstored.Load()
		b, hold := admit(admitFileRead(admitUnknownCgroup), nil)
		counted := traceForwardSuppressed.Load() + traceForwardUnstored.Load() - before
		if tc.decides && (!hold || counted != 1) {
			t.Fatalf("%s: bytes=%s hold=%v counted=%d, want held back and counted", name, b, hold, counted)
		}
		if !tc.decides && (b != nil || hold || counted != 0) {
			t.Fatalf("%s: bytes=%s hold=%v counted=%d, want undecided", name, b, hold, counted)
		}
	}
	// No cgroup at all (an event the kernel did not label) needs no lookup.
	admit := (&PushClient{containerEnricher: admitEnricher(t)}).admitTrace(f)
	if _, hold := admit(admitFileRead(0), nil); !hold {
		t.Fatal("event without a cgroup was not decided")
	}
}

// A container's first events are recorded before the runtime reports the
// container. The hook leaves them to the drain, which enriches them once the
// enricher knows the container: they go out with their container fields and
// the filter sees them. A rescan can have marked the cgroup as outside every
// container just before: a mark that new is no answer yet.
func TestFirstEventsOfANewContainerKeepTheirContainerFields(t *testing.T) {
	for name, marked := range map[string]bool{"cgroup not seen yet": false, "cgroup just marked as no container's": true} {
		t.Run(name, func(t *testing.T) {
			f := newTraceForwardFilter()
			defer f.close()
			f.handle(admitContainerFilter(t))
			tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
			pc := NewPushClient("", "", nil, tm)
			pc.containerEnricher = admitEnricher(t)
			tm.SetTraceAdmit(pc.admitTrace(f))

			for i := range admitTestBacklog {
				tm.RecordEvent(wafebpf.TraceEvent{TID: uint32(i), EventName: "openat", Category: "file", CgroupID: admitHostCgroup})
			}
			if marked {
				pc.containerEnricher.mu.Lock()
				pc.containerEnricher.unmatched[admitLateCgroup] = time.Now()
				pc.containerEnricher.mu.Unlock()
			}
			tm.RecordEvent(wafebpf.TraceEvent{TID: 9000, EventName: "openat", Category: "file", Comm: "sh", Filename: "/etc/hosts", CgroupID: admitLateCgroup})
			if n := tm.QueuedEvents(); n != admitTestBacklog+1 {
				t.Fatalf("queue holds %d events, want all %d: the new cgroup is not placed yet", n, admitTestBacklog+1)
			}

			// The runtime reports the container after its first event.
			pc.containerEnricher.upsertContainer(admitContainer(admitLateCgroup, "aaaaaaaaaaaabbbbbbbbbbbbccccccccccccddddddddddddeeeeeeeeeeeeffff"))

			var sent []json.RawMessage
			for range 2 {
				p := &PushPayload{}
				pc.collectFastBatch(p, false, f)
				sent = append(sent, p.TraceEvents...)
			}
			if len(sent) != 1 || !bytes.Contains(sent[0], []byte(`"tid":9000`)) || !bytes.Contains(sent[0], []byte(`"container_image":"evil:latest"`)) {
				t.Fatalf("sent %s, want the first event of the new container with its container fields", sent)
			}
		})
	}
}

// The mark of an event made ahead of a long queue goes with it into the batch and from there to
// the batches kept until their receipt.
func TestMarkGoesFromTheQueueToTheRetention(t *testing.T) {
	freshMarks(t)
	old := ebpfTelemetryRetention
	ebpfTelemetryRetention = newTelemetryRetention(64, 16<<20, time.Minute)
	t.Cleanup(func() { ebpfTelemetryRetention = old })
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	pc := NewPushClient("", "", nil, tm)
	if pc.unitOf == nil {
		t.Fatal("the client asks nobody for the unit")
	}
	pc.unitOf = webClient().unitOf
	pc.containerEnricher = admitEnricher(t)
	pc.hookTraces(tm, f)
	for i := range admitTestBacklog {
		tm.RecordEvent(wafebpf.TraceEvent{TID: uint32(i), EventName: "openat", Category: "file", CgroupID: admitHostCgroup})
	}
	tm.RecordEvent(connectEvent(5432))

	for range 2 {
		p := &PushPayload{}
		pc.collectFastBatch(p, false, f)
		sendEBPFTelemetry(func(*agentv1.AgentMessage) error { return nil }, newTelemetryDemand(), p)
	}
	var marks []uint64
	for _, b := range ebpfTelemetryRetention.batches {
		marks = append(marks, b.counts.marks...)
	}
	if len(marks) != 1 || marks[0] == 0 {
		t.Fatalf("marks %v of the batches kept, want one", marks)
	}
}

// An event that a full queue drops gives its mark back.
func TestMarkOfADroppedEventComesBack(t *testing.T) {
	freshMarks(t)
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	pc := webClient()
	f := newTraceForwardFilter() // without a filter every event is queued
	defer f.close()
	pc.hookTraces(tm, f)
	urgent := wafebpf.TraceEvent{EventName: "openat", Category: "file", Severity: wafebpf.SevHigh}
	for range admitTestBacklog {
		tm.RecordEvent(urgent)
	}
	tm.RecordEvent(connectEvent(5432))
	if len(traceMarks.sent) != 1 {
		t.Fatalf("%d entries marked", len(traceMarks.sent))
	}
	for range 32768 { // as many as the queue holds
		tm.RecordEvent(urgent)
	}
	if len(traceMarks.sent) != 0 || claim(connectEvent(5432), "web.service", time.Now()) == 0 {
		t.Error("the mark of a dropped event was kept")
	}
}

// The hook runs on both ring readers while the telemetry goroutine drains and
// the enricher changes: every event is held back or sent once, and no rule hit
// is lost (run with -race).
func TestAdmitTraceConcurrentWithTheDrain(t *testing.T) {
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	pc := NewPushClient("", "", nil, tm)
	pc.containerEnricher = admitEnricher(t)
	tm.SetTraceAdmit(pc.admitTrace(f))

	const readers, perReader = 2, 4000
	held, kept := admitTestEvents()
	// 7 in 10 events are held back (a library read the filter tags), 3 kept.
	event := func(i int, cgroup uint64) wafebpf.TraceEvent {
		e := held[0]
		if i%10 >= 7 {
			e = kept[0]
		}
		e.TID = uint32(i)
		e.CgroupID = cgroup
		return e
	}
	// A batch of events first, so the queue is long. The next 100 are decided
	// at admit: the queue holds only the 30 the filter keeps.
	for i := range admitTestBacklog {
		tm.RecordEvent(event(i, admitHostCgroup))
	}
	for i := range 100 {
		tm.RecordEvent(event(i, admitHostCgroup))
	}
	if n := tm.QueuedEvents(); n != admitTestBacklog+30 {
		t.Fatalf("queue holds %d events after 100 decided at admit, want %d", n, admitTestBacklog+30)
	}

	var wg sync.WaitGroup
	for r := range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perReader {
				tm.RecordEvent(event(i, uint64(admitContainerCgroup+2*r))) // a placed and a new cgroup
			}
		}()
	}
	var sent atomic.Int64
	hits := map[string]int{}
	collect := func() {
		p := &PushPayload{}
		pc.collectFastBatch(p, false, f)
		sent.Add(int64(len(p.TraceEvents)))
		if p.TraceForward != nil {
			for id, n := range p.TraceForward.RuleHits {
				hits[id] += n
			}
		}
	}
	stop := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for {
			collect()
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 200 {
			pc.containerEnricher.upsertContainer(admitContainer(uint64(100+i), testContainerID))
		}
	}()
	wg.Wait()
	close(stop)
	<-drained
	tm.SetTraceAdmit(nil)
	for tm.QueuedEvents() > 0 {
		collect()
	}
	collect() // the hits no batch carried yet

	// Every event of the 10-event pattern: 7 held back, 3 sent.
	total := admitTestBacklog + 100 + readers*perReader
	wantKept, wantHeld := total*3/10, total*7/10
	if int(sent.Load()) != wantKept || hits["tag-lib"] != wantHeld {
		t.Fatalf("sent %d events and %d hits of %d held back, want %d and %d of %d", sent.Load(), hits["tag-lib"], total, wantKept, wantHeld, total)
	}
}

// With the hook blocked in a decision, the last flush waits for it and then
// reports its hit: SetTraceAdmit(nil) runs before the last collect, so no hit
// lands after the final report.
func TestFinishEBPFStreamWaitsForADecisionInFlight(t *testing.T) {
	old := ebpfTelemetryRetention
	ebpfTelemetryRetention = newTelemetryRetention(64, 16<<20, time.Minute)
	t.Cleanup(func() { ebpfTelemetryRetention = old })

	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	pc := NewPushClient("", "", nil, tm)
	hook := pc.admitTrace(f)
	entered, release := make(chan struct{}), make(chan struct{})
	tm.SetTraceAdmit(func(evt wafebpf.TraceEvent, program *wafebpf.Program) ([]byte, bool) {
		if evt.TID == 9000 {
			close(entered)
			<-release
		}
		return hook(evt, program)
	})
	held, _ := admitTestEvents()
	for i := range admitTestBacklog {
		e := held[0]
		e.TID = uint32(i)
		tm.RecordEvent(e)
	}
	last := held[0]
	last.TID = 9000
	go tm.RecordEvent(last)
	<-entered

	var mu sync.Mutex
	hits := map[string]int{}
	send := func(m *agentv1.AgentMessage) error {
		var body struct {
			BatchID      string                          `json:"batch_id"`
			TraceForward *tracefilter.TraceForwardReport `json:"trace_forward"`
		}
		if err := json.Unmarshal([]byte(m.GetAck().GetError()), &body); err != nil {
			t.Errorf("not a telemetry batch: %v", err)
			return nil
		}
		mu.Lock()
		if body.TraceForward != nil {
			for id, n := range body.TraceForward.RuleHits {
				hits[id] += n
			}
		}
		mu.Unlock()
		go ebpfTelemetryRetention.receipt(body.BatchID, true)
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		finishEBPFStream(send, newTelemetryDemand(), pc, f, tm)
	}()
	select {
	case <-done:
		t.Fatal("the last flush ended while a decision was running")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the last flush did not end")
	}

	mu.Lock()
	got := maps.Clone(hits)
	mu.Unlock()
	if want := map[string]int{"tag-lib": admitTestBacklog + 1}; !maps.Equal(got, want) {
		t.Fatalf("last flush reported hits %v, want %v: the decision in flight is in it", got, want)
	}
	if r := f.report(); r.RuleHits != nil {
		t.Fatalf("hits %v landed after the final report", r.RuleHits)
	}
}
