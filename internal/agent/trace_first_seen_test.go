package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	gojson "github.com/goccy/go-json"
	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

func freshMarks(t *testing.T) {
	prev := traceMarks
	traceMarks = newFirstSeen()
	t.Cleanup(func() { traceMarks = prev })
}

var markID int

// connectEvent is a new event each time, to a port of a private address.
func connectEvent(port uint16) wafebpf.TraceEvent {
	markID++
	return wafebpf.TraceEvent{EventID: "e:" + strconv.Itoa(markID), EventName: "connect", Category: "network",
		Comm: "app", AddrFamily: 2, Addr: "10.0.0.5", Port: port}
}

func claim(e wafebpf.TraceEvent, unit string, now time.Time) uint64 {
	return traceMarks.claim(&e, "/usr/sbin/app", "", unit, now)
}

func TestFirstSeenMarksAnEntryOnceADay(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	first := connectEvent(5432)
	mark := claim(first, "web.service", now)
	if mark == 0 || claim(first, "web.service", now) != mark {
		t.Fatal("the first event of an entry is marked, and stays marked when asked again")
	}
	if claim(connectEvent(5432), "web.service", now.Add(23*time.Hour)) != 0 {
		t.Error("marked twice in a day")
	}
	if claim(connectEvent(5432), "web.service", now.Add(24*time.Hour)) != mark {
		t.Error("not marked again after a day")
	}
}

// The control plane reports a write each time, so a repeat waits a minute and not a day.
func TestFirstSeenMarksAWriteAgainAfterAMinute(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	write := func(path string, ret int64) wafebpf.TraceEvent {
		e := connectEvent(0)
		e.EventName, e.Category, e.Filename, e.Flags, e.RetVal = "openat", "file", path, 0o101, ret
		return e
	}
	refused := claim(write("/etc/cron.d/job-1", -13), "web.service", now)
	written := claim(write("/etc/cron.d/job-1", 3), "web.service", now)
	if refused == 0 || written == 0 || refused == written {
		t.Fatalf("a refused write %d and the one that follows %d have marks of their own", refused, written)
	}
	if claim(write("/etc/cron.d/job-2", 3), "web.service", now.Add(59*time.Second)) != 0 {
		t.Error("the same kind is marked twice in a minute")
	}
	moved := wafebpf.TraceEvent{EventID: "moved", EventName: "rename", Filename: "/tmp/a", Args: "/etc/cron.d/job-2"}
	if claim(moved, "web.service", now.Add(time.Minute)) != written {
		t.Error("not marked again after a minute")
	}
	// The minute has room for every kind a service's list can hold, and starts again.
	for _, at := range []time.Time{now.Add(time.Hour), now.Add(time.Hour + time.Minute)} {
		n := 0
		for i := range writeSeenPerMinute + 50 {
			if claim(write("/etc/cron.d/"+strings.Repeat("x", i+1), 3), "app.service", at) != 0 {
				n++
			}
		}
		if n != writeSeenPerMinute {
			t.Errorf("%d marks in a minute, want %d", n, writeSeenPerMinute)
		}
	}
}

// Writes that are refused, as many as a service has marks for in a minute, take none from the
// writes that are not.
func TestFirstSeenRefusedWritesLeaveTheOthersMarked(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	write := func(path string, ret int64) uint64 {
		e := connectEvent(0)
		e.EventName, e.Category, e.Filename, e.Flags, e.RetVal = "openat", "file", path, 0o101, ret
		return claim(e, "web.service", now)
	}
	for i := range writeSeenPerMinute {
		if write("/etc/cron.d/"+strings.Repeat("x", i+1), -13) == 0 {
			t.Fatalf("refused write %d is not marked", i+1)
		}
	}
	for _, path := range []string{"/etc/cron.d/job", "/etc/ld.so.preload", "/etc/systemd/system/keep.service"} {
		if write(path, 3) == 0 {
			t.Errorf("a write of %s after %d refused ones is not marked", path, writeSeenPerMinute)
		}
	}
}

// After a restart every service makes itself known at once. A start that happens once in that time
// is marked too.
func TestFirstSeenAfterARestart(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	start := func(name, unit string) bool {
		e := wafebpf.TraceEvent{EventID: unit + name, EventName: "exec_exit", Comm: name}
		return traceMarks.claim(&e, "/usr/bin/"+name, "", unit, now) != 0
	}
	name := func(i int) string { return string([]byte{byte('a' + i/26), byte('a' + i%26)}) }
	for s := range 100 {
		unit := "app" + name(s) + ".service"
		for k := range 15 {
			if !start("tool"+name(k), unit) {
				t.Fatalf("start %d of service %d is not marked", k+1, s+1)
			}
			_ = claim(connectEvent(uint16(1000+k)), unit, now)
		}
	}
	if !start("once", "appaa.service") {
		t.Error("a start that happens once is not marked")
	}
}

func TestFirstSeenEvents(t *testing.T) {
	freshMarks(t)
	write := func(path string, flags uint32) wafebpf.TraceEvent {
		return wafebpf.TraceEvent{EventName: "openat", Filename: path, Flags: flags}
	}
	ran := wafebpf.TraceEvent{EventName: "exec_exit", Comm: "cron"}
	failed := ran
	failed.RetVal = -2
	alerted, killed, blocked := connectEvent(1), connectEvent(2), connectEvent(3)
	alerted.Action, killed.Action, blocked.Action = wafebpf.ActionAlert, wafebpf.ActionKill, wafebpf.ActionBlock
	simulated := connectEvent(4)
	simulated.Action = wafebpf.ActionSimulate
	for _, c := range []struct {
		name   string
		e      wafebpf.TraceEvent
		unit   string
		marked bool
	}{
		{"a start that returned", ran, "cron.service", true},
		{"a failed start", failed, "cron.service", false},
		{"an attempt", wafebpf.TraceEvent{EventName: "execve", Filename: "/usr/bin/id"}, "cron.service", false},
		{"a read", write("/etc/cron.d/x", 0), "web.service", false},
		{"a cron file written", write("/etc/cron.d/x", 1), "web.service", true},
		{"a network file written", write("/etc/hosts", 0o1001), "web.service", true},
		{"a plain file written", write("/var/www/a", 1), "web.service", false},
		{"a unit file moved there", wafebpf.TraceEvent{EventName: "rename", Filename: "/tmp/a", Args: "/etc/systemd/system/a.service"}, "web.service", true},
		{"a connection", connectEvent(80), "web.service", true},
		{"under an alert", alerted, "web.service", true},
		{"under a simulated kill", simulated, "web.service", true},
		{"killed", killed, "web.service", false},
		{"blocked", blocked, "web.service", false},
		{"no unit", connectEvent(81), "", false},
		{"a login", connectEvent(82), "session-4.scope", false},
	} {
		if got := claim(c.e, c.unit, time.Now()) != 0; got != c.marked {
			t.Errorf("%s: marked %v", c.name, got)
		}
	}
}

func TestFirstSeenLimits(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	marked := func(n int, unit string, at time.Time) (count int) {
		for i := range n {
			if claim(connectEvent(uint16(1000+i)), unit, at) != 0 {
				count++
			}
		}
		return count
	}
	if got := marked(100, "a.service", now); got != firstSeenPerDay {
		t.Fatalf("%d marks for one service and question in a day, want %d", got, firstSeenPerDay)
	}
	start := wafebpf.TraceEvent{EventName: "exec_exit", Comm: "id"}
	if claim(start, "a.service", now) == 0 {
		t.Error("another question has its own marks")
	}
	starts := 0
	for i := range 100 {
		start.EventID, start.Comm = "s:"+strconv.Itoa(i), "tool-"+string(rune('a'+i%26))+string(rune('a'+i/26))
		if traceMarks.claim(&start, "/opt/"+start.Comm, "", "a.service", now) != 0 {
			starts++
		}
	}
	if starts != firstSeenPerDay-1 {
		t.Errorf("%d more starts marked in the day, want %d", starts, firstSeenPerDay-1)
	}
	// The minute's marks are the host's: services share them. Starts take none.
	total := firstSeenPerDay
	for i := 0; total < firstSeenPerMinute+200; i++ {
		got := marked(firstSeenPerDay, "s"+strconv.Itoa(i)+".service", now)
		if got == 0 {
			break
		}
		total += got
	}
	if total != firstSeenPerMinute {
		t.Fatalf("%d marks in a minute, want %d", total, firstSeenPerMinute)
	}
	// A mark taken back frees the entry, its day and the minute.
	e := connectEvent(9)
	if claim(e, "late.service", now) != 0 {
		t.Fatal("marked over the minute's limit")
	}
	mark := claim(connectEvent(1000), "b.service", now.Add(time.Minute))
	traceMarks.release(mark)
	if claim(connectEvent(1000), "b.service", now.Add(time.Minute)) != mark || traceMarks.minute.n != 1 {
		t.Errorf("after the release: %d marks in the minute", traceMarks.minute.n)
	}
	if got := marked(100, "b.service", now.Add(time.Minute)); got != firstSeenPerDay-1 {
		t.Errorf("after the release and one mark: %d more in the day, want %d", got, firstSeenPerDay-1)
	}
}

// A full table marks nothing more until entries are a day old.
func TestFirstSeenIsBounded(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	n := 0
	for i := 0; n < firstSeenEntries; i++ {
		at := now.Add(time.Duration(n/firstSeenPerMinute) * time.Minute)
		if claim(connectEvent(uint16(1+i%firstSeenPerDay)), "s"+strconv.Itoa(i/firstSeenPerDay)+".service", at) != 0 {
			n++
		}
	}
	later := now.Add(time.Hour)
	if claim(connectEvent(5000), "new.service", later) != 0 || len(traceMarks.sent) != firstSeenEntries {
		t.Fatalf("marked in a full table of %d", len(traceMarks.sent))
	}
	if claim(connectEvent(5000), "new.service", now.Add(25*time.Hour)) == 0 {
		t.Fatal("no mark after the old entries expired")
	}
	if len(traceMarks.days) != 1 {
		t.Errorf("%d counts of a day kept, want the new one", len(traceMarks.days))
	}
}

// A unit named after a new id at every run is one service, whose marks do not grow with the runs.
func TestFirstSeenRunsWithIDsAreOneService(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	n := 0
	for i := range 1000 {
		unit := fmt.Sprintf("snap.app.tool-%08x-1111-4222-8333-%012x.scope", i*7919, i)
		for _, e := range []wafebpf.TraceEvent{{EventID: unit, EventName: "exec_exit", Comm: "tool"}, connectEvent(443)} {
			if claim(e, unit, now.Add(time.Duration(i)*time.Second)) != 0 {
				n++
			}
		}
	}
	if n != 2 || len(traceMarks.sent) != 2 || len(traceMarks.days) != 2 {
		t.Fatalf("%d marks, %d entries and %d counts of a day, want 2 of each: a start and a connection", n, len(traceMarks.sent), len(traceMarks.days))
	}
}

// The entry the agent marks is the one the control plane reads out of what is sent.
func TestListEntryIsTheControlPlanes(t *testing.T) {
	events := []wafebpf.TraceEvent{
		{EventName: "exec_exit", Comm: "nginx"},
		{EventName: "exec_exit", Comm: "deploy.sh"},
		{EventName: "exec_exit", Comm: "ls"},
		{EventName: "exec_exit", Comm: "x", ContainerImage: "registry:5000/app:1"},
		connectEvent(5432),
		{EventName: "connect", Comm: "bash", AddrFamily: 2, Addr: "203.0.113.9", Port: 4444},
		{EventName: "openat", Comm: "php", Filename: "/etc/cron.d/x", Flags: 0o101, RetVal: 3},
		{EventName: "rename", Comm: "mv", Filename: "/tmp/a", Args: "/root/.ssh/authorized_keys", Action: wafebpf.ActionAlert},
	}
	programs := []*wafebpf.Program{
		wafebpf.KnownProgram("/usr/sbin/nginx", true),
		wafebpf.ReturnedProgram(wafebpf.KnownProgram("/usr/bin/dash", true), "/srv/deploy.sh"),
		wafebpf.ReturnedProgram(wafebpf.KnownProgram("/usr/bin/busybox", true), "/bin/ls"),
		wafebpf.ReturnedProgram(nil, "/app/server"),
		nil, wafebpf.KnownProgram("/usr/bin/bash", true), nil, nil,
	}
	for i := range events {
		e := &events[i]
		answer, _ := programs[i].Answer()
		facts := traceFacts{Unit: "web.service", AskedPath: programs[i].AskedPath()}
		b, err := marshalTraceEvent(e, answer, facts)
		if err != nil {
			t.Fatal(err)
		}
		var read tracefilter.TraceEventPayload
		if err := gojson.Unmarshal(b, &read); err != nil {
			t.Fatal(err)
		}
		want, ok := tracefilter.ListEntry(&read)
		got, mine := listEntry(e, answer.Path, facts.AskedPath, facts.Unit)
		if !ok || !mine || got != want {
			t.Errorf("event %d: agent %v %v, control plane %v %v", i, got, mine, want, ok)
		}
	}
}

func webClient() *PushClient {
	return &PushClient{unitOf: func(*wafebpf.TraceEvent) (string, bool) { return "web.service", true }}
}

// What a batch says beside the event, and that the marked one passes the forwarding filter.
func TestBatchCarriesUnitAskedPathAndMark(t *testing.T) {
	freshMarks(t)
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	p := &PushPayload{facts: webClient().traceFacts}
	first, again := connectEvent(5432), connectEvent(5432)
	exit := wafebpf.TraceEvent{EventID: "x:1", EventName: "exec_exit", Category: "process", Comm: "deploy.sh"}
	p.addTraceEvent(&first, nil, 0, f)
	p.addTraceEvent(&again, nil, 0, f) // below MEDIUM and not marked: ingest would not store it
	p.addTraceEvent(&exit, wafebpf.ReturnedProgram(wafebpf.KnownProgram("/usr/bin/dash", true), "/srv/deploy.sh"), 0, f)
	if len(p.TraceEvents) != 2 || p.traceFiltered != 1 || len(p.marks) != 2 {
		t.Fatalf("%d sent, %d filtered, %d marks", len(p.TraceEvents), p.traceFiltered, len(p.marks))
	}
	for i, want := range []string{
		`"unit":"web.service","unit_fresh":true,"first_seen":true`,
		`"exe_path":"/usr/bin/dash","exe_on_host":true,"unit":"web.service","unit_fresh":true,"asked_path":"/srv/deploy.sh","first_seen":true`,
	} {
		if !strings.Contains(string(p.TraceEvents[i]), want) {
			t.Errorf("event %d: %s\nwant %s", i, p.TraceEvents[i], want)
		}
	}
	// A suppressed event is marked and dropped: the entry's next event is marked.
	quiet := connectEvent(80)
	quiet.Comm = "quiet"
	p.addTraceEvent(&quiet, nil, 0, f)
	if len(p.marks) != 2 || claim(connectEvent(80), "web.service", time.Now()) == 0 {
		t.Error("the mark of a suppressed event was kept")
	}

	long := wafebpf.ReturnedProgram(nil, "/"+strings.Repeat("a", 3*maxEventString))
	if facts, _ := webClient().traceFacts(&exit, long, 0); len(facts.AskedPath) > maxEventString+len(eventStringCut) {
		t.Errorf("asked path of %d bytes", len(facts.AskedPath))
	}
}

// The mark is made on the way into a long queue, sent by the admit hook, and taken back by a rule
// that suppresses the event.
func TestMarkOnTheWayIntoTheQueue(t *testing.T) {
	freshMarks(t)
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	pc := webClient()
	admit := pc.admitTrace(f)

	e := connectEvent(5432)
	mark := pc.markTrace(e, nil)
	b, hold := admit(e, nil)
	if mark == 0 || hold || !strings.Contains(string(b), `"first_seen":true`) {
		t.Fatalf("mark %d, held %v, sent %s", mark, hold, b)
	}
	if again := connectEvent(5432); pc.markTrace(again, nil) != 0 {
		t.Error("marked twice")
	} else if _, hold := admit(again, nil); !hold {
		t.Error("an unmarked connection below MEDIUM was not held back")
	}

	quiet := connectEvent(80)
	quiet.Comm = "quiet"
	if pc.markTrace(quiet, nil) == 0 {
		t.Fatal("not marked")
	}
	if _, hold := admit(quiet, nil); !hold {
		t.Fatal("the suppress rule did not hold it back")
	}
	if pc.markTrace(connectEvent(80), nil) == 0 {
		t.Error("the mark of a suppressed event was kept")
	}

}

// A start whose program is still being checked is marked by the path it asked for. When the answer
// names another file, it keeps one mark, of that file.
func TestMarkOfAStartWhoseProgramIsBeingChecked(t *testing.T) {
	for _, c := range []struct{ name, exe string }{{"the file asked for", "/srv/app/run"}, {"another file", "/usr/bin/tool"}} {
		t.Run(c.name, func(t *testing.T) {
			freshMarks(t)
			pc := webClient()
			p := &PushPayload{facts: pc.traceFacts}
			exit := wafebpf.TraceEvent{EventID: "x:2", EventName: "exec_exit", Category: "process", Comm: "run"}
			mark := pc.markTrace(exit, wafebpf.ReturnedProgram(&wafebpf.Program{}, "/srv/app/run"))
			if mark == 0 {
				t.Fatal("not marked before the program is known")
			}
			next := exit
			next.EventID = "x:3"
			if pc.markTrace(next, wafebpf.ReturnedProgram(&wafebpf.Program{}, "/srv/app/run")) != 0 {
				t.Error("the next one is marked too")
			}
			known := wafebpf.ReturnedProgram(wafebpf.KnownProgram(c.exe, true), "/srv/app/run")
			q := wafebpf.QueuedTraceEvent{Event: exit, Program: known, Mark: mark}
			if !p.addQueuedTrace(&q, nil) || len(p.marks) != 1 || !strings.Contains(string(p.TraceEvents[0]), `"first_seen":true`) {
				t.Fatalf("marks %v, sent %s", p.marks, p.TraceEvents)
			}
			if len(traceMarks.sent) != 1 || (p.marks[0] == mark) != (c.exe == "/srv/app/run") {
				t.Errorf("%d entries marked for one start, mark %d after %d", len(traceMarks.sent), p.marks[0], mark)
			}
		})
	}
}

// With a container runtime that answers, the cgroup of a new process is not known to be the
// host's for some seconds. What it starts is marked on its way into the queue by its unit, and has
// that mark when it is sent.
func TestMarkBeforeTheContainerIsKnown(t *testing.T) {
	freshMarks(t)
	pc := webClient()
	pc.containerEnricher = NewContainerEnricher()
	pc.containerEnricher.available = true
	p := &PushPayload{facts: pc.traceFacts}
	q := wafebpf.QueuedTraceEvent{Event: connectEvent(5432)}
	q.Event.CgroupID = 7
	q.Mark = pc.markTrace(q.Event, nil)
	if q.Mark == 0 {
		t.Fatal("not marked")
	}
	pc.enrichTraceEvent(&q.Event)
	if !p.addQueuedTrace(&q, nil) || len(p.marks) != 1 || p.marks[0] != q.Mark || len(traceMarks.sent) != 1 {
		t.Errorf("sent with the marks %v, want %d", p.marks, q.Mark)
	}
}

// A container whose cgroup is below no unit of the host is a service by its image.
func TestContainerBelowNoUnitIsNamedByItsImage(t *testing.T) {
	freshMarks(t)
	unit := ""
	pc := &PushClient{unitOf: func(*wafebpf.TraceEvent) (string, bool) { return unit, true }}
	send := func(name, image string) (tracefilter.TraceEventPayload, string) {
		t.Helper()
		e := wafebpf.TraceEvent{EventID: name, EventName: "exec_exit", Category: "process", Comm: "id",
			IsContainer: image != "", ContainerImage: image}
		facts, _ := pc.traceFacts(&e, wafebpf.KnownProgram("/usr/bin/id", false), 0)
		b, err := marshalTraceEvent(&e, wafebpf.ProgramAnswer{Path: "/usr/bin/id"}, facts)
		if err != nil {
			t.Fatal(err)
		}
		var read tracefilter.TraceEventPayload
		if err := gojson.Unmarshal(b, &read); err != nil {
			t.Fatal(err)
		}
		service, _ := tracefilter.ServiceOf(&read)
		return read, service
	}
	for _, c := range []struct {
		name, unit, image, wantUnit, service string
		first                                bool
	}{
		{"one", "", "shop/web:1", "container", "shop/web", true},
		{"another of that image", "", "shop/web:2", "container", "shop/web", false},
		{"systemd driver", "docker-0123456789ab.scope", "shop/web:1", "docker-0123456789ab.scope", "shop/web", false},
		{"another image", "", "shop/db:1", "container", "shop/db", true},
		{"no image", "", "", "", "", false},
		{"no container", "cron.service", "", "cron.service", "cron.service", true},
	} {
		unit = c.unit
		read, service := send(c.name, c.image)
		if read.Unit != c.wantUnit || service != c.service || read.FirstSeen != c.first || read.UnitFresh != (c.wantUnit != "") {
			t.Errorf("%s: unit %q, service %q, first %v, fresh %v", c.name, read.Unit, service, read.FirstSeen, read.UnitFresh)
		}
	}
	// Each image has the marks of a day, whatever the others use.
	unit = ""
	marks := map[string]int{}
	for i := range 2 * firstSeenPerDay {
		for _, image := range []string{"a:1", "b:1", "b:2"} {
			e := connectEvent(uint16(1000 + i))
			e.ContainerImage = image
			if _, mark := pc.traceFacts(&e, nil, 0); mark != 0 {
				marks[image[:1]]++
			}
		}
	}
	if marks["a"] != firstSeenPerDay || marks["b"] != firstSeenPerDay {
		t.Errorf("marks %v, want %d for each image", marks, firstSeenPerDay)
	}
}

// The runtime reports a container after its first start: that one names no service, unless it
// still waits in the queue. No start is marked twice.
func TestMarksWhenTheImageIsKnownLater(t *testing.T) {
	freshMarks(t)
	e := NewContainerEnricher()
	e.available = true
	pc := &PushClient{containerEnricher: e, unitOf: func(*wafebpf.TraceEvent) (string, bool) { return "", true }}
	program := wafebpf.KnownProgram("/usr/bin/id", false)
	queue := func(id string) *wafebpf.QueuedTraceEvent {
		q := wafebpf.QueuedTraceEvent{Program: program, Event: wafebpf.TraceEvent{EventID: id, EventName: "exec_exit",
			Category: "process", Comm: "id", CgroupID: 7}}
		q.Mark = pc.markTrace(q.Event, program)
		return &q
	}
	drain := func(q *wafebpf.QueuedTraceEvent) string {
		t.Helper()
		p := &PushPayload{facts: pc.traceFacts}
		pc.enrichTraceEvent(&q.Event)
		if !p.addQueuedTrace(q, nil) {
			t.Fatal("not sent")
		}
		return string(p.TraceEvents[0])
	}
	const marked = `"unit":"container","unit_fresh":true,"first_seen":true`

	sent, waits := queue("1"), queue("2")
	if got := drain(sent); strings.Contains(got, `"unit`) || strings.Contains(got, "first_seen") {
		t.Errorf("before the image is known: %s", got)
	}
	info := &ContainerInfo{ContainerID: strings.Repeat("ab", 32), ContainerImage: "shop/web:1", CgroupIDs: []uint64{7}}
	e.upsertContainer(info)
	if got := drain(waits); !strings.Contains(got, marked) {
		t.Errorf("known while it waited: %s", got)
	}
	if again := queue("3"); again.Mark != 0 || strings.Contains(drain(again), "first_seen") {
		t.Error("the next start is marked too")
	}

	traceMarks = newFirstSeen()
	known := queue("4")
	if known.Mark == 0 || !strings.Contains(drain(known), marked) || len(traceMarks.sent) != 1 {
		t.Errorf("known from the start: mark %d, %d entries", known.Mark, len(traceMarks.sent))
	}
	traceMarks = newFirstSeen()
	gone := queue("5")
	delete(e.byCgroupID, 7)
	if got := drain(gone); gone.Mark == 0 || strings.Contains(got, "first_seen") || len(traceMarks.sent) != 0 {
		t.Errorf("forgotten while it waited: mark %d kept in %d entries, %s", gone.Mark, len(traceMarks.sent), got)
	}
}

// The marks of a batch that is lost are taken back.
func TestMarksOfLostBatchesComeBack(t *testing.T) {
	freshMarks(t)
	now := time.Now()
	marked := func() uint64 {
		return claim(connectEvent(5432), "web.service", now)
	}
	lost := func(what string, mark uint64) {
		t.Helper()
		if mark == 0 {
			t.Fatalf("%s: no mark", what)
		}
	}
	q := newTelemetryRetention(1, 1<<20, time.Minute)
	mark := marked()
	lost("first", mark)
	q.add("a", []byte("x"), telemetryBatchCounts{events: 1, marks: []uint64{mark}}, now)
	q.add("b", []byte("x"), telemetryBatchCounts{events: 1}, now.Add(time.Minute)) // a expires
	lost("after a batch expired", marked())
	traceMarks.release(mark)
	q.add("c", []byte("x"), telemetryBatchCounts{events: 1, marks: []uint64{marked()}}, now.Add(time.Minute)) // no room
	lost("after a refused batch", marked())
	traceMarks.release(mark)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	pc := &PushClient{serverURL: server.URL, httpClient: server.Client()}
	p := &PushPayload{TraceEvents: []json.RawMessage{json.RawMessage(`{}`)}, marks: []uint64{marked()}}
	pc.send(context.Background(), p)
	lost("after a failed push", marked())
}

// What a mark costs: a listed event, and any other.
func BenchmarkTraceFacts(b *testing.B) {
	traceMarks = newFirstSeen()
	pc := webClient()
	program := wafebpf.KnownProgram("/usr/sbin/nginx", true)
	for name, e := range map[string]wafebpf.TraceEvent{
		"listed": connectEvent(5432),
		"other":  {EventName: "openat", Filename: "/etc/passwd"},
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				pc.traceFacts(&e, program, 0)
			}
		})
	}
}
