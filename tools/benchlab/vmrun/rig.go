package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/benchlab/agentapi"
	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-agent-host/internal/benchlab/proc"
	"github.com/wafio/wafio-agent-host/internal/benchlab/sampler"
)

const (
	cgroupRoot = "/sys/fs/cgroup"
	hostIf     = "wlh0"
	peerIf     = "wlp0"
	hostKey    = "bench-host-key"
	apiURL     = "http://127.0.0.1:18089"
	adminURL   = "http://127.0.0.1:9091"
	startLimit = 90 * time.Second
)

// rig is the machine under test: the agent in its cgroup, the control plane it
// talks to, the peer namespace behind the veth pair, and the readers of both.
type rig struct {
	cfg      config
	cgroup   string
	api      *agentapi.Client
	cp       *cpadmin.Client
	sampler  *sampler.Sampler
	agentPID int
	peerPID  int
	procs    []*exec.Cmd
}

func (r *rig) tool(name string) string { return filepath.Join(r.cfg.Bin, name) }
func (r *rig) path(name string) string { return filepath.Join(r.cfg.Work, name) }

// up builds the environment and starts the agent. It returns the startup
// timings, measured from the exec of the agent.
func (r *rig) up(ctx context.Context) (lab.Startup, error) {
	if err := r.prepare(); err != nil {
		return lab.Startup{}, fmt.Errorf("prepare: %w", err)
	}
	if err := r.startFakeCP(); err != nil {
		return lab.Startup{}, fmt.Errorf("fake control plane: %w", err)
	}
	if err := r.startPeer(); err != nil {
		return lab.Startup{}, fmt.Errorf("veth pair: %w", err)
	}
	return r.startAgent(ctx)
}

// prepare makes the files the load touches and the agent's cgroup.
func (r *rig) prepare() error {
	if err := os.MkdirAll(r.cfg.Work, 0o755); err != nil {
		return err
	}
	for path, body := range map[string]string{
		"/etc/shadow": "root:*:19000:0:99999:7:::\n",
		"/usr/share/locale/en_US/LC_MESSAGES/libc.mo": strings.Repeat("x", 4096),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			return err
		}
	}
	_ = os.WriteFile(cgroupRoot+"/cgroup.subtree_control", []byte("+cpu +memory"), 0o644)
	r.cgroup = cgroupRoot + "/wafio-bench"
	if err := os.MkdirAll(r.cgroup, 0o755); err != nil {
		return err
	}
	limits := map[string]string{
		"cpu.max":     fmt.Sprintf("%d 100000", r.cfg.CPUQuota*1000),
		"memory.high": strconv.Itoa(r.cfg.MemHighMB << 20),
		"memory.max":  strconv.Itoa(r.cfg.MemMaxMB << 20),
	}
	for file, v := range limits {
		if err := os.WriteFile(filepath.Join(r.cgroup, file), []byte(v), 0o644); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

// spawn starts a helper that prints a line when it is ready and waits for it.
func (r *rig) spawn(cmd *exec.Cmd, ready string) error {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	r.procs = append(r.procs, cmd)
	line := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == ready {
				line <- sc.Text()
			}
		}
		close(line)
	}()
	select {
	case _, ok := <-line:
		if !ok {
			return errors.New("exited before it was ready")
		}
		return nil
	case <-time.After(15 * time.Second):
		return errors.New("not ready after 15 s")
	}
}

func (r *rig) startFakeCP() error {
	cmd := exec.Command(r.tool("fakecp"), "--pki-dir", r.path("pki"), "--host-key", hostKey, "--filter", r.cfg.CPFilter)
	cmd.Stderr = os.Stderr
	r.cp = cpadmin.New(adminURL)
	return r.spawn(cmd, "fakecp ready")
}

// startPeer holds a network namespace and makes the veth pair across it.
func (r *rig) startPeer() error {
	hold := exec.Command(r.tool("pktload"), "hold")
	hold.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	if _, err := hold.StdinPipe(); err != nil {
		return err
	}
	if err := r.spawn(hold, "ready"); err != nil {
		return err
	}
	r.peerPID = hold.Process.Pid
	setup, err := exec.Command(r.tool("pktload"), "setup", "-peer-pid", strconv.Itoa(r.peerPID),
		"-host-if", hostIf, "-peer-if", peerIf).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, setup)
	}
	return nil
}

// startAgent execs the agent into its cgroup and waits until it serves.
func (r *rig) startAgent(ctx context.Context) (lab.Startup, error) {
	cg, err := os.Open(r.cgroup)
	if err != nil {
		return lab.Startup{}, err
	}
	defer func() { _ = cg.Close() }()
	pki := r.path("pki")
	cmd := exec.Command(r.tool(r.cfg.Agent), "--interface", hostIf,
		"--xdp-obj", filepath.Join(r.cfg.Obj, "wafio_xdp.o"), "--tc-obj", filepath.Join(r.cfg.Obj, "wafio_tc.o"),
		"--trace", "--trace-obj", filepath.Join(r.cfg.Obj, "wafio_trace.o"))
	cmd.Env = []string{
		"HOME=/tmp", "PATH=/bin:/usr/bin",
		"WAFIO_HOST_KEY=" + hostKey, "WAFIO_AGENT_NAME=bench",
		"WAFIO_GRPC_SERVER=127.0.0.1:9090",
		"WAFIO_GRPC_CLIENT_CERT=" + pki + "/client.crt", "WAFIO_GRPC_CLIENT_KEY=" + pki + "/client.key",
		"WAFIO_GRPC_CA_CERT=" + pki + "/ca.crt",
		"WAFIO_LOCAL_API_TOKEN_FILE=" + r.path("token"),
		"WAFIO_FIREWALL_STATE_FILE=" + r.path("firewall-last-good.json"),
	}
	logf, err := os.Create(r.path("agent.log"))
	if err != nil {
		return lab.Startup{}, err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	execNs := clock.Now()
	if err := cmd.Start(); err != nil {
		return lab.Startup{}, err
	}
	r.procs = append(r.procs, cmd)
	r.agentPID = cmd.Process.Pid
	r.api = agentapi.New(apiURL, r.path("token"))
	r.sampler = &sampler.Sampler{PID: r.agentPID, Cgroup: r.cgroup, API: r.api}
	return r.awaitStart(ctx, execNs)
}

// awaitStart polls for the moments the startup numbers are made of.
func (r *rig) awaitStart(ctx context.Context, execNs int64) (lab.Startup, error) {
	var st lab.Startup
	var xdp, ready int64
	// A probe of an agent that listens before it serves blocks until its timeout, so XDP is polled beside it.
	pollCtx, stopPoll := context.WithCancel(ctx)
	defer stopPoll()
	attached := stampWhen(pollCtx, xdpAttached)
	deadline := time.Now().Add(startLimit)
	for time.Now().Before(deadline) {
		if ready == 0 && r.api.Healthy(ctx) {
			ready = clock.Now()
		}
		if ready != 0 {
			var c cpadmin.Counts
			if err := r.cp.Counts(ctx, &c); err == nil && c.FirstStateAckNs != 0 {
				select {
				case xdp = <-attached:
				default:
				}
				if xdp != 0 {
					st.XDPMs = clock.Ms(xdp - execNs)
				}
				st.ReadyMs = clock.Ms(ready - execNs)
				st.ConnectMs, st.FirstPolicyMs = clock.Ms(c.HelloNs-execNs), clock.Ms(c.FirstStateAckNs-execNs)
				if t, err := r.api.Trace(ctx); err == nil {
					st.TraceProbes = t.Probes
				}
				return st, nil
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	return st, errors.New("the agent did not come up with its first policy in time")
}

// stampWhen sends the time cond first holds.
func stampWhen(ctx context.Context, cond func() bool) <-chan int64 {
	at := make(chan int64, 1)
	go func() {
		for ctx.Err() == nil {
			if cond() {
				at <- clock.Now()
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	return at
}

func xdpAttached() bool {
	l, err := netlink.LinkByName(hostIf)
	return err == nil && l.Attrs().Xdp != nil && l.Attrs().Xdp.Attached
}

// resetPeak starts a new peak-memory window.
func (r *rig) resetPeak() { _ = proc.ResetPeak(r.agentPID) }

// meta describes the machine and the agent.
func (r *rig) meta(ctx context.Context) lab.Meta {
	var u unix.Utsname
	_ = unix.Uname(&u)
	m := lab.Meta{
		Release: unix.ByteSliceToString(u.Release[:]), VCPUs: r.cfg.VCPUs, Agent: r.cfg.Agent,
		CPUQuotaPct: r.cfg.CPUQuota, MemHighMB: r.cfg.MemHighMB, MemMaxMB: r.cfg.MemMaxMB, CPFilter: r.cfg.CPFilter,
	}
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) == nil {
		m.MemMB = int(si.Totalram * uint64(si.Unit) >> 20)
	}
	if t, err := r.api.Trace(ctx); err == nil {
		m.TraceRingMB, m.Probes = t.RingMB, t.Probes
	}
	return m
}

// down stops what up started, the agent first.
func (r *rig) down() {
	for i := len(r.procs) - 1; i >= 0; i-- {
		_ = r.procs[i].Process.Signal(syscall.SIGTERM)
	}
	time.Sleep(500 * time.Millisecond)
	for _, p := range r.procs {
		_ = p.Process.Kill()
	}
}

// agentLogTail returns the last lines of the agent's log.
func (r *rig) agentLogTail(n int) []string {
	raw, err := os.ReadFile(r.path("agent.log"))
	if err != nil {
		return []string{err.Error()}
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	return lines[max(0, len(lines)-n):]
}
