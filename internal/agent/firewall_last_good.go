package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// Last good firewall policy. BPF maps are not pinned: a
// restarted agent starts from the monitor-mode defaults and waits for the
// control plane's push. If that push is refused, or the control plane is
// unreachable, the host would run without its firewall. The agent keeps the
// last desired state it applied successfully, with the control-plane
// endpoints it was reaching, and re-applies it at start before the stream
// exists; a refused bundle never replaces it.

// envFirewallStateFile overrides where the last good state is kept.
const envFirewallStateFile = "WAFIO_FIREWALL_STATE_FILE"

// defaultFirewallStateFiles are the agent's own locations: the systemd
// StateDirectory (survives reboots), then its RuntimeDirectory (survives
// service restarts). On load the newer record wins.
var defaultFirewallStateFiles = []string{
	"/var/lib/wafio-host-agent/firewall-last-good.json",
	"/run/wafio-host-agent/firewall-last-good.json",
}

// sharedFirewallStateFile is in /run/wafio, which other wafio units use too.
// It is read and written only where neither directory above exists: units from
// before StateDirectory=wafio-host-agent.
var sharedFirewallStateFile = "/run/wafio/host-agent-firewall-last-good.json"

// firewallStateFiles returns the agent's own record locations and the shared
// one ("" when it is not in use).
func firewallStateFiles() (own []string, shared string) {
	if p := strings.TrimSpace(os.Getenv(envFirewallStateFile)); p != "" {
		return []string{p}, ""
	}
	for _, p := range defaultFirewallStateFiles {
		if _, err := os.Stat(filepath.Dir(p)); !errors.Is(err, os.ErrNotExist) {
			return defaultFirewallStateFiles, ""
		}
	}
	return defaultFirewallStateFiles, sharedFirewallStateFile
}

// savedFirewall is the on-disk record.
type savedFirewall struct {
	Version    int       `json:"version"`
	Generation int64     `json:"generation"` // desired-state generation from the control plane
	SavedAt    time.Time `json:"saved_at"`
	// ControlPlane: the endpoints to seed the dataplane with at start when the
	// control plane cannot be resolved (see cpEndpointsToSave).
	ControlPlane []string        `json:"control_plane,omitempty"`
	State        json.RawMessage `json:"ebpf_state"`
}

func (r *savedFirewall) newerThan(o *savedFirewall) bool {
	if o == nil {
		return true
	}
	if r.Generation != o.Generation {
		return r.Generation > o.Generation
	}
	return r.SavedAt.After(o.SavedAt)
}

func (r *savedFirewall) usable() bool {
	return r.Version == 1 && len(r.State) != 0 && string(r.State) != "null"
}

func (r *savedFirewall) endpoints() []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(r.ControlPlane))
	for _, s := range r.ControlPlane {
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
			out = append(out, ap)
		}
		if len(out) == agentcore.MaxControlPlaneEndpoints {
			break
		}
	}
	return out
}

func endpointStrings(eps []netip.AddrPort) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		out = append(out, ep.String())
	}
	return out
}

// savedMu serialises the writers of the record: a push, and the control-plane
// lookup that writes new endpoints into what it read. Without it the lookup
// could write an older policy over the one just pushed.
var savedMu sync.Mutex

// saveLastGoodFirewall stores the ebpf_state section of a bundle that was
// applied successfully, with its generation and the pinned control-plane
// endpoints (0600, atomic rename).
func saveLastGoodFirewall(raw json.RawMessage, generation int64) {
	savedMu.Lock()
	defer savedMu.Unlock()
	rec := savedFirewall{Version: 1, Generation: generation, SavedAt: time.Now().UTC(), State: raw}
	rec.ControlPlane = endpointStrings(cpEndpointsToSave())
	writeSavedFirewall(&rec)
}

// saveFailing: the first location refused the last write (a full disk). That is
// logged when it starts, not on every save.
var saveFailing atomic.Bool

// writeSavedFirewall writes rec to the first location that accepts it. The
// caller holds savedMu.
func writeSavedFirewall(rec *savedFirewall) {
	data, err := json.Marshal(rec)
	if err != nil {
		log.Printf("[ebpf-grpc] last good firewall policy not saved: %v", err)
		return
	}
	paths, shared := firewallStateFiles()
	if shared != "" {
		paths = append(slices.Clone(paths), shared)
	}
	var errs []error
	for i, path := range paths {
		if err := writeFileAtomic(path, data); err != nil {
			errs = append(errs, err)
			continue
		}
		if i == 0 {
			saveFailing.Store(false)
		} else if !saveFailing.Swap(true) {
			log.Printf("[ebpf-grpc] last good firewall policy saved to %s only: %v", path, errors.Join(errs...))
		}
		return
	}
	if !saveFailing.Swap(true) {
		log.Printf("[ebpf-grpc] last good firewall policy not saved: %v", errors.Join(errs...))
	}
}

// updateSavedControlPlane records new endpoints in the saved record.
func updateSavedControlPlane(eps []netip.AddrPort) {
	savedMu.Lock()
	defer savedMu.Unlock()
	rec, _, _ := loadLastGoodFirewall()
	if rec == nil {
		return
	}
	want := endpointStrings(eps)
	if slices.Equal(rec.ControlPlane, want) {
		return
	}
	rec.ControlPlane = want
	writeSavedFirewall(rec)
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".firewall-last-good-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// loadLastGoodFirewall returns the newest usable record (higher generation,
// then later save) of the agent's own locations, else of the shared one. A
// location that cannot be read, is not private to the agent or does not parse
// is skipped and reported in the error, which may come with a record.
func loadLastGoodFirewall() (*savedFirewall, string, error) {
	var best *savedFirewall
	bestPath := ""
	var errs []error
	try := func(path string) {
		raw, err := readOwnFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				errs = append(errs, err)
			}
			return
		}
		var rec savedFirewall
		if err := json.Unmarshal(raw, &rec); err != nil || !rec.usable() {
			errs = append(errs, fmt.Errorf("%s: not a saved firewall record", path))
			return
		}
		if rec.newerThan(best) {
			best, bestPath = &rec, path
		}
	}
	own, shared := firewallStateFiles()
	for _, path := range own {
		try(path)
	}
	if best == nil && shared != "" {
		try(shared)
	}
	return best, bestPath, errors.Join(errs...)
}

// Policy source reported to the control plane on connect (bundle_status
// "source"): "saved": restored from disk, "default": nothing restored,
// "live": applied from a control-plane push.
type policySourceInfo struct {
	Source     string    `json:"source"`
	Generation int64     `json:"generation,omitempty,string"`
	SavedAt    time.Time `json:"saved_at,omitzero"`
	// DNSRelaxed: the saved egress Deny All runs with DNS allowed because no
	// control-plane endpoint could be pinned at start.
	DNSRelaxed bool `json:"dns_relaxed,omitempty"`
}

// policySourceCommandID is the CommandAck id carrying policySourceInfo
// (JSON in the error field, like ebpf:telemetry).
const policySourceCommandID = "ebpf:policy_source"

var currentPolicySource atomic.Pointer[policySourceInfo]

func setPolicySource(info policySourceInfo) { currentPolicySource.Store(&info) }

func policySourceJSON() string {
	info := currentPolicySource.Load()
	if info == nil {
		info = &policySourceInfo{Source: "default"}
	}
	b, _ := json.Marshal(info)
	return string(b)
}

// restoredRelaxed: the saved policy was applied with DNS egress allowed
// because no control-plane endpoint was known; re-apply it as saved once
// the endpoints are pinned.
var restoredRelaxed atomic.Bool

// restoreLookupWait is how long the restore of the saved policy waits for the
// control-plane lookup before it goes on beside it: the host is open until the
// policy is back, and a resolver may take seconds to give up.
const restoreLookupWait = 250 * time.Millisecond

// seedEndpoints is replaced in tests.
var seedEndpoints = seedControlPlaneEndpoints

// restoreLastGoodFirewall re-applies the stored state through the normal
// bundle path (lockout guard, snapshot and rollback), without re-saving.
// Called each time the firewall starts, before the control-plane stream. The
// control-plane endpoints come first: resolved now, while the dataplane still
// has its open defaults, else seeded from the record. An egress Deny All in the
// record is applied with DNS allowed until the endpoints are pinned when there
// are none yet, or while the lookup is still running.
func restoreLastGoodFirewall(ctx context.Context, serverAddr string) {
	restoreFirewall(func() []netip.AddrPort { return refreshControlPlaneEndpoints(ctx, serverAddr) }, applySavedState)
}

// restoreFirewall is restoreLastGoodFirewall with the lookup and the apply it
// runs.
func restoreFirewall(lookUp func() []netip.AddrPort, apply func(json.RawMessage, int64) error) {
	rec, path, err := loadLastGoodFirewall()
	if err != nil {
		log.Printf("[ebpf-grpc] last good firewall policy refused or unreadable: %v", err)
	}
	if rec == nil {
		setPolicySource(policySourceInfo{Source: "default"})
		return
	}
	if eps := rec.endpoints(); len(eps) > 0 {
		provenCPEndpoint.CompareAndSwap(nil, &eps[0])
	}
	looked := make(chan []netip.AddrPort, 1)
	go func() { looked <- lookUp() }()
	var pinned []netip.AddrPort
	answered := false
	select {
	case pinned = <-looked:
		answered = true
	case <-time.After(restoreLookupWait):
		log.Printf("[ebpf-grpc] control-plane lookup not answered in %s: restoring the saved policy beside it", restoreLookupWait)
	}
	if len(pinned) == 0 {
		pinned = seedEndpoints(rec.endpoints())
	}
	state := rec.State
	relaxed := false
	if len(pinned) == 0 || !answered || pushNeedsDNS() {
		state, relaxed = relaxEgressForDNS(rec.State)
	}
	if err := apply(state, rec.Generation); err != nil {
		log.Printf("[ebpf-grpc] last good firewall policy (%s) not restored: %v", path, err)
		setPolicySource(policySourceInfo{Source: "default"})
		return
	}
	restoredRelaxed.Store(relaxed)
	setPolicySource(policySourceInfo{Source: "saved", Generation: rec.Generation, SavedAt: rec.SavedAt, DNSRelaxed: relaxed})
	log.Printf("[ebpf-grpc] last good firewall policy restored from %s (generation %d, dns_relaxed=%t)", path, rec.Generation, relaxed)
}

// reapplyUnrelaxed restores the saved policy as saved once the control
// plane is pinned, if the start-up restore had to relax it.
func reapplyUnrelaxed() {
	if pushNeedsDNS() || !restoredRelaxed.Swap(false) {
		return
	}
	rec, _, _ := loadLastGoodFirewall()
	if rec == nil {
		return
	}
	if err := applySavedState(rec.State, rec.Generation); err != nil {
		restoredRelaxed.Store(true) // still relaxed; try again on the next dial
		log.Printf("[ebpf-grpc] saved firewall policy not re-applied after pinning: %v", err)
		return
	}
	if info := currentPolicySource.Load(); info != nil && info.Source == "saved" {
		setPolicySource(policySourceInfo{Source: "saved", Generation: rec.Generation, SavedAt: rec.SavedAt})
	}
	log.Printf("[ebpf-grpc] saved firewall policy re-applied without the DNS relaxation")
}

func applySavedState(state json.RawMessage, generation int64) error {
	bundle, err := json.Marshal(map[string]json.RawMessage{"ebpf_state": state})
	if err != nil {
		return err
	}
	return applyEBPFBundleWith(bundle, generation, false)
}

// relaxEgressForDNS adds permanent egress ALLOW rules for DNS (53/udp,
// 53/tcp) when state enables egress Deny All; the rules are appended, so
// they win their map slots.
func relaxEgressForDNS(state json.RawMessage) (json.RawMessage, bool) {
	var s ebpfDesiredState
	if err := json.Unmarshal(state, &s); err != nil || s.PortPolicyConfig == nil ||
		!s.PortPolicyConfig.Enabled || s.PortPolicyConfig.DefaultEgress != "deny" {
		return state, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(state, &fields); err != nil {
		return state, false
	}
	rules := append(slices.Clone(s.PortPolicies),
		wafebpf.PortPolicyAPI{Port: 53, Proto: "udp", Direction: "egress", Action: "allow"},
		wafebpf.PortPolicyAPI{Port: 53, Proto: "tcp", Direction: "egress", Action: "allow"})
	encoded, err := json.Marshal(rules)
	if err != nil {
		return state, false
	}
	fields["port_policies"] = encoded
	out, err := json.Marshal(fields)
	if err != nil {
		return state, false
	}
	return out, true
}

// applyRefusedPrefix starts the acknowledgement error of a bundle the agent
// refused before changing anything; the control plane shows it as
// "refused" with the code (agentserver.recordHostBundleAck).
const applyRefusedPrefix = "apply refused ("

// refuseApply wraps a validation error: nothing was applied and the
// previous (last good) policy stays in force.
func refuseApply(err error) error {
	code, ok := wafebpf.FirewallErrorCode(err)
	if !ok {
		code = "STATE_INVALID"
	}
	return fmt.Errorf("%s%s): %w; the previous firewall policy stays in force", applyRefusedPrefix, code, err)
}
