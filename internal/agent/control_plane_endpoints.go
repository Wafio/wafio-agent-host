package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	"google.golang.org/grpc"
)

// Control-plane pass-through: before every dial the host agent hands
// the resolved control-plane address:port to the dataplane, which then never
// cuts that connection: egress Deny All, egress/ingress blocklists and the
// ingress default deny included (inbound only for replies of the agent's own
// flow).

var cpMapMissingLogged atomic.Bool

// pinnedCPEndpoints are the endpoints last written to wafio_cp_endpoints.
// The stream dials exactly these: gRPC's own resolver would
// need DNS, which egress Deny All may block, and round-robin DNS may hand
// it an address the dataplane does not pass.
var pinnedCPEndpoints atomic.Pointer[[]netip.AddrPort]

// provenCPEndpoint is the address the control plane last answered on with its
// certificate (at start, the one saved with the last good policy). A DNS answer
// never takes it out of the map.
var provenCPEndpoint atomic.Pointer[netip.AddrPort]

// answeredCPEndpoints is the last DNS answer that reached the map.
var answeredCPEndpoints atomic.Pointer[[]netip.AddrPort]

// cpEndpointsToSave is what the record keeps: the pinned endpoints until a
// stream proved one, then that one first, followed by the rest of the DNS answer
// only when the answer names it too (more addresses of the same control plane).
func cpEndpointsToSave() []netip.AddrPort {
	p := provenCPEndpoint.Load()
	if p == nil {
		if pinned := pinnedCPEndpoints.Load(); pinned != nil {
			return *pinned
		}
		return nil
	}
	out := []netip.AddrPort{*p}
	if answer := answeredCPEndpoints.Load(); answer != nil && slices.Contains(*answer, *p) {
		for _, ep := range *answer {
			if ep != *p {
				out = append(out, ep)
			}
		}
	}
	return out
}

// withProven adds the proven endpoint to a resolved set, last so the dial
// order stays that of the answer. A full answer gives up its last address.
func withProven(eps []netip.AddrPort) []netip.AddrPort {
	p := provenCPEndpoint.Load()
	if p == nil || slices.Contains(eps, *p) {
		return eps
	}
	return append(slices.Clone(eps[:min(len(eps), agentcore.MaxControlPlaneEndpoints-1)]), *p)
}

// dialAttempts counts the stream dials since the last welcome.
var dialAttempts atomic.Uint32

// dialOrder puts the proven endpoint first while the last answer names it, or
// before there is one; a control plane that moved is dialed where DNS or the
// configured address now points. Each further attempt without a welcome starts
// one endpoint later, so no single endpoint holds the dialer.
func dialOrder(pinned []netip.AddrPort, attempt int) []netip.AddrPort {
	order := slices.Clone(pinned)
	p, answer := provenCPEndpoint.Load(), answeredCPEndpoints.Load()
	if p != nil && (answer == nil || slices.Contains(*answer, *p)) {
		if i := slices.Index(order, *p); i > 0 {
			order = append([]netip.AddrPort{*p}, slices.Delete(order, i, i+1)...)
		}
	}
	n := attempt % len(order)
	return append(order[n:], order[:n]...)
}

// markControlPlaneProven records the peer of a stream that passed TLS, when it
// is one of the pinned endpoints (without pins the peer may be a proxy).
func markControlPlaneProven(peer net.Addr) {
	dialAttempts.Store(0)
	tcp, ok := peer.(*net.TCPAddr)
	pinned := pinnedCPEndpoints.Load()
	if !ok || pinned == nil {
		return
	}
	ap := netip.AddrPortFrom(tcp.AddrPort().Addr().Unmap(), tcp.AddrPort().Port())
	if !slices.Contains(*pinned, ap) {
		return
	}
	provenCPEndpoint.Store(&ap)
	updateSavedControlPlane(cpEndpointsToSave())
}

// cpEndpointSetter is the slice of *wafebpf.Manager used here.
type cpEndpointSetter interface {
	SetControlPlaneEndpoints([]netip.AddrPort) error
}

// refreshControlPlaneEndpoints resolves the control plane, writes it to the
// dataplane and returns the endpoints now in the map: the new ones, or the
// previous ones when resolution or the write failed. Nil when the dataplane
// has no pass-through (no manager, objects without the map).
func refreshControlPlaneEndpoints(ctx context.Context, serverAddr string) []netip.AddrPort {
	ebpfGRPCMu.Lock()
	mgr := ebpfGRPCEBPFMgr
	ebpfGRPCMu.Unlock()
	if mgr == nil {
		return nil
	}
	if push := pushFallbackServer.Load(); push != nil {
		return pinPushServer(ctx, mgr, *push, serverAddr, net.DefaultResolver.LookupNetIP)
	}
	return refreshPinnedEndpoints(ctx, serverAddr, mgr, net.DefaultResolver.LookupNetIP)
}

func refreshPinnedEndpoints(ctx context.Context, serverAddr string, mgr cpEndpointSetter, lookup agentcore.LookupNetIPFunc) []netip.AddrPort {
	previous := func() []netip.AddrPort {
		if p := pinnedCPEndpoints.Load(); p != nil {
			return *p
		}
		return nil
	}
	endpoints, err := agentcore.ResolveControlPlaneEndpoints(ctx, serverAddr, lookup)
	if err != nil {
		log.Printf("[ebpf-grpc] control-plane pass-through not refreshed (keeping previous): %v", err)
		return previous()
	}
	answer := endpoints
	endpoints = withProven(answer)
	if err := mgr.SetControlPlaneEndpoints(endpoints); err != nil {
		if errors.Is(err, wafebpf.ErrNotRunning) {
			return nil // no dataplane to pin them in
		}
		if errors.Is(err, wafebpf.ErrNoControlPlaneMap) {
			if cpMapMissingLogged.CompareAndSwap(false, true) {
				log.Printf("[ebpf-grpc] control-plane pass-through unavailable: %v", err)
			}
			return nil
		}
		log.Printf("[ebpf-grpc] control-plane pass-through: %v", err)
		return previous()
	}
	changed := true
	if p := pinnedCPEndpoints.Load(); p != nil {
		changed = !slices.Equal(*p, endpoints)
	}
	pinnedCPEndpoints.Store(&endpoints)
	answeredCPEndpoints.Store(&answer)
	if changed {
		updateSavedControlPlane(cpEndpointsToSave())
	}
	return endpoints
}

// seedControlPlaneEndpoints writes endpoints saved with the last good policy
// into the dataplane when the control plane cannot be resolved at start.
// Returns the endpoints now pinned, or nil.
func seedControlPlaneEndpoints(eps []netip.AddrPort) []netip.AddrPort {
	if len(eps) == 0 {
		return nil
	}
	ebpfGRPCMu.Lock()
	mgr := ebpfGRPCEBPFMgr
	ebpfGRPCMu.Unlock()
	if mgr == nil {
		return nil
	}
	if err := mgr.SetControlPlaneEndpoints(eps); err != nil {
		log.Printf("[ebpf-grpc] saved control-plane endpoints not seeded: %v", err)
		return nil
	}
	pinnedCPEndpoints.Store(&eps)
	log.Printf("[ebpf-grpc] control-plane pass-through seeded from the saved policy: %v", eps)
	return eps
}

// controlPlaneDialTarget returns the gRPC target and dial options: with
// pinned endpoints, a passthrough target (no gRPC DNS resolution; the
// authority, and so TLS verification, still names the configured host) and
// a dialer that connects only to those endpoints.
func controlPlaneDialTarget(serverAddr string, pinned []netip.AddrPort) (string, []grpc.DialOption) {
	if len(pinned) == 0 {
		return serverAddr, nil
	}
	host, port, err := agentcore.SplitControlPlaneAddr(serverAddr)
	if err != nil {
		return serverAddr, nil
	}
	target := "passthrough:///" + net.JoinHostPort(host, strconv.Itoa(int(port)))
	order := dialOrder(pinned, int(dialAttempts.Add(1)-1))
	return target, []grpc.DialOption{grpc.WithContextDialer(pinnedDialer(order))}
}

// pinnedDialer tries each endpoint in order, five seconds each.
func pinnedDialer(endpoints []netip.AddrPort) func(context.Context, string) (net.Conn, error) {
	eps := slices.Clone(endpoints)
	return func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		var errs []error
		for _, ep := range eps {
			actx, cancel := context.WithTimeout(ctx, 5*time.Second)
			conn, err := d.DialContext(actx, "tcp", ep.String())
			cancel()
			if err == nil {
				return conn, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		return nil, fmt.Errorf("control plane unreachable on pinned endpoints: %w", errors.Join(errs...))
	}
}
