package agent

// HTTP push standing in for the gRPC stream that could not be set up: the push
// server is then the control plane that the saved policy must not cut off.

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync/atomic"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// pushFallbackServer is the host:port of the push server while HTTP push stands
// in for a configured stream, nil otherwise.
var pushFallbackServer atomic.Pointer[string]

// pushEndpoints and besideEndpoints are the last answers for that server and for
// the gRPC endpoint beside it.
var pushEndpoints, besideEndpoints atomic.Pointer[[]netip.AddrPort]

// pushNeedsDNS: HTTP push stands in for the stream and reaches its server by
// name, which egress Deny All must leave resolvable for a changed address.
func pushNeedsDNS() bool {
	server := pushFallbackServer.Load()
	if server == nil {
		return false
	}
	host, _, err := net.SplitHostPort(*server)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(host)
	return err != nil
}

// pushServerAddr is the host:port of serverURL, as the HTTP transport dials it.
func pushServerAddr(serverURL string) (string, bool) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	port := u.Port()
	switch {
	case port != "":
	case u.Scheme == "http":
		port = "80"
	default:
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port), true
}

// pinPushServer resolves the push server and writes it to the dataplane, with
// the gRPC endpoint beside it, which other agents of this host use. It returns
// the push server's addresses.
func pinPushServer(ctx context.Context, mgr cpEndpointSetter, push, grpcAddr string, lookup agentcore.LookupNetIPFunc) []netip.AddrPort {
	eps := lastAnswer(ctx, &pushEndpoints, push, lookup)
	all := slices.Clone(eps)
	for _, ep := range lastAnswer(ctx, &besideEndpoints, grpcAddr, lookup) {
		if !slices.Contains(all, ep) {
			all = append(all, ep)
		}
	}
	all = withProven(all[:min(len(all), agentcore.MaxControlPlaneEndpoints)])
	if len(all) > 0 {
		if err := mgr.SetControlPlaneEndpoints(all); err != nil && !errors.Is(err, wafebpf.ErrNotRunning) {
			log.Printf("[push] server pass-through: %v", err)
		}
	}
	return eps
}

// lastAnswer resolves addr and keeps the answer. The one kept before stands in
// while the lookup fails.
func lastAnswer(ctx context.Context, kept *atomic.Pointer[[]netip.AddrPort], addr string, lookup agentcore.LookupNetIPFunc) []netip.AddrPort {
	answer, err := agentcore.ResolveControlPlaneEndpoints(ctx, addr, lookup)
	if err == nil {
		kept.Store(&answer)
		return answer
	}
	log.Printf("[push] pass-through for %s not refreshed (keeping previous): %v", addr, err)
	if last := kept.Load(); last != nil {
		return *last
	}
	return nil
}

// pushDialer pins the push server before each new connection to it and dials the
// pinned addresses, so that a changed address is followed.
func pushDialer(push, grpcAddr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == push { // a redirect may lead elsewhere
			if eps := refreshControlPlaneEndpoints(ctx, grpcAddr); len(eps) > 0 {
				return pinnedDialer(eps)(ctx, addr)
			}
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}
