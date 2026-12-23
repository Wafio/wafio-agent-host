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

// pushEndpoints is the last answer for that server.
var pushEndpoints atomic.Pointer[[]netip.AddrPort]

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
// the push server's addresses, those of the last answer when this lookup fails.
func pinPushServer(ctx context.Context, mgr cpEndpointSetter, push, grpcAddr string, lookup agentcore.LookupNetIPFunc) []netip.AddrPort {
	answer, err := agentcore.ResolveControlPlaneEndpoints(ctx, push, lookup)
	if err != nil {
		log.Printf("[push] server pass-through not refreshed (keeping previous): %v", err)
	} else {
		pushEndpoints.Store(&answer)
	}
	var eps []netip.AddrPort
	if last := pushEndpoints.Load(); last != nil {
		eps = *last
	}
	all := slices.Clone(eps)
	others, _ := agentcore.ResolveControlPlaneEndpoints(ctx, grpcAddr, lookup) // the push server does without it
	for _, ep := range others {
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
