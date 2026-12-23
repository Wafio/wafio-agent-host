package agent

import (
	"bytes"
	"cmp"
	"encoding/json"
	"log"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/valyala/fasthttp"
	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// servesLocalAPI reports whether RunHost starts the local HTTP listener
// (--listen).
func servesLocalAPI(cfg HostConfig) bool {
	return strings.TrimSpace(cfg.ListenAddr) != ""
}

// localAPITokenFor sets up the local API token for RunHost: a listener that
// carries firewall writes and trace events gets one. It is
// written whenever the listener runs, also when eBPF or tracing failed to
// start. An empty result means there is no local listener to gate.
func localAPITokenFor(cfg HostConfig) (string, error) {
	if !servesLocalAPI(cfg) {
		return "", nil
	}
	path := localAPITokenPath(cfg)
	token, published, err := agentcore.SetupLocalAPIToken(path, cfg.LocalAPITokenGroup)
	if token == "" {
		return "", err
	}
	if published {
		log.Printf("local API: token written to %s; every local route except /healthz requires it", path)
	} else {
		log.Printf("WARNING: local API: token not written to %s: %v; every local call except /healthz is refused until restart", path, err)
	}
	return token, nil
}

// jailTokenName is the file of the jail-push token, beside the full one.
const jailTokenName = "host-agent-jail.token"

// EnvLocalAPIJailTokenGroup names the group that may read the jail-push token;
// unset, the group of the full token may.
const EnvLocalAPIJailTokenGroup = "WAFIO_LOCAL_API_JAIL_TOKEN_GROUP" //nolint:gosec // G101: an environment variable name, not a credential

// localJailTokenFor writes the token that authorizes the jail push and nothing
// else, for a reader that is not root. Empty: no listener, no group to read it,
// or the file could not be written.
func localJailTokenFor(cfg HostConfig) string {
	group := cmp.Or(strings.TrimSpace(cfg.LocalAPIJailTokenGroup), strings.TrimSpace(cfg.LocalAPITokenGroup))
	if !servesLocalAPI(cfg) || group == "" {
		return ""
	}
	path := filepath.Join(filepath.Dir(localAPITokenPath(cfg)), jailTokenName)
	token, published, err := agentcore.SetupLocalAPIToken(path, group)
	if !published {
		log.Printf("WARNING: local API: jail-push token not written to %s: %v", path, err)
		return ""
	}
	log.Printf("local API: jail-push token written to %s", path)
	return token
}

// jailPush reports whether ctx is one jail push: one address with a TTL. It
// replaces the body with what it checked, so the handler reads nothing else.
func jailPush(ctx *fasthttp.RequestCtx) bool {
	if !ctx.IsPost() || string(ctx.Path()) != "/api/ebpf/blocklist" {
		return false
	}
	var push struct {
		Entries []struct {
			IP    string `json:"ip"`
			TTLMs int64  `json:"ttl_ms"`
		} `json:"entries"`
		Origin string `json:"origin"`
	}
	dec := json.NewDecoder(bytes.NewReader(ctx.PostBody()))
	dec.DisallowUnknownFields()
	if dec.Decode(&push) != nil || push.Origin != "jail" || len(push.Entries) != 1 || push.Entries[0].TTLMs <= 0 {
		return false
	}
	if _, err := netip.ParseAddr(push.Entries[0].IP); err != nil {
		return false
	}
	body, err := json.Marshal(push)
	if err != nil {
		return false
	}
	ctx.Request.SetBody(body)
	return true
}

// localAPITokenPath is the token file RunHost writes: LocalAPITokenFile, else
// agentcore.DefaultLocalAPITokenFile.
func localAPITokenPath(cfg HostConfig) string {
	if cfg.LocalAPITokenFile != "" {
		return cfg.LocalAPITokenFile
	}
	return agentcore.DefaultLocalAPITokenFile
}

// withLocalAPIAuth gates the local listener and logs each local
// mutation: method, path, peer and status, never the token. /healthz is
// always open. Every other route (eBPF, trace, SSE, unknown paths) needs
// "Authorization: Bearer <local token>"; the jail token opens the jail push
// alone. An empty token matches nothing (fail closed).
func withLocalAPIAuth(token, jailToken string, next fasthttp.RequestHandler) fasthttp.RequestHandler {
	return func(ctx *fasthttp.RequestCtx) {
		if string(ctx.Path()) == "/healthz" {
			next(ctx)
			return
		}
		mutation := isLocalMutation(ctx)
		switch {
		case wafebpf.LocalAuthorized(ctx, token):
			trustConn(ctx.Conn())
		case token != "" && wafebpf.LocalAuthorized(ctx, jailToken) && jailPush(ctx):
			// The handlers check the full token; only the jail push gets here.
			ctx.Request.Header.Set(fasthttp.HeaderAuthorization, "Bearer "+token)
		default:
			wafebpf.WriteLocalUnauthorized(ctx)
			if mutation {
				log.Printf("local API: refused %s %q from %s: missing or invalid token",
					ctx.Method(), ctx.Path(), ctx.RemoteAddr())
			}
			return
		}
		next(ctx)
		if mutation {
			log.Printf("local API: %s %q from %s -> %d",
				ctx.Method(), ctx.Path(), ctx.RemoteAddr(), ctx.Response.StatusCode())
		}
	}
}

// isLocalMutation reports a state-changing call on the control API (/api/...).
func isLocalMutation(ctx *fasthttp.RequestCtx) bool {
	if !strings.HasPrefix(string(ctx.Path()), "/api/") {
		return false
	}
	switch string(ctx.Method()) {
	case fasthttp.MethodGet, fasthttp.MethodHead, fasthttp.MethodOptions:
		return false
	}
	return true
}
