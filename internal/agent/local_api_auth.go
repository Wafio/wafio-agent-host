package agent

import (
	"bytes"
	"cmp"
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// servesLocalAPI reports whether RunHost starts the local HTTP listener
// (--listen).
func servesLocalAPI(cfg HostConfig) bool {
	return strings.TrimSpace(cfg.ListenAddr) != ""
}

// The default token files. The full token goes to the run directory of this
// unit alone; the WAF agent reads agentcore.DefaultLocalAPITokenFile and finds
// the jail-push token there. Variables for the tests.
var (
	ownTokenFile    = "/run/wafio-host-agent/host-agent.token"
	sharedTokenFile = agentcore.DefaultLocalAPITokenFile
)

// installerTokenGroup is what every released installer writes into
// WAFIO_LOCAL_API_TOKEN_GROUP, for the WAF agent's jail pushes.
var installerTokenGroup = "wafio"

// splitTokens reports the default layout: the full token with root alone and
// the jail-push token where the WAF agent reads. A token file, a group flag or
// another group, set by hand, keeps the full token where and as it was set.
// The installers' group counts as not set by hand, and only here.
func splitTokens(cfg HostConfig) bool {
	group := strings.TrimSpace(cfg.LocalAPITokenGroup)
	return cfg.LocalAPITokenFile == "" &&
		(group == "" || group == installerTokenGroup && !cfg.LocalAPITokenGroupByFlag)
}

// localAPITokenFor sets up the local API token for RunHost: a listener that
// carries firewall writes and trace events gets one. It is
// written whenever the listener runs, also when eBPF or tracing failed to
// start. An empty result means there is no local listener to gate.
func localAPITokenFor(cfg HostConfig) (string, error) {
	if !servesLocalAPI(cfg) {
		return "", nil
	}
	path, group, hint := localAPITokenPath(cfg), cfg.LocalAPITokenGroup, ""
	if splitTokens(cfg) {
		group, hint = "", " (the unit needs RuntimeDirectory=wafio wafio-host-agent)"
		if err := ownRunDir(filepath.Dir(path)); err != nil {
			log.Printf("WARNING: local API: %v", err)
		}
	} else if group != "" {
		log.Printf("WARNING: local API: group %s can read the full local API token; the WAF agent needs only the jail token", group)
	}
	token, published, err := agentcore.SetupLocalAPIToken(path, group)
	if token == "" {
		return "", err
	}
	if published {
		log.Printf("local API: token written to %s; every local route except /healthz requires it", path)
	} else {
		log.Printf("WARNING: local API: token not written to %s: %v; calls that need it are refused until restart%s", path, err, hint)
	}
	return token, nil
}

// ownRunDir makes dir and keeps it root's alone: the unit's
// RuntimeDirectoryMode also covers /run/wafio, which others enter.
func ownRunDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700) //nolint:gosec // G302: a directory
}

// jailTokenName is the file of the jail-push token beside a full token that is
// set by hand.
const jailTokenName = "host-agent-jail.token"

// EnvLocalAPIJailTokenGroup names the group that may read the jail-push token;
// unset, the group of the full token may.
const EnvLocalAPIJailTokenGroup = "WAFIO_LOCAL_API_JAIL_TOKEN_GROUP" //nolint:gosec // G101: an environment variable name, not a credential

// localJailTokenFor writes the token that authorizes the jail push and nothing
// else, for a reader that is not root. Empty: no listener, a full token set by
// hand without a group, or the file could not be written.
func localJailTokenFor(cfg HostConfig) string {
	group := cmp.Or(strings.TrimSpace(cfg.LocalAPIJailTokenGroup), strings.TrimSpace(cfg.LocalAPITokenGroup))
	split := splitTokens(cfg)
	if !servesLocalAPI(cfg) || group == "" && !split {
		return ""
	}
	path := sharedTokenFile // 0600 without a group, for a WAF agent run as root
	if !split {
		path = filepath.Join(filepath.Dir(localAPITokenPath(cfg)), jailTokenName)
	}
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

// localAPITokenPath is the file of the full token.
func localAPITokenPath(cfg HostConfig) string {
	switch {
	case cfg.LocalAPITokenFile != "":
		return cfg.LocalAPITokenFile
	case splitTokens(cfg):
		return ownTokenFile
	}
	return sharedTokenFile
}

// withLocalAPIAuth gates the local listener and logs each local
// mutation: method, path, peer and status, never the token. /healthz is
// always open. Every other route (eBPF, trace, SSE, unknown paths) needs
// "Authorization: Bearer <local token>"; the jail token opens the jail push
// alone, and a refusal of it names fullPath. An empty token matches nothing
// (fail closed).
func withLocalAPIAuth(token, jailToken, fullPath string, next fasthttp.RequestHandler) fasthttp.RequestHandler {
	// A script that reads the jail token polls: one line a minute for its reads.
	var readRefusalLogged atomic.Int64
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
			wafebpf.MarkJailTokenPush(ctx)
		case token != "" && wafebpf.LocalAuthorized(ctx, jailToken):
			wafebpf.WriteLocalUnauthorized(ctx)
			body, _ := json.Marshal(map[string]string{"error": "this token only adds jail entries; the full token is in " + fullPath})
			ctx.SetBody(body)
			last, now := readRefusalLogged.Load(), time.Now().UnixNano()
			if mutation || now-last >= int64(time.Minute) && readRefusalLogged.CompareAndSwap(last, now) {
				log.Printf("local API: refused %s %q from %s: the jail token only adds jail entries; the full token is in %s",
					ctx.Method(), ctx.Path(), ctx.RemoteAddr(), fullPath)
			}
			return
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
