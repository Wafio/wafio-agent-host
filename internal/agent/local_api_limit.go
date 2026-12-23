package agent

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/valyala/fasthttp"
	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// Bounds of the local listener. A request without the full token is read with a
// small body limit.
const (
	localAPIMaxBody        = 4 << 20
	localAPIMaxOtherBody   = 4 << 10
	localAPIMaxConnections = 1024
)

// localAPIBodyLimit gives the holder of the full token the large body limit.
func localAPIBodyLimit(token string) func(*fasthttp.RequestHeader) fasthttp.RequestConfig {
	return func(h *fasthttp.RequestHeader) fasthttp.RequestConfig {
		var ctx fasthttp.RequestCtx
		h.CopyTo(&ctx.Request.Header)
		if wafebpf.LocalAuthorized(&ctx, token) {
			return fasthttp.RequestConfig{MaxRequestBodySize: localAPIMaxBody}
		}
		return fasthttp.RequestConfig{MaxRequestBodySize: localAPIMaxOtherBody}
	}
}

// connLimit is a listener that keeps at most max connections open. At the limit
// the oldest one that has not shown the full token is closed for the new one.
type connLimit struct {
	net.Listener
	max int

	mu   sync.Mutex
	open []*limitedConn // oldest first
}

type limitedConn struct {
	net.Conn
	limit            *connLimit
	trusted, evicted atomic.Bool
}

// trustConn keeps c open when the limit is reached.
func trustConn(c net.Conn) {
	if lc, ok := c.(*limitedConn); ok {
		lc.trusted.Store(true)
	}
}

func (l *connLimit) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c := &limitedConn{Conn: conn, limit: l}
		if l.add(c) {
			return c, nil
		}
		_ = conn.Close() // every open connection has shown the token
	}
}

func (l *connLimit) add(c *limitedConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.open) >= l.max {
		i := slices.IndexFunc(l.open, func(o *limitedConn) bool { return !o.trusted.Load() })
		if i < 0 {
			return false
		}
		old := l.open[i]
		old.evicted.Store(true)
		_ = old.Conn.Close()
		l.open = slices.Delete(l.open, i, i+1)
	}
	l.open = append(l.open, c)
	return true
}

// Read ends an evicted connection quietly: the server does not log a reset,
// also one in the middle of a request's headers.
func (c *limitedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && c.evicted.Load() {
		err = syscall.ECONNRESET
	}
	return n, err
}

func (c *limitedConn) Close() error {
	c.limit.mu.Lock()
	if i := slices.Index(c.limit.open, c); i >= 0 {
		c.limit.open = slices.Delete(c.limit.open, i, i+1)
	}
	c.limit.mu.Unlock()
	return c.Conn.Close()
}
