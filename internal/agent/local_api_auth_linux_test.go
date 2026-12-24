package agent

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	"golang.org/x/sys/unix"
)

// At start the shared path may still hold the full token of the version before,
// readable by the group. It opens nothing now, and one file is moved there: the
// jail token.
func TestOldFullTokenAtTheSharedPath(t *testing.T) {
	_, shared, group := testTokenFiles(t)
	old := strings.Repeat("a", 64)
	if err := agentcore.WriteLocalAPIToken(shared, old, group); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := unix.InotifyAddWatch(fd, filepath.Dir(shared), unix.IN_CREATE|unix.IN_MODIFY|unix.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}

	cfg := HostConfig{ListenAddr: "127.0.0.1:18089", LocalAPITokenGroup: group}
	full, err := localAPITokenFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	jail := localJailTokenFor(cfg)

	buf := make([]byte, 4096)
	n, err := unix.Read(fd, buf)
	if err != nil {
		t.Fatal(err)
	}
	var got []uint32
	for off := 0; off < n; {
		mask := binary.NativeEndian.Uint32(buf[off+4:])
		size := int(binary.NativeEndian.Uint32(buf[off+12:]))
		name := strings.TrimRight(string(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+size]), "\x00")
		if name == filepath.Base(shared) {
			got = append(got, mask)
		}
		off += unix.SizeofInotifyEvent + size
	}
	if len(got) != 1 || got[0] != unix.IN_MOVED_TO {
		t.Fatalf("events on the shared token file: %#x, want one rename", got)
	}
	if onDisk, err := agentcore.ReadLocalAPIToken(shared); err != nil || onDisk != jail || jail == full {
		t.Fatalf("shared file %q (%v), want the jail token %q", onDisk, err, jail)
	}
	do := serveAgent(t, withLocalAPIAuth(full, jail, localAPITokenPath(cfg), noDataplane(full)))
	if code, _ := do("GET", "/api/ebpf/status", "Bearer "+old); code != fasthttp.StatusUnauthorized {
		t.Fatalf("status with the old token = %d, want 401", code)
	}
	if code, _ := do("POST", "/api/ebpf/blocklist", "Bearer "+old, testJailPush); code != fasthttp.StatusUnauthorized {
		t.Fatalf("jail push with the old token = %d, want 401", code)
	}
}
