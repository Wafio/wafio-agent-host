//go:build unix

package agent

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// readOwnFile reads a file only the agent's user can have written: a regular
// file (not a link) of that user with no access for others, in a directory of
// that user that only the agent's user and group can write to.
func readOwnFile(path string) ([]byte, error) {
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
	}
	if !ownedByAgent(dir) || writableByOthers(dir) {
		return nil, fmt.Errorf("%s: its directory is not private to the agent", path)
	}
	// O_NONBLOCK: a FIFO at path must not block the start.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: the agent's own state locations
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only file
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !ownedByAgent(fi) || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: not a file private to the agent", path)
	}
	return io.ReadAll(f)
}

// ownerUID is the user that owns fi; tests replace it to play another owner.
var ownerUID = func(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

func ownedByAgent(fi fs.FileInfo) bool {
	return ownerUID(fi) == os.Geteuid()
}

func writableByOthers(dir fs.FileInfo) bool {
	st, ok := dir.Sys().(*syscall.Stat_t)
	return !ok || dir.Mode().Perm()&0o002 != 0 || dir.Mode().Perm()&0o020 != 0 && int(st.Gid) != os.Getegid()
}
