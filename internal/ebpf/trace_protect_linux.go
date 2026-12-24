//go:build linux

package ebpf

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// envReadLimit bounds the read in size: a process can point the record of its
// environment at any of its memory (PR_SET_MM_MAP).
const envReadLimit = 8 << 20

// envReadWait bounds it in time, and envReads the reads left waiting: that
// memory can be backed by a file system that never answers.
const envReadWait = time.Second

var envReads = make(chan struct{}, 4)

// readRemoteEnv needs ptrace access to the process (CAP_SYS_PTRACE).
func readRemoteEnv(pid uint32, start, end uint64) ([]byte, error) {
	if start == 0 || end <= start {
		return nil, nil
	}
	select {
	case envReads <- struct{}{}:
	default:
		return nil, errors.New("too many environment reads are waiting")
	}
	var data []byte
	var err error
	done := make(chan struct{})
	go func() {
		defer func() { <-envReads }()
		defer close(done)
		buf := make([]byte, min(end-start, envReadLimit))
		local := []unix.Iovec{{Base: &buf[0]}}
		local[0].SetLen(len(buf))
		var n int
		n, err = unix.ProcessVMReadv(int(pid), local, []unix.RemoteIovec{{Base: uintptr(start), Len: len(buf)}}, 0)
		data = buf[:max(n, 0)]
	}()
	select {
	case <-done:
		return data, err
	case <-time.After(envReadWait):
		return nil, errors.New("reading the environment took too long")
	}
}

// runProtectedSelfCheck performs the first protected-set sync synchronously
// (without the kernel map: one /proc scan, for the count) and reports what it
// found. It touches state owned by protectedRefreshLoop, so it must run before
// that loop starts.
func (tm *TraceManager) runProtectedSelfCheck() protectedSelfCheck {
	c := protectedSelfCheck{
		kernelSet:  tm.protectedMap != nil,
		risky:      tm.protected.RiskyEntries(),
		procDenied: procIdentityDenied(tm.proc()),
	}
	if !unitCheckAvailable(tm.proc()) {
		c.unitUnavailable = tm.protected.unitExePaths()
	}
	if tm.protectedMap == nil {
		tm.protected.refreshExeLeads(tm.proc())
		tgids, notes, err := tm.protected.scanProtectedTGIDs(tm.proc(), os.Getpid())
		c.matched, c.untrusted, c.scanErr = len(tgids), notes.untrusted, err
		tm.noteLoader(notes.loader)
		return c
	}
	c.valueSize = tm.protectedMap.ValueSize()
	c.matched, c.scanErr = tm.syncProtectedTGIDs()
	c.kernelTGIDs = len(tm.protectedTGIDs)
	c.untrusted = sortedKeys(tm.protectedUntrusted)
	return c
}
