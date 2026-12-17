package main

import (
	"fmt"
	"runtime"

	"github.com/vishvananda/netns"
)

// inPeerNS runs fn on a thread that has joined the namespace of process pid.
// The thread stays locked and is discarded with the goroutine, so no other
// goroutine ever runs in the peer namespace by accident.
func inPeerNS(pid int, fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		ns, err := netns.GetFromPid(pid)
		if err != nil {
			done <- fmt.Errorf("namespace of process %d: %w", pid, err)
			return
		}
		defer func() { _ = ns.Close() }()
		if err := netns.Set(ns); err != nil {
			done <- fmt.Errorf("enter the peer namespace: %w", err)
			return
		}
		done <- fn()
	}()
	return <-done
}
