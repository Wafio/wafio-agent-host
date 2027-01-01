package main

import "golang.org/x/sys/unix"

// raiseMemlock removes the RLIMIT_MEMLOCK limit: kernels before 5.11 charge
// BPF maps to it, and a map create fails with EPERM once it is used up. It is
// not cilium's rlimit package, which calls bpf() when the program starts, in
// every subcommand.
func raiseMemlock() error {
	unlimited := unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}
	return unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unlimited)
}
