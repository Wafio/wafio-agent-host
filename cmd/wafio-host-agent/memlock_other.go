//go:build !linux

package main

// raiseMemlock does nothing: the agent starts only on Linux.
func raiseMemlock() error { return nil }
