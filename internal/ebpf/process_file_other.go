//go:build !linux

package ebpf

import "os"

// OpenProcessFile opens a file of /proc/<pid>; only Linux has leases to mind.
func OpenProcessFile(path string) (*os.File, error) { return os.Open(path) }

// ReadProcessFile is os.ReadFile by way of OpenProcessFile.
func ReadProcessFile(path string) ([]byte, error) { return os.ReadFile(path) }
