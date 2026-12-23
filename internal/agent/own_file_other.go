//go:build !unix

package agent

import "os"

// readOwnFile has no owner to check without Unix stat; the agent runs on Linux.
func readOwnFile(path string) ([]byte, error) { return os.ReadFile(path) }
