//go:build !linux && !darwin

package client

// isTerminal reports false here: sealtap runs on Linux and macOS only
// (DESIGN.md section 22), and masked output is the safe answer.
func isTerminal(uintptr) bool { return false }
