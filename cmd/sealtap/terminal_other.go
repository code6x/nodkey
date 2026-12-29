//go:build !linux && !darwin

package main

import "io"

// isTerminal reports false: sealtap runs on Linux and macOS only, so
// sealtap version asks GitHub only there.
func isTerminal(io.Writer) bool { return false }
