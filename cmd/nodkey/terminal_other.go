//go:build !linux && !darwin

package main

import "io"

// isTerminal reports false: nodkey runs on Linux and macOS only, so
// nodkey version asks GitHub only there.
func isTerminal(io.Writer) bool { return false }
