//go:build !linux && !darwin

package main

// ignoreBrokenPipe does nothing here: nodkey runs on Linux and macOS only, and
// keygen makes no key file elsewhere.
func ignoreBrokenPipe() {}

// catchBrokenPipe does nothing here: nodkey runs on Linux and macOS only.
func catchBrokenPipe() {}
