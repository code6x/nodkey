//go:build !linux && !darwin

package main

// noFollow is not there: sealtap runs on Linux and macOS only, and makes no
// file elsewhere.
const noFollow = 0
