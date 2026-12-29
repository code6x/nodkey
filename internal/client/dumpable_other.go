//go:build !linux && !darwin

package client

import "errors"

// notDumpable fails here: sealtap runs on Linux and macOS only (DESIGN.md
// section 22), and it asks for no value where it cannot protect its memory.
func notDumpable() error {
	return errors.New("this system has no way that sealtap knows; sealtap run works on Linux and macOS")
}
