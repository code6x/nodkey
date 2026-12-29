//go:build !linux && !darwin

package client

import "errors"

// notDumpable fails here: nodkey runs on Linux and macOS only (DESIGN.md
// section 22), and it asks for no value where it cannot protect its memory.
func notDumpable() error {
	return errors.New("this system has no way that nodkey knows; nodkey run works on Linux and macOS")
}
