//go:build !linux || !(amd64 || arm64)

package client

import "errors"

// errNoMemFile is the error on a system with no private file in memory.
var errNoMemFile = errors.New("this system has none")

// memFile is not there on this system: macOS has no private file in memory
// that other programs of the user cannot open (DESIGN.md section 22).
type memFile struct{ path string }

// newMemFile always fails: sealtap never writes a secret to the disk in
// place of a file in memory.
func newMemFile() (*memFile, error) { return nil, errNoMemFile }

func (*memFile) fill([]byte) error { return errNoMemFile }
func (*memFile) inherit() error    { return errNoMemFile }
func (*memFile) close()            {}
