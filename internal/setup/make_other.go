//go:build !linux

package setup

import "errors"

// Options are the choices of the person who runs the setup.
type Options struct{ ReplaceUnit bool }

// Make fails: the broker runs on Linux only.
func (h *Host) Make(Options, func(string)) error {
	return errors.New("the broker runs on Linux only")
}
