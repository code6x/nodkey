//go:build !linux

package setup

import (
	"errors"

	"sealtap.dev/sealtap/internal/audit"
)

// Options are the choices of the person who runs the setup.
type Options struct{ ReplaceUnit bool }

// MakeKey fails: the broker runs on Linux only.
func (h *Host) MakeKey(string, func(string)) error {
	return errors.New("the broker runs on Linux only")
}

// Make fails: the broker runs on Linux only.
func (h *Host) Make(Options, func(string)) error {
	return errors.New("the broker runs on Linux only")
}

// Move fails: nodkey is moved on Linux only.
func (h *Host) Move(MoveOptions, func(string)) error {
	return errors.New("sealtap setup move works on Linux only")
}

// MoveCheck fails: nodkey is moved on Linux only.
func (h *Host) MoveCheck([]audit.Anchor) (MoveReport, error) {
	return MoveReport{}, errors.New("sealtap setup move works on Linux only")
}
