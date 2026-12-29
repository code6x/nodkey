//go:build !linux && !darwin

package config

import (
	"errors"
	"io/fs"
	"os"
)

// sealtap runs on Linux, and the client on macOS too (DESIGN.md section 22).
// Elsewhere the file checks fail closed: fileOwner reports no owner, so ReadPrivateFile,
// CheckPrivateFile, ReadConfigFile and CheckFiles always return an error.

const openFlags = os.O_RDONLY

func fileOwner(fs.FileInfo) (uint32, bool) { return 0, false }

func checkFileSystem(*os.File) error { return errors.ErrUnsupported }

func fileACL(*os.File) ([]byte, error) { return nil, errors.ErrUnsupported }

func checkOpenAccess(*os.File) error { return errors.ErrUnsupported }

func checkPathAccess(string) error { return errors.ErrUnsupported }

// checkWayAccess checks nothing here: only macOS has ACLs that the mode does
// not show.
func checkWayAccess(string) error { return nil }
