//go:build !linux

package setup

import "io/fs"

// fileOwner fails: the broker runs on Linux only.
func fileOwner(fs.FileInfo) (uint32, bool) { return 0, false }
