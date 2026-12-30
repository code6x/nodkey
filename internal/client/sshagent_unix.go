//go:build linux || darwin

package client

import (
	"io/fs"
	"os"
	"syscall"
)

// ownerOf returns the user ID that owns the file of fi.
func ownerOf(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// lockFile takes an exclusive lock on f (flock), or fails at once with
// syscall.EWOULDBLOCK when another process holds it. The lock ends when f
// is closed, also when the process ends.
func lockFile(f *os.File) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var lockErr error
	if err := raw.Control(func(fd uintptr) {
		lockErr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
	}); err != nil {
		return err
	}
	return lockErr
}
