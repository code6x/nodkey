package main

import (
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// isTerminal reports whether w is a terminal: an *os.File whose file
// descriptor answers the ioctl TIOCGETA, as isatty(3) checks.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	terminal := false
	if err := rc.Control(func(fd uintptr) {
		_, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA) //nolint:gosec // G115: a file descriptor fits in an int.
		terminal = err == nil
	}); err != nil {
		return false
	}
	return terminal
}

// The ioctls of openConsole. tcsetsf sets the attributes, and drops the
// input that is not read yet.
const (
	tcgets  = syscall.TIOCGETA
	tcsetsf = syscall.TIOCSETAF
)
