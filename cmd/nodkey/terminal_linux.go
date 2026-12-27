package main

import (
	"io"
	"os"
	"syscall"
	"unsafe"
)

// isTerminal reports whether w is a terminal: an *os.File whose file
// descriptor answers the ioctl TCGETS, as isatty(3) checks. A pipe, a
// file and /dev/null are not, though /dev/null is a character device.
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
		var t syscall.Termios
		//nolint:gosec // G103: TCGETS writes a Termios, and the pointer lives only in this call.
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
		terminal = errno == 0
	}); err != nil {
		return false
	}
	return terminal
}

// The ioctls of openConsole. tcsetsf sets the attributes, and drops the
// input that is not read yet.
const (
	tcgets  = syscall.TCGETS
	tcsetsf = syscall.TCSETS + 2
)
