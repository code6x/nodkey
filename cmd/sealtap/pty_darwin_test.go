package main

import (
	"bytes"
	"errors"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// inputWaits is the ioctl that says how many bytes of input wait.
const inputWaits = 0x4004667f // FIONREAD of <sys/filio.h>

// raise sends sig to this process. A Go program on macOS sees no SIGPIPE from
// kill(2), so raise makes a real one: it writes to a broken stderr.
func raise(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if sig != syscall.SIGPIPE {
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	old, err := syscall.Dup(2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(old) }()
	if err := errors.Join(r.Close(), syscall.Dup2(int(w.Fd()), 2)); err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stderr.WriteString("x")
	if err := syscall.Dup2(old, 2); err != nil {
		t.Fatal(err)
	}
}

// openPTY returns both ends of a new pseudo-terminal, as posix_openpt(3),
// grantpt, unlockpt and ptsname do.
func openPTY(t *testing.T) (ptmx, tty *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ptmx.Close() })
	var name [128]byte
	for _, req := range []uintptr{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK, unix.TIOCPTYGNAME} {
		//nolint:gosec // G103: the ioctl needs the address.
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), req, uintptr(unsafe.Pointer(&name))); e != 0 {
			t.Fatal(e)
		}
	}
	path, _, _ := bytes.Cut(name[:], []byte{0})
	tty, err = os.OpenFile(string(path), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return ptmx, tty
}
