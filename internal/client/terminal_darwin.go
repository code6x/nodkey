package client

import "golang.org/x/sys/unix"

// isTerminal reports whether fd is a terminal: the TIOCGETA ioctl, as
// isatty does, works only on a terminal.
func isTerminal(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA) //nolint:gosec // G115: a file descriptor fits in an int.
	return err == nil
}
