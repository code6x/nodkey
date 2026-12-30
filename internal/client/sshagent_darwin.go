package client

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// macOS (DESIGN.md section 22).

// xucredVersion is XUCRED_VERSION of sys/ucred.h: the form of struct xucred
// that sealtap knows.
const xucredVersion = 0

// peerCredentials returns the user ID of the process that connected to c, as
// the kernel recorded it at connect(2) (LOCAL_PEERCRED). The process cannot
// change it. The process ID (LOCAL_PEERPID) is the one of the process that
// used the other end last; it is 0 when the kernel does not say. macOS has
// no pidfd: the process ID is only good for the claimed context.
func peerCredentials(c *net.UnixConn) (peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var p peer
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		var cred *unix.Xucred
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr != nil {
			return
		}
		if cred.Version != xucredVersion {
			credErr = fmt.Errorf("client: the user of a connection has the unknown form %d", cred.Version)
			return
		}
		p.uid = cred.Uid
		if pid, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); err == nil && pid > 0 && pid <= maxPID {
			p.pid = int32(pid)
		}
	}); err != nil {
		return peer{}, err
	}
	if credErr != nil {
		return peer{}, credErr
	}
	return p, nil
}

// maxPID is larger than every process ID of macOS (99999).
const maxPID = 1 << 30

// hungUp reports whether the other side of the connection fd has hung up,
// with poll(2), without waiting. macOS reports POLLHUP when the other side
// closed the connection, or its half for writing, also when bytes that
// nobody read wait in the socket. It looks at the socket only when it is
// asked for one of these events.
func hungUp(fd uintptr) (bool, error) {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLHUP}} //nolint:gosec // G115: a file descriptor fits in an int32.
	for {
		_, err := unix.Poll(p, 0)
		switch {
		case err == nil:
			return p[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0, nil
		case errors.Is(err, unix.EINTR):
			continue
		default:
			return false, err
		}
	}
}

// processRuns cannot tell here: peerCredentials never gives a pidfd.
func processRuns(*os.File) bool { return false }

// refusedAgain is how many more times a socket must refuse a connection
// before sealtap takes it for one that no program serves.
const refusedAgain = 10

// socketNote is for the help of --socket.
const socketNote = "\n                 With XDG_RUNTIME_DIR, it is " + xdgSocketText + "."

// procSource names where the claimed context comes from, for the lines of
// the agent.
const procSource = "sysctl"

// maxSocketPath is the longest path of a Unix socket: the kernel's
// sun_path holds 104 bytes, with a NUL byte at the end.
const maxSocketPath = 103

// DefaultSocketText is the default socket, for the texts of sealtap, when
// XDG_RUNTIME_DIR is not set, as macOS leaves it.
const DefaultSocketText = "$HOME/.sealtap/agent.sock"

// homeSocketDir is the directory of the default socket in the home
// directory: macOS has no XDG_RUNTIME_DIR.
const homeSocketDir = ".sealtap"

// hasOldSocket is false: nodkey, the old name of sealtap, had no ssh-agent
// for macOS, so no ssh here has the path of its socket.
const hasOldSocket = false

// oldSocketNote is for the help of --socket.
const oldSocketNote = ""

// realContext reads the claimed context of the processes of this machine.
func realContext() contextReader { return sysctlProcs{read: readProcess} }
