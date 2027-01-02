package client

import (
	"errors"
	"net"
	"os"
	"syscall"
	"unsafe"
)

// peerCredentials returns the user ID and the process ID of the process
// that connected to c, as the kernel recorded them at connect(2)
// (SO_PEERCRED). The process cannot change them. The process ID is 0 when
// the process is in a PID namespace that sealtap cannot see. On Linux 6.5
// and newer it also returns a pidfd of the process; the caller closes it
// (peer.close).
func peerCredentials(c *net.UnixConn) (peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var p peer
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		var cred *syscall.Ucred
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if credErr == nil {
			p = peer{uid: cred.Uid, pid: cred.Pid}
			peerPidfd(int(fd), &p)
		}
	}); err != nil {
		p.close()
		return peer{}, err
	}
	if credErr != nil {
		return peer{}, credErr
	}
	return p, nil
}

// The events of poll(2) that say that the other side of a connection is
// gone. POLLRDHUP is Linux's own: the other side closed the connection, or
// its half for writing. poll reports it also when bytes that nobody read
// wait in the socket.
const (
	pollERR   = 0x8
	pollHUP   = 0x10
	pollNVAL  = 0x20
	pollRDHUP = 0x2000
)

// pollFd is struct pollfd of poll(2).
type pollFd struct {
	fd      int32
	events  int16
	revents int16
}

// hungUp reports whether the other side of the connection fd has hung up,
// with poll(2) (as ppoll, which every Linux architecture has), without
// waiting.
func hungUp(fd uintptr) (bool, error) {
	p := pollFd{fd: int32(fd), events: pollRDHUP} //nolint:gosec // G115: a file descriptor fits in an int32.
	var noWait syscall.Timespec
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&p)), 1, //nolint:gosec // G103: struct pollfd for ppoll(2), as the C library passes it.
			uintptr(unsafe.Pointer(&noWait)), 0, 0, 0) //nolint:gosec // G103: struct timespec for ppoll(2).
		switch {
		case errno == 0:
			return p.revents&(pollRDHUP|pollHUP|pollERR|pollNVAL) != 0, nil
		case errors.Is(errno, syscall.EINTR):
			continue
		default:
			return false, errno
		}
	}
}

// Linux numbers that the syscall package of Go does not have. They are the
// same on amd64 and arm64, the systems that sealtap is released for.
const (
	soPeerPidfd        = 77  // SO_PEERPIDFD, Linux 6.5
	sysPidfdSendSignal = 424 // pidfd_send_signal(2), Linux 5.1
)

// peerPidfd sets the pidfd of the process that connected to fd
// (SO_PEERPIDFD) in p. On a kernel without SO_PEERPIDFD it leaves p as it
// is. Any other error, such as when the process already ended,
// marks p as gone: its claimed context is not sent.
func peerPidfd(fd int, p *peer) {
	pidfd, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, soPeerPidfd)
	switch {
	case errors.Is(err, syscall.ENOPROTOOPT):
	case err != nil || pidfd < 0:
		p.gone = true
	default:
		syscall.CloseOnExec(pidfd)
		p.pidfd = os.NewFile(uintptr(pidfd), "pidfd")
	}
}

// processRuns reports whether the process of pidfd has not ended, with
// signal 0 (pidfd_send_signal), which sends nothing. It reports false on
// any error, also after pidfd was closed.
func processRuns(pidfd *os.File) bool {
	raw, err := pidfd.SyscallConn()
	if err != nil {
		return false
	}
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(sysPidfdSendSignal, fd, 0, 0, 0, 0, 0)
	}); err != nil {
		return false
	}
	return errno == 0
}

// procSource names where the claimed context comes from, for the lines of
// the agent.
const procSource = "/proc"

// maxSocketPath is the longest path of a Unix socket: the kernel's
// sun_path holds 108 bytes, with a NUL byte at the end.
const maxSocketPath = 107

// DefaultSocketText is the default socket, for the texts of sealtap.
const DefaultSocketText = xdgSocketText

// homeSocketDir is the directory of the default socket in the home
// directory, when there is no XDG_RUNTIME_DIR; "" for none.
const homeSocketDir = ""

// hasOldSocket: without --socket, the agent also listens on the default
// socket of the old name, nodkey (listenOld).
const hasOldSocket = true

// oldSocketNote is for the help of --socket.
const oldSocketNote = " Without --socket, the agent also listens on the\n" +
	"                 old default, $XDG_RUNTIME_DIR/nodkey/agent.sock, when no\n" +
	"                 other agent uses it."

// realContext reads the claimed context of the processes of this machine.
func realContext() contextReader { return procFS{root: procDir} }

// refusedAgain is how many more times a socket must refuse a connection
// before sealtap takes it for one that no program serves. Linux does not
// refuse a connection when the queue of a live socket is full. But it does
// between bind(2) and listen(2) of the program that makes the socket, and
// that program can need a moment in between.
const refusedAgain = 2

// socketNote is for the help of --socket.
const socketNote = ""
