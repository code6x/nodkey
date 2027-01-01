package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// The sockets of sealtap ssh-agent (DESIGN.md section 15): the one of
// --socket, or the default one and the default one of the old name, nodkey
// (listenOld). All of them follow the same rules. A socket is in a
// directory with mode 0700, owned by the user that runs the agent, such
// as $XDG_RUNTIME_DIR/sealtap; sealtap makes the directory when it is
// missing. The socket has mode 0600. Every directory on the way passes
// config.CheckParentDirs, so no other user can swap the directory or the
// socket. The directory keeps other users away from the socket, and the
// agent checks the user of each connection too (peerCredentials). While the
// agent runs, it holds a lock on the file PATH.lock next to the socket,
// so a second agent on the same path stops at once.

// socketDirName is the directory of the default socket, in
// $XDG_RUNTIME_DIR.
const socketDirName = "sealtap"

// socketName is the name of the default socket.
const socketName = "agent.sock"

// staleCheckTimeout bounds the connection to a socket that is already
// there, to learn whether a program serves it, with all its waits
// (refusedWait).
const staleCheckTimeout = 2 * time.Second

// refusedWait is the time between two connections to a socket that refuses
// them (refusedAgain).
const refusedWait = 50 * time.Millisecond

// defaultSocket returns the default socket: $XDG_RUNTIME_DIR/sealtap/agent.sock.
// systemd makes XDG_RUNTIME_DIR for each user who logs in, with mode 0700.
// macOS does not have it: there the default is ~/.sealtap/agent.sock, in a
// directory that listenAgent makes.
func defaultSocket(getenv func(string) string) (string, error) {
	dir := getenv("XDG_RUNTIME_DIR")
	if home := getenv("HOME"); dir == "" && homeSocketDir != "" {
		if !filepath.IsAbs(home) {
			return "", errors.New("HOME is not set, or not an absolute path; give the socket with --socket PATH")
		}
		return filepath.Join(home, homeSocketDir, socketName), nil
	}
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New("XDG_RUNTIME_DIR is not set, or not an absolute path; give the socket with --socket PATH")
	}
	return filepath.Join(dir, socketDirName, socketName), nil
}

// SocketText is the default socket as a person writes it in a shell.
func SocketText(getenv func(string) string) string {
	if homeSocketDir != "" && getenv("XDG_RUNTIME_DIR") != "" {
		return xdgSocketText
	}
	return DefaultSocketText
}

// xdgSocketText is the default socket when XDG_RUNTIME_DIR is set.
const xdgSocketText = "$XDG_RUNTIME_DIR/sealtap/agent.sock"

// DefaultSocket returns the default socket, or "" when it is not known, for
// sealtap doctor.
func DefaultSocket(getenv func(string) string) string {
	path, err := defaultSocket(getenv)
	if err != nil {
		return ""
	}
	return path
}

// OldSocket returns the default socket of the old name, nodkey, or "" when
// sealtap ssh-agent does not serve one, for sealtap doctor.
func OldSocket(getenv func(string) string) string {
	path := DefaultSocket(getenv)
	if path == "" {
		return ""
	}
	return oldSocket(path)
}

// oldSocket returns the default socket of the old name, nodkey, for path,
// the one of defaultSocket: $XDG_RUNTIME_DIR/nodkey/agent.sock. It returns
// "" on a system that never had an ssh-agent of nodkey (hasOldSocket).
func oldSocket(path string) string {
	if !hasOldSocket {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Dir(path)), oldSocketDirName, socketName)
}

// socketInUse is the error of a path whose socket another program uses: it
// holds the lock, or it serves the socket.
type socketInUse struct{ text string }

func (e *socketInUse) Error() string { return e.text }

// listenOld makes the default socket of the old name at path, next to the
// one at main, for an ssh whose SSH_AUTH_SOCK or IdentityAgent still has
// the old path. It has every check of listenAgent. So a nodkey ssh-agent
// that still runs keeps its socket. A failure never stops the agent: a
// line says why, and listenOld returns nil.
func listenOld(ctx context.Context, path, main string, self uint32, checkDirs func(string) error,
	log *agentLog) *agentSocket {
	s, err := listenAgent(ctx, path, self, checkDirs)
	var inUse *socketInUse
	switch {
	case err == nil:
		log.say("the SSH agent also listens on %s, the socket of nodkey, the old name of sealtap", path)
		return s
	case ctx.Err() != nil:
		return nil // a signal came while the agent started
	case errors.As(err, &inUse):
		log.say("the SSH agent does not listen on %s, the socket of nodkey, the old name of sealtap: another "+
			"program serves it, such as a nodkey ssh-agent that still runs, and it stays as it is; stop that "+
			"program and restart sealtap ssh-agent, or set SSH_AUTH_SOCK to %s", path, main)
	default:
		log.say("the SSH agent does not listen on %s, the socket of nodkey, the old name of sealtap: %s; fix this "+
			"and restart sealtap ssh-agent, or set SSH_AUTH_SOCK to %s", path, err.Error(), main)
	}
	return nil
}

// checkSocketPath checks the form of the socket's path: absolute, clean
// (no "//", "." or ".." parts, and no "/" at the end), not in "/" itself,
// and short enough for a Unix socket.
func checkSocketPath(path string) error {
	switch {
	case !filepath.IsAbs(path):
		return errors.New("the socket path must be absolute, so that SSH_AUTH_SOCK works in every directory")
	case filepath.Clean(path) != path, strings.ContainsRune(path, 0):
		return errors.New(`the socket path must be clean: no "//", "." or ".." parts, and no "/" at the end`)
	case filepath.Dir(path) == string(filepath.Separator):
		return errors.New("the socket must not be in /: its directory must have mode 0700")
	case len(path) > maxSocketPath:
		return fmt.Errorf("the socket path is longer than %d bytes, the limit of a Unix socket", maxSocketPath)
	}
	return nil
}

// agentSocket is the listening socket of sealtap ssh-agent.
type agentSocket struct {
	path string
	ln   *net.UnixListener
	fi   fs.FileInfo // the socket file that Listen made
	lock *os.File    // PATH.lock, with the lock of the agent
}

// listenAgent makes the socket at path, for the user self. checkDirs is
// config.CheckParentDirs; tests replace it, because the system temporary
// directory does not pass it.
//
//  1. The directories on the way to the socket's directory must pass
//     checkDirs: owned by root or by self, and group and others cannot
//     write to them. So no other user can swap the directory.
//  2. The socket's directory is made with mode 0700 if it is missing. If
//     it is there, it must be a directory, not a symbolic link, owned by
//     self, with mode 0700, such as $XDG_RUNTIME_DIR itself. sealtap never
//     changes a directory that it did not make.
//  3. The agent takes the lock of the socket (lockSocket) and holds it
//     until close. A second agent on the same path stops here, so two
//     agents never remove each other's socket.
//  4. A socket that is already at path is removed only when it is owned
//     by self and no program serves it: it is left from an agent that
//     ended without removing it. Anything else at path is an error, and
//     stays.
//  5. The new socket gets mode 0600, whatever the umask.
func listenAgent(ctx context.Context, path string, self uint32, checkDirs func(string) error) (*agentSocket, error) {
	if err := checkSocketPath(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := checkDirs(dir); err != nil {
		return nil, err // the error names the directory
	}
	if err := makeSocketDir(dir, self); err != nil {
		return nil, err
	}
	if err := checkDirs(path); err != nil {
		return nil, err
	}
	lock, err := lockSocket(path, self)
	if err != nil {
		return nil, err
	}
	if err := removeStale(ctx, path, self); err != nil {
		_ = lock.Close()
		return nil, err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("cannot make the socket: %w", err) // a *net.OpError names the path
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		_ = lock.Close()
		return nil, errors.New("cannot make the socket: it is not a Unix socket")
	}
	// close removes the socket only while it is the one that Listen made.
	ul.SetUnlinkOnClose(false)
	s := &agentSocket{path: path, ln: ul, lock: lock}
	if s.fi, err = os.Lstat(path); err != nil { //nolint:gosec // G703: the socket path of the user; checkSocketPath and checkDirs checked it.
		_ = ul.Close()
		_ = lock.Close()
		return nil, err
	}
	if err := s.setMode(self); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// setMode gives the new socket mode 0600 and checks it. bind(2) makes it
// with the mode that the umask allows.
func (s *agentSocket) setMode(self uint32) error {
	if err := os.Chmod(s.path, 0o600); err != nil {
		return err
	}
	fi, err := os.Lstat(s.path)
	if err != nil {
		return err
	}
	owner, ok := ownerOf(fi)
	if !os.SameFile(fi, s.fi) || fi.Mode().Type() != fs.ModeSocket || !ok || owner != self ||
		fi.Mode().Perm() != 0o600 {
		return fmt.Errorf("%s: the new socket is not a socket of the user with mode 0600", s.path)
	}
	return nil
}

// close stops listening, removes the socket if it is still the one that
// Listen made, and then gives up the lock. So an agent never removes the
// socket of another one.
func (s *agentSocket) close() {
	_ = s.ln.Close()
	// The path of the user; listenAgent checked it. Only the socket that
	// Listen made is removed.
	if fi, err := os.Lstat(s.path); err == nil && os.SameFile(fi, s.fi) { //nolint:gosec // G703: see above.
		_ = os.Remove(s.path) //nolint:gosec // G703: see above.
	}
	_ = s.lock.Close()
}

// lockSocket takes the lock of the socket at path: an flock on the file
// PATH.lock, in the socket's directory. sealtap makes that file with mode
// 0600 if it is missing. If it is there, it must be a regular file of
// self, not a symbolic link. If another process holds the lock, such as a
// second sealtap ssh-agent on the same path, lockSocket fails at once. The
// lock ends when the returned file is closed, also when the agent ends in
// a crash. The file stays: removing it would let two agents lock two
// different files.
func lockSocket(path string, self uint32) (*os.File, error) {
	name := path + ".lock"
	// O_EXCL makes it only when it is missing, so that the mode can be
	// set after the umask. O_NOFOLLOW refuses a symbolic link, and
	// O_NONBLOCK does not wait on a FIFO, which the check below refuses.
	const flags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: next to the user's socket path, which listenAgent checked.
	switch {
	case err == nil:
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return nil, err
		}
	case errors.Is(err, fs.ErrExist):
		f, err = os.OpenFile(name, flags, 0) //nolint:gosec // G304: see above.
		if err != nil {
			return nil, fmt.Errorf("cannot open the lock file of the socket: %w", err) // a *fs.PathError names it
		}
	default:
		return nil, fmt.Errorf("cannot make the lock file of the socket: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if owner, ok := ownerOf(fi); !fi.Mode().IsRegular() || !ok || owner != self {
		_ = f.Close()
		return nil, fmt.Errorf("%s: is not a regular file of the user; sealtap does not use it as a lock", name)
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, &socketInUse{path + ": another sealtap ssh-agent uses this socket; stop it, or give another --socket"}
		}
		return nil, fmt.Errorf("cannot lock the socket: %w", err)
	}
	return f, nil
}

// makeSocketDir makes the socket's directory dir with mode 0700, or checks
// the one that is there: a directory, not a symbolic link, owned by self,
// with mode 0700.
func makeSocketDir(dir string, self uint32) error {
	// dir is the directory of the user's socket path: checkSocketPath and
	// checkDirs checked it.
	err := os.Mkdir(dir, 0o700) //nolint:gosec // G703: see above.
	switch {
	case err == nil:
		// The umask may have taken bits away. The directory is new and
		// sealtap's own.
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs the execute bit; 0700 gives nothing to group and others.
			return err
		}
	case !errors.Is(err, fs.ErrExist):
		return err // a *fs.PathError names the directory
	}
	fi, err := os.Lstat(dir) //nolint:gosec // G703: see above.
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s: is a symbolic link; the directory of the socket must be a directory with mode 0700", dir)
	case !fi.IsDir():
		return fmt.Errorf("%s: is not a directory", dir)
	}
	owner, ok := ownerOf(fi)
	switch {
	case !ok:
		return fmt.Errorf("%s: cannot check the owner on this system", dir)
	case owner != self:
		return fmt.Errorf("%s: is owned by user ID %d; the directory of the socket must be owned by the user that "+
			"runs sealtap ssh-agent (ID %d)", dir, owner, self)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("%s: has mode %04o; the directory of the socket must have mode 0700, so that no other "+
			"user can reach the socket", dir, perm)
	}
	return nil
}

// removeStale removes a socket at path that no program serves. It must be
// a socket owned by self. If a program serves it, such as another sealtap
// ssh-agent, or anything else is at path, it stays, and the agent does not
// start.
func removeStale(ctx context.Context, path string, self uint32) error {
	ctx, cancel := context.WithTimeout(ctx, staleCheckTimeout)
	defer cancel()
	return removeStaleWith(ctx, path, self, func() { time.Sleep(refusedWait) })
}

// removeStaleWith is removeStale with the time limit in ctx, and with wait,
// which waits between two connections to a socket that refuses them. Tests
// replace both, so that they do not depend on the clock.
func removeStaleWith(ctx context.Context, path string, self uint32, wait func()) error {
	fi, err := os.Lstat(path) //nolint:gosec // G703: the user's socket path, which listenAgent checked.
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case fi.Mode().Type() != fs.ModeSocket:
		return fmt.Errorf("%s: is there, and it is not a socket; sealtap does not remove it", path)
	}
	if owner, ok := ownerOf(fi); !ok || owner != self {
		return fmt.Errorf("%s: is a socket of another user; sealtap does not remove it", path)
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	// A program that just made its socket may not listen on it yet, and
	// macOS also refuses a connection when the queue of a socket that a
	// program serves is full. So it must be refused each time.
	for range refusedAgain {
		if !errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
		wait()
		c, err = (&net.Dialer{}).DialContext(ctx, "unix", path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil // its own program removed it
	}
	if err == nil {
		_ = c.Close()
		return &socketInUse{path + ": another program serves this socket, such as another sealtap ssh-agent; stop it, " +
			"or give another --socket"}
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%s: cannot check the socket that is there: %w", path, err)
	}
	// It must still be the socket that was asked, not a new one. A file
	// system can give a new file the inode number of one that was just
	// removed, as ext4 does, so the time must be the same too.
	if now, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) { //nolint:gosec // G703: as above.
		return nil
	} else if err != nil || !os.SameFile(fi, now) || !now.ModTime().Equal(fi.ModTime()) {
		return fmt.Errorf("%s: another program made a new socket there just now; stop it, or give another --socket", path)
	}
	// Nobody serves it: an agent ended without removing it.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // G703: a stale socket of the user, as checked above.
		return err
	}
	return nil
}
