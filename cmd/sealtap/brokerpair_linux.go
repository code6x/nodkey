package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"syscall"
	"time"

	"sealtap.dev/sealtap/internal/transport"
)

// startPairSocket listens on the socket for sealtap broker pair, until ctx
// ends. Only root and the broker's own user may use it: the directory is
// private, and each connection is checked. An error is no reason to stop
// the broker: it only cannot pair then.
func (b *brokerParts) startPairSocket(ctx context.Context, srv *transport.Server) {
	path := pairSocketPath(b.cfg)
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path) // of an earlier run; the lock of the audit log says that no other broker runs
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err == nil {
		err = os.Chmod(path, 0o600)
	}
	if err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		b.log.Warn("sealtap broker: cannot listen on the socket for sealtap broker pair, so it does not work; check the "+
			"directory of the audit log", slog.String("error", err.Error()))
		return
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() }) // it removes the socket too
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil { // such as too many open files: it can pass
				b.log.Warn("sealtap broker: cannot take a connection of sealtap broker pair; trying again", slog.String("error", err.Error()))
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
				continue
			}
			uid, err := socketPeer(c)
			if err != nil || (uid != 0 && uid != uint32(os.Getuid())) { //nolint:gosec // G115: a user ID fits in 32 bits on Linux.
				b.log.Warn("sealtap broker: refused a user on the socket for sealtap broker pair", slog.Uint64("uid", uint64(uid)))
				_ = c.Close()
				continue
			}
			go servePairing(ctx, c, b.svc, srv)
		}
	}()
}

// socketPeer returns the user ID of the process at the other end of c.
func socketPeer(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return ^uint32(0), err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return ^uint32(0), err
	}
	if cerr != nil {
		return ^uint32(0), cerr
	}
	return cred.Uid, nil
}

// dialPairSocket connects to the socket of the broker whose user is uid.
func dialPairSocket(path string, uid uint32) (net.Conn, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, errors.New("only root may pair a client; run this command as root")
		}
		return nil, fmt.Errorf("cannot reach the broker at %s: check that it runs (systemctl status sealtap) and that its sealtap "+
			"has the command broker pair, then restart it as root", path)
	}
	if got, err := socketPeer(c); err != nil || got != uid {
		_ = c.Close()
		return nil, fmt.Errorf("the socket %s is not the one of the broker; restart the broker, as root", path)
	}
	return c, nil
}

// copyOwner gives f the owner of the file fi.
func copyOwner(f *os.File, fi os.FileInfo) error {
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the owner of the file is not known")
	}
	return f.Chown(int(sys.Uid), int(sys.Gid))
}
