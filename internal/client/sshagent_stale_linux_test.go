package client

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// boundSocket makes a socket at path that is bound, but does not listen
// yet, so it refuses connections. It returns its file descriptor.
func boundSocket(t *testing.T, path string) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	return fd
}

// TestLateListenIsNotStale: a program makes its socket with bind, and
// listens on it a moment later. Until then, the socket refuses connections
// like a stale one. It stays, also when the program listens only right
// before the last connection.
func TestLateListenIsNotStale(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		wait int // the program listens in this wait
	}{
		{"in the first wait", 1},
		{"in the last wait", refusedAgain},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(shortTempDir(t), "s")
			fd := boundSocket(t, path)
			waits := 0
			err := removeStaleWith(t.Context(), path, uid(t), func() {
				if waits++; waits == tt.wait {
					if err := syscall.Listen(fd, 1); err != nil {
						t.Error(err)
					}
				}
			})
			var inUse *socketInUse
			if !errors.As(err, &inUse) {
				t.Errorf("a socket that listens late: %v, want that another program serves it", err)
			}
			c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
			if err != nil {
				t.Fatalf("the socket of the other program was removed: %v", err)
			}
			_ = c.Close()
		})
	}
}

// TestNewSocketWithTheOldInodeIsNotStale: a file system can give a new
// socket the inode number of the one that was just removed, as ext4 does.
// Only the time of the file tells them apart. The test changes the time of
// one socket, so it does not depend on the file system. The socket stays.
func TestNewSocketWithTheOldInodeIsNotStale(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortTempDir(t), "s")
	boundSocket(t, path)
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	later := before.ModTime().Add(time.Second)
	err = removeStaleWith(t.Context(), path, uid(t), func() {
		if err := os.Chtimes(path, later, later); err != nil {
			t.Error(err)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "made a new socket there") {
		t.Errorf("a new socket with the inode number of the old one: %v", err)
	}
	now, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("the new socket was removed: %v", err)
	}
	if !os.SameFile(before, now) {
		t.Error("the test did not keep the inode number")
	}
}

// TestStaleSocketIsRemoved: a socket that refuses each connection, and is
// the same one all the time, is removed after refusedAgain waits. When its
// own program removes it in between, there is nothing left to do.
func TestStaleSocketIsRemoved(t *testing.T) {
	t.Parallel()
	for name, gone := range map[string]bool{"it stays there": false, "its program removes it": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(shortTempDir(t), "s")
			boundSocket(t, path)
			waits := 0
			err := removeStaleWith(t.Context(), path, uid(t), func() {
				if waits++; gone {
					if err := os.Remove(path); err != nil {
						t.Error(err)
					}
				}
			})
			if err != nil {
				t.Errorf("a stale socket: %v", err)
			}
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the stale socket is still there: %v", err)
			}
			if want := refusedAgain; !gone && waits != want {
				t.Errorf("%d waits, want %d", waits, want)
			}
		})
	}
}
