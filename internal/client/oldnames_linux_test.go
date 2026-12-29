package client

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// runningAgent is a sealtap ssh-agent of a test, from agentRunner.run.
type runningAgent struct {
	stderr syncBuffer
	cancel context.CancelCauseFunc
	code   chan int
}

// startRunner starts r with args and waits until the agent listens.
func startRunner(t *testing.T, r agentRunner, args ...string) *runningAgent {
	t.Helper()
	ready := make(chan string, 1)
	r.ready = func(p string) { ready <- p }
	ctx, cancel := context.WithCancelCause(context.Background())
	a := &runningAgent{cancel: cancel, code: make(chan int, 1)}
	go func() { a.code <- r.run(ctx, args, &a.stderr) }()
	t.Cleanup(func() { cancel(nil) })
	select {
	case <-ready:
	case <-time.After(waitLimit):
		t.Fatalf("the agent does not listen: %q", a.stderr.String())
	}
	return a
}

// stop stops the agent with SIGTERM and returns its lines on stderr.
func (a *runningAgent) stop(t *testing.T) []string {
	t.Helper()
	a.cancel(interrupted{sig: syscall.SIGTERM})
	select {
	case code := <-a.code:
		if code != 128+int(syscall.SIGTERM) {
			t.Errorf("exit code %d, want 143", code)
		}
	case <-time.After(waitLimit):
		t.Fatal("the agent did not stop")
	}
	return linesOf(a.stderr.String())
}

// mustServe checks that an agent with one key serves the socket at path.
func mustServe(t *testing.T, path string) {
	t.Helper()
	if keys, err := listKeys(t, path); err != nil || len(keys) != 1 || keys[0].Comment != "deploy" {
		t.Errorf("%s: the agent lists %v, %v; want the key deploy", path, keys, err)
	}
}

// mustBeGone checks that nothing is at path.
func mustBeGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s is there: %v", path, err)
	}
}

// oldSocketEnv is a broker with the key deploy, and the default sockets of
// an XDG_RUNTIME_DIR of its own.
func oldSocketEnv(t *testing.T) (r agentRunner, main, old string) {
	t.Helper()
	host, _ := newSSHKey(t)
	sb := newSSHBroker(t, map[string]ssh.PublicKey{"web-1": host.PublicKey()})
	xdg := shortTempDir(t)
	return testAgentRunner(sb.client(t), xdg), filepath.Join(xdg, "sealtap", socketName), filepath.Join(xdg, "nodkey", socketName)
}

// listensOn is the line of the agent about its own socket.
func listensOn(path string) string {
	return "sealtap: the SSH agent listens on " + path + "; set SSH_AUTH_SOCK to this path for ssh"
}

const stoppedLine = "sealtap: stopped by SIGTERM (exit 143)"

// TestSSHAgentBothSockets: without --socket, the agent serves the default
// socket and the one of the old name, with the same modes, and removes
// both when it stops. A connection on each works at the same time.
func TestSSHAgentBothSockets(t *testing.T) {
	t.Parallel()
	r, main, old := oldSocketEnv(t)
	a := startRunner(t, r)
	for _, path := range []string{main, old} {
		mustMode(t, filepath.Dir(path), fs.ModeDir, 0o700)
		mustMode(t, path, fs.ModeSocket, 0o600)
		mustMode(t, path+".lock", 0, 0o600)
	}
	first := (&agentUnderTest{socket: old, log: &a.stderr}).client(t)
	mustServe(t, main)
	mustServe(t, old)
	if keys, err := first.List(); err != nil || len(keys) != 1 {
		t.Errorf("an open connection on the old socket: %v, %v", keys, err)
	}
	want := []string{listensOn(main),
		"sealtap: the SSH agent also listens on " + old + ", the socket of nodkey, the old name of sealtap", stoppedLine}
	if got := a.stop(t); !slices.Equal(got, want) {
		t.Errorf("stderr %q, want %q", got, want)
	}
	mustBeGone(t, main)
	mustBeGone(t, old)
	// The open connection ended with the agent.
	if _, err := first.List(); err == nil {
		t.Error("a connection on the old socket still works after the stop")
	}
}

// TestSSHAgentCapsBothSockets: the most connections that the agent serves
// count both sockets together, so the old socket gives a process of the
// user no second share. A connection over the cap is closed on each
// socket. When one ends, a new one is served again, also on the other.
func TestSSHAgentCapsBothSockets(t *testing.T) {
	t.Parallel()
	r, main, old := oldSocketEnv(t)
	var a *sshAgent
	r.tune = func(sa *sshAgent) { sa.maxConns, a = 3, sa }
	ag := startRunner(t, r)
	onMain, onOld := &agentUnderTest{socket: main, log: &ag.stderr}, &agentUnderTest{socket: old, log: &ag.stderr}
	open := []net.Conn{onMain.conn(t), onOld.conn(t), onOld.conn(t)}
	count := func(want int) func() bool {
		return func() bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			return len(a.conns) == want
		}
	}
	waitFor(t, "the agent to take the connections of both sockets", count(3))
	for _, au := range []*agentUnderTest{onMain, onOld} {
		over := au.conn(t)
		_ = over.SetReadDeadline(time.Now().Add(waitLimit))
		if _, err := over.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("%s: a connection over the cap: %v; want it closed", au.socket, err)
		}
	}
	const refused = "sealtap: refused a connection: 3 connections are open, the most that the agent serves"
	if n := strings.Count(ag.stderr.String(), refused+"\n"); n != 2 {
		t.Errorf("%d lines about a refused connection, want 2: %q", n, ag.stderr.String())
	}
	_ = open[1].Close() // one of the old socket
	waitFor(t, "the closed connection to end", count(2))
	mustServe(t, main)
	_ = ag.stop(t)
}

// TestSSHAgentExplicitSocket: with --socket, also with the path of a
// default one, the agent makes that socket and no other.
func TestSSHAgentExplicitSocket(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"the default", "the old one", "another one"} {
		r, main, old := oldSocketEnv(t)
		path := map[string]string{"the default": main, "the old one": old,
			"another one": filepath.Join(filepath.Dir(filepath.Dir(main)), "team", socketName)}[which]
		a := startRunner(t, r, "--socket", path)
		mustServe(t, path)
		for _, other := range []string{main, old} {
			if other != path {
				mustBeGone(t, filepath.Dir(other))
			}
		}
		if got, want := a.stop(t), []string{listensOn(path), stoppedLine}; !slices.Equal(got, want) {
			t.Errorf("%s: stderr %q, want %q", which, got, want)
		}
	}
}

// TestSSHAgentKeepsTheOldAgent: an agent that serves the old socket, as a
// nodkey ssh-agent that still runs does, keeps it: sealtap ssh-agent does
// not remove it, answers only on its own socket, and says what to do. The
// same for a program that serves the old socket without the lock.
func TestSSHAgentKeepsTheOldAgent(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"with the lock", "without the lock"} {
		r, main, old := oldSocketEnv(t)
		other := startRunner(t, r, "--socket", old)
		if how == "without the lock" {
			if err := os.Remove(old + ".lock"); err != nil {
				t.Fatal(err)
			}
		}
		before, err := os.Lstat(old)
		if err != nil {
			t.Fatal(err)
		}
		a := startRunner(t, r)
		mustServe(t, main)
		mustServe(t, old)
		want := []string{listensOn(main), "sealtap: the SSH agent does not listen on " + old + ", the socket of nodkey, the " +
			"old name of sealtap: another program serves it, such as a nodkey ssh-agent that still runs, and it stays as it " +
			"is; stop that program and restart sealtap ssh-agent, or set SSH_AUTH_SOCK to " + main, stoppedLine}
		if got := a.stop(t); !slices.Equal(got, want) {
			t.Errorf("%s: stderr %q, want %q", how, got, want)
		}
		mustBeGone(t, main)
		if after, err := os.Lstat(old); err != nil || !os.SameFile(before, after) {
			t.Errorf("%s: the socket of the other agent changed: %v", how, err)
		}
		mustServe(t, old)
		_ = other.stop(t)
	}
}

// TestSSHAgentOldSocketFails: a problem at the old socket never stops the
// agent. It says the reason and the fix, serves its own socket, and leaves
// what is there as it is.
func TestSSHAgentOldSocketFails(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		prepare func(t *testing.T, dir, sock string)
		want    string
	}{
		"a folder that others can read": {func(t *testing.T, dir, _ string) {
			t.Helper()
			if err := errors.Join(os.Mkdir(dir, 0o700), os.Chmod(dir, 0o755)); err != nil { //nolint:gosec // G302: the test needs a directory that others can read.
				t.Fatal(err)
			}
		}, "has mode 0755; the directory of the socket must have mode 0700"},
		"a link as the folder": {func(t *testing.T, dir, _ string) {
			t.Helper()
			if err := errors.Join(os.Mkdir(dir+"-real", 0o700), os.Symlink(dir+"-real", dir)); err != nil {
				t.Fatal(err)
			}
		}, "is a symbolic link"},
		"a file as the folder": {func(t *testing.T, dir, _ string) {
			t.Helper()
			if err := os.WriteFile(dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "is not a directory"},
		"a file as the socket": {func(t *testing.T, dir, sock string) {
			t.Helper()
			if err := errors.Join(os.Mkdir(dir, 0o700), os.WriteFile(sock, []byte("keep"), 0o600)); err != nil {
				t.Fatal(err)
			}
		}, "is not a socket; sealtap does not remove it"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, main, old := oldSocketEnv(t)
			c.prepare(t, filepath.Dir(old), old)
			before, err := os.Lstat(filepath.Dir(old))
			if err != nil {
				t.Fatal(err)
			}
			a := startRunner(t, r)
			mustServe(t, main)
			got := a.stop(t)
			if len(got) != 3 || got[0] != listensOn(main) || got[2] != stoppedLine ||
				!strings.HasPrefix(got[1], "sealtap: the SSH agent does not listen on "+old+", the socket of nodkey, the old name of sealtap: ") ||
				!strings.Contains(got[1], c.want) || !strings.HasSuffix(got[1], "or set SSH_AUTH_SOCK to "+main) {
				t.Errorf("stderr %q, want a line with %q", got, c.want)
			}
			after, err := os.Lstat(filepath.Dir(old))
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Errorf("the old folder changed: %v", err)
			}
			if name == "a file as the socket" {
				if data, err := os.ReadFile(old); err != nil || string(data) != "keep" { //nolint:gosec // G304: a file of the test.
					t.Errorf("the file at the old socket changed: %v", err)
				}
			}
		})
	}
}

// TestSSHAgentOldStaleSocket: a socket that a nodkey ssh-agent left when it
// was killed is replaced, as on the agent's own socket.
func TestSSHAgentOldStaleSocket(t *testing.T) {
	t.Parallel()
	r, main, old := oldSocketEnv(t)
	if err := os.Mkdir(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = errors.Join(syscall.Bind(fd, &syscall.SockaddrUnix{Name: old}), syscall.Close(fd))
	if err != nil {
		t.Fatal(err)
	}
	a := startRunner(t, r)
	mustServe(t, main)
	mustServe(t, old)
	_ = a.stop(t)
	mustBeGone(t, old)
}

// TestSSHAgentMainSocketFails: when the agent's own socket cannot be made,
// the agent exits as before, and does not touch the old one.
func TestSSHAgentMainSocketFails(t *testing.T) {
	t.Parallel()
	r, main, old := oldSocketEnv(t)
	if err := os.WriteFile(filepath.Dir(main), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr syncBuffer
	if code := r.run(t.Context(), nil, &stderr); code != exitAgentFailed || len(linesOf(stderr.String())) != 1 {
		t.Errorf("exit code %d, stderr %q; want 1 and one line", code, stderr.String())
	}
	mustBeGone(t, filepath.Dir(old))
}
