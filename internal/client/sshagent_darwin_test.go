package client

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestDefaultSocketDarwin: the default socket is ~/.sealtap/agent.sock, or
// the one in XDG_RUNTIME_DIR when that is set.
func TestDefaultSocketDarwin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ xdg, home, want string }{
		{"", "/Users/agent", "/Users/agent/.sealtap/agent.sock"},
		{"/private/run", "/Users/agent", "/private/run/sealtap/agent.sock"},
		{"run", "/Users/agent", ""},
		{"", "", ""},
		{"", "agent", ""},
	} {
		got, err := defaultSocket(func(name string) string {
			return map[string]string{"XDG_RUNTIME_DIR": tt.xdg, "HOME": tt.home}[name]
		})
		if got != tt.want || (err == nil) != (tt.want != "") || err != nil && !strings.Contains(err.Error(), "--socket") {
			t.Errorf("XDG_RUNTIME_DIR=%q HOME=%q: %q, %v; want %q", tt.xdg, tt.home, got, err, tt.want)
		}
	}
	if len("/Users/a-long-user-name/.sealtap/agent.sock") > maxSocketPath {
		t.Error("the default socket is too long")
	}
}

// TestLongestSocketPath: macOS takes a path of maxSocketPath bytes, and no
// longer one, as checkSocketPath says.
func TestLongestSocketPath(t *testing.T) {
	t.Parallel()
	dir := shortTempDir(t)
	path := filepath.Join(dir, strings.Repeat("s", maxSocketPath-len(dir)-1))
	if err := checkSocketPath(path); err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatalf("a path of %d bytes: %v", len(path), err)
	}
	_ = ln.Close()
	if err := checkSocketPath(path + "s"); err == nil {
		t.Error("checkSocketPath took a longer path")
	}
	if ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", path+"s"); err == nil {
		_ = ln.Close()
		t.Error("macOS took a longer path")
	}
}

// socketPair returns both ends of a real connection to a Unix socket.
func socketPair(t *testing.T) (agent, ssh *net.UnixConn) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(shortTempDir(t), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ssh, err = net.DialUnix("unix", nil, ln.Addr().(*net.UnixAddr)) //nolint:forcetypeassert // it is one.
	if err != nil {
		t.Fatal(err)
	}
	agent, err = ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close(); _ = ssh.Close() })
	return agent, ssh
}

// TestPeerCredentialsDarwin: the kernel names the user and the process of a
// connection. A connection that is closed gives an error, never user 0.
func TestPeerCredentialsDarwin(t *testing.T) {
	t.Parallel()
	agent, _ := socketPair(t)
	p, err := peerCredentials(agent)
	if err != nil || p.uid != uint32(os.Geteuid()) || p.pid != int32(os.Getpid()) || p.pidfd != nil { //nolint:gosec // G115: both fit.
		t.Errorf("peerCredentials = %+v, %v; want this process", p, err)
	}
	_ = agent.Close()
	if p, err := peerCredentials(agent); err == nil {
		t.Errorf("a closed connection: %+v; want an error", p)
	}
}

// TestWaitHangUpDarwin: waitHangUp ends when the other side closes the
// connection or its half for writing, also when bytes that nobody read
// wait. Bytes alone do not end it. checkHangUp says the same after it.
func TestWaitHangUpDarwin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		do   func(t *testing.T, ssh *net.UnixConn)
		want bool
	}{
		{"it closes", func(_ *testing.T, ssh *net.UnixConn) { _ = ssh.Close() }, true},
		{"it closes its half for writing", func(_ *testing.T, ssh *net.UnixConn) { _ = ssh.CloseWrite() }, true},
		{"it sends, and closes later", func(t *testing.T, ssh *net.UnixConn) {
			if _, err := ssh.Write([]byte("next request")); err != nil {
				t.Error(err)
			}
			time.Sleep(100 * time.Millisecond)
			_ = ssh.Close()
		}, true},
		{"it only sends", func(t *testing.T, ssh *net.UnixConn) {
			if _, err := ssh.Write([]byte("next request")); err != nil {
				t.Error(err)
			}
		}, false},
		{"it does nothing", func(*testing.T, *net.UnixConn) {}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			agent, ssh := socketPair(t)
			limit := waitLimit
			if !tt.want {
				limit = 500 * time.Millisecond
			}
			if err := agent.SetReadDeadline(time.Now().Add(limit)); err != nil {
				t.Fatal(err)
			}
			got := make(chan error, 1)
			go func() { got <- waitHangUp(agent, hungUp) }()
			time.Sleep(50 * time.Millisecond)
			tt.do(t, ssh)
			var want error
			if tt.want {
				want = errHungUp
			}
			if g := <-got; !errors.Is(g, want) {
				t.Errorf("waitHangUp = %v, want %v", g, want)
			}
			if g := checkHangUp(agent, hungUp); !errors.Is(g, want) {
				t.Errorf("checkHangUp = %v, want %v", g, want)
			}
		})
	}
}

// TestSysctlRealProcess reads the claimed context of a real process: the
// test binary, which a shell started, with SEALTAP_REASON in its own
// environment. Nothing else of an environment is returned. A program of
// Apple gives its arguments, but maybe not its environment (reasonFits).
func TestSysctlRealProcess(t *testing.T) {
	t.Parallel()
	canary := madeUp("canary")
	for _, tt := range []struct {
		name, program, reason string
		args                  []string
	}{
		{"our own program", self(t), "from the child", []string{helperArg, "sleep"}},
		{"a program of Apple", "/bin/sleep", "from the child", []string{"60"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			script := `: ; SEALTAP_REASON="from the child" SEALTAP_CANARY="$CANARY" "$0" "$@" & echo "$!"; wait`
			cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", script, tt.program}, tt.args...)...) //nolint:gosec // G204: the test runs its own programs.
			cmd.Env = append(withEnv(os.Environ(), nil), "SEALTAP_REASON=from the shell", "CANARY="+canary)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(out).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
				_ = cmd.Wait()
			})
			want := joined(expectedContext([][]string{append([]string{tt.program}, tt.args...),
				append([]string{"/bin/sh", "-c", script, tt.program}, tt.args...)}))
			var got, reason string
			waitFor(t, "the program to start", func() bool {
				commands, r := realContext().claimedContext(int32(pid), nil) //nolint:gosec // G115: a process ID fits.
				if len(commands) < 2 {
					return false
				}
				got, reason = joined(commands[:2]), r
				return strings.HasPrefix(got, tt.program)
			})
			if got != want || !reasonFits(tt.program, reason, tt.reason) {
				t.Errorf("got %q, %q\nwant %q, %q", safe(got), safe(reason), safe(want), tt.reason)
			}
			mustNotLeak(t, canary, got, reason)
		})
	}
}

// realCommandLine returns the command line of process pid, or nil when it
// cannot be read.
func realCommandLine(_ *testing.T, pid int) []string {
	p, ok := readProcess(pid, false)
	if !ok {
		return nil
	}
	return p.argv
}

// expectedContext is what the agent can say of the command lines want: macOS
// hides a command line with a word that can be a variable (parseProcArgs), such as the
// one of go test.
func expectedContext(want [][]string) [][]string {
	want = slices.Clone(want)
	for i, argv := range want {
		hidden := strings.Contains(argv[len(argv)-1], "=")
		for k, a := range argv {
			hidden = hidden || startsAsVariable([]byte(a)) && (k == 0 || argv[k-1] != "-o")
		}
		if hidden {
			want[i] = []string{unclearArgs}
		}
	}
	return want
}

// reasonFits reports whether got is what the agent can read of the reason
// want in the environment of program. With System Integrity Protection,
// macOS can hide the environment of its own programs; then got is empty.
func reasonFits(program, got, want string) bool {
	apple := strings.HasPrefix(program, "/usr/bin/") || strings.HasPrefix(program, "/bin/")
	return got == want || apple && got == ""
}

// TestSocketTextDarwin: sealtap doctor names the socket that the agent uses.
func TestSocketTextDarwin(t *testing.T) {
	t.Parallel()
	for dir, want := range map[string]string{"": "$HOME/.sealtap/agent.sock", "/Users/a/run": "$XDG_RUNTIME_DIR/sealtap/agent.sock"} {
		if got := SocketText(func(string) string { return dir }); got != want {
			t.Errorf("XDG_RUNTIME_DIR %q: %q, want %q", dir, got, want)
		}
	}
}

// TestFullQueueIsNotStale: macOS refuses a connection while the queue of a
// live socket is full. The socket stays when the program takes one later.
func TestFullQueueIsNotStale(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortTempDir(t), "s")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	if err := errors.Join(syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}), syscall.Listen(fd, 1)); err != nil {
		t.Fatal(err)
	}
	full := false
	for range 100 {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
		if err != nil {
			full = errors.Is(err, syscall.ECONNREFUSED)
			break
		}
		defer func() { _ = c.Close() }()
	}
	if !full {
		t.Fatal("the queue of the socket did not fill")
	}
	go func() {
		time.Sleep(3 * refusedWait)
		for range 3 {
			if n, _, err := syscall.Accept(fd); err == nil {
				_ = syscall.Close(n)
			}
		}
	}()
	if err := removeStale(t.Context(), path, uint32(os.Getuid())); err == nil || !strings.Contains(err.Error(), "another program serves this socket") { //nolint:gosec // G115: a user ID fits.
		t.Errorf("a live socket with a full queue: %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the socket is gone: %v", err)
	}
}

// TestNewSocketIsNotStale: a socket that takes the place of the stale one
// while sealtap asks it again stays, also when it refuses connections.
func TestNewSocketIsNotStale(t *testing.T) {
	t.Parallel()
	path := filepath.Join(shortTempDir(t), "s")
	stale := func(path string) {
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Error(err)
			return
		}
		ln.SetUnlinkOnClose(false)
		_ = ln.Close()
	}
	stale(path)
	stale(path + "2")
	go func() {
		time.Sleep(3 * refusedWait)
		_ = os.Rename(path+"2", path)
	}()
	if err := removeStale(t.Context(), path, uint32(os.Getuid())); err == nil || !strings.Contains(err.Error(), "made a new socket there") { //nolint:gosec // G115: a user ID fits.
		t.Errorf("a new socket: %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("the new socket is gone: %v", err)
	}
}
