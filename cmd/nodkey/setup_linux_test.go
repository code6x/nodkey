package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/code6x/nodkey/internal/setup"
)

// TestSetupNeedsRootAndHardening: without root, or when core dumps cannot
// be turned off, nothing is looked at.
func TestSetupNeedsRootAndHardening(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		env        setupEnv
	}{
		{"no root", "must run as root", setupEnv{uid: 1000, harden: func() error { return nil }}},
		{"no hardening", "core dumps", setupEnv{harden: func() error { return errors.New("core dumps are on") }}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.env.host = func() *setup.Host { t.Error("the setup looked at the host"); return nil }
			var stdout, stderr bytes.Buffer
			code := runSetup([]string{"broker", "--check"}, &stdout, &stderr, tt.env)
			if code != exitFailure || stdout.Len() != 0 || !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

// TestRunProgram: the value on stdin comes back; the text of a failed
// program does not, and too much output fails.
func TestRunProgram(t *testing.T) {
	script := func(text string) string {
		p := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+text+"\n"), 0o700); err != nil { //nolint:gosec // G306: a program of the test.
			t.Fatal(err)
		}
		return p
	}
	if out, err := runProgram(script("cat"), nil, []byte("value")); err != nil || string(out) != "value" {
		t.Errorf("%q, %v", out, err)
	}
	out, err := runProgram(script("cat; cat >&2; exit 3"), nil, []byte("made-up-canary"))
	if err == nil || out != nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("a failed program: %q, %v", out, err)
	}
	if _, err := runProgram(script("head -c 2000000 /dev/zero"), nil, nil); err == nil {
		t.Error("too much output passed")
	}
	if _, err := systemRun("no-such-program-of-nodkey", nil, nil); err == nil {
		t.Error("a program that is not there ran")
	}
}

// openPTY returns both ends of a new pseudo-terminal.
func openPTY(t *testing.T) (ptmx, tty *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ptmx.Close() })
	var unlock, n int32
	for req, p := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &n} {
		//nolint:gosec // G103: the ioctl needs the address.
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), req, uintptr(unsafe.Pointer(p))); e != 0 {
			t.Fatal(e)
		}
	}
	tty, err = os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return ptmx, tty
}

func echoes(t *testing.T, tty *os.File) bool {
	t.Helper()
	var a syscall.Termios
	if err := ttyAttr(tty, syscall.TCGETS, &a); err != nil {
		t.Fatal(err)
	}
	return a.Lflag&syscall.ECHO != 0
}

// TestConsole: the terminal never shows a hidden answer, or what is typed
// between two questions, and it is as before at the end and after a signal.
func TestConsole(t *testing.T) {
	ptmx, tty := openPTY(t)
	exited := make(chan int, 1)
	c, err := openConsole(tty, func(code int) { exited <- code })
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 100)
	go func() {
		buf := make([]byte, 1000)
		for {
			n, err := ptmx.Read(buf)
			if err != nil {
				return
			}
			seen <- string(buf[:n])
		}
	}()
	all := ""
	until := func(want string) {
		t.Helper()
		for !strings.HasSuffix(all, want) {
			select {
			case s := <-seen:
				all += s
			case <-time.After(10 * time.Second):
				t.Fatalf("no %q in %q", want, all)
			}
		}
	}
	question := func(prompt, answer string, hidden bool) {
		t.Helper()
		done := make(chan string, 1)
		go func() {
			line, err := c.ask(prompt, hidden)
			done <- fmt.Sprintf("%s %v", line, err)
		}()
		until(prompt)
		_, _ = ptmx.WriteString(answer + "\n")
		if got := <-done; got != answer+" <nil>" {
			t.Errorf("the answer is %q", got)
		}
	}
	question("Token: ", "canary-1", true)
	if echoes(t, tty) {
		t.Error("the terminal shows input after a hidden question")
	}
	_, _ = ptmx.WriteString("canary-2\n") // pasted again: no answer to the next question
	for n, end := int32(0), time.Now().Add(10*time.Second); n == 0; time.Sleep(time.Millisecond) {
		//nolint:gosec // G103: the ioctl needs the address.
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), syscall.TIOCINQ, uintptr(unsafe.Pointer(&n))); e != 0 || time.Now().After(end) {
			t.Fatal("the input did not reach the terminal")
		}
	}
	question("Server: ", "eu", false)
	if echoes(t, tty) {
		t.Error("the terminal shows input after a question")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if code := <-exited; code != exitFailure || !echoes(t, tty) {
		t.Errorf("after a signal: exit code %d, the terminal shows input: %v", code, echoes(t, tty))
	}
	until("to go on\r\n")
	if strings.Contains(all, "canary") {
		t.Errorf("the terminal showed %q", all)
	}
}

// TestConsoleSignals: each signal that ends nodkey, also the one of a
// closed stdout, gives the terminal its settings back. It runs in a process
// of its own: other tests make this one ignore SIGPIPE for good.
func TestConsoleSignals(t *testing.T) {
	if os.Getenv("NODKEY_TEST_SIGNALS") == "" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConsoleSignals$", "-test.v") //nolint:gosec // G204: the test itself.
		cmd.Env = append(os.Environ(), "NODKEY_TEST_SIGNALS=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestConsoleSignals") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE, syscall.SIGQUIT} {
		_, tty := openPTY(t)
		exited := make(chan int, 1)
		if _, err := openConsole(tty, func(code int) { exited <- code }); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		if code := <-exited; code != exitFailure || !echoes(t, tty) {
			t.Errorf("after %v: exit code %d, the terminal shows input: %v", sig, code, echoes(t, tty))
		}
	}
}

func TestConsoleClose(t *testing.T) {
	_, tty := openPTY(t)
	c, err := openConsole(tty, func(int) { t.Error("exit") })
	if err != nil {
		t.Fatal(err)
	}
	c.close()
	c.close()
	if !echoes(t, tty) {
		t.Error("the terminal does not show input at the end")
	}
	if _, err := openConsole(os.Stdin, nil); err == nil && !isTerminal(os.Stdin) {
		t.Error("a console without a terminal")
	}
}

func TestRunAsNeverRoot(t *testing.T) {
	if _, err := runAs(setup.User{}, "/bin/true", nil, "/", nil); err == nil || !strings.Contains(err.Error(), "must not be root") {
		t.Errorf("%v", err)
	}
}
