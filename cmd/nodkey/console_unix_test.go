//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func echoes(t *testing.T, tty *os.File) bool {
	t.Helper()
	var a syscall.Termios
	if err := ttyAttr(tty, tcgets, &a); err != nil {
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
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), inputWaits, uintptr(unsafe.Pointer(&n))); e != 0 || time.Now().After(end) {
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
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConsoleSignals$", "-test.v", "-test.timeout=20s") //nolint:gosec // G204: the test itself.
		cmd.Env = append(os.Environ(), "NODKEY_TEST_SIGNALS=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestConsoleSignals") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE, syscall.SIGQUIT} {
		ptmx, tty := openPTY(t)
		// Someone must read what the terminal shows: macOS waits for that
		// before it changes the settings.
		go func() { _, _ = io.Copy(io.Discard, ptmx) }()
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
