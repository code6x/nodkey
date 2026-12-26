package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/code6x/nodkey/internal/setup"
)

// runAs runs a program as the user u, in home, with only HOME and env in
// its environment, and returns its stdout.
func runAs(u setup.User, program string, args []string, home string, env []string) ([]byte, error) {
	if u.UID == 0 || u.GID == 0 {
		return nil, errors.New("the user of the broker must not be root")
	}
	if !filepath.IsAbs(program) {
		path, err := systemProgram(program)
		if err != nil {
			return nil, err
		}
		program = path
	}
	// If nodkey ends, the program gets SIGKILL, so none is left with a token
	// in its environment. That happens when the thread that started it ends,
	// so keep the thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return runWith(program, args, nil, maxAnswer, func(cmd *exec.Cmd) {
		cmd.Env = append([]string{"HOME=" + home}, env...)
		cmd.Dir = home
		cmd.SysProcAttr = &syscall.SysProcAttr{
			// A session of its own: the program cannot open the terminal of
			// root's shell, and so cannot type into it.
			Setsid:    true,
			Pdeathsig: syscall.SIGKILL,
			// No group but its own.
			Credential: &syscall.Credential{Uid: u.UID, Gid: u.GID},
		}
	})
}

// maxAnswer is the most output of a program of runAs: the list of bws holds
// every value of a project.
const maxAnswer = 32 << 20

// maxLine is the most bytes of one answer. The kernel takes at most 4095.
const maxLine = 4096

// ttyAttr reads or sets the attributes of a terminal.
func ttyAttr(tty *os.File, request uintptr, t *syscall.Termios) error {
	//nolint:gosec // G103: the ioctl reads or writes a Termios, and the pointer lives only in this call.
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), request, uintptr(unsafe.Pointer(t))); errno != 0 {
		return errno
	}
	return nil
}

// tcsetsf sets the attributes, and drops the input that is not read yet.
const tcsetsf = syscall.TCSETS + 2

// console asks the person at a terminal. From open to close, the terminal
// shows input only for a question that is not hidden: a token that is
// pasted twice, or while the setup works, is never on the screen. At each
// change, input that is not read is dropped, so it is no answer to the next
// question, and it does not reach the shell at the end.
type console struct {
	tty     *os.File
	old     syscall.Termios // as it was before
	signals chan os.Signal

	mu    sync.Mutex // held for each change, and for good once a signal came
	ended bool
}

// openConsole hides the input of tty. At a signal, the terminal gets its
// old settings back, and then exit is called.
func openConsole(tty *os.File, exit func(code int)) (*console, error) {
	c := &console{tty: tty, signals: make(chan os.Signal, 4)}
	if err := ttyAttr(tty, syscall.TCGETS, &c.old); err != nil {
		return nil, errors.New("cannot read the settings of the terminal")
	}
	// Notice the signals from before the change until after it is undone.
	// SIGPIPE comes when stdout is a pipe that nobody reads any more.
	signal.Notify(c.signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGPIPE, syscall.SIGTSTP)
	go func() {
		for sig := range c.signals {
			if sig == syscall.SIGTSTP {
				continue // a stop here would leave the terminal with no echo
			}
			c.mu.Lock() // for good: nothing changes the terminal any more
			_ = ttyAttr(tty, tcsetsf, &c.old)
			_, _ = io.WriteString(tty, "\nnodkey: stopped; run the command again to go on\n")
			exit(exitFailure)
			return
		}
	}()
	if err := c.show(false); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// show sets whether the terminal shows input.
func (c *console) show(on bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.old
	t.Lflag |= syscall.ICANON | syscall.ISIG
	t.Lflag |= syscall.ECHO
	if !on {
		t.Lflag &^= syscall.ECHO | syscall.ECHOE | syscall.ECHOK | syscall.ECHONL
	}
	if err := ttyAttr(c.tty, tcsetsf, &t); err != nil {
		return errors.New("cannot change the settings of the terminal")
	}
	return nil
}

// close gives the terminal its old settings back.
func (c *console) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return
	}
	c.ended = true
	_ = ttyAttr(c.tty, tcsetsf, &c.old)
	signal.Stop(c.signals)
	close(c.signals)
}

// ask writes prompt to the terminal and reads one line from it. With
// hidden, the terminal does not show it.
func (c *console) ask(prompt string, hidden bool) ([]byte, error) {
	if err := c.show(!hidden); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(c.tty, prompt); err != nil {
		return nil, errors.New("cannot write to the terminal")
	}
	line := make([]byte, maxLine)
	n, err := c.tty.Read(line) // one line: the terminal is in canonical mode
	if hidden {
		_, _ = io.WriteString(c.tty, "\n")
	} else if serr := c.show(false); err == nil {
		err = serr
	}
	if err != nil || n == 0 || line[n-1] != '\n' {
		clear(line)
		return nil, errors.New("there was no whole line of input; run the setup again")
	}
	return line[:n-1], nil
}
