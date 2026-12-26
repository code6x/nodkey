package main

import (
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"

	"sealtap.dev/sealtap/internal/setup"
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
	// If sealtap ends, the program gets SIGKILL, so none is left with a token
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

// syncDisks writes every change of the files to the disks.
func syncDisks() { syscall.Sync() }
