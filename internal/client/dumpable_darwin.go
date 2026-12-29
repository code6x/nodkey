package client

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// notDumpable makes it harder to read the memory of sealtap, as well as macOS
// can (DESIGN.md section 22.3). It is weaker than on Linux:
//
//   - The soft limit of core dumps becomes 0, so a crash writes no core
//     file. The command inherits it; the hard limit stays, so the command
//     can raise it again.
//   - PT_DENY_ATTACH stops a debugger that attaches with ptrace(2), but not
//     a program that gets the task port of sealtap, such as one of root. When
//     sealtap is traced with ptrace already, the kernel ends it here.
//
// It reads the limit back, and fails if one of the two does not work.
func notDumpable() error {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return hideError("cannot read the limit of core dumps", err)
	}
	if lim.Cur != 0 {
		lim.Cur = 0
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
			return hideError("cannot turn off core dumps", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
			return hideError("cannot read the limit of core dumps", err)
		}
		if lim.Cur != 0 {
			return errors.New("core dumps are still on after sealtap turned them off; run ulimit -S -c 0 first")
		}
	}
	if err := unix.PtraceDenyAttach(); err != nil {
		return hideError("macOS refused PT_DENY_ATTACH", err)
	}
	return nil
}

// hideError is the error when a system call failed that never fails on a
// normal Mac. So the fix is in what stops it, such as the policy of a sandbox.
func hideError(what string, err error) error {
	return fmt.Errorf("%s: %w; run sealtap without a debugger, and if it runs in a sandbox, let its policy allow this call (DESIGN.md section 22.3)", what, err)
}
