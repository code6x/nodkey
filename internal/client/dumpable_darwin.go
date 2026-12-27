package client

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// notDumpable makes it harder to read the memory of nodkey, as well as macOS
// can (DESIGN.md section 22.3). It is weaker than on Linux:
//
//   - The soft limit of core dumps becomes 0, so a crash writes no core
//     file. The command inherits it; the hard limit stays, so the command
//     can raise it again.
//   - PT_DENY_ATTACH stops a debugger that attaches with ptrace(2), but not
//     a program that gets the task port of nodkey, such as one of root. When
//     nodkey is traced with ptrace already, the kernel ends it here.
//
// It reads the limit back, and fails if one of the two does not work.
func notDumpable() error {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		return fmt.Errorf("cannot read the limit of core dumps: %w", err)
	}
	if lim.Cur != 0 {
		lim.Cur = 0
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &lim); err != nil {
			return fmt.Errorf("cannot turn off core dumps: %w", err)
		}
		if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil || lim.Cur != 0 {
			return fmt.Errorf("core dumps are still on after nodkey turned them off (limit %d)", lim.Cur)
		}
	}
	if err := unix.PtraceDenyAttach(); err != nil {
		return fmt.Errorf("PT_DENY_ATTACH: %w", err)
	}
	return nil
}
