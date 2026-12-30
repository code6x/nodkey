package client

import "golang.org/x/sys/unix"

// readProcess reads the process pid with sysctl(3): kern.proc.pid for its
// parent and its start time, and kern.procargs2 for its arguments and its
// environment. macOS gives these only for processes of the same user. With
// System Integrity Protection, it can leave out the environment of its own
// programs, such as /usr/bin/ssh.
// The process must be the same one before and after the read.
func readProcess(pid int, reason bool) (procInfo, bool) {
	before, ok := processOf(pid)
	if !ok {
		return procInfo{}, false
	}
	data, err := unix.SysctlRaw("kern.procargs2", pid)
	defer clear(data) // it holds the whole environment
	if err != nil {
		return procInfo{}, false
	}
	after, ok := processOf(pid)
	if !ok || after.start != before.start || after.parent != before.parent {
		return procInfo{}, false
	}
	after.argv, after.reason, ok = parseProcArgs(data, reason)
	return after, ok
}

// processOf returns the parent and the start time of the process pid.
func processOf(pid int) (procInfo, bool) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(k.Proc.P_pid) != pid {
		return procInfo{}, false
	}
	t := k.Proc.P_starttime
	return procInfo{parent: int(k.Eproc.Ppid), start: procStart{t.Sec, int64(t.Usec)}}, true
}
