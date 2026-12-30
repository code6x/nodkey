package client

import (
	"bytes"
	"encoding/binary"
	"strings"

	"sealtap.dev/sealtap/internal/api"
)

// The claimed context of an SSH login on macOS, which has no /proc (DESIGN.md
// section 22.2). sshagent_proc.go does the same for Linux. Only
// procargs_darwin.go reads a real process; the rest is here so that its
// tests run on every system.

// contextReader reads the claimed context of the process pid: procFS on
// Linux, and sysctlProcs on macOS.
type contextReader interface {
	claimedContext(pid int32, running func() bool) (commands [][]string, reason string)
}

// unclearArgs replaces the command line of a process when one of its
// arguments can be a variable of its environment (parseProcArgs).
const unclearArgs = "[hidden: it can hold a variable]"

// startsAsVariable reports whether arg can be a variable: text before a "="
// that is no option, no path and has no space. A name of a variable can be of
// any length, and macOS allows more signs in it than a shell does.
func startsAsVariable(arg []byte) bool {
	name, _, found := bytes.Cut(arg, []byte{'='})
	return found && len(name) > 0 && name[0] != '-' && !bytes.ContainsAny(name, " \t\n/")
}

// procStart is the start time of a process. With the process ID, it names
// one process.
type procStart struct{ sec, usec int64 }

// procInfo is what sealtap reads of one process.
type procInfo struct {
	parent int
	start  procStart
	argv   []string // as claimedCommand makes it
	reason string   // as claimedText makes it
}

// sysctlProcs reads processes with read. reason says whether to look for
// the reason in the environment; ok is false when the process cannot be read.
type sysctlProcs struct {
	read func(pid int, reason bool) (p procInfo, ok bool)
}

// claimedContext returns the claimed context of a sign request from the
// process pid, with the same rules as procFS.claimedContext: pid first, then
// at most maxParents parents, and the reason of pid only. A parent counts
// only if its child, after the parent was read, still names it as its
// parent, and the child is still the same process. A parent that started
// after its child is another process. running is not used: macOS has no
// pidfd.
func (s sysctlProcs) claimedContext(pid int32, _ func() bool) (commands [][]string, reason string) {
	commands = [][]string{}
	if pid <= 0 {
		return commands, ""
	}
	id := int(pid)
	child, ok := s.read(id, true)
	if !ok {
		return commands, ""
	}
	commands = append(commands, child.argv)
	reason = child.reason
	seen := map[int]bool{id: true}
	for range maxParents {
		if child.parent <= 0 || seen[child.parent] {
			break
		}
		seen[child.parent] = true
		parent, ok := s.read(child.parent, false)
		if !ok || later(parent.start, child.start) {
			break
		}
		again, ok := s.read(id, false)
		if !ok || again.parent != child.parent || again.start != child.start {
			break
		}
		commands = append(commands, parent.argv)
		id, child = child.parent, parent
	}
	return commands, reason
}

// later reports whether a is after b.
func later(a, b procStart) bool {
	return a.sec > b.sec || a.sec == b.sec && a.usec > b.usec
}

// parseProcArgs reads the answer of sysctl kern.procargs2: the number of the
// arguments, the path of the program, NUL bytes, the arguments, and then the
// environment, each with a NUL byte after it. With wantReason, it returns
// the reason of the environment, as envReason: SEALTAP_REASON, or its old
// name NODKEY_REASON, which sealtap run gives its command. It keeps nothing
// else of it.
//
// A process can write over its own arguments, such as Node.js when it sets a
// title. Then there can be fewer than the kernel counted, and the count runs
// on into the environment, where a variable may hold a secret. A variable
// has the form NAME=value. So when an argument has it (startsAsVariable), or
// the last one that is not empty has a "=" at all, sealtap cannot tell it from
// a variable, and argv is only unclearArgs. An option of ssh after -o is no
// variable, such as in "-o ControlMaster=auto".
//
// One case is not seen: a title that ends in the middle of a variable, and
// leaves the rest of it there. That rest looks like any other argument, and
// nothing else in data shows the title (DESIGN.md section 22.2, THREAT-MODEL.md
// T68).
func parseProcArgs(data []byte, wantReason bool) (argv []string, reason string, ok bool) {
	if len(data) < 4 {
		return nil, "", false
	}
	count := int64(int32(binary.NativeEndian.Uint32(data))) //nolint:gosec // G115: it is an int of C.
	rest := data[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 || count < 1 || count > int64(len(rest)) {
		return nil, "", false
	}
	rest = bytes.TrimLeft(rest[i:], "\x00")
	args := rest
	var last []byte
	option, variable := false, false // option: the argument before is -o
	for range count {
		i := bytes.IndexByte(rest, 0)
		if i < 0 {
			return nil, "", false
		}
		if i > 0 {
			last = rest[:i]
		}
		variable = variable || !option && startsAsVariable(rest[:i])
		option = string(rest[:i]) == "-o"
		rest = rest[i+1:]
	}
	if len(last) == 0 {
		return nil, "", false
	}
	args = args[:len(args)-len(rest)]
	switch {
	case variable, bytes.IndexByte(last, '=') >= 0:
		argv = []string{unclearArgs}
	case len(args) > maxCmdline:
		argv = []string{tooLong}
	default:
		argv = claimedCommand(strings.Split(strings.TrimSuffix(string(args), "\x00"), "\x00"))
	}
	if !wantReason {
		return argv, "", true
	}
	return argv, envReason(func(name string) string {
		value, _, long := envValue(bytes.NewReader(rest), name, api.MaxText)
		if long {
			return tooLong
		}
		return value
	}), true
}
