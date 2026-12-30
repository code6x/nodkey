package client

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/api"
)

// procArgs builds an answer of sysctl kern.procargs2: the count, the path of
// the program with pad NUL bytes after it, and then each string with one.
func procArgs(count int, path string, pad int, strs ...string) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(count)) //nolint:gosec // G115: a count of a test.
	b = append(b, path...)
	b = append(b, make([]byte, pad)...)
	for _, s := range strs {
		b = append(append(b, s...), 0)
	}
	return b
}

func TestParseProcArgs(t *testing.T) {
	t.Parallel()
	const secret = "SETTING=made-up-value"
	apple := []string{"", "", "executable_path=/usr/bin/ssh", "ptr_munge="}
	with := func(strs ...string) []string { return append(strs, apple...) }
	long := strings.Repeat("x", api.MaxText+1)
	tests := []struct {
		name   string
		data   []byte
		argv   []string // nil means that nothing is returned
		reason string
	}{
		{"arguments and a reason", procArgs(2, "/usr/bin/ssh", 4, with("ssh", "web-1", "A=1", "SEALTAP_REASON=deploy", secret)...),
			[]string{"ssh", "web-1"}, "deploy"},
		{"no environment", procArgs(2, "/usr/bin/ssh", 1, "ssh", "web-1"), []string{"ssh", "web-1"}, ""},
		{"only what macOS adds", procArgs(2, "/usr/bin/ssh", 1, with("ssh", "web-1")...), []string{"ssh", "web-1"}, ""},
		{"an empty argument in the middle", procArgs(3, "/bin/x", 1, "x", "", "y", secret), []string{"x", "", "y"}, ""},
		{"an empty argument at the end", procArgs(2, "/bin/x", 1, "x", "", secret), []string{"x", ""}, ""},
		{"the first reason counts", procArgs(1, "/bin/x", 1, "x", "SEALTAP_REASON=a", "SEALTAP_REASON=b"), []string{"x"}, "a"},
		{"the old name of the reason", procArgs(1, "/bin/x", 1, "x", "NODKEY_REASON=old"), []string{"x"}, "old"},
		{"both names of the reason", procArgs(1, "/bin/x", 1, "x", "NODKEY_REASON=old", "SEALTAP_REASON=new"), []string{"x"}, "new"},
		{"an empty reason and the old name", procArgs(1, "/bin/x", 1, "x", "SEALTAP_REASON=", "NODKEY_REASON=old"), []string{"x"}, "old"},
		{"a long reason", procArgs(1, "/bin/x", 1, "x", "SEALTAP_REASON="+long), []string{"x"}, tooLong},
		{"long arguments", procArgs(2, "/bin/x", 1, "x", strings.Repeat("y", maxCmdline), "SEALTAP_REASON=a"), []string{tooLong}, "a"},
		{"a = in the middle", procArgs(3, "/usr/bin/ssh", 1, "ssh", "-oUser=git", "web-1", secret), []string{"ssh", "-oUser=git", "web-1"}, ""},

		// The process wrote a title over its arguments: fewer are left
		// than the kernel counted.
		{"a title, and a variable in its place", procArgs(2, "/bin/node", 1, "a longer title", secret, "B=2"), []string{unclearArgs}, ""},
		{"a title, and the whole environment", procArgs(4, "/bin/node", 1, "title", secret, "B=2", "", ""), []string{unclearArgs}, ""},
		{"a title, and what macOS adds", procArgs(6, "/bin/node", 1, with("title", secret)...), []string{unclearArgs}, ""},
		{"options of ssh", procArgs(6, "/usr/bin/ssh", 1, "ssh", "-o", "ControlMaster=auto", "-o", "ControlPersist=60s", "web-1", secret),
			[]string{"ssh", "-o", "ControlMaster=auto", "-o", "ControlPersist=60s", "web-1"}, ""},
		{"-o as the last argument, and a variable", procArgs(3, "/bin/x", 1, "x", "-o", secret), []string{unclearArgs}, ""},
		{"a variable after an option", procArgs(5, "/bin/x", 1, "x", "-o", "A=b", secret, "y"), []string{unclearArgs}, ""},
		{"a variable with a long name", procArgs(3, "/bin/node", 1, "title", strings.Repeat("N", 65)+"=made-up", "marker"), []string{unclearArgs}, ""},
		{"a variable with other signs in its name", procArgs(3, "/bin/node", 1, "title", "BASH_FUNC_x%%=made-up", "marker"), []string{unclearArgs}, ""},
		{"a title, a variable, and a word without =", procArgs(3, "/bin/node", 1, "title", secret, "marker"), []string{unclearArgs}, ""},
		{"a title with NUL bytes after it", procArgs(3, "/bin/node", 1, "title", "", "", secret), []string{"title", "", ""}, ""},
		{"an empty first argument", procArgs(1, "/bin/x", 3, "", secret), []string{unclearArgs}, ""},
		{"a = in the last argument", procArgs(2, "/usr/bin/make", 1, "make", "V=1", secret), []string{unclearArgs}, ""},

		{"the reason of a login with a = in its command", procArgs(3, "/usr/bin/ssh", 1, "ssh", "web-1", "LANG=C apt upgrade", "SEALTAP_REASON=fix"),
			[]string{unclearArgs}, "fix"},

		{"empty", nil, nil, ""},
		{"only a count", procArgs(1, "", 0), nil, ""},
		{"no NUL byte", procArgs(1, "/bin/x", 0), nil, ""},
		{"no arguments", procArgs(1, "/bin/x", 3), nil, ""},
		{"a count of 0", procArgs(0, "/bin/x", 1, "x", secret), nil, ""},
		{"a negative count", procArgs(-1, "/bin/x", 1, "x", secret), nil, ""},
		{"more than there are", procArgs(9, "/bin/x", 1, "x", "y"), nil, ""},
		{"a huge count", procArgs(1<<30, "/bin/x", 1, "x", "y"), nil, ""},
		{"cut in an argument", procArgs(2, "/bin/x", 1, "x", "yy")[:4+6+1+2+1], nil, ""},
	}
	for _, tt := range tests {
		argv, reason, ok := parseProcArgs(tt.data, true)
		if ok != (tt.argv != nil) || !slices.Equal(argv, tt.argv) || reason != tt.reason {
			t.Errorf("%s: %q, %q, %v; want %q, %q", tt.name, safe(strings.Join(argv, "|")), safe(reason), ok, tt.argv, tt.reason)
		}
		if _, reason, _ := parseProcArgs(tt.data, false); reason != "" {
			t.Errorf("%s: a reason that nobody asked for", tt.name)
		}
	}
}

// FuzzParseProcArgs: parseProcArgs takes any data. From the data of a process
// that did not write over its arguments, it returns these arguments, or one
// fixed text in their place, and never text of the environment, except the
// reason. args and env are strings with a NUL byte between two of them.
func FuzzParseProcArgs(f *testing.F) {
	const secret = "SETTING=made-up-value"
	f.Add(procArgs(2, "/usr/bin/ssh", 4, "ssh", "web-1", "SEALTAP_REASON=deploy"), "ssh\x00web-1", "SEALTAP_REASON=deploy\x00"+secret, uint8(4))
	f.Add(procArgs(3, "/usr/bin/ssh", 1, "ssh"), "ssh\x00-o", secret, uint8(1))
	f.Add([]byte{}, "\x00x", secret+"\x00NODKEY_REASON=old", uint8(0))
	f.Add([]byte{}, "\x00-o", secret, uint8(0))
	f.Add([]byte{}, "\x00\x00-o", secret+"\x00a word", uint8(0))
	f.Add([]byte{}, "make\x00V=1\x00\x00", "no variable\x00"+secret, uint8(7))
	f.Add([]byte{}, "ssh\x00web-1", "no variable\x00"+secret, uint8(7))
	f.Fuzz(func(t *testing.T, data []byte, args, env string, pad uint8) {
		argv, _, ok := parseProcArgs(data, true)
		if ok == (len(argv) == 0) {
			t.Errorf("ok %v with %d arguments", ok, len(argv))
		}

		argList, envList := strings.Split(args, "\x00"), strings.Split(env, "\x00")
		if argList[0] == "" {
			// The NUL bytes after the path hide an empty first argument, so
			// the count runs on into the environment. There, each string has
			// a "=".
			for i, e := range envList {
				if !strings.Contains(e, "=") {
					envList[i] = "NAME=" + e
				}
			}
		}
		argv, reason, ok := parseProcArgs(procArgs(len(argList), "/bin/x", int(pad)+1, append(argList, envList...)...), true)
		if argList[0] != "" && (!ok || argv[0] == unclearArgs && !strings.Contains(args, "=")) {
			t.Errorf("the arguments %q cannot be read, or are hidden: %q", argList, argv)
		}
		empty := func(s string) bool { return s == "" }
		fixed := len(argv) == 1 && (argv[0] == unclearArgs || argv[0] == tooLong)
		if ok && !fixed && !slices.Equal(slices.DeleteFunc(slices.Clone(argv), empty), slices.DeleteFunc(slices.Clone(argList), empty)) {
			t.Errorf("the arguments %q, and the environment %q: got %q", argList, envList, argv)
		}
		if reason != "" && reason != tooLong && !slices.Contains(envList, reasonVar+"="+reason) &&
			!slices.Contains(envList, oldReasonVar+"="+reason) {
			t.Errorf("the environment %q: got the reason %q", envList, reason)
		}
	})
}

// fakeProcs is a table of processes for sysctlProcs.
type fakeProcs map[int]procInfo

func (f fakeProcs) read(pid int, reason bool) (procInfo, bool) {
	p, ok := f[pid]
	if !reason {
		p.reason = ""
	}
	return p, ok
}

func TestSysctlClaimedContext(t *testing.T) {
	t.Parallel()
	at := func(sec int64) procStart { return procStart{sec: sec} }
	table := func() fakeProcs {
		return fakeProcs{
			100: {99, at(50), []string{"ssh", "web-1"}, "deploy"},
			99:  {98, at(40), []string{"git", "push"}, "not this one"},
			98:  {97, at(30), []string{"bash"}, ""},
			97:  {96, at(20), []string{"agent"}, ""},
			96:  {1, at(10), []string{"terminal"}, ""},
			1:   {0, at(0), []string{"launchd"}, ""},
		}
	}
	const all = "ssh web-1|git push|bash|agent"
	for _, tt := range []struct {
		name   string
		pid    int32
		change func(fakeProcs)
		want   string
		reason string
	}{
		{"ssh and 3 parents", 100, nil, all, "deploy"},
		{"up to process 1", 98, nil, "bash|agent|terminal|launchd", ""},
		{"an unknown process", 0, nil, "", ""},
		{"a negative process ID", -1, nil, "", ""},
		{"a process that ended", 77, nil, "", ""},
		{"a parent that cannot be read", 100, func(f fakeProcs) { delete(f, 98) }, "ssh web-1|git push", "deploy"},
		{"a parent that is newer than its child", 100, func(f fakeProcs) {
			f[99] = procInfo{98, at(60), []string{"new-process"}, ""}
		}, "ssh web-1", "deploy"},
		{"a loop", 100, func(f fakeProcs) { f[98] = procInfo{100, at(30), []string{"bash"}, ""} }, "ssh web-1|git push|bash", "deploy"},
	} {
		procs := table()
		if tt.change != nil {
			tt.change(procs)
		}
		commands, reason := sysctlProcs{read: procs.read}.claimedContext(tt.pid, nil)
		if commands == nil || joined(commands) != tt.want || reason != tt.reason {
			t.Errorf("%s: %q, %q; want %q, %q", tt.name, joined(commands), reason, tt.want, tt.reason)
		}
	}

	// While the parent is read, the child gets another parent, or its ID a
	// new process. Then the parent does not count.
	for name, now := range map[string]procInfo{
		"another parent": {1, at(50), []string{"ssh", "web-1"}, ""},
		"a new process":  {99, at(55), []string{"ssh", "web-1"}, ""},
	} {
		procs := table()
		read := func(pid int, reason bool) (procInfo, bool) {
			p, ok := procs.read(pid, reason)
			if pid == 99 {
				procs[100] = now
			}
			return p, ok
		}
		if commands, _ := (sysctlProcs{read: read}).claimedContext(100, nil); joined(commands) != "ssh web-1" {
			t.Errorf("%s: %q; want no parent", name, joined(commands))
		}
	}
}

// joined is commands in one line.
func joined(commands [][]string) string {
	var lines []string
	for _, c := range commands {
		lines = append(lines, strings.Join(c, " "))
	}
	return strings.Join(lines, "|")
}
