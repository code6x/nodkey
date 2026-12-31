//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sealtap.dev/sealtap/internal/version"
)

// program is a sealtap binary of the test, or one of nodkey, the old name
// of sealtap up to 0.15.x. The two sides can be two releases
// (brokerBinVar, clientBinVar, firstBrokerVar), so the name of a program
// is never fixed: it comes from its version, and readProgram checks that
// the program prints this name. Everything that the test expects of a
// program follows from it: its folders, its variables, and its texts.
type program struct {
	path string
	// version is X.Y.Z for a release build, and dev for a build from the
	// source.
	version string
}

// readProgram returns the program at path, with the version that "PROGRAM
// version --offline" prints. A name that does not fit the version is an
// error, such as "sealtap 0.15.0" or "nodkey dev".
func readProgram(path string) (program, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version", "--offline").Output()
	if err != nil {
		return program{}, fmt.Errorf("%s version --offline: %w", path, err)
	}
	name, v, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if name == "" || v == "" || strings.ContainsAny(v, " \n") {
		return program{}, fmt.Errorf("%s version --offline printed %q, not \"NAME VERSION\"; give a sealtap or a nodkey binary", path, out)
	}
	p := program{path: path, version: v}
	if name != p.name() {
		return program{}, fmt.Errorf("%s version --offline printed %q, but the program at version %s has the name %s; "+
			"nodkey is up to 0.15.x, and a build from the source (dev) is sealtap", path, out, v, p.name())
	}
	return p, nil
}

// name returns the name of the program.
func (p program) name() string { return version.Name(p.version) }

// isOld reports whether the program is a nodkey.
func (p program) isOld() bool { return version.IsNodkey(p.version) }

// isRelease reports whether the program is a release build.
func (p program) isRelease() bool {
	_, ok := version.ParseRelease(p.version)
	return ok
}

// String returns the name and the version, such as "sealtap 0.16.0".
func (p program) String() string { return p.name() + " " + p.version }

// says returns text as a line of a client command on stderr.
func (p program) says(text string) string { return p.name() + ": " + text }

// brokerSays returns text as a line in the log of the broker.
func (p program) brokerSays(text string) string { return p.name() + " broker: " + text }

// configDir returns the folder of the client config in a home directory.
func (p program) configDir() string { return filepath.Join(".config", p.name()) }

// reasonVar returns the variable of the claimed reason.
func (p program) reasonVar() string { return strings.ToUpper(p.name()) + "_REASON" }

// calls returns o as p names it in its texts: a nodkey does not know the
// new name, so it calls every version nodkey.
func (p program) calls(o program) string {
	if p.isOld() {
		return p.name() + " " + o.version
	}
	return o.String()
}

// compare returns -1 when p is older than o, 0 when they are the same
// release, and 1 when p is newer. It also returns 0 when one of them is a
// build from the source: then no side says a word about the versions
// (DESIGN.md section 10).
func (p program) compare(o program) int {
	a, ok1 := version.ParseRelease(p.version)
	b, ok2 := version.ParseRelease(o.version)
	if !ok1 || !ok2 {
		return 0
	}
	return a.Compare(b)
}

// lastPlainDenied is the last release that says only "denied" after a Deny:
// its broker sends no header Nodkey-Denied, and its client ignores it
// (DESIGN.md section 10).
var lastPlainDenied = version.Release{Major: 0, Minor: 17, Patch: 0}

// knowsWhy reports whether p sends or reads the header Nodkey-Denied: a
// release after lastPlainDenied, or a build from the source.
func (p program) knowsWhy() bool {
	r, ok := version.ParseRelease(p.version)
	return !ok || r.Compare(lastPlainDenied) > 0
}

// deniedByPerson returns the reason that the client c of the broker b gives
// for a Deny. Both sides must know the header, else it is the old text.
func deniedByPerson(c, b program) string {
	if c.knowsWhy() && b.knowsWhy() {
		return "denied by an approver"
	}
	return "denied"
}

// fromNodkey is what a sealtap says about a side that runs nodkey.
const fromNodkey = `nodkey is the old name of sealtap, and "nodkey update" cannot install sealtap: ` +
	`install it there as root with the new install.sh, as docs/setup.md section 13, "From nodkey to sealtap", says`

// versionNotice returns the notice of the broker b that the client c on
// the machine named machine runs another release, or "" when no such
// notice goes out (DESIGN.md section 10).
func versionNotice(b, c program, machine string) string {
	start := "ℹ️ " + b.name() + ": The client " + machine + " says that it runs " + b.calls(c)
	switch d := c.compare(b); {
	case d > 0:
		return start + ", which is newer than " + b.String() + " on the broker. " +
			"To update the broker, run as root on the broker host: " + b.name() + " update"
	case d < 0 && c.isOld() && !b.isOld():
		return start + ", which is older than " + b.String() + " on the broker. " + fromNodkey + "."
	case d < 0:
		return start + ", which is older than " + b.String() + " on the broker. " +
			"To update it, run as root there: " + b.name() + " update"
	}
	return ""
}

// versionWarning returns the warning of the client c that the broker b
// runs another release, or "" when no such warning comes.
func versionWarning(c, b program) string {
	switch d := b.compare(c); {
	case d > 0:
		return c.says("warning: this machine runs " + c.String() + ", which is older than " + c.calls(b) + " on the broker; " +
			`to update this machine, run "` + c.name() + ` update" as root (docs/setup.md section 2)`)
	case d < 0 && b.isOld() && !c.isOld():
		return c.says("warning: the broker runs " + c.calls(b) + ", which is older than " + c.String() + " on this machine; " +
			fromNodkey)
	case d < 0:
		return c.says("warning: the broker runs " + c.calls(b) + ", which is older than " + c.String() + " on this machine; " +
			`to update the broker, run "` + c.name() + ` update" as root on the broker host`)
	}
	return ""
}

// brokers returns the broker of the test, and the one of the first case
// when it is another.
func brokers() []program {
	if run.first.path == "" {
		return []program{run.broker}
	}
	return []program{run.first, run.broker}
}

// isVersionNotice reports whether text is a notice that a broker of the
// test can send about the version of a client.
func isVersionNotice(text string) bool {
	return slices.ContainsFunc(brokers(), func(b program) bool {
		return slices.ContainsFunc(clientNames, func(machine string) bool {
			return text != "" && text == versionNotice(b, run.client, machine)
		})
	})
}

// isVersionWarning reports whether line is a warning that a client of the
// test can write about the version of a broker.
func isVersionWarning(line string) bool {
	return slices.ContainsFunc(brokers(), func(b program) bool {
		return line != "" && line == versionWarning(run.client, b)
	})
}

// TestDeniedByPerson: only two sides that both know the header
// Nodkey-Denied give the new text.
func TestDeniedByPerson(t *testing.T) {
	const plain, byPerson = "denied", "denied by an approver"
	for _, tt := range []struct{ client, broker, want string }{
		{"0.18.0", "0.18.0", byPerson},
		{"0.17.1", "0.18.0", byPerson},
		{"dev", "dev", byPerson},
		{"0.18.0", "0.17.0", plain},
		{"0.17.0", "0.18.0", plain},
		{"0.17.0", "0.17.0", plain},
		{"0.15.0", "0.18.0", plain},
		{"dev", "0.15.0", plain},
	} {
		if got := deniedByPerson(program{version: tt.client}, program{version: tt.broker}); got != tt.want {
			t.Errorf("client %s, broker %s: %q, want %q", tt.client, tt.broker, got, tt.want)
		}
	}
}

// TestReadProgram: the name of a program comes from its version, and a
// program that prints another name is refused. So the test never takes a
// nodkey for a sealtap, or a wrong build for a release.
func TestReadProgram(t *testing.T) {
	path := filepath.Join(subdirectory(t, "program-"), "program")
	for _, tt := range []struct {
		prints  string
		name    string // "" when it is refused
		release bool
	}{
		{"nodkey 0.14.0", "nodkey", true},
		{"nodkey 0.15.9", "nodkey", true},
		{"sealtap 0.16.0", "sealtap", true},
		{"sealtap 1.0.0", "sealtap", true},
		{"sealtap dev", "sealtap", false},
		{"nodkey dev", "", false},
		{"nodkey 0.16.0", "", false},
		{"sealtap 0.15.0", "", false},
		{"other 0.16.0", "", false},
		{"0.16.0", "", false},
		{"sealtap", "", false},
		{"sealtap 0.16.0 more", "", false},
		{"sealtap 0.16.0\nnodkey 0.15.0", "", false},
		{"", "", false},
	} {
		writeProgram(t, path, "#!/bin/sh\n[ \"$*\" = 'version --offline' ] || exit 1\ncat <<'END'\n"+tt.prints+"\nEND\n")
		p, err := readProgram(path)
		if tt.name == "" {
			if err == nil {
				t.Errorf("%q: the program %v; want an error", tt.prints, p)
			}
			continue
		}
		if err != nil || p.String() != tt.prints || p.name() != tt.name || p.isRelease() != tt.release || p.path != path {
			t.Errorf("%q: the program %+v with the name %s, %v", tt.prints, p, p.name(), err)
		}
	}
}
