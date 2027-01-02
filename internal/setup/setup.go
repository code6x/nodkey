// Package setup is sealtap setup broker: the guided setup of the broker
// host (DESIGN.md section 15). Each step says whether it is done, missing
// or different. The package prints nothing, and no text that it returns
// holds a secret value.
package setup

import (
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"strings"

	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// State is the state of one step.
type State string

// The states of a step.
const (
	Done      State = "done"
	Missing   State = "missing"
	Different State = "different" // it is there, but not as the setup makes it, or it does not work
)

// Step is the state of one step of the setup. Its texts hold fixed text,
// names, paths, versions and pins: never a value from a credential.
type Step struct {
	Name     string
	State    State
	Detail   string
	Fix      string // for a step that is not done
	Docs     string // for a step that is not done
	Optional bool   // the setup is complete without it

	replaceable bool // the unit: --replace-unit can replace it
	lost        bool // the unit is right, but a credential that it loads is not there
}

// The paths of the broker host, as docs/setup.md and the example unit
// have them.
const (
	binaryPath = "/usr/local/bin/sealtap"
	bwsPath    = "/usr/local/bin/bws"
	etcDir     = "/etc/sealtap"
	credDir    = etcDir + "/credentials"
	unitPath   = "/etc/systemd/system/" + doctor.Unit
	stateDir   = "/var/lib/sealtap"
	journalDir = "/var/log/journal"
	userName   = "sealtap"
)

// The names of the credentials that every setup has.
const (
	tlsKeyName        = "broker-tls-key"
	telegramTokenName = "telegram-token"
)

// The first bws store: its credential, and its name in the config.
const (
	bwsTokenName = "bws-token"
	bwsStoreName = "main"
)

// User is what the setup needs to know about a user.
type User struct {
	UID      uint32
	GID      uint32
	Home     string
	HasGroup bool // there is a group with the name of the user
}

// Host is the machine that the setup looks at. Tests use a folder in
// place of the root directory, and fakes for the programs.
type Host struct {
	// Root is put before each path of this package; "" on a real host.
	Root string
	// RootUID is the owner that the files must have: 0 on a real host.
	RootUID uint32
	// Version is the version of the running sealtap.
	Version string
	// Unit is the example unit of this version.
	Unit string
	// LookupUser returns the user name; found is false when there is none,
	// and then only HasGroup is set.
	LookupUser func(name string) (u User, found bool, err error)
	// Run runs a program of the system with in on its stdin, and returns
	// its stdout. Its error never holds the output of the program.
	Run func(name string, args []string, in []byte) ([]byte, error)
	// RootProgram checks that nobody but root can change the program at
	// path, or the way to it, and returns its path after the links
	// (config.CheckRootProgram).
	RootProgram func(path string) (string, error)
	// BWSVersion returns the output of bws --version for the program at
	// path, which RootProgram returned.
	BWSVersion func(path string) (string, error)
	// Interactive says that a person sits at a terminal. Only then the
	// setup asks for something.
	Interactive bool
	// Ask asks for a secret value, which the terminal does not show.
	Ask func(prompt string) ([]byte, error)
	// Line asks a question; the terminal shows the answer.
	Line func(question string) (string, error)
	// Telegram calls a method of the Bot API with a JSON body, and returns
	// the HTTP status and the answer. Its error never holds the token.
	Telegram func(token []byte, method string, body []byte) (status int, answer []byte, err error)
	// Addresses returns the addresses of this machine.
	Addresses func() []netip.Addr
	// Download returns the file at a https address.
	Download func(address string) ([]byte, error)
	// RunAs runs a program as the user u, in the directory home, with only
	// HOME and env in its environment, and returns its stdout. Its error
	// never holds the output of the program.
	RunAs func(u User, program string, args []string, home string, env []string) ([]byte, error)
	// RunningSum returns the SHA-256 of the config that the running broker of
	// cfg uses, in hex, and the process ID of that broker: 0 when it finds
	// none that runs. Its error names the file that it cannot read, and holds
	// nothing of it.
	RunningSum func(cfg *config.Broker) (sum string, pid int, err error)
	// Doctor makes the checks of sealtap doctor broker.
	Doctor doctor.BrokerEnv
	// MoveEnv is what sealtap setup move needs more.
	MoveEnv MoveEnv

	changed func(what string) // a test stops the move here, after each change
	// synced is called after the sync of the disk of a folder, so that a test
	// can look at it, or let it fail.
	synced func(dir string) error
	// device returns the file system of a file, in place of fileDevice in a
	// test.
	device func(path string, fi fs.FileInfo) uint64
}

// Complete reports whether every step that is not optional is done.
func Complete(steps []Step) bool {
	for _, s := range steps {
		if s.State != Done && !s.Optional {
			return false
		}
	}
	return true
}

// maxText is the most characters of one text of a step.
const maxText = 600

// Write writes one line for each step, and for a step that is not done
// the lines of fix and docs. Control characters never reach w.
func Write(w io.Writer, steps []Step) error {
	var b strings.Builder
	for _, s := range steps {
		fmt.Fprintf(&b, "%-9s  %s", s.State, claim.Line(s.Name, maxText))
		if s.State != Done && s.Optional {
			b.WriteString(" (optional)")
		}
		if s.Detail != "" {
			b.WriteString(": " + claim.Line(s.Detail, maxText))
		}
		b.WriteString("\n")
		if s.State != Done {
			fmt.Fprintf(&b, "           fix: %s\n           see: %s\n", claim.Line(s.Fix, maxText), s.Docs)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
