package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/code6x/nodkey/contrib/systemd"
	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/setup"
)

const setupUsage = `Usage: nodkey setup broker [--replace-unit]
       nodkey setup broker --check

Set up the broker host (docs/setup.md, sections 2 to 10). Run it as root
on the broker host, on its console or from a trusted computer. It makes
what is missing, then says what is still to do:

  - the user nodkey, and /etc/nodkey and /etc/nodkey/credentials
  - the TLS key of the broker, straight into an encrypted credential; it
    prints the pin for the clients
  - the systemd unit of this version, with a line for each credential

It never replaces a key, a credential, the config or a folder that is
there. You can stop it at any time and run it again: it goes on with what
is missing, and a second run changes nothing. It does not start the
broker.

  --check         change nothing; say for each step whether it is done,
                  missing or different, how to fix it, and the docs section
  --replace-unit  put the unit of this version in place of a unit with
                  other settings; the old one is kept next to it

To see that a credential opens on this machine, it runs systemd-creds
decrypt, and keeps the value in memory only for that moment. It never
prints a value: only the length, and the pin of the TLS key, which is
public.

The exit code is 0 when the setup did its part, also when steps are left
for you. With --check it is 0 when every step is done that is not
optional. It is 1 otherwise or on an error, and 64 on wrong usage.
`

// setupEnv is what nodkey setup needs from the system. Tests use fakes.
type setupEnv struct {
	uid    int          // the effective user ID
	harden func() error // hardenProcess
	host   func() *setup.Host
}

func realSetupEnv() setupEnv {
	return setupEnv{uid: os.Geteuid(), harden: hardenProcess, host: realSetupHost}
}

// runSetup runs nodkey setup with args (after "setup") and returns the
// exit code.
func runSetup(args []string, stdout, stderr io.Writer, env setupEnv) int {
	name := "setup"
	if len(args) > 0 && args[0] == "broker" {
		name, args = "setup broker", args[1:]
	}
	fs := flag.NewFlagSet("nodkey "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	check := false
	var opts setup.Options
	if name == "setup broker" {
		fs.BoolVar(&check, "check", false, "change nothing")
		fs.BoolVar(&opts.ReplaceUnit, "replace-unit", false, "replace another unit")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stderr, setupUsage)
		}
		return parseErrorCode(stderr, name, err)
	}
	switch {
	case name == "setup" && fs.NArg() > 0:
		return usageFail(stderr, name, fmt.Sprintf("unknown setup %.64q; give broker", fs.Arg(0)))
	case name == "setup":
		return usageFail(stderr, name, "give broker")
	case fs.NArg() > 0:
		return usageFail(stderr, name, fmt.Sprintf("unexpected argument %.64q", fs.Arg(0)))
	case check && opts.ReplaceUnit:
		return usageFail(stderr, name, "give --check or --replace-unit, not both")
	}
	if env.uid != 0 {
		return fail(stderr, exitFailure, "nodkey setup broker must run as root, on the broker host")
	}
	// The setup holds the value of a credential for a moment.
	if err := env.harden(); err != nil {
		return fail(stderr, exitFailure, err.Error())
	}
	host := env.host()
	if check {
		steps := host.Check()
		if err := setup.Write(stdout, steps); err != nil || !setup.Complete(steps) {
			return exitFailure
		}
		return exitOK
	}
	say := func(line string) { _, _ = fmt.Fprintln(stdout, claim.Line(line, 600)) }
	if err := host.Make(opts, say); err != nil {
		return fail(stderr, exitFailure, claim.Line(err.Error(), 1200)+"; what was made before stays, and a new run goes on from there")
	}
	todo := slices.DeleteFunc(host.Check(), func(s setup.Step) bool { return s.State == setup.Done })
	if setup.Complete(todo) {
		say("Every step of the setup is done.")
	} else {
		say("Still to do, in this order:")
	}
	if err := setup.Write(stdout, todo); err != nil {
		return exitFailure
	}
	return exitOK
}

// credsTimeout bounds one run of a program of the setup. A TPM2 chip can
// be slow.
const credsTimeout = 60 * time.Second

// maxCredential is the most output that the setup takes from a program:
// more than any credential of the broker.
const maxCredential = 1 << 20

// systemRun runs a program from systemPath with in on its stdin, and
// returns its stdout. It passes on nothing of the program's stderr.
func systemRun(name string, args []string, in []byte) ([]byte, error) {
	path, err := systemProgram(name)
	if err != nil {
		return nil, err
	}
	return runProgram(path, args, in)
}

func runProgram(path string, args []string, in []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), credsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: a program that only root can change, with fixed arguments, names and paths; never a value.
	cmd.Env = systemEnv
	cmd.Dir = "/"
	if in != nil {
		cmd.Stdin = bytes.NewReader(in)
	}
	// Ctrl-C stops nodkey, but not a program in the middle of its work, such
	// as useradd.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &cappedOutput{buf: make([]byte, 0, maxCredential)}
	cmd.Stdout = out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		clear(out.buf)
		return nil, fmt.Errorf("%s failed", path)
	}
	return out.buf, nil
}

// cappedOutput keeps what a program writes, in one buffer that never
// moves, so that the caller can clear every copy.
type cappedOutput struct{ buf []byte }

func (o *cappedOutput) Write(p []byte) (int, error) {
	if len(p) > cap(o.buf)-len(o.buf) {
		return 0, errors.New("too much output")
	}
	o.buf = append(o.buf, p...)
	return len(p), nil
}

// ReadFrom reads straight into the buffer: io.Copy would use one of its
// own, which nobody clears.
func (o *cappedOutput) ReadFrom(r io.Reader) (int64, error) {
	start := len(o.buf)
	for {
		if len(o.buf) == cap(o.buf) {
			return int64(len(o.buf) - start), errors.New("too much output")
		}
		n, err := r.Read(o.buf[len(o.buf):cap(o.buf)])
		o.buf = o.buf[:len(o.buf)+n]
		if errors.Is(err, io.EOF) {
			return int64(len(o.buf) - start), nil
		}
		if err != nil {
			return int64(len(o.buf) - start), err
		}
	}
}

// realSetupHost is the Host of a real broker host.
func realSetupHost() *setup.Host {
	return &setup.Host{
		Version: version,
		Unit:    systemd.BrokerUnit,
		LookupUser: func(name string) (setup.User, bool, error) {
			_, gerr := user.LookupGroup(name)
			u, err := user.Lookup(name)
			var unknown user.UnknownUserError
			if errors.As(err, &unknown) {
				return setup.User{HasGroup: gerr == nil}, false, nil
			}
			if err != nil {
				return setup.User{}, false, err
			}
			id, err := strconv.ParseUint(u.Uid, 10, 32)
			return setup.User{UID: uint32(id), Home: u.HomeDir, HasGroup: gerr == nil}, err == nil, err
		},
		Run:         systemRun,
		RootProgram: config.CheckRootProgram,
		BWSVersion: func(path string) (string, error) {
			out, err := runProgram(path, []string{"--version"}, nil)
			return string(out), err
		},
		Doctor: realBrokerDoctorEnv(defaultBrokerConfig),
	}
}
