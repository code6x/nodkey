package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/setup"
)

const setupMoveUsage = `Usage: sealtap setup move --check [--accept-open SEQ:HASH]...
       sealtap setup move [--accept-open SEQ:HASH]...
       sealtap setup move --back

Move this machine from nodkey, the name of sealtap up to 0.15.x, to
sealtap (docs/setup.md, section 13). Install sealtap next to nodkey first,
with install.sh. Run it as root.

On a broker host, it stops nodkey.service, renames /etc/nodkey and
/var/lib/nodkey, the user nodkey and the unit, and starts
sealtap.service. In between, every request is refused: for some seconds,
and longer with a long audit log. The pin, the credentials, the audit log
and the standing grants stay; the short grants end, as at every restart.
The old names of the folders and of the program stay as links.

On a machine without a broker, it puts a link to sealtap in place of
/usr/local/bin/nodkey. It changes nothing in a home folder, and restarts
nothing; it names what is left for you there.

When it is stopped in the middle, run the same command again: it goes on.
Two brokers never run at once. When someone changed a file of the broker
or of its unit after the move began, both ways refuse before they stop a
broker, and say how to put the change aside.

  --check  change nothing; say what the move would do, and everything
           that stands in its way
  --back   undo the move, also one that stopped in the middle
  --accept-open SEQ:HASH
           accept a known gap of the audit log, as in sealtap audit verify;
           may repeat

The exit code is 0 when the move is done, or with --check when nothing
stands in its way. It is 1 otherwise or on an error, and 64 on wrong
usage.
`

// runSetupMove runs sealtap setup move with args (after "move").
func runSetupMove(args []string, stdout, stderr io.Writer, env setupEnv) int {
	const name = "setup move"
	fs := flag.NewFlagSet("sealtap "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	check := fs.Bool("check", false, "change nothing")
	var opts setup.MoveOptions
	fs.BoolVar(&opts.Back, "back", false, "undo the move")
	var accepts anchorList
	fs.Var(&accepts, "accept-open", "accept the open line with the head `SEQ:HASH` as a known gap; may repeat")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stderr, setupMoveUsage)
		}
		return parseErrorCode(stderr, name, err)
	}
	opts.Accept = accepts
	switch {
	case fs.NArg() > 0:
		return usageFail(stderr, name, fmt.Sprintf("unexpected argument %.64q", fs.Arg(0)))
	case *check && opts.Back:
		return usageFail(stderr, name, "give --check or --back, not both")
	case opts.Back && len(accepts) > 0:
		return usageFail(stderr, name, "--accept-open does not go with --back, which checks no audit log")
	}
	if env.uid != 0 {
		return fail(stderr, exitFailure, "sealtap setup move must run as root, on the machine that has nodkey")
	}
	if err := env.harden(); err != nil {
		return fail(stderr, exitFailure, err.Error())
	}
	host := env.host()
	if *check {
		r, err := host.MoveCheck(accepts)
		if err != nil {
			return fail(stderr, exitFailure, claim.Line(err.Error(), 1200))
		}
		if err := r.Write(stdout); err != nil || len(r.Refusals) > 0 {
			return exitFailure
		}
		return exitOK
	}
	// An SSH connection that breaks must not stop the move in the middle,
	// while no broker runs.
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	defer signal.Reset(syscall.SIGHUP, syscall.SIGPIPE)
	say := func(line string) { _, _ = fmt.Fprintln(stdout, claim.Line(line, 1200)) }
	err := host.Move(opts, say)
	var refused setup.MoveRefused
	if errors.As(err, &refused) {
		_ = setup.MoveReport{State: "sealtap: " + name + " did not begin.", Refusals: refused}.Write(stderr)
		return fail(stderr, exitFailure, "nothing was changed; fix each of these, then run the command again")
	}
	if err != nil {
		return fail(stderr, exitFailure, claim.Line(err.Error(), 1800))
	}
	return exitOK
}

// journalTimeout bounds the read of the whole journal of the broker, which
// can have years.
const journalTimeout = 10 * time.Minute

// auditJournal returns the lines of the audit log in the journal of units.
// A journal that cannot be read to its end is an error.
func auditJournal(units []string) ([]audit.JournalLine, error) {
	path, err := systemProgram("journalctl")
	if err != nil {
		return nil, err
	}
	return readJournalOf(path, units)
}

// readJournalOf is auditJournal with the journalctl at path.
func readJournalOf(path string, units []string) ([]audit.JournalLine, error) {
	args := []string{"--output=cat", "--no-pager", "--quiet"}
	for _, u := range units {
		args = append(args, "--unit="+u)
	}
	ctx, cancel := context.WithTimeout(context.Background(), journalTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = systemEnv
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	lines, err := audit.ReadJournal(out)
	if err != nil {
		cancel()
		_ = cmd.Wait()
		return nil, err
	}
	if err := cmd.Wait(); err != nil {
		return nil, errors.New("journalctl failed")
	}
	return lines, nil
}

// processes returns the processes of the machine from the folder proc.
func processes(proc string) ([]setup.Process, error) {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	var out []setup.Process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p, err := process(filepath.Join(proc, e.Name()))
		if err != nil {
			if _, gone := os.Stat(filepath.Join(proc, e.Name(), "stat")); gone != nil {
				continue // it ended
			}
			return nil, err
		}
		p.PID = pid
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("no process in " + proc)
	}
	return out, nil
}

func process(dir string) (setup.Process, error) {
	var p setup.Process
	status, err := os.ReadFile(filepath.Join(dir, "status")) //nolint:gosec // G304: a file of /proc.
	if err != nil {
		return p, err
	}
	found := false
	for line := range strings.Lines(string(status)) {
		if f := strings.Fields(line); len(f) == 5 && f[0] == "Uid:" {
			uid, err := strconv.ParseUint(f[1], 10, 32)
			if err != nil {
				return p, err
			}
			p.UID, found = uint32(uid), true
		}
	}
	stat, err := os.ReadFile(filepath.Join(dir, "stat")) //nolint:gosec // G304: a file of /proc.
	if err != nil {
		return p, err
	}
	// The name of the program, in parentheses, can hold anything.
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if !found || len(fields) < 20 {
		return p, errors.New("cannot read " + dir)
	}
	if p.Start, err = strconv.ParseUint(fields[19], 10, 64); err != nil {
		return p, err
	}
	cgroup, err := os.ReadFile(filepath.Join(dir, "cgroup")) //nolint:gosec // G304: a file of /proc.
	if err != nil {
		return p, err
	}
	p.Cgroup = strings.TrimSpace(string(cgroup))
	p.Exe, _ = os.Readlink(filepath.Join(dir, "exe")) // a thread of the kernel has none
	return p, nil
}
