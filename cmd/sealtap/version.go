package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"sealtap.dev/sealtap/internal/release"
	sealtapversion "sealtap.dev/sealtap/internal/version"
)

// versionCheckTimeout bounds the check of sealtap version for a newer
// release.
const versionCheckTimeout = 10 * time.Second

const versionUsage = `Usage: sealtap version [--offline]

Print the version of sealtap on stdout, such as "sealtap 0.2.0". When
stdout is a terminal, a release of sealtap then asks GitHub for the
newest release, for at most 10 seconds, and prints one line on stderr:
whether a newer release is out, or why it could not check. When stdout
is not a terminal, such as a pipe or a file, it prints no such line and
makes no call to GitHub. Neither does a build from the source.

  --offline  do not ask GitHub

The exit code is 0, also when the check fails, 64 on wrong usage, and 1
when stdout cannot be written.
`

// versionCheck is what the check of sealtap version for a newer release
// uses. Tests use fakes, so that no test asks GitHub or needs a terminal.
type versionCheck struct {
	// isTerminal reports whether w (stdout or stderr) is a terminal.
	isTerminal func(w io.Writer) bool
	// lookup asks GitHub for the newest release and the security releases,
	// for a sealtap whose version is own.
	lookup func(ctx context.Context, own sealtapversion.Release) (release.Info, error)
}

// realVersionCheck asks GitHub, on a real terminal.
var realVersionCheck = versionCheck{
	isTerminal: isTerminal,
	lookup: func(ctx context.Context, own sealtapversion.Release) (release.Info, error) {
		return release.New(own).Lookup(ctx)
	},
}

// runVersion runs sealtap version with args (after "version"), for a sealtap
// whose version is own, and returns the exit code. It prints the line
// "sealtap <own>" on stdout, as before: the installer and scripts read it.
// Then, only when own is a release, --offline is not given and stdout is
// a terminal, it asks GitHub for the newest release, and prints one line
// on stderr. Only stdout decides: when it is a pipe or a file, such as in
// $(...) in the installer, sealtap version never waits for GitHub, and
// prints no other line.
func runVersion(args []string, own string, stdout, stderr io.Writer, check versionCheck) int {
	fs := flag.NewFlagSet("sealtap version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	offline := fs.Bool("offline", false, "do not ask GitHub")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stderr, versionUsage)
		}
		return parseErrorCode(stderr, "version", err)
	}
	if fs.NArg() > 0 {
		return usageFail(stderr, "version", fmt.Sprintf("unexpected argument %.64q", fs.Arg(0)))
	}
	if _, err := fmt.Fprintf(stdout, "sealtap %s\n", own); err != nil {
		return exitFailure
	}
	r, isRelease := sealtapversion.ParseRelease(own)
	if *offline || !isRelease || !check.isTerminal(stdout) {
		return exitOK
	}
	ctx, cancel := context.WithTimeout(context.Background(), versionCheckTimeout)
	defer cancel()
	info, err := check.lookup(ctx, r)
	line := releaseLine(r, info, err)
	// A security release gets a red line, unless NO_COLOR is set
	// (https://no-color.org) or stderr, where the line goes, is not a
	// terminal.
	if err == nil && strings.HasPrefix(line, "SECURITY UPDATE") && os.Getenv("NO_COLOR") == "" && check.isTerminal(stderr) {
		line = "\x1b[31m" + line + "\x1b[0m"
	}
	// A failed write to stderr cannot be reported anywhere; stdout has the
	// version.
	_, _ = io.WriteString(stderr, line+"\n")
	return exitOK
}

// releaseLine returns the line of sealtap version about the releases in
// info, for a sealtap whose version is own, or about err. It holds only
// fixed text, release versions, the link made from the version, and the
// error, whose text is fixed too. A security release newer than own, also
// one older than the newest release, gives the SECURITY UPDATE line
// (DESIGN.md section 15). A newest release that is not newer than own,
// also an older one, is "the newest release": sealtap never suggests a
// downgrade.
func releaseLine(own sealtapversion.Release, info release.Info, err error) string {
	if err != nil {
		return "sealtap: cannot check for a newer release: " + err.Error()
	}
	if fixes, _ := info.SecurityNewer(own); len(fixes) > 0 {
		return "SECURITY UPDATE: " + release.SecurityFixes(fixes) + ". This is sealtap " + own.String() +
			". Update now: run sealtap update as root (docs/setup.md section 2). Checked notes: sealtap update --notes."
	}
	if info.Newest.Compare(own) > 0 {
		return "sealtap: a newer release is out: sealtap " + info.Newest.String() +
			"; to update, run sealtap update as root (docs/setup.md section 2); what is new: sealtap update --notes; release notes: " +
			release.PageURL(info.Newest)
	}
	return "sealtap: this is the newest release"
}
