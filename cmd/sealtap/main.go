// Command sealtap lets an AI coding agent use a secret or an SSH key only
// after a person approves that one request on a phone.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"sealtap.dev/sealtap/internal/client"
	"sealtap.dev/sealtap/internal/transport"
	runningversion "sealtap.dev/sealtap/internal/version"
)

// version is the sealtap version. Release builds set it with
// -ldflags "-X main.version=<version>".
var version = "dev"

// writeKeyFile makes the key file of sealtap keygen. It is a variable only
// so that a test can run keygen in a child process without the real
// directory checks, which refuse the system temporary directory.
var writeKeyFile keyWriter = transport.GenerateKeyFile

// Exit codes.
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 64 // EX_USAGE from sysexits.h: the command was used wrongly.
)

const usageText = `Usage: sealtap <command> [arguments]

Commands:
  broker [--config FILE]
            run the broker: the daemon that asks the approver on Telegram
  broker pair NAME
            pair a new client; run it on the broker host, as root
  try [run ...]
            try sealtap on this machine with fake secrets; no setup
  keygen    make a TLS key for the broker or a client, and print its pin
  pair --broker HOST:PORT
            give this machine and the broker the pin of each other, with
            the code that sealtap broker pair NAME prints on the broker
            host
  run       run a command with secrets, once a person approves on the phone
  ssh-agent serve an SSH agent for ssh; the keys stay on the broker
  ssh-grant ask once for SSH logins to a list of hosts, for some minutes
  preapprove ask now for a grant to use later: secrets or SSH logins, in a
            time span, for a number of uses
  agent-browser-plugin
            the credential plugin of agent-browser; agent-browser runs it
  revoke --all [--config FILE]
            end every grant of the broker at once; run it on the broker
            host, as root
  audit verify FILE [--anchor SEQ:HASH]... [--anchors FILE|-]
            check the hash chain of an audit log, and its anchors
  update [--version X.Y.Z] [--gh PATH] [--reinstall | --notes]
            install a release in place of this sealtap, or with --notes
            only print its changes; run it as root
  changes --since X.Y.Z
            print the changes after X.Y.Z from the built-in changelog
  doctor [--config FILE] [--offline] [--json]
            check the setup of this client, read only, and say how to
            fix each problem
  doctor broker [--config FILE] [--json]
            the same for the broker host; run it as root
  setup broker [--check | --replace-unit]
            set up the broker host: make what is missing, and say what is
            still to do; with --check it changes nothing; run it as root
  setup key NAME
            make a new SSH key of the broker, in an encrypted credential;
            run it as root on the broker host
  setup move [--check | --back] [--accept-open SEQ:HASH]...
            move a machine from nodkey, the name of sealtap up to 0.15.x;
            with --check it changes nothing; run it as root
  version [--offline]
            print the version; on a terminal, also say if a newer
            release is out
  help [COMMAND]
            print this help, or the help of COMMAND

Options:
  --version same as the command version
`

func main() {
	runningversion.Running = version
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run runs sealtap with args (without the program name) and returns the
// exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sealtap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	// --version is the command version, with the flags of that command.
	if len(args) > 0 && (args[0] == "-version" || args[0] == "--version") {
		return runVersion(args[1:], version, stdout, stderr, realVersionCheck)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(stderr)
		}
		return parseErrorCode(stderr, "", err)
	}
	if fs.NArg() == 0 {
		return usageFail(stderr, "", "give a command")
	}

	name, rest := fs.Arg(0), fs.Args()[1:]
	if cmd := linuxOnly(name, rest); cmd != "" && runtime.GOOS != "linux" {
		return fail(stderr, exitFailure, linuxOnlyText(cmd))
	}
	switch name {
	case "broker":
		return runBroker(rest, stdout, stderr)
	case "try":
		return runTry(rest, stdin, stdout, stderr)
	case "keygen":
		ignoreBrokenPipe()
		return runKeygen(rest, stdout, stderr, writeKeyFile)
	case "audit":
		return runAudit(rest, stdin, stdout, stderr)
	case "run":
		return runRun(rest, stderr)
	case "ssh-agent":
		return runSSHAgent(rest, stderr)
	case "ssh-grant":
		return runSSHGrant(rest, stderr)
	case "preapprove":
		return runPreapprove(rest, stdout, stderr)
	case "agent-browser-plugin":
		return runAgentBrowserPlugin(rest, stdin, stdout, stderr)
	case "pair":
		return runPair(rest, stdin, stdout, stderr)
	case "revoke":
		return runRevoke(rest, stdout, stderr)
	case "update":
		return runUpdate(rest, stdout, stderr)
	case "changes":
		return runChanges(rest, stdout, stderr)
	case "doctor":
		return runDoctor(rest, stdout, stderr, realDoctorEnv, realBrokerDoctorEnv)
	case "setup":
		return runSetup(rest, stdout, stderr, realSetupEnv())
	case "version":
		return runVersion(rest, version, stdout, stderr, realVersionCheck)
	case "help":
		return runHelp(rest, stdin, stdout, stderr)
	default:
		return usageFail(stderr, "", fmt.Sprintf("unknown command %.64q", name))
	}
}

// helpFlags are the forms of the question for help.
var helpFlags = []string{"-h", "--h", "-help", "--help"}

// linuxOnly returns the name of the command when it runs on Linux only
// (DESIGN.md section 22.1): the broker, the commands of its host, and the
// trial, which runs a broker. It returns "" for every other command, and for
// a question for its help or for the help of a subcommand.
func linuxOnly(name string, args []string) string {
	question := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		question = args[1:]
	}
	if len(question) == 1 && slices.Contains(helpFlags, question[0]) {
		return ""
	}
	switch {
	case name == "setup" && len(args) > 0 && args[0] == "move":
		return "setup move"
	case name == "broker", name == "try", name == "revoke", name == "setup":
		return name
	case name == "doctor" && len(args) > 0 && args[0] == "broker":
		return "doctor broker"
	}
	return ""
}

// linuxOnlyText is the error of the command cmd of linuxOnly on another
// system.
func linuxOnlyText(cmd string) string {
	if cmd == "setup move" {
		return "sealtap setup move runs on Linux only; there is nothing to move on this system, because nodkey had no release for it (docs/setup.md section 11, On a Mac)"
	}
	return "sealtap " + cmd + " runs on Linux only; the broker needs a Linux host (docs/setup.md section 3)"
}

// printUsage writes the usage text to w. A failed write to stderr cannot
// be reported anywhere, so the error is ignored.
func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, usageText)
}

// usageFail writes the one line of a usage error of the command cmd ("" for
// sealtap itself) and returns exitUsage: "sealtap CMD: REASON; see "sealtap CMD
// --help" (exit 64)". It prints no usage text.
func usageFail(stderr io.Writer, cmd, reason string) int {
	return client.UsageError(stderr, cmd, reason)
}

// parseErrorCode returns the exit code for an error from flag parsing. For
// --help it is 0, and the command prints its usage before. Else it writes
// the one line of the usage error; the flag set must have its output
// discarded.
func parseErrorCode(stderr io.Writer, cmd string, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	return usageFail(stderr, cmd, flagErrorText(err.Error()))
}

// flagErrorText turns the text of an error of the flag package into our
// own text. It never passes the text on as it is: the flag package puts
// the user's input into it. The input is quoted and cut to 64 characters.
// The reason of a bad value is kept (at most 64 characters), because it
// comes from the flag package or from our own flag types, and it is fixed
// text, such as "want X.Y.Z, such as 0.2.0".
func flagErrorText(msg string) string {
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		return fmt.Sprintf("unknown option %.64q", name)
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		return fmt.Sprintf("option %.64q needs a value", name)
	}
	rest, ok := strings.CutPrefix(msg, "invalid value ")
	if !ok {
		rest, ok = strings.CutPrefix(msg, "invalid boolean value ")
	}
	if ok {
		// The value is quoted with %q, so its end is exact.
		if quoted, err := strconv.QuotedPrefix(rest); err == nil {
			rest = rest[len(quoted):]
			rest = strings.TrimPrefix(strings.TrimPrefix(rest, " for flag"), " for")
			name, reason, _ := strings.Cut(strings.TrimPrefix(rest, " -"), ": ")
			return fmt.Sprintf("bad value for option %.64q: %s", name, reason)
		}
	}
	return "wrong option"
}

// runHelp prints the general usage, or with one argument the help of that
// command: the same text as "sealtap COMMAND --help", but on stdout.
func runHelp(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	switch {
	case len(args) > 1:
		return usageFail(stderr, "help", "give at most one command")
	case len(args) == 0 || slices.Contains([]string{"help", "-h", "-help", "--help"}, args[0]):
		if _, err := io.WriteString(stdout, usageText); err != nil {
			return exitFailure
		}
		return exitOK
	}
	name := args[0]
	if !slices.Contains(commands, name) {
		return usageFail(stderr, "help", fmt.Sprintf("unknown command %.64q", name))
	}
	out := &recordingWriter{w: stdout}
	code := run([]string{name, "--help"}, stdin, out, out)
	if out.err != nil {
		return exitFailure
	}
	return code
}

// commands are the commands of sealtap that "sealtap help COMMAND" knows.
// Each must handle --help before it does any work.
var commands = []string{"broker", "try", "keygen", "pair", "audit", "run", "ssh-agent", "ssh-grant", "preapprove", "agent-browser-plugin", "revoke", "update", "changes", "doctor", "setup", "version"}

// recordingWriter keeps the first write error, because the usage
// functions of the commands ignore it.
type recordingWriter struct {
	w   io.Writer
	err error
}

func (r *recordingWriter) Write(p []byte) (int, error) {
	n, err := r.w.Write(p)
	if err != nil && r.err == nil {
		r.err = err
	}
	return n, err
}
