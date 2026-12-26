package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"syscall"
	"time"

	"sealtap.dev/sealtap/contrib/systemd"
	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/setup"
)

const setupUsage = `Usage: sealtap setup broker [--replace-unit]
       sealtap setup broker --check
       sealtap setup key NAME
       sealtap setup move [--check | --back]

sealtap setup move moves a machine from nodkey, the old name of sealtap; see
sealtap setup move --help. The rest is about sealtap setup broker, and
sealtap setup key at the end.

Set up the broker host (docs/setup.md, sections 2 to 10). Run it as root
on the broker host, on its console or from a trusted computer. It makes
what is missing, then says what is still to do:

  - the user sealtap, and /etc/sealtap and /etc/sealtap/credentials
  - the TLS key of the broker, straight into an encrypted credential; it
    prints the pin for the clients
  - on a terminal: the program bws (a pinned release, only if you say yes)
    and the token of each bws store. You type a token with hidden input. It
    is tried at once, and stored only when it works; then you see the names
    and the IDs of the secrets that it can read, never a value
  - on a terminal: the token of the Telegram bot, also tried at once; your
    Telegram user ID, from a code that you send to the bot; and the first
    /etc/sealtap/broker.toml, with what is still to add
  - the systemd unit of this version, with a line for each credential
  - on a terminal, with nftables and no ufw or firewalld: firewall rules
    that let only the agent machines reach the port of the broker, and the
    unit sealtap-firewall.service, which loads them at boot. It shows the
    rules and asks for a yes. It never changes other rules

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

sealtap setup key NAME, as root on the broker host, makes a new SSH key of
the broker (docs/setup.md, section 6): an Ed25519 key, straight into the
encrypted credential ssh-NAME. It writes /etc/sealtap/ssh-NAME.pub, adds the
credential to the unit, and prints the public key, its fingerprint and the
[key.NAME] section to add to the config. It never replaces a key: a second
run changes nothing and prints the public key again. It does not change the
config and does not restart the broker: it prints the commands.

The exit code is 0 when the setup did its part, also when steps are left
for you. With --check it is 0 when every step is done that is not
optional. It is 1 otherwise or on an error, and 64 on wrong usage.
`

// setupEnv is what sealtap setup needs from the system. Tests use fakes.
type setupEnv struct {
	uid      int                  // the effective user ID
	harden   func() error         // hardenProcess
	terminal func(io.Writer) bool // isTerminal
	host     func() *setup.Host
}

func realSetupEnv() setupEnv {
	return setupEnv{uid: os.Geteuid(), harden: hardenProcess, terminal: isTerminal, host: realSetupHost}
}

// runSetup runs sealtap setup with args (after "setup") and returns the
// exit code.
func runSetup(args []string, stdout, stderr io.Writer, env setupEnv) int {
	if len(args) > 0 && args[0] == "key" {
		return runSetupKey(args[1:], stdout, stderr, env)
	}
	if len(args) > 0 && args[0] == "move" {
		return runSetupMove(args[1:], stdout, stderr, env)
	}
	name := "setup"
	if len(args) > 0 && args[0] == "broker" {
		name, args = "setup broker", args[1:]
	}
	fs := flag.NewFlagSet("sealtap "+name, flag.ContinueOnError)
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
		return usageFail(stderr, name, fmt.Sprintf("unknown setup %.64q; give broker, key or move", fs.Arg(0)))
	case name == "setup":
		return usageFail(stderr, name, "give broker, key or move")
	case fs.NArg() > 0:
		return usageFail(stderr, name, fmt.Sprintf("unexpected argument %.64q", fs.Arg(0)))
	case check && opts.ReplaceUnit:
		return usageFail(stderr, name, "give --check or --replace-unit, not both")
	}
	if env.uid != 0 {
		return fail(stderr, exitFailure, "sealtap setup broker must run as root, on the broker host")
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
	if env.terminal(os.Stdin) {
		c, err := openConsole(os.Stdin, os.Exit)
		if err != nil {
			return fail(stderr, exitFailure, err.Error())
		}
		defer c.close()
		host.Interactive = true
		host.Ask = func(prompt string) ([]byte, error) { return c.ask(prompt+", hidden: ", true) }
		host.Line = func(question string) (string, error) {
			line, err := c.ask(question, false)
			return string(line), err
		}
	}
	say := func(line string) { _, _ = fmt.Fprintln(stdout, claim.Line(line, 600)) }
	if err := host.Make(opts, say); err != nil {
		return fail(stderr, exitFailure, claim.Line(err.Error(), 1200)+"; what was made before stays, and a new run goes on from there")
	}
	if err := writeTodo(host.Check(), stdout, say); err != nil {
		return exitFailure
	}
	return exitOK
}

// writeTodo writes the steps that are not done, at the end of the setup, and
// what comes after them. An optional step can say that a port is open, so the
// text never says that it is done too.
func writeTodo(steps []setup.Step, stdout io.Writer, say func(string)) error {
	todo := slices.DeleteFunc(steps, func(s setup.Step) bool { return s.State == setup.Done })
	complete := setup.Complete(todo)
	switch {
	case len(todo) == 0:
		say("Every step of the setup is done. A last test: " + lastTest)
	case complete:
		say("Every step that the broker needs is done. A last test: " + lastTest)
		say("Not done, and optional:")
	default:
		say("Still to do, in this order:")
	}
	if err := setup.Write(stdout, todo); err != nil {
		return err
	}
	if !complete {
		say("When the config has your clients and secrets, start the broker: systemctl daemon-reload && systemctl enable --now sealtap && journalctl -u sealtap -f")
		say("Then a last test: " + lastTest)
	}
	return nil
}

// runSetupKey runs sealtap setup key with args (after "key") and returns the
// exit code.
func runSetupKey(args []string, stdout, stderr io.Writer, env setupEnv) int {
	const name = "setup key"
	fs := flag.NewFlagSet("sealtap "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stderr, setupUsage)
		}
		return parseErrorCode(stderr, name, err)
	}
	if fs.NArg() != 1 {
		return usageFail(stderr, name, "give one NAME, such as deploy")
	}
	if err := config.CheckKeyName(fs.Arg(0)); err != nil {
		return usageFail(stderr, name, "NAME must be a name that the config takes for [key.NAME]: "+err.Error())
	}
	if env.uid != 0 {
		return fail(stderr, exitFailure, "sealtap setup key must run as root, on the broker host")
	}
	// The setup holds the private key for a moment.
	if err := env.harden(); err != nil {
		return fail(stderr, exitFailure, err.Error())
	}
	say := func(line string) { _, _ = fmt.Fprintln(stdout, keyLine(line)) }
	if err := env.host().MakeKey(fs.Arg(0), say); err != nil {
		return fail(stderr, exitFailure, claim.Line(err.Error(), 1200)+"; what was made before stays, and a new run goes on from there")
	}
	return exitOK
}

// keyLine makes one clean line of sealtap setup key. It never cuts a public
// key: that of an RSA key with 16384 bits has 2800 characters.
func keyLine(s string) string { return claim.Line(s, 4000) }

// lastTest says how to test the whole way once.
const lastTest = "on an agent machine, run: sealtap run --secret V=NAME --reason test -- sh -c 'echo ${#V}' and tap on the phone; " +
	"then on this host: journalctl -u nodkey -u sealtap -o cat | sealtap audit verify /var/lib/sealtap/audit.jsonl --anchors - (docs/setup.md sections 10 to 12)"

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
	return runWith(path, args, in, maxCredential, func(*exec.Cmd) {})
}

// runWith is runProgram with a limit of the output, and with a change to
// the command before it starts.
func runWith(path string, args []string, in []byte, limit int, change func(*exec.Cmd)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), credsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: a program that only root can change, with fixed arguments, names and paths; never a value.
	cmd.Env = systemEnv
	cmd.Dir = "/"
	if in != nil {
		cmd.Stdin = bytes.NewReader(in)
	}
	// Ctrl-C stops sealtap, but not a program in the middle of its work, such
	// as useradd.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	change(cmd)
	out := &cappedOutput{buf: make([]byte, 0, limit)}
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

// maxDownload is the most bytes of a download of the setup.
const maxDownload = 64 << 20

// download gets a file over https, also after redirects.
func download(address string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	c := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("a redirect that is not allowed")
		}
		return nil
	}}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err == nil && len(data) > maxDownload {
		err = errors.New("too large")
	}
	return data, err
}

// telegramAPI is the server of the Bot API.
const telegramAPI = "https://api.telegram.org"

// maxTelegramAnswer has room for 100 of the longest messages, so nobody can
// hide the code of the approver with long texts.
const maxTelegramAnswer = 8 << 20

// callTelegram calls one method of the Bot API, as Host.Telegram says. The
// rules are those of the client of the broker (package telegram): no
// redirect, HTTP/1.1 only, a proxy from the environment sees only the host
// name, and no error with the URL, which holds the token.
func callTelegram(base string, token []byte, method string, body []byte) (int, []byte, error) {
	failed := errors.New("the call of " + method + " failed")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/bot"+string(token)+"/"+method, bytes.NewReader(body))
	if err != nil {
		return 0, nil, failed
	}
	req.Header.Set("Content-Type", "application/json")
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	c := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, Protocols: protocols, DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, failed
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTelegramAnswer))
	if err != nil {
		return 0, nil, failed
	}
	return resp.StatusCode, data, nil
}

// ownAddresses returns the addresses of this machine.
func ownAddresses() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

// readAsBroker reads the config as the broker does: "~/" in it is the home of
// the user sealtap, and not that of root. config.ExpandPath reads HOME. Only
// this process sees it: the programs of the setup get an environment of their
// own.
func readAsBroker(lookup func(string) (setup.User, bool, error)) func(string) (*config.Broker, error) {
	return func(path string) (*config.Broker, error) {
		if u, found, err := lookup("sealtap"); err == nil && found && u.Home != "" {
			_ = os.Setenv("HOME", u.Home)
		}
		return config.ReadBroker(path)
	}
}

// realSetupHost is the Host of a real broker host.
func realSetupHost() *setup.Host {
	// The files that bws makes are private, as UMask=0077 of the unit makes
	// them. The setup sets the mode of each file that it makes itself.
	syscall.Umask(0o077)
	h := &setup.Host{
		Telegram: func(token []byte, method string, body []byte) (int, []byte, error) {
			return callTelegram(telegramAPI, token, method, body)
		},
		Addresses: ownAddresses,
		Download:  download,
		RunAs:     runAs,
		Version:   version,
		Unit:      systemd.BrokerUnit,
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
			if err != nil {
				return setup.User{}, false, err
			}
			gid, err := strconv.ParseUint(u.Gid, 10, 32)
			return setup.User{UID: uint32(id), GID: uint32(gid), Home: u.HomeDir, HasGroup: gerr == nil}, err == nil, err
		},
		Run:         systemRun,
		RootProgram: config.CheckRootProgram,
		BWSVersion: func(path string) (string, error) {
			out, err := runProgram(path, []string{"--version"}, nil)
			return string(out), err
		},
		RunningSum: runningSum,
		Doctor:     realBrokerDoctorEnv(defaultBrokerConfig),
		MoveEnv: setup.MoveEnv{
			Journal:   auditJournal,
			Processes: func() ([]setup.Process, error) { return processes("/proc") },
			Installed: func(path string) (string, error) {
				out, err := runProgram(path, []string{"version"}, nil)
				return string(out), err
			},
			Sleep: time.Sleep,
			Sync:  syncDisks,
		},
	}
	h.Doctor.ReadConfig = readAsBroker(h.LookupUser)
	return h
}
