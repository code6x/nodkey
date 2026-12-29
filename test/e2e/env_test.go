//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The setup of the end-to-end test (DESIGN.md section 17):
//
//   - the sealtap binary, built from this repository, or the binaries of
//     the variables of placeProgram, of which one can be a nodkey, the old
//     name of sealtap (program);
//   - a private directory for the files of the broker and the clients,
//     which pass every file check of sealtap;
//   - the SSH targets: one container with an sshd for each of web-1,
//     web-2, db-1 and web-3, each with its own throwaway host key. The
//     broker's known_hosts has web-1, web-2 and db-1, not web-3. The users
//     deploy and ops have the public half of the broker's key deploy in
//     their authorized_keys; only the broker holds its private half;
//   - the fake Telegram server, behind its fake HTTPS proxy;
//   - sealtap broker, with a fake store program (a bws) that holds the
//     first canary as the value of the secret canary-token;
//   - two clients on this machine: laptop, which logs in with ssh and git
//     through its sealtap ssh-agent, and ci, which runs sealtap run. Each
//     has its own TLS key, made with sealtap keygen, and its own home
//     directory with its client config. A third one, laptop-old, still has
//     every old name of a client (oldNames).
//
// The broker limits each client to 6 new messages in any 60 seconds
// (DESIGN.md section 8). The cases of laptop send exactly 6 messages, and
// those of ci and laptop-old 2: a new case that sends a message needs a
// client of its own, or it waits in the broker's queue.

// The names of the test, from the example names of AGENTS.md.
const (
	keyName    = "deploy"       // the broker's SSH key
	secretName = "canary-token" // the broker's secret, whose value is the first canary
	// The variable of sealtap run for it, in lower case as Terraform has it
	// (#65).
	secretVar = "TF_VAR_e2e_value" //nolint:gosec // G101: a variable name, not a credential.
)

// clientNames are the names of the clients in the broker's config.
var clientNames = []string{"laptop", "ci", "laptop-old"}

// knownTargets are the targets in the broker's known_hosts, and
// unknownTarget is a target whose host key is not there. ssh on this
// machine knows all four (allTargets).
var (
	knownTargets  = []string{"web-1", "web-2", "db-1"}
	unknownTarget = "web-3"
)

// allTargets returns every target: the lines of the file "targets" of the
// container, in this order.
func allTargets() []string {
	return append(append([]string(nil), knownTargets...), unknownTarget)
}

// hostKeyTypes are the types of the host keys of the targets, so that the
// broker checks a session-bind of each type that it takes.
var hostKeyTypes = map[string]string{"web-1": "ed25519", "web-2": "ecdsa", "db-1": "rsa", "web-3": "ed25519"}

// clientPath is the PATH of the clients that look up programs: sealtap run
// finds sh there.
const clientPath = "/usr/local/bin:/usr/bin:/bin"

// env is the setup of the end-to-end test. Its methods take the test or
// subtest that uses them.
type env struct {
	procs procs

	brokerProgram program // the program of e.broker; run.client is the one of the clients
	journal       string  // the journal (stderr) of an earlier broker, before e.broker
	self          string  // the test binary, for the wrapper of ssh and git
	sshPath       string
	gitPath       string
	dir           string // the private directory

	canary1  string   // the value of the secret in the store
	canary2  string   // a word in the command line of a parent of ssh
	bwsToken string   // the made-up token of the store
	reasons  []string // every claimed reason of the cases (reason)

	tg       *fakeTelegram
	targets  *targets
	hostKeys map[string]ssh.PublicKey // the host key of each target

	brokerAddr string
	brokerPin  string
	secretID   string // the ID of the secret in the store
	auditPath  string
	broker     *proc
	audit      *auditLog

	laptop, ci *client
	old        *client // laptop-old (oldNames)
	sshConfig  string  // the ssh config of laptop and laptop-old
}

// client is a client machine of the broker: its name, and its home
// directory with its client config and its TLS key.
type client struct {
	name      string
	home      string
	pin       string   // the pin of its TLS key, from sealtap keygen
	configDir string   // the folder of client.toml and client.key in home
	reasonVar string   // the variable of the claimed reason
	agent     *proc    // its sealtap ssh-agent (startAgent)
	sockets   []string // every socket of agent
	socket    string   // the one that its ssh uses
}

// newEnv makes the setup and starts it: the targets, the broker and the
// SSH agent of laptop. Everything ends when the test ends.
func newEnv(t *testing.T) *env {
	t.Helper()
	key, _ := newSSHKey(t, "ed25519")
	return newEnvWithKey(t, key)
}

// newEnvWithKey is newEnv with deployKey, a private key file, as the
// broker's SSH key.
func newEnvWithKey(t *testing.T, deployKey []byte) *env {
	t.Helper()
	signer, err := ssh.ParsePrivateKey(deployKey)
	if err != nil {
		t.Fatal("the broker's SSH key cannot be read") // the error can quote it
	}
	img := sshdImage(t)
	e := &env{canary1: newCanary1(t), canary2: newCanary2(t), hostKeys: make(map[string]ssh.PublicKey)}
	hide(e.canary1, e.canary2)
	e.sshPath, e.gitPath = requireOpenSSH(t), requireProgram(t, "git")
	if e.self, err = os.Executable(); err != nil {
		t.Fatal(err)
	}
	e.dir = subdirectory(t, "e2e-")
	e.brokerProgram = brokers()[0]
	for _, sub := range []string{"creds", "etc", "bin", "state", "ssh", "container", "ca"} {
		mkdirs(t, filepath.Join(e.dir, sub))
	}
	e.auditPath = filepath.Join(e.dir, "state", "audit.jsonl")
	e.audit = &auditLog{path: e.auditPath}

	// The keys: the broker's SSH key, and a host key for each target.
	writeFile(t, filepath.Join(e.dir, "creds", "ssh-"+keyName), deployKey)
	files := filepath.Join(e.dir, "container") // the files of entrypoint.sh
	writeFile(t, filepath.Join(files, "authorized_keys"), ssh.MarshalAuthorizedKey(signer.PublicKey()))
	var lines strings.Builder
	for i, name := range allTargets() {
		priv, pub := newSSHKey(t, hostKeyTypes[name])
		e.hostKeys[name] = pub
		writeFile(t, filepath.Join(files, name+".key"), priv)
		fmt.Fprintf(&lines, "%s %d\n", name, 2201+i)
	}
	writeFile(t, filepath.Join(files, "targets"), []byte(lines.String()))
	e.targets = startTargets(t, img, files, allTargets())

	e.tg = newFakeTelegram(t, filepath.Join(e.dir, "ca"))
	e.bwsToken = "made-up-bws-token-" + rand.Text()
	_, botSecret, _ := strings.Cut(e.tg.token, ":")
	hide(e.tg.token, botSecret, e.bwsToken)
	e.writeBrokerFiles(t)
	e.laptop = e.newClient(t, "laptop", run.client.configDir(), run.client.reasonVar())
	e.ci = e.newClient(t, "ci", run.client.configDir(), run.client.reasonVar())
	e.old = e.newClient(t, "laptop-old", ".config/nodkey", "NODKEY_REASON")
	e.startBroker(t)
	e.audit.next(t, map[string]string{"version": e.brokerProgram.version}, "broker_started")
	e.startAgent(t, e.laptop)
	e.writeSSHConfig(t)
	return e
}

// newCanary1 returns the first canary: the secret value in the store. It
// is random, made at run time, so the source holds no value.
func newCanary1(t *testing.T) string {
	t.Helper()
	return canary1Prefix + rand.Text()
}

// newCanary2 returns the second canary: 32 random upper-case letters and
// digits, one after the other, so that it looks random as a whole (DESIGN.md
// section 7, "long random-looking words").
func newCanary2(t *testing.T) string {
	t.Helper()
	const letters, digits = "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789"
	var b strings.Builder
	for i := range 32 {
		set := letters
		if i%2 == 1 {
			set = digits
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			t.Fatal(err)
		}
		b.WriteByte(set[n.Int64()])
	}
	return b.String()
}

// requireOpenSSH returns the path of the OpenSSH client, and fails the
// test when it is missing or older than 8.9, which sends no session-bind.
func requireOpenSSH(t *testing.T) string {
	t.Helper()
	path := requireProgram(t, "ssh")
	out, err := exec.CommandContext(t.Context(), path, "-V").CombinedOutput() //nolint:gosec // G204: ssh from PATH.
	if err != nil {
		t.Fatalf("ssh -V: %v", err)
	}
	m := regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("ssh is not OpenSSH: %q", out)
	}
	major, _ := strconv.Atoi(string(m[1]))
	minor, _ := strconv.Atoi(string(m[2]))
	if major < 8 || major == 8 && minor < 9 {
		t.Fatalf("OpenSSH %d.%d sends no session-bind; the test needs 8.9 or newer", major, minor)
	}
	return path
}

// requireProgram returns the path of name in PATH, and fails the test when
// it is missing.
func requireProgram(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("the end-to-end test needs %s: %v", name, err)
	}
	return path
}

// mkdirs makes dir and its missing parents with mode 0700.
func mkdirs(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

// writeFile writes data to path with mode 0600.
func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // G703: a path of the test.
		t.Fatal(err)
	}
}

// writeProgram writes a program to path with mode 0700.
func writeProgram(t *testing.T, path, text string) {
	t.Helper()
	writeFile(t, path, []byte(text))
	if err := os.Chmod(path, 0o700); err != nil { //nolint:gosec // G302: a program of the test, private to its owner.
		t.Fatal(err)
	}
}

// newSSHKey returns a new SSH private key of kind (ed25519, ecdsa or
// rsa), in the OpenSSH format that sshd and the broker read, and its
// public key.
func newSSHKey(t *testing.T, kind string) ([]byte, ssh.PublicKey) {
	t.Helper()
	var priv any
	var err error
	switch kind {
	case "ed25519":
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case "ecdsa":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		priv, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		t.Fatalf("no key type %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block), signer.PublicKey()
}

// start starts the command of the program pr, such as "broker", with args
// after it. The rest is as procs.start.
func (e *env) start(t *testing.T, pr program, dir string, env []string, stdin io.Reader, command string, args ...string) *proc {
	t.Helper()
	p := e.procs.start(t, pr.name()+" "+command, dir, env, stdin,
		append(append([]string{pr.path}, strings.Fields(command)...), args...)...)
	p.command = command
	return p
}

// startClient starts the command of a client program pr on the machine c,
// where it asks the broker that runs now, in the directory dir.
func (e *env) startClient(t *testing.T, c *client, pr program, dir string, env []string, command string, args ...string) *proc {
	t.Helper()
	p := e.start(t, pr, dir, env, nil, command, args...)
	p.client, p.broker = c, e.brokerProgram
	return p
}

// keygen makes a TLS key at path with sealtap keygen, and returns its pin.
func (e *env) keygen(t *testing.T, path string) string {
	t.Helper()
	p := e.start(t, run.client, "", append([]string{"PATH=" + clientPath}, quickExit()...), nil, "keygen", "--out", path)
	p.mustExit(t, 0)
	return strings.TrimSpace(p.stdout.text())
}

// writeBrokerFiles writes the files of the broker, except its config,
// which needs the listen address (writeBrokerConfig).
func (e *env) writeBrokerFiles(t *testing.T) {
	t.Helper()
	creds := filepath.Join(e.dir, "creds")
	e.brokerPin = e.keygen(t, filepath.Join(creds, "broker-tls-key"))
	writeFile(t, filepath.Join(creds, "telegram-token"), []byte(e.tg.token+"\n"))
	writeFile(t, filepath.Join(creds, "bws-token"), []byte(e.bwsToken+"\n"))

	// A fake bws: it prints the secret with the ID $3, as
	// "bws secret get ID --output json --color no" does, and fails for
	// any other ID.
	id := newUUID(t)
	writeProgram(t, filepath.Join(e.dir, "bin", "bws"), fmt.Sprintf("#!/bin/sh\n"+
		"# A fake bws of the end-to-end test of sealtap.\n"+
		"case \"$1 $2 $3\" in\n"+
		"'secret get %s') printf '%%s' '{\"id\":\"%s\",\"value\":\"%s\"}' ;;\n"+
		"*) exit 1 ;;\n"+
		"esac\n", id, id, e.canary1))
	e.secretID = id

	var known strings.Builder
	for _, name := range knownTargets {
		known.WriteString(name + " " + string(ssh.MarshalAuthorizedKey(e.hostKeys[name])))
	}
	writeFile(t, filepath.Join(e.dir, "etc", "known_hosts"), []byte(known.String()))
}

// newUUID returns a random UUID (version 4).
func newUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// writeBrokerConfig writes the config of the broker, with its listen
// address.
func (e *env) writeBrokerConfig(t *testing.T) {
	t.Helper()
	cfg := fmt.Sprintf(`# The broker of the end-to-end test of sealtap.
listen = %q
tls_key = "${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = %q
known_hosts = %q

[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = %d
timeout = "60s"
ssh_timeout = "60s"

[client.laptop]
pin = %q

[client.ci]
pin = %q

[client.laptop-old]
pin = %q

[store.main]
type = "bws"
program = %q
token_file = "${CREDENTIALS_DIRECTORY}/bws-token"

[secret.%s]
store = "main"
id = %q
clients = ["ci", "laptop-old"]
ask = "always"

[key.%s]
file = "${CREDENTIALS_DIRECTORY}/ssh-%s"
clients = ["laptop", "laptop-old"]
ask = "window"
window = "15m"
`, e.brokerAddr, e.auditPath, filepath.Join(e.dir, "etc", "known_hosts"), approverID, e.laptop.pin, e.ci.pin, e.old.pin,
		filepath.Join(e.dir, "bin", "bws"), secretName, e.secretID, keyName, keyName)
	writeFile(t, filepath.Join(e.dir, "etc", "broker.toml"), []byte(cfg))
}

// newClient makes the home directory of a client, with its TLS key from
// sealtap keygen in the folder configDir. Its config needs the broker's
// address (writeClientConfig).
func (e *env) newClient(t *testing.T, name, configDir, reasonVar string) *client {
	t.Helper()
	c := &client{name: name, home: filepath.Join(e.dir, name), configDir: configDir, reasonVar: reasonVar}
	for _, sub := range []string{configDir, "run", "work"} {
		mkdirs(t, filepath.Join(c.home, sub))
	}
	c.pin = e.keygen(t, filepath.Join(c.home, configDir, "client.key"))
	return c
}

// writeClientConfig writes client.toml of c.
func (e *env) writeClientConfig(t *testing.T, c *client) {
	t.Helper()
	cfg := fmt.Sprintf("broker = %q\nbroker_pin = %q\ntls_key = %q\n", e.brokerAddr, e.brokerPin,
		"~/"+c.configDir+"/client.key")
	writeFile(t, filepath.Join(c.home, c.configDir, "client.toml"), []byte(cfg))
}

// env returns the environment of a sealtap client of c: its home, and
// clientPath. Nothing comes from the environment of the test, such as
// SSH_AUTH_SOCK.
func (c *client) env(more ...string) []string {
	return append(append([]string{"HOME=" + c.home, "PATH=" + clientPath}, quickExit()...), more...)
}

// quickExit returns the environment that makes a program built with the
// race detector exit at once: by default it waits a second at its exit
// (GORACE option atexit_sleep_ms), and the test starts many such
// programs, sealtap and the wrapper. A GORACE of the test's environment
// comes first, so its other options stay.
func quickExit() []string {
	if !raceEnabled {
		return goraceEnv()
	}
	return []string{"GORACE=" + strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0")}
}

// goraceEnv returns GORACE of the test's environment, if it is set, for
// sealtap broker and sealtap ssh-agent.
func goraceEnv() []string {
	if v, ok := os.LookupEnv("GORACE"); ok {
		return []string{"GORACE=" + v}
	}
	return nil
}

// The lines of sealtap broker that the test looks for. All but lineProxy
// come after "sealtap broker: " (program.brokerSays).
const (
	lineListening = "listening; the broker is ready"
	lineProxy     = "telegram: calls to Telegram go through a proxy from the environment"
	lineStopped   = "stopped"
	// lineNoCheck: the broker is a build from the source, so it never asks
	// GitHub for a newer release (DESIGN.md section 15).
	lineNoCheck = "the check for a newer release is off: this is a build from the source"
	// lineCheckRuns: the broker is a release build (SEALTAP_E2E_BROKER_BIN).
	// Its first check would come 10 minutes after the start, after the
	// end of the test, so it never reaches GitHub.
	lineCheckRuns = "the check for a newer release runs: it asks GitHub 10 minutes after the start"
)

// startBroker starts sealtap broker, and waits until it is ready. The port
// of its listen address was free a moment before, but another program can
// take it in between; then the broker stops, and the test starts it again
// with another port.
func (e *env) startBroker(t *testing.T) {
	t.Helper()
	brokerEnv := append([]string{
		"CREDENTIALS_DIRECTORY=" + filepath.Join(e.dir, "creds"),
		"HTTPS_PROXY=http://" + e.tg.proxyAddr,
		"SSL_CERT_FILE=" + e.tg.caFile,
		"SSL_CERT_DIR=" + e.tg.caDir,
	}, goraceEnv()...)
	for try := 1; ; try++ {
		// A next broker (nextBroker) keeps the address, so sealtap
		// ssh-agent and the clients reach it as before.
		if try > 1 || e.brokerAddr == "" {
			e.brokerAddr = freeAddress(t)
		}
		e.writeBrokerConfig(t)
		for _, c := range []*client{e.laptop, e.ci, e.old} {
			e.writeClientConfig(t, c)
		}
		p := e.start(t, e.brokerProgram, "", brokerEnv, nil, "broker", "--config", filepath.Join(e.dir, "etc", "broker.toml"))
		if p.stderr.waitOrEnd(t, p.name, e.brokerProgram.brokerSays(lineListening)) {
			e.broker = p
			break
		}
		p.wait(t)
		if try == 3 || !p.stderr.has("address already in use") {
			t.Fatalf("%s did not start; its log:\n%s", p.name, redact(p.stderr.text()))
		}
	}
	if !e.broker.stderr.has(lineProxy) || !e.broker.stderr.has("proxy_host="+e.tg.proxyAddr) {
		t.Errorf("the broker does not log that it calls Telegram through the fake proxy; its log:\n%s",
			redact(e.broker.stderr.text()))
	}
	wantCheck := lineNoCheck
	if e.brokerProgram.isRelease() {
		wantCheck = lineCheckRuns
	}
	if wantCheck = e.brokerProgram.brokerSays(wantCheck); !e.broker.stderr.has(wantCheck) {
		t.Errorf("the broker does not log %q; its log:\n%s", wantCheck, redact(e.broker.stderr.text()))
	}
}

// freeAddress returns an address on the loopback interface with a port
// that is free now, outside the range of ports that the kernel and Docker
// give out by themselves (net.ipv4.ip_local_port_range), as in the tests
// of sealtap broker.
func freeAddress(t *testing.T) string {
	t.Helper()
	low, high := int64(10000), int64(32768)
	if data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		if f := strings.Fields(string(data)); len(f) == 2 {
			lo, err1 := strconv.ParseInt(f[0], 10, 64)
			hi, err2 := strconv.ParseInt(f[1], 10, 64)
			switch {
			case err1 != nil || err2 != nil:
			case lo-10000 >= 1000:
				low, high = 10000, lo
			case 65535-hi >= 1000:
				low, high = hi+1, 65536
			default:
				low, high = 0, 0
			}
		}
	}
	for range 200 {
		addr := "127.0.0.1:0"
		if high > low {
			n, err := rand.Int(rand.Reader, big.NewInt(high-low))
			if err != nil {
				t.Fatal(err)
			}
			addr = "127.0.0.1:" + strconv.FormatInt(low+n.Int64(), 10)
		}
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
		if err != nil {
			continue // in use
		}
		addr = ln.Addr().String()
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		return addr
	}
	t.Fatal("found no free port for the broker")
	return ""
}

// startAgent starts sealtap ssh-agent of c on its default socket,
// $XDG_RUNTIME_DIR/sealtap/agent.sock, and waits until it listens. A
// sealtap also listens on the default socket of nodkey (DESIGN.md section
// 15).
func (e *env) startAgent(t *testing.T, c *client) {
	t.Helper()
	runtimeDir, pr := filepath.Join(c.home, "run"), run.client
	c.socket = filepath.Join(runtimeDir, pr.name(), "agent.sock")
	c.sockets = []string{c.socket}
	lines := []string{"the SSH agent listens on " + c.socket + "; set SSH_AUTH_SOCK to this path for ssh"}
	if !pr.isOld() {
		old := filepath.Join(runtimeDir, "nodkey", "agent.sock")
		c.sockets = append(c.sockets, old)
		lines = append(lines, "the SSH agent also listens on "+old+", the socket of nodkey, the old name of sealtap")
	}
	agentEnv := append([]string{"HOME=" + c.home, "XDG_RUNTIME_DIR=" + runtimeDir}, goraceEnv()...)
	c.agent = e.startClient(t, c, pr, "", agentEnv, "ssh-agent")
	// The agent of laptop starts before nextBroker, and first asks a broker
	// after it.
	c.agent.broker = run.broker
	for _, line := range lines {
		c.agent.stderr.wait(t, c.agent.name, pr.says(line))
	}
}

// stopAgent stops sealtap ssh-agent of c with SIGTERM, as systemd does, and
// checks that it ends as DESIGN.md section 15 says.
func (e *env) stopAgent(t *testing.T, c *client) {
	t.Helper()
	c.agent.signal(t, syscall.SIGTERM)
	if code := c.agent.wait(t); code != 128+int(syscall.SIGTERM) {
		t.Errorf("%s ended with %d, want to die of SIGTERM", c.agent.name, code)
	}
	if last, want := c.agent.stderr.last(), run.client.says("stopped by SIGTERM (exit 143)"); last != want {
		t.Errorf("the last line of %s is %q, want %q", c.agent.name, redact(last), want)
	}
	for _, socket := range c.sockets {
		if fileExists(socket) {
			t.Errorf("%s left its socket %s", c.agent.name, socket)
		}
		if !fileExists(socket + ".lock") {
			t.Errorf("the lock file of %s, %s.lock, is gone; it stays after the agent ends", c.agent.name, socket)
		}
	}
}

// writeSSHConfig writes the ssh config of laptop, and its known_hosts: ssh
// knows each target by its name (HostKeyAlias), also web-3, which the
// broker does not know. ssh uses no key file, only the agent. The config
// keeps ssh away from the files of the user who runs the test: -F skips
// ~/.ssh/config, and the known_hosts files and the key files are named.
func (e *env) writeSSHConfig(t *testing.T) {
	t.Helper()
	dir := filepath.Join(e.dir, "ssh")
	var known, cfg strings.Builder
	for _, name := range allTargets() {
		known.WriteString(name + " " + string(ssh.MarshalAuthorizedKey(e.hostKeys[name])))
		fmt.Fprintf(&cfg, "Host %s\n\tHostName 127.0.0.1\n\tPort %d\n\tHostKeyAlias %s\n", name, e.targets.ports[name], name)
	}
	writeFile(t, filepath.Join(dir, "known_hosts"), []byte(known.String()))
	fmt.Fprintf(&cfg, "Host *\n"+
		"\tIdentityFile %s\n"+ // no such file: no key file, only the agent
		"\tUserKnownHostsFile %s\n"+
		"\tGlobalKnownHostsFile /dev/null\n"+
		"\tStrictHostKeyChecking yes\n"+
		"\tCheckHostIP no\n"+
		"\tUpdateHostKeys no\n"+
		"\tBatchMode yes\n"+
		"\tPreferredAuthentications publickey\n"+
		"\tControlMaster no\n"+
		"\tControlPath none\n"+
		"\tForwardAgent no\n"+
		"\tConnectTimeout 20\n"+
		"\tLogLevel ERROR\n",
		filepath.Join(dir, "no-such-key"), filepath.Join(dir, "known_hosts"))
	e.sshConfig = filepath.Join(dir, "config")
	writeFile(t, e.sshConfig, []byte(cfg.String()))
}

// reason returns s, a claimed reason of a case, and keeps it: claimed text
// may be shown only in a message and the audit log (searchClaimed).
func (e *env) reason(s string) string {
	e.reasons = append(e.reasons, s)
	return s
}

// sshEnv returns the environment of ssh and git on c: SSH_AUTH_SOCK is the
// socket of its sealtap ssh-agent, and SEALTAP_REASON the reason.
func (c *client) sshEnv(reason string, more ...string) []string {
	return c.env(append([]string{"SSH_AUTH_SOCK=" + c.socket, c.reasonVar + "=" + reason}, more...)...)
}

// wrapped returns argv run by the wrapper, whose own arguments hold the
// second canary twice: as the value of an option with a secret name, and
// as a word of its own. sealtap ssh-agent sends the command line of the
// wrapper to the broker as claimed text, when the wrapper is one of the
// first 3 parents of ssh.
func (e *env) wrapped(argv ...string) []string {
	return append([]string{e.self, wrapperArg, "--api-token=" + e.canary2, e.canary2, "--"}, argv...)
}

// ssh starts ssh on c as user to host, through the wrapper, with the
// command "echo e2e-ok".
func (e *env) ssh(t *testing.T, c *client, user, host, reason string) *proc {
	t.Helper()
	return e.procs.start(t, "ssh "+user+"@"+host, filepath.Join(c.home, "work"), c.sshEnv(reason), nil,
		e.wrapped(e.sshPath, "-F", e.sshConfig, user+"@"+host, "echo", "e2e-ok")...)
}

// git starts git on laptop with args in dir, through the wrapper. git runs ssh with
// the config of laptop.
func (e *env) git(t *testing.T, dir, reason string, args ...string) *proc {
	t.Helper()
	gitEnv := e.laptop.sshEnv(reason,
		"GIT_SSH_COMMAND="+shellQuote(e.sshPath)+" -F "+shellQuote(e.sshConfig),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=dev", "GIT_AUTHOR_EMAIL=dev@example.com",
		"GIT_COMMITTER_NAME=dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		"LC_ALL=C",
	)
	return e.procs.start(t, "git "+args[0], dir, gitEnv, nil, e.wrapped(append([]string{e.gitPath}, args...)...)...)
}

// shellQuote quotes s for sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// readFile reads the file at path.
func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test.
	if err != nil {
		t.Fatal(err)
	}
	return data
}
