package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/transport"
)

// runReload runs sealtap broker reload for the config of e.
func runReload(e *brokerEnv, extra ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	args := append([]string{"broker", "reload", "--config", e.cfgPath, "--timeout", "30s"}, extra...)
	code = run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

// reloadStatusFile returns the path of the reload status file of the
// broker of e, as reloadStatusPath gives it for the config of e.
func (e *brokerEnv) reloadStatusFile() string {
	return filepath.Join(filepath.Dir(e.auditPath), reloadStatusName)
}

// listKeys asks the broker for the keys of the client, with c.
func listKeys(t *testing.T, e *brokerEnv, c *http.Client) []api.Key {
	t.Helper()
	a := e.post(c, api.PathKeys, api.KeysRequest{})
	mustStatus(t, a, http.StatusOK)
	ans, err := api.ReadAnswer[api.KeysAnswer](bytes.NewReader(a.body))
	if err != nil {
		t.Fatal(err)
	}
	return ans.Keys
}

// TestBrokerReadyAfterStatus: when the broker logs that it is ready, the
// reload status file of this start is there, so sealtap broker reload works
// (issue #261). A file that the last process left does not count.
func TestBrokerReadyAfterStatus(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{}, seamStatusAtReady)
	check := func(which string) {
		t.Helper()
		e.stderr.wait(t, lineListening)
		if !e.stderr.has(lineStatusAtReady) {
			t.Fatalf("%s: the ready line came before the status file; the log:\n%s", which, e.stderr.text())
		}
		if code, out, errOut := runReload(e); code != exitOK {
			t.Fatalf("%s: reload after the ready line: exit %d, stdout %q, stderr %q", which, code, out, errOut)
		}
	}
	check("the first start")
	e.signal(syscall.SIGTERM)
	if code := e.waitExit(); code != exitOK {
		t.Fatalf("SIGTERM: exit %d; the log:\n%s", code, e.stderr.text())
	}
	if _, err := os.Lstat(e.reloadStatusFile()); err != nil {
		t.Fatalf("no file of the last process: %v", err)
	}
	e.start(seamStatusAtReady)
	check("the second start")
}

// TestBrokerReload: sealtap broker reload sends SIGHUP and exits 0 only
// when the broker loaded the config that is in the file. An invalid config
// and a change that needs a restart are refused: the command exits 1 with
// the reason, the broker logs why and goes on with the old config. A new
// config takes effect at once; a client with a new pin cannot use its open
// connection; each reload that the broker took has a config_reloaded entry.
func TestBrokerReload(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	c := e.httpClient()
	orig, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	write := func(cfg string) { writeTestFile(t, e.cfgPath, []byte(cfg), 0o600) }
	if n := len(listKeys(t, e, c)); n != 1 {
		t.Fatalf("%d keys at the start, want 1", n)
	}

	// The same config: loaded.
	code, out, errOut := runReload(e)
	if code != exitOK || !strings.Contains(out, "the broker loaded the new config") || errOut != "" {
		t.Fatalf("reload: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	// A config that does not parse: the command says why, and sends no
	// signal. SIGHUP by hand: the broker refuses it, logs why, and goes on
	// with the old config.
	write(string(orig) + "\n[client.bad]\npin = \"not-a-pin\"\n")
	code, out, errOut = runReload(e)
	if code != exitFailure || out != "" || !strings.Contains(errOut, "[client.bad] pin") ||
		strings.Count(errOut, "\n") != 1 {
		t.Fatalf("reload of an invalid config: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	e.signal(syscall.SIGHUP)
	e.stderr.wait(t, "sealtap broker: refused the new config; the broker goes on with the config it has")
	if !e.running() {
		t.Fatal("SIGHUP stopped the broker")
	}
	if n := len(listKeys(t, e, c)); n != 1 {
		t.Fatalf("%d keys after a refused reload, want 1", n)
	}

	// The reload command and a direct SIGHUP both reject an escaping
	// credential path with the same reason as startup and broker check.
	write(strings.Replace(string(orig), "${CREDENTIALS_DIRECTORY}/ssh-deploy",
		"${CREDENTIALS_DIRECTORY}/../ssh-deploy", 1))
	code, out, errOut = runReload(e)
	if code != exitFailure || out != "" || !strings.Contains(errOut, escapingPathReason) {
		t.Fatalf("reload with an escaping credential path: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	e.signal(syscall.SIGHUP)
	e.stderr.wait(t, escapingPathReason)
	if n := len(listKeys(t, e, c)); n != 1 {
		t.Fatalf("%d keys after a refused credential path reload, want 1", n)
	}

	// A config that parses, but names a key file that is not there: the
	// broker refuses it, and the command exits 1 with the reason.
	write(strings.Replace(string(orig), "/ssh-deploy\"", "/ssh-missing\"", 1))
	code, out, errOut = runReload(e)
	if code != exitFailure || out != "" || !strings.Contains(errOut, "the broker refused the new config") ||
		!strings.Contains(errOut, "[key.deploy]") || strings.Count(errOut, "\n") != 1 {
		t.Fatalf("reload of a missing key file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if n := len(listKeys(t, e, c)); n != 1 {
		t.Fatalf("%d keys after a refused reload, want 1", n)
	}

	// A change that needs a restart: refused.
	write(strings.Replace(string(orig), "listen = ", "listen = \"192.0.2.1:7000\"\n# ", 1))
	code, _, errOut = runReload(e)
	if code != exitFailure || !strings.Contains(errOut, "listen: is changed, and a reload cannot change it") {
		t.Fatalf("reload of a new listen address: exit %d, stderr %q", code, errOut)
	}

	// Other wait times: loaded. With another approver in the same change:
	// refused, and the broker goes on with the config it has.
	section := "[telegram]\n"
	if !strings.Contains(string(orig), section) {
		t.Fatalf("the test config has no %q", section)
	}
	times := strings.Replace(string(orig), section, section+"timeout = \"10m\"\nssh_timeout = \"15s\"\n", 1)
	write(times)
	if code, out, errOut = runReload(e); code != exitOK || !strings.Contains(out, "the broker loaded the new config") {
		t.Fatalf("reload of other wait times: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	other := regexp.MustCompile(`(?m)^user_id = \d+$`).ReplaceAllString(times, "user_id = 7999999")
	if other == times {
		t.Fatal("the test config has no user_id line")
	}
	write(strings.Replace(other, "timeout = \"10m\"", "timeout = \"5m\"", 1))
	code, _, errOut = runReload(e)
	if code != exitFailure || !strings.Contains(errOut, "[telegram]: is changed, and a reload cannot change it") {
		t.Fatalf("reload of a wait time and another approver: exit %d, stderr %q", code, errOut)
	}

	// The key is removed: the client sees it at once.
	cut := strings.Index(string(orig), "[key.deploy]")
	write(string(orig[:cut]))
	if code, out, errOut = runReload(e); code != exitOK {
		t.Fatalf("reload without the key: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if n := len(listKeys(t, e, c)); n != 0 {
		t.Fatalf("%d keys after the key was removed, want 0", n)
	}

	// The client gets a new pin: its open connection is refused.
	pin, err := transport.GenerateKeyFile(filepath.Join(e.dir, "client2.key"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^(\[client\.laptop\]\npin = )"[^"]*"`)
	write(re.ReplaceAllString(string(orig), `${1}"`+pin.String()+`"`))
	if code, out, errOut = runReload(e); code != exitOK {
		t.Fatalf("reload with a new pin: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if a := e.post(c, api.PathKeys, api.KeysRequest{}); a.err == nil && a.status != http.StatusForbidden {
		t.Fatalf("the old key of the client got status %d after its pin changed", a.status)
	}
	if a := e.post(e.httpClient(), api.PathKeys, api.KeysRequest{}); a.err == nil {
		t.Fatalf("a new connection with the old key got status %d", a.status)
	}

	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
	got := eventNames(e.auditEntries())
	if n := countOf(got, "config_reloaded"); n != 4 {
		t.Errorf("%d config_reloaded entries, want 4: %q", n, got)
	}
}

// TestBrokerReloadRestoresPins tests a refusal after the server took the
// new pins. The service refuses a client with too many SSH keys.
func TestBrokerReloadRestoresPins(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	orig, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	newKeyFile := filepath.Join(e.dir, "client2.key")
	pin, err := transport.GenerateKeyFile(newKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := transport.LoadKeyFile(newKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^(\[client\.laptop\]\npin = )"[^"]*"`)
	pinned := re.ReplaceAllString(string(orig), "${1}"+fmt.Sprintf("%q", pin.String()))
	if pinned == string(orig) || !strings.Contains(pinned, pin.String()) {
		t.Fatal("the test did not write the new pin of [client.laptop]; fix the pattern for the test config")
	}
	var cfg strings.Builder
	cfg.WriteString(pinned)
	// The config already gives laptop one key. Add MaxKeys distinct keys
	// so loading their files succeeds and the service rejects the count.
	for i := range api.MaxKeys {
		name := fmt.Sprintf("extra-%d", i)
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		block, err := ssh.MarshalPrivateKey(private, "")
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(e.dir, "creds", name), pem.EncodeToMemory(block), 0o600)
		fmt.Fprintf(&cfg, "\n[key.%s]\nfile = \"${CREDENTIALS_DIRECTORY}/%s\"\nclients = [\"laptop\"]\nask = \"always\"\n", name, name)
	}
	writeTestFile(t, e.cfgPath, []byte(cfg.String()), 0o600)

	code, out, errOut := runReload(e)
	want := fmt.Sprintf("broker: [client.laptop] may use more than %d keys", api.MaxKeys)
	if code != exitFailure || out != "" || !strings.Contains(errOut, want) {
		t.Fatalf("reload: exit %d, stdout %q, stderr %q, want refusal from the service", code, out, errOut)
	}

	c, err := transport.NewClient(e.addr, newKey, e.brokerPin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	if a := e.post(c, api.PathKeys, api.KeysRequest{}); a.err == nil {
		t.Fatalf("a new connection with the refused pin got HTTP %d", a.status)
	}
	e.stderr.wait(t, "transport: refused a client key that no [client.*] section pins")
	if n := len(listKeys(t, e, e.httpClient())); n != 1 {
		t.Fatalf("the old pin returned %d keys, want 1", n)
	}

	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
	if n := countOf(eventNames(e.auditEntries()), "config_reloaded"); n != 0 {
		t.Errorf("a refused reload wrote %d config_reloaded entries, want 0", n)
	}
}

// countOf counts s in list.
func countOf(list []string, s string) int {
	n := 0
	for _, x := range list {
		if x == s {
			n++
		}
	}
	return n
}

// TestBrokerReloadNoBroker: without a running broker, sealtap broker reload
// sends no signal and exits 1 with the reason: when the status file is
// missing, and when the process in it is not the broker that wrote it.
func TestBrokerReloadNoBroker(t *testing.T) {
	t.Parallel()
	e := newBrokerEnv(t, brokerOptions{})
	code, out, errOut := runReload(e)
	if code != exitFailure || out != "" || !strings.Contains(errOut, "is missing: the broker does not run") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	// A status file of this test process, with another start time: the
	// signal would go to the wrong process.
	start, err := procStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(reloadStatus{PID: os.Getpid(), Start: start + 1, Result: reloadStarted,
		ConfigSHA256: strings.Repeat("0", 64)})
	if err != nil {
		t.Fatal(err)
	}
	status := e.reloadStatusFile()
	writeTestFile(t, status, data, 0o600)
	code, _, errOut = runReload(e)
	if code != exitFailure || !strings.Contains(errOut, "does not run any more") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	// A symbolic link is refused.
	if err := os.Rename(status, status+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(status+".real", status); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = runReload(e); code != exitFailure || !strings.Contains(errOut, "cannot read") {
		t.Fatalf("a link: exit %d, stderr %q", code, errOut)
	}
}

// TestRunningSum: the setup sees which config the running broker uses. A
// change of listen waits for a restart: a reload refuses it.
func TestRunningSum(t *testing.T) {
	// The config of the broker names credentials, and this process reads it too.
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/sealtap.service")
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	read := func() *config.Broker {
		t.Helper()
		cfg, err := config.ReadBroker(e.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	old := read()
	want := func(when string, cfg *config.Broker, sum string, runs bool) {
		t.Helper()
		pid := 0
		if runs {
			pid = e.cmd.Process.Pid
		}
		if s, p, err := runningSum(cfg); s != sum || p != pid || err != nil {
			t.Errorf("%s: got %q, %d, %v; want %q, %d", when, s, p, err, sum, pid)
		}
	}
	want("at the start", old, old.Sum, true)

	data, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, e.cfgPath, bytes.Replace(data, []byte(old.Listen.String()), []byte("127.0.0.1:1"), 1), 0o600)
	next := read()
	if next.Sum == old.Sum || next.Listen == old.Listen {
		t.Fatal("the config is the same")
	}
	want("after a change of listen", next, old.Sum, true)
	if code, _, errOut := runReload(e); code == exitOK || !strings.Contains(errOut, "listen: is changed") || !strings.Contains(errOut, "restart the broker") {
		t.Errorf("a reload with another listen: exit %d, %q", code, errOut)
	}
	want("after the reload", next, old.Sum, true)

	e.signal(syscall.SIGTERM)
	if code := e.waitExit(); code != exitOK {
		t.Fatalf("SIGTERM: exit %d", code)
	}
	want("after the stop", next, "", false)
	for _, data := range []string{"", "{}"} {
		writeTestFile(t, e.reloadStatusFile(), []byte(data), 0o600)
		if s, pid, err := runningSum(next); s != "" || pid != 0 || err == nil || err.Error() != e.reloadStatusFile()+" is not a status file of the broker" {
			t.Errorf("a file with %q: got %q, %d, %v", data, s, pid, err)
		}
	}
	if err := os.Remove(e.reloadStatusFile()); err != nil {
		t.Fatal(err)
	}
	want("without a file", next, "", false)
}

// TestBrokerReloadUsage: wrong usage is one line and exit 64.
func TestBrokerReloadUsage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"--timeout", "0s"}, {"--timeout", "2h"}, {"--nope"}} {
		var out, errOut bytes.Buffer
		code := run(append([]string{"broker", "reload"}, args...), strings.NewReader(""), &out, &errOut)
		if code != exitUsage || strings.Count(errOut.String(), "\n") != 1 || out.Len() != 0 {
			t.Errorf("%q: exit %d, stderr %q", args, code, errOut.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"broker", "reload", "--help"}, strings.NewReader(""), &out, &bytes.Buffer{}); code != exitOK ||
		!strings.HasPrefix(out.String(), "Usage: sealtap broker reload") {
		t.Errorf("--help: exit %d, %q", code, out.String())
	}
}

// TestBrokerReloadDuringTap: a request that waits for a tap while a reload
// gives its secret another store item is denied after the tap: no value
// is fetched, and the audit log records the deny.
func TestBrokerReloadDuringTap(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	c := e.httpClient()
	orig, err := os.ReadFile(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	res := make(chan brokerAnswer, 1)
	go func() { res <- e.post(c, api.PathSecrets, secretsRequest("TOKEN", "github-token")) }()
	msgID, requestID := e.tg.waitAsk(1)
	other := "00000000-0000-4000-8000-000000000001"
	writeTestFile(t, e.cfgPath, []byte(strings.Replace(string(orig), idGitHub, other, 1)), 0o600)
	if code, out, errOut := runReload(e); code != exitOK {
		t.Fatalf("reload: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for try := 1; ; try++ {
		answer := e.tg.waitTapAnswer(e.tg.tap(msgID, "o:"+requestID))
		if !strings.Contains(answer, "Not ready yet") {
			break
		}
		if try == 100 {
			t.Fatal("every tap came too early")
		}
	}
	a := <-res
	mustStatus(t, a, http.StatusForbidden)
	e.stderr.wait(t, "broker: a reload of the config took away what an approved request uses; the request is denied")
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
	got := eventNames(e.auditEntries())
	// The request entry is written with its decision, after the tap.
	want := []string{"broker_started", "config_reloaded", "request", "decision:approve_once", "denied:not_allowed",
		"broker_stopped"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("audit entries:\n%q\nwant:\n%q", got, want)
	}
}
