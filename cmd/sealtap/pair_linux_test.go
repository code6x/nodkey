package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/client"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/pair"
	"sealtap.dev/sealtap/internal/pause"
	"sealtap.dev/sealtap/internal/transport"
)

var codePattern = regexp.MustCompile(`[0-9A-Z]{5}(-[0-9A-Z]{5}){3}`)

// pairResultOf is the end of a command.
type pairResultOf struct {
	code        int
	out, errOut string
}

// openPairing runs sealtap broker pair, and returns the code and the
// channel of the end.
func openPairing(t *testing.T, e *brokerEnv, args ...string) (string, <-chan pairResultOf) {
	t.Helper()
	pr, pw := io.Pipe()
	done := make(chan pairResultOf, 1)
	codes := make(chan string, 1)
	var all bytes.Buffer
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 4096)
		for {
			n, err := pr.Read(buf)
			all.Write(buf[:n])
			if c := codePattern.FindString(all.String()); c != "" && len(codes) == 0 {
				select {
				case codes <- c:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		var errOut bytes.Buffer
		code := run(append([]string{"broker", "pair", "--config", e.cfgPath}, args...), strings.NewReader(""), pw, &errOut)
		_ = pw.Close()
		<-read
		done <- pairResultOf{code, all.String(), errOut.String()}
	}()
	select {
	case c := <-codes:
		return c, done
	case r := <-done:
		t.Fatalf("sealtap broker pair: exit %d, stdout %q, stderr %q; the broker:\n%s", r.code, r.out, r.errOut, e.stderr.text())
	case <-time.After(brokerWait):
		t.Fatalf("no code; the broker:\n%s", e.stderr.text())
	}
	return "", nil
}

// pairClient runs sealtap pair for a new machine with its files in dir.
func pairClient(e *brokerEnv, dir, code string) <-chan pairResultOf {
	done := make(chan pairResultOf, 1)
	go func() {
		var out, errOut bytes.Buffer
		c := run([]string{"pair", "--broker", e.addr, "--config", filepath.Join(dir, "client.toml")}, strings.NewReader(code+"\n"), &out, &errOut)
		done <- pairResultOf{c, out.String(), errOut.String()}
	}()
	return done
}

func waitPair(t *testing.T, e *brokerEnv, c <-chan pairResultOf) pairResultOf {
	t.Helper()
	select {
	case r := <-c:
		return r
	case <-time.After(2 * brokerWait):
		t.Fatalf("a pairing did not end; the broker:\n%s", e.stderr.text())
		return pairResultOf{}
	}
}

// tapPairing taps the button prefix on the message n+1, and returns the
// text of the message.
func tapPairing(t *testing.T, e *brokerEnv, n int, prefix string) string {
	t.Helper()
	msgID, id := e.tg.waitAsk(n + 1)
	for range 100 {
		if !strings.Contains(e.tg.waitTapAnswer(e.tg.tap(msgID, prefix+id)), "Not ready yet") {
			return e.tg.bodies()
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("every tap came too early")
	return ""
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestPair: the whole way. A wrong code changes nothing and shows nothing
// on the phone; the right one asks once; after the tap each side has the
// pin of the other, the new client gets through and may use nothing, and
// the code does not work again.
func TestPair(t *testing.T) {
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	before := readFile(t, e.cfgPath)
	code, opener := openPairing(t, e, "web-1")
	dir := filepath.Join(e.dir, "new-client")

	wrong, err := pair.New()
	if err != nil {
		t.Fatal(err)
	}
	if r := waitPair(t, e, pairClient(e, dir, wrong.Reveal())); r.code != exitFailure || !strings.Contains(r.errOut, "tap Deny") {
		t.Fatalf("a wrong code: exit %d, stderr %q", r.code, r.errOut)
	}
	if n := e.tg.asked(); n != 0 {
		t.Fatalf("a wrong code asked the approver %d times", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "client.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a wrong code left a client config: %v", err)
	}

	joined := pairClient(e, dir, strings.ToLower(code))
	// While the phone asks, a second machine with the code is told to deny.
	e.tg.waitAsk(1)
	if r := waitPair(t, e, pairClient(e, filepath.Join(e.dir, "second"), code)); r.code != exitFailure || !strings.Contains(r.errOut, "tap Deny") ||
		e.tg.asked() != 1 {
		t.Fatalf("a second machine: exit %d, stderr %q, %d messages", r.code, r.errOut, e.tg.asked())
	}
	body := tapPairing(t, e, 0, "o:")
	key, err := transport.LoadKeyFile(filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	pin := transport.PinOf(key.Leaf)
	for _, want := range []string{"Pair a new client", "web-1", pin.String(), "exactly this pin"} {
		if !strings.Contains(body, want) {
			t.Errorf("the message does not show %q", want)
		}
	}
	r := waitPair(t, e, joined)
	if r.code != exitOK || !strings.Contains(r.out, pin.String()) || !strings.Contains(r.out, "Paired as web-1") {
		t.Fatalf("sealtap pair: exit %d, stdout %q, stderr %q", r.code, r.out, r.errOut)
	}
	if r := waitPair(t, e, opener); r.code != exitOK || !strings.Contains(r.out, "has the client web-1 now") {
		t.Fatalf("sealtap broker pair: exit %d, stdout %q, stderr %q", r.code, r.out, r.errOut)
	}

	if after := readFile(t, e.cfgPath); after != strings.TrimRight(before, "\n")+"\n\n"+clientSection("web-1", pin) {
		t.Errorf("the config changed in another way:\n%s", after)
	}
	c, err := config.LoadClient(filepath.Join(dir, "client.toml"))
	if err != nil || c.BrokerPin != e.brokerPin || c.Broker != e.addr {
		t.Fatalf("the client config: %+v, %v", c, err)
	}
	if _, err := client.Load(filepath.Join(dir, "client.toml")); err != nil {
		t.Error(err)
	}
	hc, err := transport.NewClient(e.addr, key, e.brokerPin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hc.CloseIdleConnections)
	if keys := listKeys(t, e, hc); len(keys) != 0 {
		t.Errorf("a new client may use %d keys", len(keys))
	}
	mustStatus(t, e.post(hc, api.PathSecrets, api.SecretsRequest{Secrets: []api.SecretRef{{Var: "X", Name: "github-token"}}}), http.StatusForbidden)

	// The code is used up, and no unknown key gets in any more.
	if r := waitPair(t, e, pairClient(e, filepath.Join(e.dir, "late"), code)); r.code != exitFailure {
		t.Errorf("the code worked twice: %q", r.out)
	}
	if strings.Contains(e.stderr.text(), code) || strings.Contains(readFile(t, e.auditPath), code) || strings.Contains(e.tg.bodies(), code) {
		t.Error("the code is in a log or a message")
	}
	if !strings.Contains(readFile(t, e.auditPath), `"client_pin":"`+pin.String()+`"`) {
		t.Error("the audit log does not have the pin of the new client")
	}
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
	if _, err := os.Lstat(filepath.Join(e.dir, "state", pairSocketName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket is left after the stop: %v", err)
	}
}

// TestPairBrokenNewFolder: ~/.config/sealtap is a link to a folder that is
// not there. sealtap pair stops with that path before it asks anything, and
// writes nothing into the old folder.
func TestPairBrokenNewFolder(t *testing.T) { // not parallel: it sets HOME
	home := t.TempDir()
	oldDir, newDir := filepath.Join(home, ".config", "nodkey"), filepath.Join(home, ".config", "sealtap")
	if err := errors.Join(os.MkdirAll(oldDir, 0o700), os.Symlink("missing", newDir)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	var out, errOut bytes.Buffer
	c := run([]string{"pair", "--broker", "192.0.2.10:7743"}, strings.NewReader("\n"), &out, &errOut)
	if c != exitFailure || out.Len() > 0 || !strings.Contains(errOut.String(), newDir) ||
		!strings.Contains(errOut.String(), "not a link that leads nowhere") {
		t.Errorf("exit %d, stdout %q, stderr %q", c, out.String(), errOut.String())
	}
	if files, err := os.ReadDir(oldDir); err != nil || len(files) > 0 {
		t.Errorf("the old folder has %v, %v; want it empty", files, err)
	}
}

// TestPairOldFolder: without --config, sealtap pair writes next to the files
// that the client has. With only ~/.config/nodkey, the old folder, it takes
// the key there and writes the config there, and never makes
// ~/.config/sealtap: so one client is not in two folders.
func TestPairOldFolder(t *testing.T) { // not parallel: it sets HOME
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	home := filepath.Join(e.dir, "home")
	oldDir, newDir := filepath.Join(home, ".config", "nodkey"), filepath.Join(home, ".config", "sealtap")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := transport.GenerateKeyFile(filepath.Join(oldDir, "client.key")); err != nil {
		t.Fatal(err)
	}
	key := readFile(t, filepath.Join(oldDir, "client.key"))
	t.Setenv("HOME", home)
	code, opener := openPairing(t, e, "web-1")
	done := make(chan pairResultOf, 1)
	go func() {
		var out, errOut bytes.Buffer
		c := run([]string{"pair", "--broker", e.addr}, strings.NewReader(code+"\n"), &out, &errOut)
		done <- pairResultOf{c, out.String(), errOut.String()}
	}()
	tapPairing(t, e, 0, "o:")
	if r := waitPair(t, e, done); r.code != exitOK || !strings.Contains(r.out, filepath.Join(oldDir, "client.toml")) {
		t.Fatalf("sealtap pair: exit %d, stdout %q, stderr %q", r.code, r.out, r.errOut)
	}
	if r := waitPair(t, e, opener); r.code != exitOK {
		t.Fatalf("sealtap broker pair: exit %d, stderr %q", r.code, r.errOut)
	}
	cfg, err := config.LoadClient(filepath.Join(oldDir, "client.toml"))
	if err != nil || cfg.TLSKey != filepath.Join(oldDir, "client.key") || readFile(t, cfg.TLSKey) != key {
		t.Errorf("the config %+v, %v; want the key that was there", cfg, err)
	}
	if _, err := os.Lstat(newDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is there: %v", newDir, err)
	}
	if path, err := client.ConfigPath(); err != nil || path != filepath.Join(oldDir, "client.toml") {
		t.Errorf("the commands read %q, %v", path, err)
	}

	// With a config of another broker in the old folder, the command stops
	// before it asks anything, and makes no second config in the new one.
	var out, errOut bytes.Buffer
	c := run([]string{"pair", "--broker", "192.0.2.10:7743"}, strings.NewReader("\n"), &out, &errOut)
	if c != exitFailure || !strings.Contains(errOut.String(), filepath.Join(oldDir, "client.toml")+" is there already") {
		t.Errorf("another broker: exit %d, stdout %q, stderr %q", c, out.String(), errOut.String())
	}
	if _, err := os.Lstat(newDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("another broker: %s is there: %v", newDir, err)
	}
}

// TestPairNotApproved: a Deny, a reload and a stop of the command add
// nothing on either side.
func TestPairNotApproved(t *testing.T) {
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	before := readFile(t, e.cfgPath)
	check := func(what string, joined, opener <-chan pairResultOf, dir string) {
		t.Helper()
		if r := waitPair(t, e, joined); r.code != exitFailure {
			t.Errorf("%s: sealtap pair: exit %d, stdout %q", what, r.code, r.out)
		}
		if r := waitPair(t, e, opener); r.code != exitFailure || !strings.Contains(r.errOut, "no machine was paired") {
			t.Errorf("%s: sealtap broker pair: exit %d, stderr %q", what, r.code, r.errOut)
		}
		if _, err := os.Stat(filepath.Join(dir, "client.toml")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a client config is there: %v", what, err)
		}
		if readFile(t, e.cfgPath) != before {
			t.Errorf("%s: the broker config changed", what)
		}
	}
	dir := filepath.Join(e.dir, "a")
	code, opener := openPairing(t, e, "web-1")
	joined := pairClient(e, dir, code)
	tapPairing(t, e, 0, "d:")
	check("a Deny", joined, opener, dir)

	// The code of the pairing before is of no use in the next one.
	code2, opener := openPairing(t, e, "web-1")
	if r := waitPair(t, e, pairClient(e, dir, code)); r.code != exitFailure || e.tg.asked() != 1 {
		t.Errorf("the code of an earlier pairing: exit %d, %d messages", r.code, e.tg.asked())
	}
	joined = pairClient(e, dir, code2)
	e.tg.waitAsk(2)
	if c, _, errOut := runReload(e); c != exitOK {
		t.Fatalf("reload: %s", errOut)
	}
	check("a reload", joined, opener, dir)

	// A name of the config, and a bad one.
	for name, want := range map[string]string{"laptop": "already", "a b": "the name must be"} {
		var out, errOut bytes.Buffer
		if c := run([]string{"broker", "pair", "--config", e.cfgPath, name}, strings.NewReader(""), &out, &errOut); c != exitFailure ||
			!strings.Contains(errOut.String(), want) || codePattern.MatchString(out.String()) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", name, c, out.String(), errOut.String())
		}
	}
	// A machine whose key is in the config, and one whose config pins another
	// broker key: nothing goes to the phone, and the code stays valid.
	n := e.tg.asked()
	code3, opener := openPairing(t, e, "web-1")
	for name, want := range map[string]string{"known": "is in its config already", "other": "another broker_pin"} {
		dir := filepath.Join(e.dir, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		key := filepath.Join(dir, "client.key")
		if name == "known" {
			writeTestFile(t, key, []byte(readFile(t, filepath.Join(e.dir, "client.key"))), 0o600)
		} else {
			if _, err := transport.GenerateKeyFile(key); err != nil {
				t.Fatal(err)
			}
			if err := writeClientConfig(filepath.Join(dir, "client.toml"), e.addr, key, config.Pin{1}); err != nil {
				t.Fatal(err)
			}
		}
		if r := waitPair(t, e, pairClient(e, dir, code3)); r.code != exitFailure || !strings.Contains(r.errOut, want) {
			t.Errorf("%s: exit %d, stderr %q", name, r.code, r.errOut)
		}
	}
	if e.tg.asked() != n {
		t.Error("a machine that cannot be paired asked the approver")
	}
	joined = pairClient(e, filepath.Join(e.dir, "b"), code3)
	tapPairing(t, e, n, "d:")
	check("a Deny after refusals", joined, opener, filepath.Join(e.dir, "b"))
	// A config that the broker does not use yet.
	writeTestFile(t, e.cfgPath, []byte(before+"\n# a change\n"), 0o600)
	var out, errOut bytes.Buffer
	if c := run([]string{"broker", "pair", "--config", e.cfgPath, "web-1"}, strings.NewReader(""), &out, &errOut); c != exitFailure ||
		!strings.Contains(errOut.String(), "reload first") {
		t.Errorf("a config that is not loaded: exit %d, stderr %q", c, errOut.String())
	}
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
}

// TestPairPaused: a paused broker pairs nobody. The command shows no code,
// and says how to end the pause, also when the broker cannot read the pause
// file. A pause ends an open pairing: neither side gets a pin, and /resume
// does not bring it back.
func TestPairPaused(t *testing.T) {
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	before := readFile(t, e.cfgPath)
	refused := func(what string) {
		t.Helper()
		done := make(chan pairResultOf, 1) // a pairing that opens would wait for 5 minutes
		go func() {
			var out, errOut bytes.Buffer
			c := run([]string{"broker", "pair", "--config", e.cfgPath, "web-1"}, strings.NewReader(""), &out, &errOut)
			done <- pairResultOf{c, out.String(), errOut.String()}
		}()
		if r := waitPair(t, e, done); r.code != exitFailure || r.out != "" || strings.Count(r.errOut, "\n") != 1 ||
			!strings.Contains(r.errOut, "sends /resume to the bot") {
			t.Errorf("%s: exit %d, %d bytes on stdout, stderr %q", what, r.code, len(r.out), r.errOut)
		}
	}

	// While the phone asks.
	dir := filepath.Join(e.dir, "a")
	code, opener := openPairing(t, e, "web-1")
	joined := pairClient(e, dir, code)
	e.tg.waitAsk(1)
	e.tg.say("/pause")
	if r := waitPair(t, e, joined); r.code != exitFailure || !strings.Contains(r.errOut, "run sealtap broker pair NAME again") ||
		strings.Contains(r.errOut, "pause") {
		t.Errorf("sealtap pair: exit %d, stderr %q", r.code, r.errOut)
	}
	if r := waitPair(t, e, opener); r.code != exitFailure || !strings.Contains(r.errOut, "sends /resume to the bot") {
		t.Errorf("sealtap broker pair: exit %d, stderr %q", r.code, r.errOut)
	}
	e.tg.waitAlert("PAUSED. The broker refuses every request from now on. 1 waiting request(s) denied")
	refused("paused")
	writeTestFile(t, e.auditPath+pause.Suffix, []byte("not a state"), 0o600)
	e.restart()
	refused("a pause file that cannot be read")

	if got := e.tg.resume(); got != "Resumed. The broker takes requests again." {
		t.Fatalf("the press on Resume: %q", got)
	}
	n := e.tg.asked()
	code2, opener := openPairing(t, e, "web-1")
	if r := waitPair(t, e, pairClient(e, dir, code)); r.code != exitFailure || e.tg.asked() != n {
		t.Errorf("the code from before the pause: exit %d, %d new messages", r.code, e.tg.asked()-n)
	}
	// Before a machine has used the code.
	e.tg.say("/pause")
	if r := waitPair(t, e, opener); r.code != exitFailure || !strings.Contains(r.errOut, "sends /resume to the bot") {
		t.Errorf("sealtap broker pair with no machine: exit %d, stderr %q", r.code, r.errOut)
	}
	if r := waitPair(t, e, pairClient(e, dir, code2)); r.code != exitFailure || !strings.Contains(r.errOut, "still waits") {
		t.Errorf("sealtap pair while paused: exit %d, stderr %q", r.code, r.errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "client.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a client config is there: %v", err)
	}
	if readFile(t, e.cfgPath) != before {
		t.Error("the broker config changed")
	}
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
}

// TestPairPrint: with --print, the config stays as it is.
func TestPairPrint(t *testing.T) {
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	before := readFile(t, e.cfgPath)
	code, opener := openPairing(t, e, "--print", "web.1")
	joined := pairClient(e, filepath.Join(e.dir, "a"), code)
	tapPairing(t, e, 0, "o:")
	if r := waitPair(t, e, joined); r.code != exitOK {
		t.Fatalf("sealtap pair: exit %d, stderr %q", r.code, r.errOut)
	}
	if r := waitPair(t, e, opener); r.code != exitOK || !strings.Contains(r.out, "[client.\"web.1\"]\npin = \"sha256:") {
		t.Errorf("sealtap broker pair --print: exit %d, stdout %q, stderr %q", r.code, r.out, r.errOut)
	}
	if readFile(t, e.cfgPath) != before {
		t.Error("--print changed the config")
	}
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
}

// TestPairPullgate: the old recipe of pullgate writes the config, and the
// person names it by another path, such as /etc/nodkey/broker.toml on a host
// that was moved. Then sealtap broker pair does not change it.
func TestPairPullgate(t *testing.T) { // not parallel: it sets variables
	oldConfigs, oldFolders := managedConfigs, pullgateBrokers
	t.Cleanup(func() { managedConfigs, pullgateBrokers = oldConfigs, oldFolders })
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	link := filepath.Join(t.TempDir(), "etc")
	if err := os.Symlink(filepath.Dir(e.cfgPath), link); err != nil {
		t.Fatal(err)
	}
	recipe := t.TempDir()
	managedConfigs = []string{filepath.Join(recipe, "broker.toml"), filepath.Join(link, filepath.Base(e.cfgPath))}
	pullgateBrokers = []string{filepath.Join(recipe, "sealtap-broker"), recipe}
	before := readFile(t, e.cfgPath)
	code, opener := openPairing(t, e, "web-1")
	joined := pairClient(e, filepath.Join(e.dir, "a"), code)
	tapPairing(t, e, 0, "o:")
	if r := waitPair(t, e, joined); r.code != exitOK {
		t.Fatalf("sealtap pair: exit %d, stderr %q", r.code, r.errOut)
	}
	if r := waitPair(t, e, opener); r.code != exitOK || !strings.Contains(r.out, "This command does not change the config") {
		t.Errorf("sealtap broker pair: exit %d, stdout %q, stderr %q", r.code, r.out, r.errOut)
	}
	if readFile(t, e.cfgPath) != before {
		t.Error("it changed the config that the recipe writes")
	}
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
}

// TestPairManInTheMiddle: someone who ends the TLS connection of the client
// and opens one of their own to the broker gets nothing from either side.
func TestPairManInTheMiddle(t *testing.T) {
	e := startListening(t, brokerOptions{})
	e.stderr.wait(t, lineListening)
	code, opener := openPairing(t, e, "web-1")
	keyFile := filepath.Join(e.dir, "middle.key")
	if _, err := transport.GenerateKeyFile(keyFile); err != nil {
		t.Fatal(err)
	}
	middle, err := transport.LoadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// It passes the proof of the client on, and an answer back.
	fake, err := transport.NewServer(middle, nil, http.NotFoundHandler(), nil)
	if err != nil {
		t.Fatal(err)
	}
	refused := make(chan error, 1)
	if _, err := fake.OpenPairing(func(w http.ResponseWriter, r *http.Request, _ transport.PairPeer) {
		req, err := transport.ReadJSON[pair.Request](w, r)
		if err != nil {
			return
		}
		_, _, err = transport.SendPair(r.Context(), e.addr, middle, func(config.Pin) ([]byte, error) { return req.Proof, nil })
		refused <- err
		_ = transport.WriteJSON(w, http.StatusOK, pair.Answer{Name: "web-1", Proof: req.Proof}) // the client's own proof, reflected
	}); err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = fake.Serve(ln) }()
	t.Cleanup(func() { _ = fake.Close() })

	dir := filepath.Join(e.dir, "victim")
	var out, errOut bytes.Buffer
	if c := run([]string{"pair", "--broker", ln.Addr().String(), "--config", filepath.Join(dir, "client.toml")},
		strings.NewReader(code+"\n"), &out, &errOut); c != exitFailure || !strings.Contains(errOut.String(), "did not prove") {
		t.Errorf("the client with a person in the middle: exit %d, stderr %q", c, errOut.String())
	}
	var pe *transport.PairError
	if err := <-refused; !errors.As(err, &pe) || pe.Status != http.StatusForbidden {
		t.Errorf("the broker with a person in the middle: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "client.toml")); !errors.Is(err, os.ErrNotExist) || e.tg.asked() != 0 {
		t.Errorf("a client config (%v) or %d messages", err, e.tg.asked())
	}
	e.signal(syscall.SIGINT)
	if r := waitPair(t, e, opener); r.code != exitFailure {
		t.Errorf("sealtap broker pair after a stop: exit %d", r.code)
	}
	e.mustExit(exitOK)
}

// TestPairUsage: wrong usage, and files that are there already.
func TestPairUsage(t *testing.T) {
	dir := privateTestDir(t)
	cfg := filepath.Join(dir, "client.toml")
	try := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		c := run(args, strings.NewReader("no code\n"), &out, &errOut)
		return c, errOut.String()
	}
	for _, args := range [][]string{{"pair"}, {"pair", "--broker", "192.0.2.10"}, {"pair", "--broker", "192.0.2.10:7743\n"},
		{"pair", "--broker", "192.0.2.10:7743", "THE-CODE"}, {"broker", "pair"}, {"broker", "pair", "a", "b"}} {
		if c, e := try(args...); c != exitUsage || strings.Count(e, "\n") != 1 || strings.Contains(e, "THE-CODE") {
			t.Errorf("%q: exit %d, stderr %q", args, c, e)
		}
	}
	if c, e := try("pair", "--broker", "192.0.2.10:7743", "--config", cfg); c != exitFailure || !strings.Contains(e, "not a pairing code") {
		t.Errorf("a text that is no code: exit %d, stderr %q", c, e)
	}
	if err := writeClientConfig(cfg, "192.0.2.10:7743", filepath.Join(dir, "client.key"), config.Pin{1}); err != nil {
		t.Fatal(err)
	}
	if c, e := try("pair", "--broker", "192.0.2.11:7743", "--config", cfg); c != exitFailure || !strings.Contains(e, "never replaces") {
		t.Errorf("a config of another broker: exit %d, stderr %q", c, e)
	}
	if err := writeClientConfig(cfg, "192.0.2.10:7743", filepath.Join(dir, "client.key"), config.Pin{2}); err == nil {
		t.Error("writeClientConfig replaced a file")
	}
}

// TestAddClientReloadRefused: when the broker refuses the new config, the
// old one comes back.
func TestAddClientReloadRefused(t *testing.T) {
	e := newBrokerEnv(t, brokerOptions{})
	t.Setenv("CREDENTIALS_DIRECTORY", filepath.Join(e.dir, "creds"))
	before := readFile(t, e.cfgPath)
	cfg, err := config.ReadBroker(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	add := func(section string, pin config.Pin, reload func() error) error {
		return addClient(e.cfgPath, cfg, "web-1", pin, section, reload)
	}
	pin := config.Pin{9}
	calls := 0
	err = add(clientSection("web-1", pin), pin, func() error {
		if calls++; calls == 1 {
			return errors.New("refused")
		}
		return nil
	})
	if err == nil || calls != 2 || !strings.Contains(err.Error(), "the old config is back, and the broker uses it") || readFile(t, e.cfgPath) != before {
		t.Errorf("a refused reload: %v", err)
	}
	// The broker does not answer: nobody knows which config it uses.
	err = add(clientSection("web-1", pin), pin, func() error { return errors.New("no answer") })
	if err == nil || !strings.Contains(err.Error(), "restart it") || readFile(t, e.cfgPath) != before {
		t.Errorf("no answer to both reloads: %v", err)
	}
	// The file changes during the reload: it stays, and the error says so.
	err = add(clientSection("web-1", pin), pin, func() error {
		writeTestFile(t, e.cfgPath, []byte(before+"\n"+clientSection("web-1", config.Pin{7})), 0o600)
		return errors.New("refused")
	})
	if !errors.Is(err, errStillAdded) || !strings.Contains(readFile(t, e.cfgPath), "web-1") {
		t.Errorf("a file that changed during the reload: %v", err)
	}
	writeTestFile(t, e.cfgPath, []byte(before), 0o600)
	// A section that does more than add the client is never written.
	err = add(clientSection("web-1", pin)+clientSection("web-2", config.Pin{8}), pin, func() error { t.Error("a reload"); return nil })
	if err == nil || readFile(t, e.cfgPath) != before {
		t.Errorf("a section with two clients: %v", err)
	}
	// Nor is one over a file that changed.
	writeTestFile(t, e.cfgPath, []byte(before+"# more\n"), 0o600)
	if err := add(clientSection("web-1", pin), pin, func() error { t.Error("a reload"); return nil }); err == nil {
		t.Error("the new section replaced a config that changed")
	}
}
