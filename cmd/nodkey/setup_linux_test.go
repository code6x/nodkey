package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/setup"
	"github.com/code6x/nodkey/internal/transport"
)

// TestSetupNeedsRootAndHardening: without root, or when core dumps cannot
// be turned off, nothing is looked at.
func TestSetupNeedsRootAndHardening(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		env        setupEnv
	}{
		{"no root", "must run as root", setupEnv{uid: 1000, harden: func() error { return nil }}},
		{"no hardening", "core dumps", setupEnv{harden: func() error { return errors.New("core dumps are on") }}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.env.host = func() *setup.Host { t.Error("the setup looked at the host"); return nil }
			for _, args := range [][]string{{"broker", "--check"}, {"key", "deploy"}} {
				var stdout, stderr bytes.Buffer
				code := runSetup(args, &stdout, &stderr, tt.env)
				if code != exitFailure || stdout.Len() != 0 || !strings.Contains(stderr.String(), tt.want) {
					t.Errorf("%s: exit code %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
				}
			}
		})
	}
}

// TestRunProgram: the value on stdin comes back; the text of a failed
// program does not, and too much output fails.
func TestRunProgram(t *testing.T) {
	script := func(text string) string {
		p := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+text+"\n"), 0o700); err != nil { //nolint:gosec // G306: a program of the test.
			t.Fatal(err)
		}
		return p
	}
	if out, err := runProgram(script("cat"), nil, []byte("value")); err != nil || string(out) != "value" {
		t.Errorf("%q, %v", out, err)
	}
	out, err := runProgram(script("cat; cat >&2; exit 3"), nil, []byte("made-up-canary"))
	if err == nil || out != nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("a failed program: %q, %v", out, err)
	}
	if _, err := runProgram(script("head -c 2000000 /dev/zero"), nil, nil); err == nil {
		t.Error("too much output passed")
	}
	if _, err := systemRun("no-such-program-of-nodkey", nil, nil); err == nil {
		t.Error("a program that is not there ran")
	}
}

func TestConsoleClose(t *testing.T) {
	_, tty := openPTY(t)
	c, err := openConsole(tty, func(int) { t.Error("exit") })
	if err != nil {
		t.Fatal(err)
	}
	c.close()
	c.close()
	if !echoes(t, tty) {
		t.Error("the terminal does not show input at the end")
	}
	if _, err := openConsole(os.Stdin, nil); err == nil && !isTerminal(os.Stdin) {
		t.Error("a console without a terminal")
	}
}

func TestRunAsNeverRoot(t *testing.T) {
	if _, err := runAs(setup.User{}, "/bin/true", nil, "/", nil); err == nil || !strings.Contains(err.Error(), "must not be root") {
		t.Errorf("%v", err)
	}
}

// TestFirstConfigLoads: the config that the setup writes passes the checks
// of the broker, with and without a client and a store.
func TestFirstConfigLoads(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/nodkey.service")
	e := newBrokerEnv(t, brokerOptions{})
	files := filepath.Join(e.dir, "first")
	if err := os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	_, pin, err := transport.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"known_hosts": "",
		"a.toml":      setup.FirstConfig{Listen: netip.MustParseAddrPort("10.0.0.5:7743"), UserID: 7}.Text(),
		"b.toml": setup.FirstConfig{Listen: netip.MustParseAddrPort("[fd00::5]:7743"), UserID: 7,
			ClientName: "my.laptop", ClientPin: pin, BWS: true}.Text(),
	} {
		if err := os.WriteFile(filepath.Join(files, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := config.ReadBrokerFiles(filepath.Join(files, "a.toml"), files); err != nil {
		t.Error(err)
	}
	b, err := config.ReadBrokerFiles(filepath.Join(files, "b.toml"), files)
	if err != nil {
		t.Fatal(err)
	}
	if b.Clients["my.laptop"].Pin != pin || b.Stores["main"].Type != config.StoreBWS || b.Telegram.UserID != 7 ||
		b.Listen.String() != "[fd00::5]:7743" || len(b.Access) != 1 {
		t.Errorf("%+v", b)
	}
}

// TestReadAsBroker: "~/" in the config is the home of the user of the broker,
// as in its unit, so root finds the status file of the running broker.
func TestReadAsBroker(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/nodkey.service")
	e := newBrokerEnv(t, brokerOptions{})
	replaceConfig(t, e, "audit_log = \""+e.auditPath+"\"", "audit_log = \"~/audit.jsonl\"")
	for _, tt := range []struct {
		name, want string
		found      bool
		err        error
	}{
		{"the user is there", "/var/lib/nodkey/audit.jsonl", true, nil},
		{"no user yet", "/root/audit.jsonl", false, nil},
		{"the user is not known", "/root/audit.jsonl", true, errors.New("made up")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", "/root")
			cfg, err := readAsBroker(func(name string) (setup.User, bool, error) {
				if name != "nodkey" {
					t.Errorf("looked up %q", name)
				}
				return setup.User{UID: 990, Home: "/var/lib/nodkey"}, tt.found, tt.err
			})(e.cfgPath)
			if err != nil || cfg.AuditLog != tt.want {
				t.Errorf("got %+v, %v, want %s", cfg, err, tt.want)
			}
		})
	}
}

// TestSetupTodo: the end of the setup says that every step is done only when
// that is so.
func TestSetupTodo(t *testing.T) {
	done := setup.Step{Name: "config", State: setup.Done}
	port := setup.Step{Name: "firewall", State: setup.Different, Optional: true, Detail: "every address can reach the port", Fix: "load the rules", Docs: "docs"}
	unit := setup.Step{Name: "unit", State: setup.Missing, Fix: "copy it", Docs: "docs"}
	const every, needed, left = "Every step of the setup is done.", "Every step that the broker needs is done.", "Still to do, in this order:"
	for _, tt := range []struct {
		name  string
		steps []setup.Step
		want  []string // in this order
		not   []string
	}{
		{"all is done", []setup.Step{done}, []string{every, "A last test"}, []string{needed, left, "optional", "start the broker"}},
		{"only the firewall is left", []setup.Step{done, port}, []string{needed, "A last test", "Not done, and optional:", "firewall (optional): every address can reach the port", "fix: load the rules"},
			[]string{every, left, "start the broker"}},
		{"a step that the broker needs is left", []setup.Step{unit, done, port}, []string{left, "unit", "firewall (optional)", "start the broker", "Then a last test"}, []string{every, needed}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeTodo(tt.steps, &out, func(s string) { out.WriteString(s + "\n") }); err != nil {
				t.Fatal(err)
			}
			rest := out.String()
			for _, want := range tt.want {
				_, after, ok := strings.Cut(rest, want)
				if !ok {
					t.Fatalf("no %q at its place in:\n%s", want, out.String())
				}
				rest = after
			}
			for _, not := range tt.not {
				if strings.Contains(out.String(), not) {
					t.Errorf("%q is in:\n%s", not, out.String())
				}
			}
		})
	}
}

// TestCallTelegram: the token goes only into the address, no redirect is
// followed, and no error holds the token.
func TestCallTelegram(t *testing.T) {
	path, body := "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		path, body = r.URL.Path, string(data)
		if strings.HasSuffix(path, "/move") {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "answer")
	}))
	token := []byte("made-up-canary")
	status, data, err := callTelegram(srv.URL, token, "getMe", []byte("{}"))
	if err != nil || status != http.StatusOK || string(data) != "answer" || path != "/botmade-up-canary/getMe" || body != "{}" {
		t.Errorf("%d %q %v; path %q, body %q", status, data, err, path, body)
	}
	if status, _, err := callTelegram(srv.URL, token, "move", nil); err != nil || status != http.StatusFound || path == "/other" {
		t.Errorf("a redirect: %d %v, path %q", status, err, path)
	}
	srv.Close()
	if _, _, err := callTelegram(srv.URL, token, "getMe", nil); err == nil || strings.Contains(err.Error(), "canary") {
		t.Errorf("%v", err)
	}
}

// TestSetupKeyLongPublicKey: the public key of a key that was made by hand
// is printed whole, also a long one.
func TestSetupKeyLongPublicKey(t *testing.T) {
	line := "ssh-rsa " + strings.Repeat("A", 2800)
	if got := keyLine(line); got != line {
		t.Errorf("a line of %d characters became %d", len(line), len(got))
	}
	if got := keyLine("a\x1b[31m\nb"); strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("control characters stay: %q", got)
	}
}
