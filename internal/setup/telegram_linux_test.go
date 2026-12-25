package setup

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/doctor"
	"github.com/code6x/nodkey/internal/transport"
)

const (
	stranger = `{"update_id":1,"message":{"text":"/start","from":{"id":666,"first_name":"Mallory"},"chat":{"id":666,"type":"private"}}},`
	owner    = `{"update_id":2,"message":{"text":"CODE","from":{"id":5550001,"first_name":"Ann\u001b[2J","username":"ann"},"chat":{"id":5550001,"type":"private"}}}`
)

// telegramHost is a new machine with a person who has a bot, and no bws.
func telegramHost(t *testing.T) (f *fakeHost, token string) {
	t.Helper()
	f = newHost(t)
	f.Interactive = true
	if err := os.MkdirAll(f.Root+"/var/lib", 0o750); err != nil {
		t.Fatal(err)
	}
	token = "123456:" + strings.ReplaceAll(canary(), "-", "_") + "_0123456789"
	f.botToken, f.updates = token, stranger+owner
	f.tokens = []string{token}
	return f, token
}

func testPin(t *testing.T) string {
	t.Helper()
	_, pin, err := transport.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return pin.String()
}

func TestMakeTelegramAndConfig(t *testing.T) {
	f, token := telegramHost(t)
	pin := testPin(t)
	wrong := strings.Replace(token, "123456:", "9:", 1)
	f.tokens = []string{"no token", wrong, token}
	f.answers = []string{"n", // no bws
		"y",     // the bot
		"", "y", // the code, the person
		"192.0.2.1", "203.0.113.7", "n", "10.0.0.5", // the address
		"lap top", "laptop", "sha256:x", "laptop", pin}
	// A pin that is none asks for the name again; three tries in all.
	f.answers = slices.Delete(f.answers, 8, 9)
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		c := f.Doctor.CredDir
		return &config.Broker{TLSKey: c + "/broker-tls-key", Telegram: config.Telegram{TokenFile: c + "/telegram-token"}}, nil
	}
	said, err := f.make(Options{})
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	got := f.read("/etc/nodkey/broker.toml")
	for _, want := range []string{"listen = \"10.0.0.5:7743\"\n", "user_id = 5550001\n", "# root: runuser -u nodkey -- nodkey broker check\n", "[client.\"laptop\"]\npin = \"" + pin + "\"\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\n[store.") {
		t.Error("the config has a store without a token")
	}
	if !strings.Contains(said, "run as root: runuser -u nodkey -- nodkey broker check") {
		t.Errorf("no command for the check in %q", said)
	}
	if fi, err := os.Stat(f.Root + stateDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the state directory: %v, %v", fi, err)
	}
	if f.read("/etc/nodkey/known_hosts") != "" {
		t.Error("known_hosts is not empty")
	}
	if q := strings.Join(f.questions, "\n"); !strings.Contains(q, "@my_bot (My") || !strings.Contains(q, "user ID 5550001") || strings.Contains(q, "\x1b") {
		t.Errorf("the questions are %q", q)
	}
	all := f.everything(said)
	if strings.Contains(all, token) || strings.Contains(all, wrong) {
		t.Fatal("a token is in the output, an argument or a file")
	}
	if _, creds := doctor.ParseUnit(f.read(unitPath)); creds["telegram-token"] == "" {
		t.Error("the unit does not load the token")
	}
	// The second run asks nothing, does not call Telegram, and changes
	// nothing.
	before := f.snapshot()
	f.calls = nil
	if said, err := f.make(Options{}); err != nil || said != "" || f.snapshot() != before || strings.Contains(strings.Join(f.calls, "\n"), "telegram ") {
		t.Errorf("the second run: %q, %v, %q", said, err, f.calls)
	}
}

// TestNoConfig: without a sure user ID and address, no config is written.
func TestNoConfig(t *testing.T) {
	other := strings.ReplaceAll(owner, "5550001", "777")
	for _, tt := range []struct {
		name, wantErr string
		answers       []string // after the one about the bot
		change        func(f *fakeHost)
	}{
		{"only a stranger wrote", "", []string{"", "", ""}, func(f *fakeHost) { f.updates = strings.TrimSuffix(stranger, ",") }},
		{"skipped", "", []string{"skip"}, nil},
		{"the owner says no", "", []string{"", "n"}, nil},
		{"the code in a group", "", []string{"", "", ""}, func(f *fakeHost) { f.updates = strings.Replace(owner, `"private"`, `"group"`, 1) }},
		{"the code for another person", "", []string{"", "", ""}, func(f *fakeHost) {
			f.updates = strings.Replace(owner, `"chat":{"id":5550001`, `"chat":{"id":1`, 1)
		}},
		{"the code from two people", "two people", []string{""}, func(f *fakeHost) { f.updates = owner + "," + other }},
		{"another program polls", "another program", []string{""}, func(f *fakeHost) { f.status = 409 }},
		{"Telegram has a problem", "status 500", []string{""}, func(f *fakeHost) { f.status = 500 }},
		{"the broker runs", "systemctl stop nodkey", nil, func(f *fakeHost) { f.state = "active" }},
		{"the broker starts again and again", "systemctl stop nodkey", nil, func(f *fakeHost) { f.state = "activating" }},
		{"no address", "no address for the broker", []string{"", "y", "0.0.0.0", "127.0.0.1", "x"}, nil},
		{"a public address", "no more input", []string{"", "y", "203.0.113.7", ""}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, token := telegramHost(t)
			if tt.change != nil {
				tt.change(f)
			}
			f.answers = append([]string{"n", "y"}, tt.answers...)
			said, err := f.make(Options{})
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("%v, want %q", err, tt.wantErr)
			}
			if _, err := os.Lstat(f.Root + "/etc/nodkey/broker.toml"); err == nil {
				t.Error("a config was written")
			}
			if err != nil {
				said += err.Error()
			}
			if strings.Contains(f.everything(said), token) {
				t.Error("the token is in the output, an argument or a file")
			}
			if f.state != "inactive" && strings.Contains(strings.Join(f.calls, "\n"), "getUpdates") {
				t.Error("the setup read the messages while the broker runs")
			}
		})
	}
}

// TestBrokerStartsDuringTheSetup: the setup must not read the messages when
// the broker started while the person sent the code.
func TestBrokerStartsDuringTheSetup(t *testing.T) {
	f, _ := telegramHost(t)
	f.answers = []string{"n", "y", "", "y"}
	line := f.Line
	f.Line = func(q string) (string, error) {
		if strings.HasPrefix(q, "Press Enter") {
			f.state = "active"
		}
		return line(q)
	}
	if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "systemctl stop nodkey") || strings.Contains(strings.Join(f.calls, "\n"), "getUpdates") {
		t.Errorf("%v, calls %q", err, f.calls)
	}
}

// TestMakeTelegramStoresNothing: a bot that the owner does not know.
func TestMakeTelegramStoresNothing(t *testing.T) {
	f, token := telegramHost(t)
	f.tokens = []string{token, token, token}
	f.answers = []string{"n", "n", "", "no"}
	if _, err := f.make(Options{}); err == nil || slices.Contains(f.names(credDir), "telegram-token.cred") {
		t.Errorf("%v, or the token was stored", err)
	}
}

// TestNtfyNeedsNoBot: a config with ntfy is never asked for a bot.
func TestNtfyNeedsNoBot(t *testing.T) {
	f, _ := telegramHost(t)
	f.write("/etc/nodkey/broker.toml", "x = 1\n", 0o644)
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{TLSKey: f.Doctor.CredDir + "/broker-tls-key", Ntfy: &config.Ntfy{}}, nil
	}
	if _, err := f.make(Options{}); err != nil || len(f.tokens) != 1 || len(f.questions) != 0 {
		t.Errorf("%v, questions %q", err, f.questions)
	}
}
