package doctor

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"sealtap.dev/sealtap/internal/release"
	"sealtap.dev/sealtap/internal/version"
)

type fakeProber struct {
	keys     int
	warnings []string
	err      error
}

func (f fakeProber) Probe(context.Context, string) (int, []string, error) {
	return f.keys, f.warnings, f.err
}

type fakeInfo struct{ mode fs.FileMode }

func (f fakeInfo) Name() string       { return "agent.sock" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

func rel(t *testing.T, s string) version.Release {
	t.Helper()
	r, ok := version.ParseRelease(s)
	if !ok {
		t.Fatal(s)
	}
	return r
}

// goodClient returns a ClientEnv in which every check passes.
func goodClient(t *testing.T) ClientEnv {
	return ClientEnv{
		Version: "0.3.0",
		Lookup: func(context.Context, version.Release) (release.Info, error) {
			return release.Info{Newest: rel(t, "0.3.0")}, nil
		},
		ConfigPath: "/home/agent/.config/sealtap/client.toml",
		Load:       func(string) (Prober, error) { return fakeProber{keys: 2}, nil },
		SSHVersion: func() (string, error) { return "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13", nil },
		Getenv: func(k string) string {
			return map[string]string{"SSH_AUTH_SOCK": "/run/user/1000/sealtap/agent.sock"}[k]
		},
		Socket:     "/run/user/1000/sealtap/agent.sock",
		SocketText: "$XDG_RUNTIME_DIR/sealtap/agent.sock",
		Lstat:      func(string) (fs.FileInfo, error) { return fakeInfo{mode: fs.ModeSocket}, nil },
	}
}

// result returns the result of the check name.
func result(t *testing.T, r Report, name string) Result {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q", name)
	return Result{}
}

func TestClientAllPass(t *testing.T) {
	r := Run(ClientChecks(t.Context(), goodClient(t)))
	if !r.OK() {
		t.Fatalf("not OK: %+v", r.Checks)
	}
	if d := result(t, r, "ssh agent").Detail; d != "the socket of sealtap ssh-agent" {
		t.Errorf("ssh agent detail %q", d)
	}
}

func TestClientOffline(t *testing.T) {
	env := goodClient(t)
	env.Lookup = nil
	r := Run(ClientChecks(t.Context(), env))
	if d := result(t, r, "version").Detail; !strings.Contains(d, "no check for a newer release") {
		t.Errorf("version detail %q", d)
	}
}

func TestClientNewerRelease(t *testing.T) {
	env := goodClient(t)
	env.Lookup = func(context.Context, version.Release) (release.Info, error) {
		return release.Info{Newest: rel(t, "0.4.0")}, nil
	}
	res := result(t, Run(ClientChecks(t.Context(), env)), "version")
	if res.Status != OK || !strings.Contains(res.Detail, "sealtap 0.4.0") ||
		!strings.Contains(res.Detail, "run sealtap update as root (docs/setup.md section 2)") {
		t.Errorf("version %+v", res)
	}
}

// TestClientPaused: a paused broker is a FAIL that says so, and not that
// the pin or the network is wrong.
func TestClientPaused(t *testing.T) {
	env := goodClient(t)
	env.Load = func(string) (Prober, error) { return fakeProber{err: pausedErr{}}, nil }
	r := Run(ClientChecks(t.Context(), env))
	for _, c := range r.Checks {
		if c.Status != Fail {
			continue
		}
		if !strings.Contains(c.What, "it is paused") || !strings.Contains(c.Fix, "/resume") {
			t.Errorf("check %+v", c)
		}
		return
	}
	t.Error("no check failed")
}

type pausedErr struct{}

func (pausedErr) Error() string { return "paused" }
func (pausedErr) Paused() bool  { return true }

// TestClientFails makes each check of the client fail, and checks that
// each FAIL is complete: what, why, the fix and the docs section.
func TestClientFails(t *testing.T) {
	tests := []struct {
		name   string
		check  string
		change func(*ClientEnv)
		what   string
		skips  []string
	}{
		{"lookup fails", "version", func(e *ClientEnv) {
			e.Lookup = func(context.Context, version.Release) (release.Info, error) {
				return release.Info{}, errors.New("no answer from GitHub")
			}
		}, "cannot check for a newer release", nil},
		{"security release", "version", func(e *ClientEnv) {
			e.Lookup = func(context.Context, version.Release) (release.Info, error) {
				return release.Info{Newest: rel(t, "0.3.1"), Security: []release.Security{{Version: rel(t, "0.3.1")}}}, nil
			}
		}, "0.3.1", nil},
		{"no home", "config", func(e *ClientEnv) { e.ConfigPath = "" }, "home directory",
			[]string{"broker", "broker version"}},
		{"no config", "config", func(e *ClientEnv) {
			e.Load = func(string) (Prober, error) { return nil, fs.ErrNotExist }
		}, "not exist", []string{"broker", "broker version"}},
		{"bad config", "config", func(e *ClientEnv) {
			e.Load = func(string) (Prober, error) { return nil, errors.New("config x: broker_pin: is missing") }
		}, "broker_pin", []string{"broker", "broker version"}},
		{"broker down", "broker", func(e *ClientEnv) {
			e.Load = func(string) (Prober, error) {
				return fakeProber{err: errors.New("cannot connect to the broker at 192.0.2.1:8443")}, nil
			}
		}, "cannot connect", []string{"broker version"}},
		{"versions differ", "broker version", func(e *ClientEnv) {
			e.Load = func(string) (Prober, error) {
				return fakeProber{warnings: []string{"warning: the broker runs sealtap 0.2.0, which is older"}}, nil
			}
		}, "the broker runs sealtap 0.2.0", nil},
		{"no ssh", "ssh", func(e *ClientEnv) {
			e.SSHVersion = func() (string, error) { return "", os.ErrNotExist }
		}, "cannot run ssh", nil},
		{"not openssh", "ssh", func(e *ClientEnv) {
			e.SSHVersion = func() (string, error) { return "Dropbear", nil }
		}, "not OpenSSH", nil},
		{"old openssh", "ssh", func(e *ClientEnv) {
			e.SSHVersion = func() (string, error) { return "OpenSSH_8.8p1", nil }
		}, "older than 8.9", nil},
		{"no SSH_AUTH_SOCK", "ssh agent", func(e *ClientEnv) {
			e.Getenv = func(string) string { return "" }
		}, "not set", nil},
		{"no socket", "ssh agent", func(e *ClientEnv) {
			e.Lstat = func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist }
		}, "not a socket", nil},
		{"a file, not a socket", "ssh agent", func(e *ClientEnv) {
			e.Lstat = func(string) (fs.FileInfo, error) { return fakeInfo{}, nil }
		}, "not a socket", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := goodClient(t)
			tt.change(&env)
			r := Run(ClientChecks(t.Context(), env))
			res := result(t, r, tt.check)
			if res.Status != Fail || !strings.Contains(res.What, tt.what) {
				t.Fatalf("check %q: %+v, want FAIL with %q", tt.check, res, tt.what)
			}
			checkProblem(t, &Problem{What: res.What, Why: res.Why, Fix: res.Fix, Docs: res.Docs})
			// A fix that updates sealtap says "as root", never sudo, and
			// points to how to get a root shell (AGENTS.md).
			if strings.Contains(res.Fix, "sealtap update") &&
				(!strings.Contains(res.Fix, "as root") || !strings.Contains(res.Fix, "docs/setup.md section 2") || strings.Contains(res.Fix, "sudo")) {
				t.Errorf("check %q: fix %q, want as root and docs/setup.md section 2, without sudo", tt.check, res.Fix)
			}
			for _, s := range tt.skips {
				if st := result(t, r, s).Status; st != Skip {
					t.Errorf("check %q: %s, want skip", s, st)
				}
			}
			for _, c := range r.Checks {
				if c.Status == Fail && c.Name != tt.check {
					t.Errorf("check %q failed too", c.Name)
				}
			}
			if r.OK() {
				t.Error("OK() with a FAIL")
			}
		})
	}
}

// TestClientOldSocket: the default socket of the old name, nodkey, is OK,
// and the detail names the new path. Where sealtap ssh-agent does not serve
// it, as on macOS, it is a socket as any other.
func TestClientOldSocket(t *testing.T) {
	env := goodClient(t)
	env.OldSocket = "/run/user/1000/nodkey/agent.sock"
	env.Getenv = func(k string) string { return map[string]string{"SSH_AUTH_SOCK": env.OldSocket}[k] }
	res := result(t, Run(ClientChecks(t.Context(), env)), "ssh agent")
	if res.Status != OK || !strings.HasPrefix(res.Detail, "the socket of nodkey, the old name of sealtap") ||
		!strings.Contains(res.Detail, `set SSH_AUTH_SOCK to "/run/user/1000/sealtap/agent.sock"`) {
		t.Errorf("ssh agent %+v", res)
	}
	none := env
	none.OldSocket = ""
	if res := result(t, Run(ClientChecks(t.Context(), none)), "ssh agent"); !strings.HasPrefix(res.Detail, "SSH_AUTH_SOCK is not the default socket") {
		t.Errorf("no old socket: %+v", res)
	}
	// It must be a socket, as any other.
	env.Lstat = func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist }
	if res := result(t, Run(ClientChecks(t.Context(), env)), "ssh agent"); res.Status != Fail {
		t.Errorf("no socket there: %+v", res)
	}
}

// TestClientConfigNote: the config check shows the note about a config
// that no command uses, when the config loads and when it does not.
func TestClientConfigNote(t *testing.T) {
	env := goodClient(t)
	env.ConfigNote = "warning: two client configs"
	res := result(t, Run(ClientChecks(t.Context(), env)), "config")
	if res.Status != OK || res.Detail != env.ConfigPath+"; "+env.ConfigNote {
		t.Errorf("config %+v", res)
	}
	env.Load = func(string) (Prober, error) { return nil, fs.ErrNotExist }
	res = result(t, Run(ClientChecks(t.Context(), env)), "config")
	if res.Status != Fail || !strings.HasSuffix(res.What, "; "+env.ConfigNote) {
		t.Errorf("a config that does not load: %+v", res)
	}
}

// TestClientUnusedConfig: the config check names a config in the old
// folder that sealtap does not use, and that a nodkey which still runs on
// this machine uses it. It gives the advice to remove it only when the
// config in the new folder loads: until then, the old one may be the only
// good one.
func TestClientUnusedConfig(t *testing.T) {
	const old = "/home/agent/.config/nodkey/client.toml"
	const what = `; sealtap does not use "` + old + `", the config in the old folder, but a nodkey that still runs on this machine does`
	env := goodClient(t)
	env.UnusedConfig = old
	res := result(t, Run(ClientChecks(t.Context(), env)), "config")
	if res.Status != OK || res.Detail != env.ConfigPath+what+"; when none runs here any more, remove it, or move what you need out of it" {
		t.Errorf("config %+v", res)
	}
	for _, err := range []error{fs.ErrNotExist, errors.New("config x: broker_pin: is missing")} {
		env.Load = func(string) (Prober, error) { return nil, err }
		res = result(t, Run(ClientChecks(t.Context(), env)), "config")
		if res.Status != Fail || !strings.HasSuffix(res.What, what) || strings.Contains(res.What+res.Fix, "remove") {
			t.Errorf("a config that does not load: %+v", res)
		}
	}
}

// TestClientVersionFixKnowsNodkey: a side that runs nodkey has no sealtap
// update, so the fix for two versions says what to do there too.
func TestClientVersionFixKnowsNodkey(t *testing.T) {
	env := goodClient(t)
	env.Load = func(string) (Prober, error) {
		return fakeProber{warnings: []string{"warning: the broker runs nodkey 0.15.0, which is older"}}, nil
	}
	res := result(t, Run(ClientChecks(t.Context(), env)), "broker version")
	if res.Status != Fail || !strings.Contains(res.Fix, "a side that runs nodkey, the old name of sealtap, has no sealtap update") ||
		!strings.Contains(res.Fix, `docs/setup.md section 13, "From nodkey to sealtap"`) {
		t.Errorf("broker version %+v", res)
	}
}

func TestClientOtherSocket(t *testing.T) {
	env := goodClient(t)
	env.Getenv = func(k string) string { return map[string]string{"SSH_AUTH_SOCK": "/tmp/agent.sock"}[k] }
	res := result(t, Run(ClientChecks(t.Context(), env)), "ssh agent")
	if res.Status != OK || !strings.Contains(res.Detail, "not the default socket") {
		t.Errorf("ssh agent %+v", res)
	}
}
