package client

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/audit"
)

const defaultConfig = "/nonexistent/client.toml"

func defaultConfigPath() (string, error) { return defaultConfig, nil }

// envOf returns a getenv with only SEALTAP_CONFIG, set to value when it is
// not "".
func envOf(value string) func(string) string {
	return func(name string) string {
		if name == ConfigVar {
			return value
		}
		return ""
	}
}

// TestChooseConfig: --config wins over SEALTAP_CONFIG, and SEALTAP_CONFIG
// wins over the default file. An empty SEALTAP_CONFIG counts as not set. A
// relative path is an error that says the reason first, and names the
// path and what gave it.
func TestChooseConfig(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, flag, env, path string
		source                ConfigSource
	}{
		{"default", "", "", defaultConfig, FromDefault},
		{"variable", "", "/etc/team.toml", "/etc/team.toml", FromVar},
		{"flag", "/srv/a.toml", "", "/srv/a.toml", FromFlag},
		{"the flag wins", "/srv/a.toml", "/etc/team.toml", "/srv/a.toml", FromFlag},
	} {
		got, err := ChooseConfig(c.flag, envOf(c.env), defaultConfigPath)
		if err != nil || got.Path != c.path || got.Source != c.source {
			t.Errorf("%s: %+v, %v; want %s from %v", c.name, got, err, c.path, c.source)
		}
	}
	for _, c := range []struct{ flag, env, from string }{
		{"team.toml", "", "--config"},
		{"./team.toml", "/etc/team.toml", "--config"},
		{"", "team.toml", "SEALTAP_CONFIG"},
		{"", "~/team.toml", "SEALTAP_CONFIG"},
	} {
		_, err := ChooseConfig(c.flag, envOf(c.env), func() (string, error) {
			t.Fatal("the default was read")
			return "", nil
		})
		path := c.flag + c.env
		if c.flag != "" {
			path = c.flag
		}
		if err == nil || !strings.HasPrefix(err.Error(), "the client config must be an absolute path") ||
			!strings.Contains(err.Error(), `"`+path+`"`) || !strings.Contains(err.Error(), "(from "+c.from+")") {
			t.Errorf("flag %q, variable %q: %v", c.flag, c.env, err)
		}
	}
	noHome := errors.New("no home")
	if _, err := ChooseConfig("", envOf(""), func() (string, error) { return "", noHome }); !errors.Is(err, noHome) {
		t.Errorf("without a home directory: %v", err)
	}
}

// loadSpy returns a load that records each path and always fails.
func loadSpy(paths *[]string) func(string) (*Broker, error) {
	return func(path string) (*Broker, error) {
		*paths = append(*paths, path)
		return nil, errors.New("config " + path + ": test: no broker")
	}
}

// configCase is how a test chooses the config: the flag and the variable.
type configCase struct {
	name, flag, env, want string
}

var configCases = []configCase{
	{"default", "", "", defaultConfig},
	{"variable", "", "/etc/team.toml", "/etc/team.toml"},
	{"flag", "/srv/a.toml", "", "/srv/a.toml"},
	{"the flag wins", "/srv/a.toml", "/etc/team.toml", "/srv/a.toml"},
}

func (c configCase) args() []string {
	if c.flag == "" {
		return nil
	}
	return []string{"--config", c.flag}
}

func (c configCase) environ() []string {
	if c.env == "" {
		return []string{"HOME=/home/dev"}
	}
	return []string{"HOME=/home/dev", ConfigVar + "=" + c.env}
}

// clientCommands runs each client command with a load that records the
// path, the environment env, and args after the arguments that each
// command needs. It returns the exit code of each.
func clientCommands(t *testing.T, env []string, args []string) map[string]struct {
	code   int
	stderr string
	paths  []string
} {
	t.Helper()
	out := make(map[string]struct {
		code   int
		stderr string
		paths  []string
	})
	record := func(name string, code int, stderr string, paths []string) {
		out[name] = struct {
			code   int
			stderr string
			paths  []string
		}{code, stderr, paths}
	}
	{
		var paths []string
		r := testRunner(nil, env, &fakeExec{})
		r.load = loadSpy(&paths)
		code, stderr := runIn(t.Context(), r, slices.Concat([]string{"--secret", "GH_TOKEN=github-token"}, args,
			[]string{"--", self(t)})...)
		record("run", code, stderr, paths)
	}
	{
		var paths []string
		g := testGranter(nil, env)
		g.load = loadSpy(&paths)
		code, stderr := grantIn(t.Context(), g, slices.Concat([]string{"--key", "deploy", "--user", "deploy",
			"--host", "web-1", "--for", "15m"}, args)...)
		record("ssh-grant", code, stderr, paths)
	}
	{
		var paths []string
		g := testGranter(nil, env)
		g.load = loadSpy(&paths)
		code, _, stderr := preIn(t.Context(), g, slices.Concat([]string{"--cancel", "AAAAAAAAAAAAAAAAAAAAAA"}, args)...)
		record("preapprove", code, stderr, paths)
	}
	{
		var paths []string
		r := testAgentRunner(nil, t.TempDir())
		r.load = loadSpy(&paths)
		r.getenv = func(name string) string {
			if name == "XDG_RUNTIME_DIR" {
				return shortTempDir(t)
			}
			return lookupEnv(env, name)
		}
		var stderr bytes.Buffer
		code := r.run(t.Context(), args, &stderr)
		record("ssh-agent", code, stderr.String(), paths)
	}
	return out
}

// TestClientCommandsChooseTheConfig: sealtap run, ssh-grant, preapprove
// and ssh-agent read the config of --config, else of SEALTAP_CONFIG, else
// the default file. An error of the config says what chose it.
func TestClientCommandsChooseTheConfig(t *testing.T) {
	for _, c := range configCases {
		t.Run(c.name, func(t *testing.T) {
			for name, got := range clientCommands(t, c.environ(), c.args()) {
				if got.code != exitUnavailable || !slices.Equal(got.paths, []string{c.want}) {
					t.Errorf("%s: exit %d, loaded %q; want 69 and %q; stderr %q", name, got.code, got.paths, c.want, got.stderr)
				}
				if c.want != defaultConfig && !strings.Contains(got.stderr, "(from ") {
					t.Errorf("%s: the error does not say what chose the config: %q", name, got.stderr)
				}
			}
		})
	}
}

// TestClientCommandsRefuseARelativeConfig: a relative path in --config or
// SEALTAP_CONFIG is refused before any file is read: exit 69, and the last
// line says the reason first and names the path.
func TestClientCommandsRefuseARelativeConfig(t *testing.T) {
	for _, c := range []struct {
		args, env []string
		from      string
	}{
		{[]string{"--config", "team.toml"}, []string{"HOME=/home/dev"}, "--config"},
		{nil, []string{"HOME=/home/dev", ConfigVar + "=team.toml"}, "SEALTAP_CONFIG"},
	} {
		for name, got := range clientCommands(t, c.env, c.args) {
			last := lastLine(got.stderr)
			if got.code != exitUnavailable || len(got.paths) != 0 ||
				!strings.HasPrefix(last, "sealtap: the client config must be an absolute path, not \"team.toml\" (from "+c.from+")") {
				t.Errorf("%s from %s: exit %d, loaded %q, last line %q", name, c.from, got.code, got.paths, last)
			}
		}
	}
}

// TestClientCommandsConfigUsage: --config twice or with no path is a
// usage error of one line, exit 64, and nothing is read.
func TestClientCommandsConfigUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--config", "/a.toml", "--config", "/b.toml"},
		{"--config="},
		{"--config", ""},
	} {
		for name, got := range clientCommands(t, []string{"HOME=/home/dev"}, args) {
			if got.code != exitUsage || len(got.paths) != 0 || !strings.Contains(got.stderr, "--config") ||
				strings.Count(got.stderr, "\n") != 1 {
				t.Errorf("%s %q: exit %d, loaded %q, stderr %q", name, args, got.code, got.paths, got.stderr)
			}
		}
	}
}

// TestPluginConfig: the agent-browser plugin takes --config FILE in its
// args, and never reads SEALTAP_CONFIG: agent-browser may run it with the
// environment of its daemon. Any other argument is refused.
func TestPluginConfig(t *testing.T) {
	t.Setenv(ConfigVar, "/etc/team.toml")
	req := []byte(`{"protocol":"` + PluginProtocol + `","type":"credential.resolve","capability":"credential.read",` +
		`"request":{"itemRef":"` + testItem + `","url":"https://example.com/sign-in"}}`)
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, defaultConfig},
		{[]string{"--config", "/srv/a.toml"}, "/srv/a.toml"},
		{[]string{"--config=/srv/a.toml"}, "/srv/a.toml"},
		{[]string{"-config", "/srv/a.toml"}, "/srv/a.toml"},
	} {
		var paths []string
		r := pluginRunner{load: loadSpy(&paths), configPath: defaultConfigPath, notDumpable: hideNothing}
		var stdout, stderr bytes.Buffer
		code := r.run(t.Context(), c.args, bytes.NewReader(req), &stdout, &stderr)
		if code != exitOK || !slices.Equal(paths, []string{c.want}) || !strings.Contains(stdout.String(), "test: no broker") {
			t.Errorf("%q: exit %d, loaded %q, stdout %q", c.args, code, paths, stdout.String())
		}
	}
	for _, args := range [][]string{
		{"--config"}, {"--config="}, {"--config", "/a.toml", "--config", "/b.toml"}, {"--config", "/a.toml", "x"},
		{"x"}, {"--socket", "/a"}, {"config", "/a.toml"},
	} {
		var paths []string
		r := pluginRunner{load: loadSpy(&paths), configPath: defaultConfigPath, notDumpable: hideNothing}
		var stdout, stderr bytes.Buffer
		code := r.run(t.Context(), args, bytes.NewReader(req), &stdout, &stderr)
		if code != exitUsage || len(paths) != 0 || stdout.Len() != 0 || strings.Count(stderr.String(), "\n") != 1 {
			t.Errorf("%q: exit %d, loaded %q, stdout %q, stderr %q", args, code, paths, stdout.String(), stderr.String())
		}
	}
	var paths []string
	r := pluginRunner{load: loadSpy(&paths), configPath: defaultConfigPath, notDumpable: hideNothing}
	var stdout, stderr bytes.Buffer
	_ = r.run(t.Context(), []string{"--config", "team.toml"}, bytes.NewReader(req), &stdout, &stderr)
	if len(paths) != 0 || !strings.Contains(stdout.String(), "the client config must be an absolute path") {
		t.Errorf("a relative --config: loaded %q, stdout %q", paths, stdout.String())
	}
}

// TestRunPassesTheConfigOn: the command that sealtap run starts gets the
// path of the config only when --config or SEALTAP_CONFIG chose it, in
// NODKEY_CONFIG and never in SEALTAP_CONFIG (TestRunPassesTheOldNamesOn).
// With the default file, its environment is as it was.
func TestRunPassesTheConfigOn(t *testing.T) {
	t.Parallel()
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce)
	b := tb.client(t)
	for _, c := range []struct {
		name  string
		args  []string
		env   []string
		want  string // NODKEY_CONFIG of the command; "" for none
		fixed bool   // sealtap try run
	}{
		{"try run", nil, []string{"HOME=/home/dev", "SEALTAP_CONFIG=/etc/team.toml"}, "", true},
		{"default", nil, []string{"HOME=/home/dev"}, "", false},
		{"variable", nil, []string{"HOME=/home/dev", "SEALTAP_CONFIG=/etc/team.toml"}, "/etc/team.toml", false},
		{"flag", []string{"--config", "/srv/a.toml"}, []string{"HOME=/home/dev"}, "/srv/a.toml", false},
		{"the flag wins", []string{"--config", "/srv/a.toml"},
			[]string{"SEALTAP_CONFIG=/etc/team.toml", "HOME=/home/dev", "SEALTAP_CONFIG=/etc/other.toml"}, "/srv/a.toml", false},
	} {
		fx := &fakeExec{}
		var loaded []string
		r := testRunner(b, c.env, fx)
		r.fixedConfig = c.fixed
		r.load = func(path string) (*Broker, error) { loaded = append(loaded, path); return b, nil }
		code, stderr := runIn(t.Context(), r,
			slices.Concat([]string{"--secret", "GH_TOKEN=github-token"}, c.args, []string{"--", self(t)})...)
		calls := fx.ran()
		if code != exitOK || len(calls) != 1 {
			t.Fatalf("%s: exit %d, %d commands; stderr %q", c.name, code, len(calls), safe(stderr))
		}
		var got []string
		for _, kv := range calls[0].envv {
			if v, ok := strings.CutPrefix(kv, OldConfigVar+"="); ok {
				got = append(got, v)
			}
			if strings.HasPrefix(kv, ConfigVar+"=") {
				t.Errorf("%s: the command got SEALTAP_CONFIG", c.name)
			}
		}
		want := []string{c.want}
		if c.want == "" {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the command got NODKEY_CONFIG %q, want %q", c.name, got, want)
		}
		if c.want != "" && !slices.Equal(loaded, want) {
			t.Errorf("%s: loaded %q", c.name, loaded)
		}
	}
}

// TestTryRunIgnoresTheConfigChoice: sealtap try run (RunWithConfig) uses
// only the config of the trial: it does not read SEALTAP_CONFIG, and it
// refuses --config.
func TestTryRunIgnoresTheConfigChoice(t *testing.T) {
	t.Parallel()
	var paths []string
	r := testRunner(nil, []string{"HOME=/home/dev", "SEALTAP_CONFIG=/etc/team.toml"}, &fakeExec{})
	r.fixedConfig = true
	r.configPath = func() (string, error) { return "/run/trial/client.toml", nil }
	r.load = loadSpy(&paths)
	code, stderr := runIn(t.Context(), r, "--secret", "GH_TOKEN=demo-token", "--", self(t))
	if code != exitUnavailable || !slices.Equal(paths, []string{"/run/trial/client.toml"}) ||
		strings.Contains(stderr, "(from ") {
		t.Errorf("exit %d, loaded %q, stderr %q", code, paths, stderr)
	}
	paths = nil
	code, stderr = runIn(t.Context(), r, "--secret", "GH_TOKEN=demo-token", "--config", "/srv/a.toml", "--", self(t))
	if code != exitUsage || len(paths) != 0 || !strings.Contains(stderr, "--config cannot be used here") {
		t.Errorf("--config: exit %d, loaded %q, stderr %q", code, paths, stderr)
	}
}

// TestSealtapVarsAreRefused: a secret can never go into a SEALTAP_ variable,
// or into one of the old name, NODKEY_, in any case: a sealtap call inside
// the command would read it as its config or its reason, and print it.
func TestSealtapVarsAreRefused(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"SEALTAP_CONFIG": "SEALTAP_", "SEALTAP_REASON": "SEALTAP_", "sealtap_config": "SEALTAP_", "SEALTAP_X": "SEALTAP_",
		"NODKEY_CONFIG": "NODKEY_", "NODKEY_REASON": "NODKEY_", "nodkey_config": "NODKEY_", "NODKEY_X": "NODKEY_",
	} {
		if prefix, denied := api.DeniedVar(name); !denied || prefix != want {
			t.Errorf("api.DeniedVar(%q) = %q, %v", name, prefix, denied)
		}
		for _, opt := range []string{"--secret", "--totp"} {
			_, err := parseArgs([]string{opt, name + "=github-token", "--", "true"})
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s %s=github-token: %v", opt, name, err)
			}
		}
	}
	for _, name := range []string{"SEALTAPCONFIG", "NODKEYCONFIG"} {
		if _, denied := api.DeniedVar(name); denied {
			t.Errorf("%s is refused; only the prefixes SEALTAP_ and NODKEY_ are", name)
		}
	}
}

// TestHelpNamesTheConfigChoice: the help of each client command lists
// --config FILE and SEALTAP_CONFIG, and none says that the config is
// always ~/.config/sealtap/client.toml.
func TestHelpNamesTheConfigChoice(t *testing.T) {
	t.Parallel()
	for name, usage := range map[string]string{
		"run": runUsage, "ssh-agent": agentUsage, "ssh-grant": grantUsage,
		"preapprove": preapproveUsage, "agent-browser-plugin": pluginUsage,
	} {
		if !strings.Contains(usage, "--config FILE") || !strings.Contains(usage, ConfigVar) {
			t.Errorf("sealtap %s --help does not list --config FILE and %s", name, ConfigVar)
		}
		if strings.Contains(usage, "The client config is") || strings.Contains(usage, "client config is\n~/") {
			t.Errorf("sealtap %s --help still says the config is always the default file", name)
		}
	}
}
