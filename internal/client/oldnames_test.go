package client

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/transport"
)

// getenvOf returns a getenv with only the variables of env.
func getenvOf(env ...string) func(string) string {
	return func(name string) string { return lookupEnv(env, name) }
}

// TestChooseConfigOldName: NODKEY_CONFIG, the old name, counts when
// SEALTAP_CONFIG is not set or empty. When both name a file, SEALTAP_CONFIG
// wins, and Ignored has the other path when it is another one. A path that
// cannot be used is an error that names its variable: the other variable
// or the default file never takes its place.
func TestChooseConfigOldName(t *testing.T) {
	t.Parallel()
	const vNew, vOld = "SEALTAP_CONFIG=", "NODKEY_CONFIG="
	for _, c := range []struct {
		name, flag string
		env        []string
		want       ConfigChoice
	}{
		{"only the old one", "", []string{vOld + "/etc/old.toml"}, ConfigChoice{Path: "/etc/old.toml", Source: FromOldVar}},
		{"an empty new one", "", []string{vNew, vOld + "/etc/old.toml"}, ConfigChoice{Path: "/etc/old.toml", Source: FromOldVar}},
		{"an empty old one", "", []string{vOld}, ConfigChoice{Path: defaultConfig}},
		{"both empty", "", []string{vNew, vOld}, ConfigChoice{Path: defaultConfig}},
		{"an empty old one with a new one", "", []string{vNew + "/etc/new.toml", vOld},
			ConfigChoice{Path: "/etc/new.toml", Source: FromVar}},
		{"both, the same", "", []string{vNew + "/etc/a.toml", vOld + "/etc/a.toml"},
			ConfigChoice{Path: "/etc/a.toml", Source: FromVar}},
		{"both, the same in another form", "", []string{vNew + "/etc/a.toml", vOld + "/etc//x/../a.toml"},
			ConfigChoice{Path: "/etc/a.toml", Source: FromVar}},
		{"both, two files", "", []string{vOld + "/etc/old.toml", vNew + "/etc/new.toml"},
			ConfigChoice{Path: "/etc/new.toml", Source: FromVar, Ignored: "/etc/old.toml"}},
		{"both, the old one relative", "", []string{vNew + "/etc/new.toml", vOld + "old.toml"},
			ConfigChoice{Path: "/etc/new.toml", Source: FromVar, Ignored: "old.toml"}},
		// The flag says it all, so there is nothing to say about the variables.
		{"the flag wins", "/srv/a.toml", []string{vNew + "/etc/new.toml", vOld + "/etc/old.toml"},
			ConfigChoice{Path: "/srv/a.toml", Source: FromFlag}},
	} {
		got, err := ChooseConfig(c.flag, getenvOf(c.env...), defaultConfigPath)
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v; want %+v", c.name, got, err, c.want)
		}
		if w := got.Warning(); (w != "") != (c.want.Ignored != "") {
			t.Errorf("%s: warning %q", c.name, w)
		}
	}
	for _, c := range []struct {
		env        []string
		path, from string
	}{
		{[]string{vOld + "old.toml"}, "old.toml", "NODKEY_CONFIG"},
		{[]string{vNew + "new.toml", vOld + "/etc/old.toml"}, "new.toml", "SEALTAP_CONFIG"},
	} {
		_, err := ChooseConfig("", getenvOf(c.env...), func() (string, error) {
			t.Fatal("the default was read")
			return "", nil
		})
		if err == nil || !strings.Contains(err.Error(), `"`+c.path+`" (from `+c.from+")") {
			t.Errorf("%q: %v", c.env, err)
		}
	}
}

// TestClientCommandsKnowBothConfigVars: sealtap run, ssh-grant, preapprove
// and ssh-agent read NODKEY_CONFIG too. When both variables name two
// files, each command uses the one of SEALTAP_CONFIG and says so in one
// line, before anything else.
func TestClientCommandsKnowBothConfigVars(t *testing.T) {
	const warning = `sealtap: warning: SEALTAP_CONFIG and its old name NODKEY_CONFIG name two client configs; sealtap ` +
		`uses "/etc/new.toml" (from SEALTAP_CONFIG), not "/etc/old.toml" (from NODKEY_CONFIG, which sealtap run also sets ` +
		`for its command); if that is the right one, unset NODKEY_CONFIG; if not, unset SEALTAP_CONFIG, or give --config FILE`
	for _, c := range []struct {
		name    string
		env     []string
		args    []string
		want    string
		warning string
	}{
		{"the old one", []string{"NODKEY_CONFIG=/etc/old.toml"}, nil, "/etc/old.toml", ""},
		{"both, the same", []string{"NODKEY_CONFIG=/etc/a.toml", "SEALTAP_CONFIG=/etc/a.toml"}, nil, "/etc/a.toml", ""},
		{"both, two files", []string{"NODKEY_CONFIG=/etc/old.toml", "SEALTAP_CONFIG=/etc/new.toml"}, nil, "/etc/new.toml",
			warning},
		{"both, and the flag", []string{"NODKEY_CONFIG=/etc/old.toml", "SEALTAP_CONFIG=/etc/new.toml"},
			[]string{"--config", "/srv/a.toml"}, "/srv/a.toml", ""},
	} {
		for name, got := range clientCommands(t, c.env, c.args) {
			if got.code != exitUnavailable || !slices.Equal(got.paths, []string{c.want}) {
				t.Errorf("%s, %s: exit %d, loaded %q; want 69 and %q", c.name, name, got.code, got.paths, c.want)
			}
			lines := linesOf(got.stderr)
			switch {
			case c.warning == "" && (len(lines) != 1 || strings.Contains(got.stderr, "warning")):
				t.Errorf("%s, %s: stderr %q, want only the last line", c.name, name, got.stderr)
			case c.warning != "" && (len(lines) != 2 || lines[0] != c.warning):
				t.Errorf("%s, %s: stderr %q, want %q first", c.name, name, got.stderr, c.warning)
			}
			if c.name == "the old one" && !strings.Contains(got.stderr, "(from NODKEY_CONFIG)") {
				t.Errorf("%s, %s: the error does not say what chose the config: %q", c.name, name, got.stderr)
			}
		}
	}
	for name, got := range clientCommands(t, []string{"NODKEY_CONFIG=team.toml"}, nil) {
		if got.code != exitUnavailable || len(got.paths) != 0 || !strings.Contains(lastLine(got.stderr),
			`the client config must be an absolute path, not "team.toml" (from NODKEY_CONFIG)`) {
			t.Errorf("a relative path, %s: exit %d, loaded %q, stderr %q", name, got.code, got.paths, got.stderr)
		}
	}
}

// TestRunPassesTheOldNamesOn: the command of sealtap run gets the chosen
// config and the reason only under the old names, which a sealtap and an
// old nodkey inside it both read. The new names are not there, so a value
// that the command sets itself wins under either name
// (TestNestedCallsKeepTheirOwnValues). With the default file, the command
// gets no config. A sealtap try run gives neither config variable.
func TestRunPassesTheOldNamesOn(t *testing.T) {
	t.Parallel()
	const home = "HOME=/home/dev"
	for _, c := range []struct {
		name  string
		args  []string
		env   []string
		want  []string // the environment of the command, without the secret, sorted
		fixed bool     // sealtap try run
	}{
		{"nothing set", nil, []string{home}, []string{home}, false},
		{"empty values", nil, []string{home, "NODKEY_CONFIG=", "SEALTAP_CONFIG=", "NODKEY_REASON="},
			[]string{home, "NODKEY_CONFIG=", "NODKEY_REASON=", "SEALTAP_CONFIG="}, false},
		{"the old config variable", nil, []string{home, "NODKEY_CONFIG=/etc/old.toml"},
			[]string{home, "NODKEY_CONFIG=/etc/old.toml"}, false},
		{"the old config variable, an empty new one", nil, []string{home, "NODKEY_CONFIG=/etc/old.toml", "SEALTAP_CONFIG="},
			[]string{home, "NODKEY_CONFIG=/etc/old.toml"}, false},
		{"the new config variable", nil, []string{home, "SEALTAP_CONFIG=/etc/new.toml"},
			[]string{home, "NODKEY_CONFIG=/etc/new.toml"}, false},
		{"two files", nil, []string{"NODKEY_CONFIG=/etc/old.toml", home, "SEALTAP_CONFIG=/etc/new.toml", "NODKEY_CONFIG=/x"},
			[]string{home, "NODKEY_CONFIG=/etc/new.toml"}, false},
		{"the flag", []string{"--config", "/srv/a.toml"},
			[]string{home, "NODKEY_CONFIG=/etc/old.toml", "SEALTAP_CONFIG=/etc/new.toml"},
			[]string{home, "NODKEY_CONFIG=/srv/a.toml"}, false},
		{"try run", nil, []string{home, "NODKEY_CONFIG=/etc/old.toml", "SEALTAP_CONFIG=/etc/new.toml"}, []string{home}, true},
		{"the old reason", nil, []string{home, "NODKEY_REASON=old"}, []string{home, "NODKEY_REASON=old"}, false},
		{"the new reason", nil, []string{home, "SEALTAP_REASON=new"}, []string{home, "NODKEY_REASON=new"}, false},
		{"two reasons", nil, []string{home, "NODKEY_REASON=old", "SEALTAP_REASON=new"},
			[]string{home, "NODKEY_REASON=new"}, false},
		// As before: --reason is of this one request.
		{"--reason", []string{"--reason", "from the option"}, []string{home, "SEALTAP_REASON=new"},
			[]string{home, "NODKEY_REASON=new"}, false},
		{"--reason alone", []string{"--reason", "from the option"}, []string{home}, []string{home}, false},
	} {
		got, _ := childEnv(t, c.env, c.fixed, c.args...)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: the command got %q, want %q", c.name, got, c.want)
		}
	}
}

// childEnv runs sealtap run with the environment env and args, and
// returns the environment of its command, without the secret, and stderr.
// The broker is a new one each time: one broker asks only a few times in a
// while.
func childEnv(t *testing.T, env []string, fixed bool, args ...string) ([]string, string) {
	t.Helper()
	tb := newTestBroker(t)
	tb.approver.Auto(audit.AnswerApproveOnce)
	fx := &fakeExec{}
	r := testRunner(tb.client(t), env, fx)
	r.fixedConfig = fixed
	code, stderr := runIn(t.Context(), r,
		slices.Concat([]string{"--secret", "GH_TOKEN=github-token"}, args, []string{"--", self(t)})...)
	calls := fx.ran()
	if code != exitOK || len(calls) != 1 {
		t.Fatalf("%q %q: exit %d, %d commands; stderr %q", env, args, code, len(calls), safe(stderr))
	}
	return slices.DeleteFunc(slices.Clone(calls[0].envv), func(kv string) bool { return strings.HasPrefix(kv, "GH_TOKEN=") }), stderr
}

// TestNestedCallsKeepTheirOwnValues: a script inside sealtap run calls
// sealtap, by its name or by the link nodkey, or an old nodkey, or ssh
// through sealtap ssh-agent. A config or a reason that the script sets for
// that call wins, under either name, however the outer call got its own.
// Without one, the inner call has the config and the reason of the outer
// one.
func TestNestedCallsKeepTheirOwnValues(t *testing.T) {
	t.Parallel()
	const outerCfg, innerCfg = "/etc/outer.toml", "/srv/inner.toml"
	const outerWhy, innerWhy = "deploy all", "read db"
	type outer struct {
		name string
		args []string
		env  []string
	}
	outers := []outer{
		{"the new names", nil, []string{"SEALTAP_CONFIG=" + outerCfg, "SEALTAP_REASON=" + outerWhy}},
		{"the old names", nil, []string{"NODKEY_CONFIG=" + outerCfg, "NODKEY_REASON=" + outerWhy}},
		{"--config", []string{"--config", outerCfg}, []string{"SEALTAP_REASON=" + outerWhy}},
	}
	for _, in := range []struct {
		name         string
		set          []string // what the script sets for the inner call
		config, why  string
		warns        bool
		oldCfg, oldR string // what an old nodkey uses
	}{
		{"nothing", nil, outerCfg, outerWhy, false, outerCfg, outerWhy},
		{"the old names", []string{"NODKEY_CONFIG=" + innerCfg, "NODKEY_REASON=" + innerWhy}, innerCfg, innerWhy, false,
			innerCfg, innerWhy},
		// An old nodkey does not know the new names.
		{"the new names", []string{"SEALTAP_CONFIG=" + innerCfg, "SEALTAP_REASON=" + innerWhy}, innerCfg, innerWhy, true,
			outerCfg, outerWhy},
		{"only the old reason", []string{"NODKEY_REASON=" + innerWhy}, outerCfg, innerWhy, false, outerCfg, innerWhy},
		{"only the new reason", []string{"SEALTAP_REASON=" + innerWhy}, outerCfg, innerWhy, false, outerCfg, outerWhy},
		{"only the old config", []string{"NODKEY_CONFIG=" + innerCfg}, innerCfg, outerWhy, false, innerCfg, outerWhy},
		{"only the new config", []string{"SEALTAP_CONFIG=" + innerCfg}, innerCfg, outerWhy, true, outerCfg, outerWhy},
		{"the new config, the same file", []string{"SEALTAP_CONFIG=" + outerCfg}, outerCfg, outerWhy, false, outerCfg, outerWhy},
		{"an empty old config", []string{"NODKEY_CONFIG="}, defaultConfig, outerWhy, false, "", outerWhy},
		{"an empty old reason", []string{"NODKEY_REASON="}, outerCfg, "", false, outerCfg, ""},
	} {
		for _, out := range outers {
			name := out.name + " outside, " + in.name + " inside"
			env, stderr := childEnv(t, out.env, false, out.args...)
			if strings.Contains(stderr, "warning") {
				t.Errorf("%s: the outer call warns: %q", name, safe(stderr))
			}
			for _, kv := range in.set {
				k, v, _ := strings.Cut(kv, "=")
				env = setEnv(env, k, v)
			}

			// Each client command of sealtap, and the config of an old nodkey.
			for cmd, got := range clientCommands(t, env, nil) {
				if !slices.Equal(got.paths, []string{in.config}) {
					t.Errorf("%s: sealtap %s loaded %q, want %q", name, cmd, got.paths, in.config)
				}
				if strings.Contains(got.stderr, "warning: SEALTAP_CONFIG") != in.warns {
					t.Errorf("%s: sealtap %s: stderr %q; a warning: %v", name, cmd, got.stderr, in.warns)
				}
			}
			if cfg, why := lookupEnv(env, "NODKEY_CONFIG"), lookupEnv(env, "NODKEY_REASON"); cfg != in.oldCfg || why != in.oldR {
				t.Errorf("%s: an old nodkey has %q, %q; want %q, %q", name, cfg, why, in.oldCfg, in.oldR)
			}

			// The reason of sealtap run on the phone, and of ssh.
			tb := newTestBroker(t)
			tb.approver.Auto(audit.AnswerApproveOnce)
			if code, stderr := runIn(t.Context(), testRunner(tb.client(t), env, &fakeExec{}),
				"--secret", "GH_TOKEN=github-token", "--", self(t)); code != exitOK {
				t.Fatalf("%s: exit %d, stderr %q", name, code, safe(stderr))
			}
			if got := tb.approver.Asked()[0].Prompt.Claim.Reason; got != in.why {
				t.Errorf("%s: the message has the reason %q, want %q", name, got, in.why)
			}
			p := newFakeProc(t)
			p.add(t, 5, 1, []string{"ssh", "web-1"}, env)
			if _, got := p.fs().claimedContext(5, nil); got != in.why {
				t.Errorf("%s: sealtap ssh-agent sends the reason %q, want %q", name, got, in.why)
			}
		}
	}
}

// reasonCases are the ways to give a reason in the environment.
var reasonCases = []struct {
	name string
	env  []string
	want string
}{
	{"the old name", []string{"A=1", "NODKEY_REASON=old"}, "old"},
	{"both", []string{"NODKEY_REASON=old", "SEALTAP_REASON=new"}, "new"},
	{"an empty new one", []string{"SEALTAP_REASON=", "NODKEY_REASON=old"}, "old"},
	{"both empty", []string{"SEALTAP_REASON=", "NODKEY_REASON="}, ""},
	{"a new one that is too long", []string{"SEALTAP_REASON=" + strings.Repeat("r", api.MaxText+1), "NODKEY_REASON=old"}, tooLong},
}

// TestReasonOldName: sealtap run and sealtap ssh-grant send NODKEY_REASON
// when SEALTAP_REASON is not set or empty, and sealtap ssh-agent does the
// same with the environment of ssh. An option, also an empty one, wins.
func TestReasonOldName(t *testing.T) {
	t.Parallel()
	for _, c := range reasonCases {
		tb := newTestBroker(t)
		tb.approver.Auto(audit.AnswerApproveOnce)
		args := []string{"--secret", "GH_TOKEN=github-token", "--", self(t)}
		for i, args := range [][]string{args, append([]string{"--reason="}, args...)} {
			if code, stderr := runIn(t.Context(), testRunner(tb.client(t), c.env, &fakeExec{}), args...); code != exitOK {
				t.Fatalf("%s: exit %d, stderr %q", c.name, code, safe(stderr))
			}
			want := c.want
			if i == 1 {
				want = "" // --reason=
			}
			if got := tb.approver.Asked()[i].Prompt.Claim.Reason; got != want {
				t.Errorf("run, %s: reason %.40q, want %q", c.name, got, want)
			}
		}

		var got *api.GrantRequest
		fb := newFakeBroker(t, func(w http.ResponseWriter, r *http.Request) {
			if req, err := transport.ReadJSON[api.GrantRequest](w, r); err == nil {
				got = req
				transport.WriteError(w, http.StatusForbidden)
			}
		})
		if code, _ := grantIn(t.Context(), testGranter(fb.b, c.env), grantArgs()...); code != exitDenied || got == nil {
			t.Fatalf("ssh-grant, %s: exit %d", c.name, code)
		}
		if got.Reason != c.want {
			t.Errorf("ssh-grant, %s: reason %.40q, want %q", c.name, got.Reason, c.want)
		}

		p := newFakeProc(t)
		p.add(t, 5, 1, []string{"ssh", "web-1"}, c.env)
		if got := reasonOf(p.fs(), 5); got != c.want {
			t.Errorf("ssh-agent, %s: reason %.40q, want %q", c.name, got, c.want)
		}
	}
}

// TestPluginNeverReadsTheConfigVars: the agent-browser plugin does not read
// NODKEY_CONFIG either: agent-browser may run it with the environment of
// its daemon.
func TestPluginNeverReadsTheConfigVars(t *testing.T) { // not parallel: it sets NODKEY_CONFIG
	t.Setenv(OldConfigVar, "/etc/team.toml")
	var paths []string
	r := pluginRunner{load: loadSpy(&paths), configPath: defaultConfigPath, notDumpable: hideNothing}
	var stdout, stderr bytes.Buffer
	_ = r.run(t.Context(), nil, bytes.NewReader(recorded(t, "plugin-run-list.json")), &stdout, &stderr)
	if !slices.Equal(paths, []string{defaultConfig}) {
		t.Errorf("loaded %q, want the default file", paths)
	}
}

// TestHelpNamesTheOldNames: the help of each client command names the old
// variables and the old folder, so that a person who finds them in a script
// knows that they work.
func TestHelpNamesTheOldNames(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		usage  string
		reason bool
	}{
		"run": {runUsage, true}, "ssh-agent": {agentUsage, true}, "ssh-grant": {grantUsage, true},
		"preapprove": {preapproveUsage, true}, "agent-browser-plugin": {pluginUsage, false},
	} {
		if !strings.Contains(c.usage, OldConfigVar) || !strings.Contains(c.usage, "~/"+oldConfigDir) ||
			strings.Contains(c.usage, oldReasonVar) != c.reason {
			t.Errorf("sealtap %s --help does not name the old names", name)
		}
	}
}
