package sealtap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"sealtap.dev/sealtap/internal/config"
)

// The tests of the pullgate recipe in contrib/pullgate run the four
// scripts with /bin/sh, as pullgate runs them, against a fake broker:
//
//   - the real sealtap, built from this module, for sealtap broker check and
//     sealtap broker config-diff;
//   - a fake sealtap broker reload, which takes the config or refuses it,
//     and writes the broker's status file, reload-status.json;
//   - a fake systemctl, whose restart starts a new "process" (a new PID in
//     the status file) or fails.
//
// The scripts get the paths of the test in NKP_ETC, NKP_UNIT and
// NKP_CREDENTIALS. They run as the user of the test, not as root.

var (
	pgBuild    sync.Once
	pgBinary   string
	pgBuildErr error
)

// TestMain removes the folder of the build of pgSealtap. All the tests
// share it, so no t.Cleanup can remove it. A test binary that panics or
// times out ends before this.
func TestMain(m *testing.M) {
	code := m.Run()
	if pgBinary != "" {
		if err := os.RemoveAll(filepath.Dir(pgBinary)); err != nil {
			stderr := os.Stderr //nolint:forbidigo // TestMain reports on stderr, as the testing package does.
			_, _ = fmt.Fprintln(stderr, "cannot remove the folder of the build of sealtap:", err)
			code = 1
		}
	}
	os.Exit(code)
}

// pgSealtap builds sealtap once for all the tests.
func pgSealtap(t *testing.T) string {
	t.Helper()
	pgBuild.Do(func() {
		dir, err := os.MkdirTemp("", "sealtap-pullgate-test-")
		if err != nil {
			pgBuildErr = err
			return
		}
		pgBinary = filepath.Join(dir, "sealtap")
		out, err := exec.CommandContext(context.Background(), "go", "build", "-o", pgBinary, "./cmd/sealtap").CombinedOutput() //nolint:gosec // G204: the test's own build.
		if err != nil {
			pgBuildErr = &buildError{out: string(out), err: err}
		}
	})
	if pgBuildErr != nil {
		t.Fatalf("build sealtap: %v", pgBuildErr)
	}
	return pgBinary
}

type buildError struct {
	out string
	err error
}

func (e *buildError) Error() string { return e.err.Error() + ": " + e.out }

// pgEnv is one broker host of a test.
type pgEnv struct {
	dir   string // the root of the test
	etc   string // NKP_ETC
	audit string // the directory of the audit log and the status file
	fake  string // the state of the fakes
	bin   string // the fakes, first in PATH
	// rollback sets PULLGATE_ROLLBACK=1.
	rollback bool
	// creds and settings are a credentials folder and a place for the
	// host settings, for the tests of credentials/ (and of setup.sh). The
	// other tests do not use them.
	creds, settings string
	// args are the arguments of each script.
	args []string
	// extra is added to the environment of each script.
	extra []string
	// trace runs each script with /bin/sh -x, so its output has the
	// trace of each command.
	trace bool
}

const pgSecretID = "00000000-0000-4000-8000-00003f9a1c2e"

// pgConfig is a valid broker config of the env, with edits.
func (e *pgEnv) pgConfig(t *testing.T, edits ...[2]string) string {
	t.Helper()
	cfg := `listen = "192.0.2.10:7743"
tls_key = "${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = "` + e.audit + `/audit.jsonl"
known_hosts = "` + e.etc + `/known_hosts"

[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = 123456789

[client.laptop]
pin = "` + config.Pin{1}.String() + `"

[store.main]
type = "bws"
program = "/usr/local/bin/bws"
token_file = "${CREDENTIALS_DIRECTORY}/bws-token"

[secret.github-token]
store = "main"
id = "` + pgSecretID + `"
clients = ["laptop"]
ask = "always"
`
	for _, ed := range edits {
		if !strings.Contains(cfg, ed[0]) {
			t.Fatalf("the config has no %q", ed[0])
		}
		cfg = strings.Replace(cfg, ed[0], ed[1], 1)
	}
	return cfg
}

// pgTree writes a tree of a commit with the config cfg, and returns it.
func (e *pgEnv) pgTree(t *testing.T, name, cfg string) string {
	t.Helper()
	tree := filepath.Join(e.dir, "trees", name)
	pgWrite(t, filepath.Join(tree, "broker.toml"), cfg)
	pgWrite(t, filepath.Join(tree, "known_hosts"), "")
	return tree
}

func pgWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil { //nolint:gosec // G306: a config file, not secret.
		t.Fatal(err)
	}
}

// pgFakeStatus is a shell function that writes the status file as the
// broker does: one line of JSON, in the order of the fields of
// reloadStatus in cmd/sealtap/brokerreload.go.
const pgFakeStatus = `status() {
	sha=$(sha256sum < "$NKP_ETC/broker.toml"); sha=${sha%% *}
	printf '{"pid":%s,"start":7,"reloads":1,"result":"%s","config_sha256":"%s","grants_ended":0,"at":"2026-11-17T00:00:00Z"}\n' \
		"$(cat "$FAKE/pid")" "$1" "$sha" > "$AUDIT/reload-status.json"
}
# fails NAME: true, and one less, while the count in $FAKE/NAME is above 0.
fails() {
	n=$(cat "$FAKE/$1" 2>/dev/null || echo 0)
	[ "$n" -gt 0 ] || return 1
	echo $((n - 1)) > "$FAKE/$1"
}
`

func newPGEnv(t *testing.T) *pgEnv {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("runs as root; the fakes in PATH are for a user that is not root")
	}
	real := pgSealtap(t)
	dir := pgTestDir(t)
	e := &pgEnv{dir: dir, etc: filepath.Join(dir, "etc"), audit: filepath.Join(dir, "var"),
		fake: filepath.Join(dir, "fake"), bin: filepath.Join(dir, "bin"), creds: filepath.Join(dir, "credentials"),
		settings: filepath.Join(dir, "pullgate-recipes", "sealtap-broker", "settings.toml")}
	for _, d := range []string{e.etc, e.audit, e.fake, e.bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	vars := "FAKE='" + e.fake + "'\nAUDIT='" + e.audit + "'\n"
	pgScript(t, filepath.Join(e.bin, "sealtap"), vars+pgFakeStatus+`if [ "$1 $2" = "broker reload" ]; then
	echo reload >> "$FAKE/calls"
	[ -f "$FAKE/active" ] || { echo "sealtap broker reload: no broker runs" >&2; exit 1; }
	if fails reload-fails; then
		echo "sealtap broker reload: the broker refused the new config" >&2
		exit 1
	fi
	status loaded
	exit 0
fi
exec '`+real+`' "$@"
`)
	pgScript(t, filepath.Join(e.bin, "systemctl"), vars+pgFakeStatus+`case $1 in
is-active) [ -f "$FAKE/active" ] ;;
show)
	case $* in
	*ExecMainStartTimestamp*) cat "$FAKE/started" 2>/dev/null || echo ;;
	*) cat "$FAKE/pid" ;;
	esac
	;;
restart)
	echo restart >> "$FAKE/calls"
	if fails restart-fails; then
		rm -f "$FAKE/active"
		exit 1
	fi
	echo $(($(cat "$FAKE/pid") + 1)) > "$FAKE/pid"
	touch "$FAKE/active"
	status started
	;;
*) echo "fake systemctl: $*" >&2; exit 2 ;;
esac
`)
	// The broker runs the live config.
	pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t))
	pgWrite(t, filepath.Join(e.etc, "known_hosts"), "")
	pgWrite(t, filepath.Join(e.fake, "pid"), "100\n")
	pgWrite(t, filepath.Join(e.fake, "active"), "")
	e.runFake(t, "status", "started")
	return e
}

// pgTestDir returns a new directory for one test, on a path that passes
// the file checks of sealtap: the system temporary directory fails them
// (see privateTestDir in cmd/sealtap). It is made in $XDG_RUNTIME_DIR or
// in the user's cache directory. The test is skipped if there is no such
// place, or fails when CI is set.
func pgTestDir(t *testing.T) string {
	t.Helper()
	var bases []string
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		bases = append(bases, d)
	}
	if d, err := os.UserCacheDir(); err == nil {
		bases = append(bases, d)
	}
	for _, base := range bases {
		dir, err := os.MkdirTemp(base, "sealtap-pullgate-test-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) }) //nolint:gosec // G703: the test's own new directory.
		probe := filepath.Join(dir, "probe")
		ok := os.Chmod(dir, 0o700) == nil //nolint:gosec // G302: a directory, private to its owner.
		if ok && os.WriteFile(probe, nil, 0o600) == nil && config.CheckPrivateFile(probe) == nil {
			return dir
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("no directory passes the file checks of sealtap: tried %q", bases)
	}
	t.Skipf("no directory passes the file checks of sealtap: tried %q", bases)
	return ""
}

func pgScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil { //nolint:gosec // G306: a fake program of the test.
		t.Fatal(err)
	}
}

// runFake runs a shell function of the fakes.
func (e *pgEnv) runFake(t *testing.T, args ...string) {
	t.Helper()
	script := "FAKE='" + e.fake + "'\nAUDIT='" + e.audit + "'\nNKP_ETC='" + e.etc + "'\n" + pgFakeStatus + `"$@"`
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-c", script, "sh"}, args...)...) //nolint:gosec // G204: the test's own fake.
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fake %q: %v: %s", args, err, out)
	}
}

// pgCommit is the commit of each script that run runs. A rollback takes it
// back, unless extra has another PULLGATE_OLD_SHA.
const pgCommit = "1111111111111111111111111111111111111111"

// run runs a script of contrib/pullgate with the environment that pullgate
// gives it, and returns its exit code and output.
func (e *pgEnv) run(t *testing.T, script, tree, oldTree string) (int, string) {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("contrib", "pullgate", script))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), path, e.args...) //nolint:gosec // G204: a script of contrib/pullgate.
	if e.trace {
		cmd = exec.CommandContext(t.Context(), "/bin/sh", append([]string{"-x", path}, e.args...)...) //nolint:gosec // G204: a script of contrib/pullgate.
	}
	cmd.Dir = tree
	cmd.Env = []string{
		"PATH=" + e.bin + ":/usr/local/bin:/usr/bin:/bin",
		"PULLGATE_INSTANCE=sealtap-broker",
		"PULLGATE_SHA=" + pgCommit,
		"PULLGATE_TREE=" + tree,
		"PULLGATE_OLD_TREE=" + oldTree,
		"NKP_ETC=" + e.etc,
		// The scripts look for nodkey, the old name, there, and not on this
		// machine.
		"NKP_OLD_ETC=" + filepath.Join(e.dir, "etc-nodkey"),
		"NKM_ROOT=" + filepath.Join(e.dir, "root"),
		"NKP_UNIT=sealtap.service",
		"NKP_CREDENTIALS=" + filepath.Join(e.dir, "no-credentials"),
		"NKP_HEALTH_TIMEOUT=2",
	}
	if e.rollback {
		cmd.Env = append(cmd.Env, "PULLGATE_ROLLBACK=1", "PULLGATE_OLD_SHA="+pgCommit)
	}
	cmd.Env = append(cmd.Env, e.extra...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s: %v", script, err)
		}
		code = ee.ExitCode()
	}
	return code, string(out)
}

func (e *pgEnv) calls(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.fake, "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\n", " "))
}

func (e *pgEnv) liveSum(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.etc, "broker.toml"))
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// The changes of the tests.
var (
	// A new secret: a reload takes it.
	pgReloadSafe = [2]string{"[secret.github-token]", "[secret.mail-password]\nstore = \"main\"\n" +
		"id = \"00000000-0000-4000-8000-000011112222\"\nclients = [\"laptop\"]\nask = \"always\"\n\n[secret.github-token]"}
	// [updates] check turned off: a reload refuses it, and a commit may
	// make it.
	pgRestartType = [2]string{"[client.laptop]", "[updates]\ncheck = false\n\n[client.laptop]"}
)

// pgTimeouts are other wait times of [telegram], which a commit may make.
// pgTelegram is the same with another approver: a part of the gate.
var (
	pgTimeouts = [2]string{"user_id = 123456789", "user_id = 123456789\ntimeout = \"300s\"\nssh_timeout = \"60s\""}
	pgTelegram = [2]string{"user_id = 123456789", "user_id = 987654321\ntimeout = \"300s\""}
)

// TestPullgateCheck: check.sh passes a good commit, and refuses a missing
// file, a symlink, a config that is not valid, and a change of the path of
// known_hosts or audit_log.
func TestPullgateCheck(t *testing.T) {
	e := newPGEnv(t)
	if code, out := e.run(t, "check.sh", e.pgTree(t, "good", e.pgConfig(t, pgReloadSafe)), ""); code != 0 {
		t.Fatalf("a good commit: exit %d:\n%s", code, out)
	}
	for _, c := range []struct {
		name string
		tree func() string
		want string
	}{
		{"no known_hosts", func() string {
			tree := e.pgTree(t, "no-kh", e.pgConfig(t))
			if err := os.Remove(filepath.Join(tree, "known_hosts")); err != nil {
				t.Fatal(err)
			}
			return tree
		}, "known_hosts is missing, or is not a plain file"},
		{"a symlink", func() string {
			tree := e.pgTree(t, "link", e.pgConfig(t))
			p := filepath.Join(tree, "broker.toml")
			if err := os.Rename(p, p+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("broker.toml.real", p); err != nil {
				t.Fatal(err)
			}
			return tree
		}, "a symlink is refused"},
		{"not valid", func() string {
			return e.pgTree(t, "bad", e.pgConfig(t, [2]string{config.Pin{1}.String(), "not-a-pin"}))
		}, "Fix the config in the repo"},
		{"audit_log moved", func() string {
			return e.pgTree(t, "audit", e.pgConfig(t, [2]string{"/audit.jsonl", "/other.jsonl"}))
		}, "Refused: a commit may not change listen"},
		{"another approver", func() string {
			return e.pgTree(t, "approver", e.pgConfig(t, [2]string{"user_id = 123456789", "user_id = 987654321"}))
		}, "Refused"},
		{"another telegram timeout and approver", func() string {
			return e.pgTree(t, "tgtimeout", e.pgConfig(t, pgTelegram))
		}, "Refused"},
		{"another store program", func() string {
			return e.pgTree(t, "program", e.pgConfig(t, [2]string{"/usr/local/bin/bws", "/tmp/bws"}))
		}, "Refused"},
		{"tls_key", func() string {
			return e.pgTree(t, "tls", e.pgConfig(t, [2]string{"/broker-tls-key", "/bws-token"}))
		}, "Refused"},
		{"known_hosts moved", func() string {
			tree := e.pgTree(t, "kh", e.pgConfig(t, [2]string{"/known_hosts\"", "/known_hosts2\""}))
			pgWrite(t, filepath.Join(tree, "known_hosts2"), "")
			return tree
		}, "Refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out := e.run(t, "check.sh", c.tree(), "")
			if code == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want a failure with %q:\n%s", code, c.want, out)
			}
		})
	}
}

// TestPullgateSummary: the change list, with "⚠ needs a broker restart"
// first only when a reload cannot take the change.
func TestPullgateSummary(t *testing.T) {
	e := newPGEnv(t)
	old := e.pgTree(t, "old", e.pgConfig(t))
	const restart = "⚠ needs a broker restart: short grants end"

	code, out := e.run(t, "summary.sh", e.pgTree(t, "safe", e.pgConfig(t, pgReloadSafe)), old)
	if code != 0 || strings.Contains(out, restart) ||
		!strings.Contains(out, `⚠ secret "mail-password": new secret in store "main", item …11112222`) {
		t.Fatalf("a reload-safe change: exit %d:\n%s", code, out)
	}

	// Longer and shorter wait times: a reload takes them, and the longer
	// one is marked.
	code, out = e.run(t, "summary.sh", e.pgTree(t, "timeouts", e.pgConfig(t, pgTimeouts)), old)
	if code != 0 || strings.Contains(out, restart) || !strings.Contains(out, "⚠ [telegram] timeout: changed from 2m to 5m\n") ||
		!strings.Contains(out, "[telegram] ssh_timeout: changed from 1m30s to 1m") {
		t.Fatalf("other wait times: exit %d:\n%s", code, out)
	}

	code, out = e.run(t, "summary.sh", e.pgTree(t, "restart", e.pgConfig(t, pgRestartType)), old)
	if code != 0 || !strings.HasPrefix(out, restart+"\n") || !strings.Contains(out, "[updates] check") {
		t.Fatalf("a restart-type change: exit %d:\n%s", code, out)
	}

	// A new SSH key needs a restart: systemd loads its credential only at
	// the start.
	key := [2]string{"[secret.github-token]", "[key.deploy]\nfile = \"${CREDENTIALS_DIRECTORY}/ssh-deploy\"\n" +
		"clients = [\"laptop\"]\nask = \"always\"\n\n[secret.github-token]"}
	code, out = e.run(t, "summary.sh", e.pgTree(t, "key", e.pgConfig(t, key)), old)
	if code != 0 || !strings.HasPrefix(out, restart+"\n") {
		t.Fatalf("a new SSH key: exit %d:\n%s", code, out)
	}

	// Only a new host key in known_hosts: a reload takes it.
	kh := e.pgTree(t, "kh", e.pgConfig(t))
	pgWrite(t, filepath.Join(kh, "known_hosts"), "web-9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
	code, out = e.run(t, "summary.sh", kh, old)
	if code != 0 || strings.Contains(out, restart) || !strings.Contains(out, `known_hosts: new host "web-9"`) {
		t.Fatalf("a new host key: exit %d:\n%s", code, out)
	}

	// The first apply compares with the live config.
	code, out = e.run(t, "summary.sh", e.pgTree(t, "first", e.pgConfig(t, pgReloadSafe)), "")
	if code != 0 || !strings.Contains(out, "First apply") || !strings.Contains(out, `secret "mail-password"`) {
		t.Fatalf("the first apply: exit %d:\n%s", code, out)
	}

	// The live config is not the applied commit: a change by hand. The list
	// says what the commit takes back.
	window := [2]string{"ask = \"always\"", "ask = \"window\"\nwindow = \"5m\""}
	code, out = e.run(t, "summary.sh", e.pgTree(t, "safe2", e.pgConfig(t, window, pgReloadSafe)),
		e.pgTree(t, "old2", e.pgConfig(t, window)))
	if code != 0 || !strings.Contains(out, "⚠ the live config") || !strings.Contains(out, `"mail-password": new secret`) ||
		!strings.Contains(out, `⚠ secret "github-token": ask changed from "always" to "window"`) {
		t.Fatalf("a hand edit: exit %d:\n%s", code, out)
	}
}

// TestPullgateApply: apply.sh reloads for a reload-safe change and
// restarts for another, and health.sh then sees the new config. When the
// reload or the restart fails, the old files go back, the broker reloads
// or restarts again, and apply.sh fails.
func TestPullgateApply(t *testing.T) {
	for _, c := range []struct {
		name      string
		change    [2]string
		fails     string // a file of the fakes with a count of failures
		inactive  bool   // the broker does not run
		rollback  bool   // PULLGATE_ROLLBACK=1
		wantCode  int
		wantCalls string
	}{
		{name: "reload-safe", change: pgReloadSafe, wantCalls: "reload"},
		{name: "other wait times", change: pgTimeouts, wantCalls: "reload"},
		{name: "restart-type", change: pgRestartType, wantCalls: "restart"},
		{name: "refused reload", change: pgReloadSafe, fails: "reload-fails", wantCode: 1, wantCalls: "reload reload"},
		{name: "failed restart", change: pgRestartType, fails: "restart-fails", wantCode: 1, wantCalls: "restart restart"},
		{name: "a broker that does not run", change: pgReloadSafe, inactive: true, wantCalls: "restart"},
		// A rollback whose reload fails: the failed files are not put back;
		// a restart runs the last good config.
		{name: "rollback", change: pgReloadSafe, fails: "reload-fails", rollback: true, wantCalls: "reload restart"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			before := e.liveSum(t)
			if c.fails != "" {
				pgWrite(t, filepath.Join(e.fake, c.fails), "1\n")
			}
			if c.inactive {
				if err := os.Remove(filepath.Join(e.fake, "active")); err != nil {
					t.Fatal(err)
				}
			}
			newCfg := e.pgConfig(t, c.change)
			e.rollback = c.rollback
			code, out := e.run(t, "apply.sh", e.pgTree(t, "new", newCfg), e.pgTree(t, "old", e.pgConfig(t)))
			if code != c.wantCode || e.calls(t) != c.wantCalls {
				t.Fatalf("exit %d, calls %q; want exit %d, calls %q:\n%s", code, e.calls(t), c.wantCode, c.wantCalls, out)
			}
			after := e.liveSum(t)
			if c.wantCode == 0 {
				want := sha256.Sum256([]byte(newCfg))
				if after != hex.EncodeToString(want[:]) {
					t.Errorf("the live config is not the new one:\n%s", out)
				}
			} else if after != before {
				t.Errorf("the old config is not back:\n%s", out)
			}
			for _, d := range []string{"pullgate-new", "pullgate-old"} {
				if _, err := os.Stat(filepath.Join(e.etc, d)); !os.IsNotExist(err) {
					t.Errorf("%s is left: %v", d, err)
				}
			}
			// The broker runs the config that is in place now.
			if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 || !strings.Contains(out, "runs") {
				t.Errorf("health.sh: exit %d:\n%s", code, out)
			}
		})
	}
}

// pgLogins is a [logins.web] section with two clients, and pgLoginsOrder
// the same access with the two in another order.
var (
	pgLogins = [2]string{"[store.main]", "[client.desktop]\npin = \"" + config.Pin{2}.String() + "\"\n\n" +
		"[store.vault]\ntype = \"bw\"\nprogram = \"/usr/local/bin/bw\"\n" +
		"password_file = \"${CREDENTIALS_DIRECTORY}/bw-password\"\n\n" +
		"[logins.web]\nstore = \"vault\"\ncollection = \"00000000-0000-4000-8000-0000aaaabbbb\"\n" +
		"clients = [\"laptop\", \"desktop\"]\nask = \"always\"\n\n[store.main]"}
	pgLoginsOrder = [2]string{`clients = ["laptop", "desktop"]`, `clients = ["desktop", "laptop"]`}
	pgComment     = [2]string{"[client.laptop]", "# A comment.\n[client.laptop]"}
)

// TestPullgateLoginsAction: with [logins.*] in the config, the recipe
// restarts exactly when the broker refuses a reload, also for a new order
// of a list there, which config-diff does not list (issue #297). The
// summary says it in the same cases. When the answer cannot be had, such
// as from an older sealtap, both say restart.
func TestPullgateLoginsAction(t *testing.T) {
	const restart = "⚠ needs a broker restart: short grants end\n"
	for _, c := range []struct {
		name  string
		edits [][2]string
		noAsk bool // sealtap does not know config-diff --reload
		// rollback sets PULLGATE_ROLLBACK=1.
		rollback bool
		want     string
	}{
		{name: "a secret", edits: [][2]string{pgReloadSafe}, want: "reload"},
		{name: "a comment", edits: [][2]string{pgComment}, want: "reload"},
		{name: "a new order", edits: [][2]string{pgLoginsOrder}, want: "restart"},
		{name: "a secret and a new order", edits: [][2]string{pgReloadSafe, pgLoginsOrder}, want: "restart"},
		{name: "a rollback of a secret and a new order", edits: [][2]string{pgReloadSafe, pgLoginsOrder}, rollback: true, want: "restart"},
		{name: "a secret, an older sealtap", edits: [][2]string{pgReloadSafe}, noAsk: true, want: "restart"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			live := e.pgConfig(t, pgLogins)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), live)
			e.runFake(t, "status", "started")
			if c.noAsk {
				fake := filepath.Join(e.bin, "sealtap")
				if err := os.Rename(fake, fake+"-new"); err != nil {
					t.Fatal(err)
				}
				pgScript(t, fake, `[ "$3" != --reload ] || exit 64
exec '`+fake+`-new' "$@"
`)
			}
			cfg := e.pgConfig(t, append([][2]string{pgLogins}, c.edits...)...)
			tree, old := e.pgTree(t, "new", cfg), e.pgTree(t, "old", live)
			if c.name == "a secret and a new order" {
				// The reason is the order, not an error of the compare.
				out, err := exec.CommandContext(t.Context(), pgSealtap(t), "broker", "config-diff", "--reload", old, tree).CombinedOutput() //nolint:gosec // G204: the test's own build.
				if err == nil || !strings.HasPrefix(string(out), "[logins.*]: is changed") {
					t.Errorf("config-diff --reload: %v: %s", err, out)
				}
			}
			e.rollback = c.rollback
			code, out := e.run(t, "summary.sh", tree, old)
			if code != 0 || strings.Contains(out, restart) != (c.want == "restart") {
				t.Errorf("summary.sh: exit %d, want a %s:\n%s", code, c.want, out)
			}
			code, out = e.run(t, "apply.sh", tree, old)
			if code != 0 || e.calls(t) != c.want {
				t.Fatalf("apply.sh: exit %d, calls %q, want %q:\n%s", code, e.calls(t), c.want, out)
			}
			if want := sha256.Sum256([]byte(cfg)); e.liveSum(t) != hex.EncodeToString(want[:]) {
				t.Errorf("the live config is not the new one:\n%s", out)
			}
			if code, out := e.run(t, "health.sh", tree, old); code != 0 {
				t.Errorf("health.sh: exit %d:\n%s", code, out)
			}
		})
	}
}

// TestPullgateActionUnclear: nkp_action says reload only when it knows that
// no SSH key needs a new credential: not with a line that config-diff
// hides, and not when grep fails.
func TestPullgateActionUnclear(t *testing.T) {
	lib, err := filepath.Abs(filepath.Join("contrib", "pullgate", "lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, line, grep, want string }{
		{"a secret", `⚠ secret "a": new secret`, "", "reload"},
		{"a new key", `⚠ SSH key "a": new key, file "/k"`, "", "restart"},
		{"a hidden line", "⚠ [hidden: too long]", "", "restart"},
		{"grep fails", `⚠ secret "a": new secret`, "grep() { return 2; }", "restart"},
	} {
		// The fake says yes to --reload, and gives the line as the list.
		script := `. "$1"; ` + "\n" + c.grep + `
sealtap() { [ "$3" = --reload ] && return 0; printf '%s\n' "$LINE"; return 1; }
nkp_action old new`
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script, "sh", lib) //nolint:gosec // G204: the test's own script.
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LINE=" + c.line}
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != c.want+"\n" {
			t.Errorf("%s: %v, %q, want %q", c.name, err, out, c.want)
		}
	}
}

// TestPullgateApplyRefusesBadFiles: apply.sh installs nothing when a file
// of the commit is a symlink, or sealtap broker check refuses the config.
func TestPullgateApplyRefusesBadFiles(t *testing.T) {
	e := newPGEnv(t)
	before := e.liveSum(t)
	bad := e.pgTree(t, "bad", e.pgConfig(t, [2]string{config.Pin{1}.String(), "not-a-pin"}))
	if code, out := e.run(t, "apply.sh", bad, ""); code == 0 || !strings.Contains(out, "refused the new config") {
		t.Fatalf("a config that is not valid: exit %d:\n%s", code, out)
	}
	link := e.pgTree(t, "link", e.pgConfig(t))
	if err := os.Remove(filepath.Join(link, "known_hosts")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.etc, "known_hosts"), filepath.Join(link, "known_hosts")); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run(t, "apply.sh", link, ""); code == 0 || !strings.Contains(out, "a symlink is refused") {
		t.Fatalf("a symlink: exit %d:\n%s", code, out)
	}
	// A part of the gate, also in a rollback, which runs no check.sh.
	gate := e.pgTree(t, "gate", e.pgConfig(t, pgTelegram))
	if code, out := e.run(t, "apply.sh", gate, ""); code == 0 || !strings.Contains(out, "refused: the commit changes a part") {
		t.Fatalf("a part of the gate: exit %d:\n%s", code, out)
	}
	// A copy of the old files that an earlier apply left: never removed.
	keep := filepath.Join(e.etc, "pullgate-old")
	if err := os.Mkdir(keep, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run(t, "apply.sh", e.pgTree(t, "safe", e.pgConfig(t, pgReloadSafe)), ""); code == 0 ||
		!strings.Contains(out, "is left from an earlier apply") {
		t.Fatalf("a left copy: exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("the left copy is gone: %v", err)
	}
	if e.liveSum(t) != before || e.calls(t) != "" {
		t.Errorf("the live config changed, or the broker was reloaded: calls %q", e.calls(t))
	}
}

// TestPullgateHealth: health.sh fails, after its timeout, when the status
// file is of another process or another config, or the broker does not
// run.
func TestPullgateHealth(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(e *pgEnv)
		want  string
	}{
		{"another process", func(e *pgEnv) { pgWrite(t, filepath.Join(e.fake, "pid"), "101\n") }, "but sealtap.service runs process 101"},
		{"another config", func(e *pgEnv) { pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t, pgReloadSafe)) },
			"the broker runs another config"},
		{"not running", func(e *pgEnv) {
			if err := os.Remove(filepath.Join(e.fake, "active")); err != nil {
				t.Fatal(err)
			}
		}, "sealtap.service does not run"},
		{"a refused reload", func(e *pgEnv) { e.runFake(t, "status", "refused") }, "says no good start or reload"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
				t.Fatalf("before: exit %d:\n%s", code, out)
			}
			c.setup(e)
			code, out := e.run(t, "health.sh", e.dir, "")
			if code == 0 || !strings.Contains(out, c.want) || !strings.Contains(out, "no good answer in 2s") {
				t.Fatalf("exit %d, want a failure with %q:\n%s", code, c.want, out)
			}
		})
	}
}

func TestPullgateFirstStartFails(t *testing.T) {
	e := newPGEnv(t)
	before := e.liveSum(t)
	tree := e.pgTree(t, "first", e.pgConfig(t, pgRestartType))
	pgWrite(t, filepath.Join(tree, "known_hosts"), "# changed\n")
	if code, out := e.run(t, "apply.sh", tree, ""); code != 0 || e.liveSum(t) == before {
		t.Fatalf("first apply: %d %s", code, out)
	}
	if code, out := e.run(t, "apply.sh", e.dir, ""); code != 1 || !strings.Contains(out, "compare it") ||
		!strings.Contains(out, "pullgate status sealtap-broker --resume --ask-again") {
		t.Fatalf("retry: %d %s", code, out)
	}
	e.runFake(t, "status", "refused")
	if code, out := e.run(t, "health.sh", tree, ""); code != 1 || !strings.Contains(out, "broker restarted") {
		t.Fatalf("health: %d %s", code, out)
	}
	hosts, err := os.ReadFile(filepath.Join(e.etc, "known_hosts"))
	if err != nil || len(hosts) != 0 || e.liveSum(t) != before {
		t.Fatal("old files were not restored")
	}
	// The next try passes: the copy goes away, the new config stays.
	e.runFake(t, "status", "started")
	for _, script := range []string{"apply.sh", "health.sh"} {
		if code, out := e.run(t, script, tree, ""); code != 0 {
			t.Fatalf("%s again: %d %s", script, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(e.etc, "pullgate-old")); !os.IsNotExist(err) || e.liveSum(t) == before {
		t.Fatalf("after a pass: the copy is left (%v), or the new config is not live", err)
	}
}

// TestPullgateFirstApplyRootEdit: a failed health check never puts the old
// files over a change that root made after the apply.
func TestPullgateFirstApplyRootEdit(t *testing.T) {
	e := newPGEnv(t)
	if code, out := e.run(t, "apply.sh", e.pgTree(t, "first", e.pgConfig(t, pgRestartType)), ""); code != 0 {
		t.Fatalf("first apply: %d %s", code, out)
	}
	hosts := filepath.Join(e.etc, "known_hosts")
	pgWrite(t, hosts, "# changed by root\n")
	live := e.liveSum(t)
	pgWrite(t, filepath.Join(e.fake, "calls"), "")
	e.runFake(t, "status", "refused")
	code, out := e.run(t, "health.sh", e.dir, "")
	if code != 1 || !strings.Contains(out, "changed after the apply") || !strings.Contains(out, "as root, compare") || e.calls(t) != "" {
		t.Fatalf("health: %d, calls %q: %s", code, e.calls(t), out)
	}
	if string(readFile(t, hosts)) != "# changed by root\n" || e.liveSum(t) != live {
		t.Error("the files that root changed are gone")
	}
	if _, err := os.Stat(filepath.Join(e.etc, "pullgate-old", "broker.toml")); err != nil {
		t.Errorf("the old copy is gone: %v", err)
	}
}

// TestPullgateFirstApplyNoCopy: when apply.sh cannot keep the old files for
// health.sh, it puts them back.
func TestPullgateFirstApplyNoCopy(t *testing.T) {
	e := newPGEnv(t)
	before := e.liveSum(t)
	pgScript(t, filepath.Join(e.bin, "sync"), "echo 'sync: Input/output error' >&2; exit 1\n")
	code, out := e.run(t, "apply.sh", e.pgTree(t, "first", e.pgConfig(t, pgRestartType)), "")
	if code != 1 || !strings.Contains(out, "cannot mark the copy") || !strings.Contains(out, "the old config runs again") || e.liveSum(t) != before {
		t.Fatalf("apply: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(e.etc, "pullgate-old")); !os.IsNotExist(err) {
		t.Errorf("the copy is left: %v", err)
	}
}
