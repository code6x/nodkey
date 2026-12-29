package sealtap

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// The tests of the setup of a new host by the pullgate recipe
// (docs/setup.md, "Set up a new host"): sealtap is not installed, and
// setup.sh host installs it with the Ansible recipe of the recipe's
// version. The container test with a real install is
// contrib/pullgate/test/newhost.sh.

// newHost is a host with no sealtap, no unit and no broker config. The fake
// playbook installs a fake sealtap and the unit of the recipe.
type newHost struct {
	*hostEnv
	dir2, etc, unit, mark, user string
}

func newNewHost(t *testing.T) *newHost {
	t.Helper()
	e := newHostEnv(t)
	h := &newHost{hostEnv: e, dir2: e.takeoverDir(t, hostNew), etc: filepath.Join(e.dir, "etc-sealtap"),
		unit: filepath.Join(e.dir, "sealtap.service"), mark: filepath.Join(e.dir, "recipes", "new-host")}
	if err := os.Rename(filepath.Join(e.bin, "sealtap"), filepath.Join(e.fake, "sealtap")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.unit); err != nil {
		t.Fatal(err)
	}
	pgWrite(t, filepath.Join(e.fake, "version"), hostNew+"\n")
	pgScript(t, filepath.Join(e.bin, "ansible-playbook"), "FAKE='"+e.fake+"' BIN='"+e.bin+"' UNIT='"+h.unit+"'\n"+
		`echo "ansible-playbook $*" >> "$FAKE/calls"
for a; do case $a in sealtap_data_file=*) cat "${a#*=}" > "$FAKE/data" ;; */playbooks/broker-host.yml) rec=${a%/playbooks/*} ;; esac; done
[ -e "$FAKE/no-binary" ] || cp -p "$FAKE/sealtap" "$BIN/sealtap"
[ ! -e "$FAKE/playbook-fails" ] || { echo "fatal: the fake playbook fails"; exit 2; }
[ -e "$FAKE/no-unit" ] || cp "$rec/roles/sealtap/files/sealtap.service" "$UNIT"
`)
	// The state of the broker: inactive, unless a test writes another one.
	pgScript(t, filepath.Join(e.bin, "systemctl"), "FAKE='"+e.fake+"'\n"+
		`[ ! -e "$FAKE/systemctl-fails" ] || exit 1
case "$1 $2 $3" in
"show -P ActiveState") cat "$FAKE/state" 2>/dev/null || echo inactive ;;
"show -P MainPID") echo 0 ;;
*) echo "fake systemctl: $*" >&2; exit 2 ;;
esac
`)
	me, err := exec.CommandContext(t.Context(), "id", "-un").Output()
	if err != nil {
		t.Fatal(err)
	}
	h.user = string(bytes.TrimSpace(me))
	for _, role := range []string{"broker", "host"} {
		pgWrite(t, filepath.Join(e.pgetc, "sealtap-"+role+".toml"), "[commands]\ncheck_user = \""+h.user+"\"\n")
	}
	return h
}

func (h *newHost) env(role string) []string {
	return []string{
		"PULLGATE_INSTANCE=sealtap-" + role, "NKH_NEW_HOST=" + h.mark, "NKH_STATE_DIR=" + filepath.Join(h.dir, "state"),
		"NKH_NEW_CONFIG=" + filepath.Join(h.etc, "broker.toml"),
		"NKP_ETC=" + h.etc, "NKP_UNIT=sealtap.service", "NKP_HEALTH_TIMEOUT=1",
		"NKP_CREDENTIALS=" + filepath.Join(h.etc, "credentials"),
		"NKP_SETTINGS=" + filepath.Join(h.dir, "settings", "settings.toml"),
		"NKP_ROOT_UID=" + strconv.Itoa(os.Getuid()),
	}
}

func (h *newHost) setup(t *testing.T, role string) (int, string) {
	t.Helper()
	return h.run(t, "setup.sh", hostRun{dir: h.dir2, args: []string{role}, env: h.env(role)})
}

func (h *newHost) installed() bool {
	_, err := os.Lstat(filepath.Join(h.bin, "sealtap"))
	return err == nil
}

func (h *newHost) markText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.mark)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// TestPullgateManifestRequires: pullgate checks the programs of all
// instances before any setup, so none may be sealtap.
func TestPullgateManifestRequires(t *testing.T) {
	var m struct {
		Instance []struct {
			Name     string
			Requires []string
		}
	}
	if _, err := toml.DecodeFile(filepath.Join("contrib", "pullgate", "pullgate-recipe.toml"), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Instance) != 2 {
		t.Fatalf("%d instances", len(m.Instance))
	}
	for _, in := range m.Instance {
		for _, r := range in.Requires {
			if r == "sealtap" {
				t.Errorf("%s requires sealtap: pullgate would refuse a new host", in.Name)
			}
		}
	}
}

// TestPullgateSetupNewHost: setup.sh host installs the version of the
// recipe, with no broker config, and passes; a second run installs
// nothing; after the broker runs, every check of a host counts again.
func TestPullgateSetupNewHost(t *testing.T) {
	h := newNewHost(t)
	code, out := h.setup(t, "host")
	if code != 0 || !h.installed() || !strings.Contains(out, "ok: sealtap "+hostNew+" and its unit are installed; the broker was not started") ||
		!strings.Contains(out, "there is no broker config in "+h.etc+" yet") || !strings.Contains(out, "systemctl enable --now sealtap.service") ||
		!strings.Contains(out, "every check passed") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if calls := h.calls(t); strings.Count(calls, "\n") != 1 || !strings.Contains(calls, "/sealtap-ansible-"+hostNew+"/playbooks/broker-host.yml -e sealtap_data_file=/") {
		t.Errorf("calls:\n%s", calls)
	}
	if got, want := string(readFile(t, filepath.Join(h.fake, "data"))), "sealtap_version: \""+hostNew+"\"\nsealtap_broker_config: \"\"\n"; got != want {
		t.Errorf("data file %q, want %q", got, want)
	}
	if got := h.markText(t); got != "installed "+hostNew+"\n" {
		t.Errorf("mark %q", got)
	}
	// Again, before the broker is set up: no second install.
	if code, out := h.setup(t, "host"); code != 0 || strings.Count(h.calls(t), "\n") != 1 || !strings.Contains(out, "the broker does not run yet") {
		t.Errorf("a second run: exit %d, output:\n%s\ncalls:\n%s", code, out, h.calls(t))
	}
	// A config that is not complete counts.
	pgWrite(t, filepath.Join(h.etc, "broker.toml"), "listen = \"192.0.2.10:7743\"\n")
	if code, out := h.setup(t, "host"); code != 1 || !strings.Contains(out, "known_hosts is missing") {
		t.Errorf("half a config: exit %d, output:\n%s", code, out)
	}
	if err := os.Remove(filepath.Join(h.etc, "broker.toml")); err != nil {
		t.Fatal(err)
	}
	// A broker that runs: the config must be there, as on any host.
	pgWrite(t, filepath.Join(h.fake, "state"), "active\n")
	if code, out := h.setup(t, "host"); code != 1 || !strings.Contains(out, "set up the broker config first") {
		t.Errorf("a broker that runs: exit %d, output:\n%s", code, out)
	}
	if err := os.Remove(filepath.Join(h.fake, "state")); err != nil {
		t.Fatal(err)
	}
	// sealtap with no mark, with the mark of another version, or with a mark
	// that others can write: the checks of a host with sealtap.
	for name, change := range map[string]func(){
		"another version": func() { pgWrite(t, h.mark, "installed "+hostOld+"\n") },
		"writable by others": func() {
			if err := os.Chmod(h.mark, 0o666); err != nil { //nolint:gosec // G302: the test makes it unsafe on purpose.
				t.Fatal(err)
			}
		},
		"none": func() { _ = os.Remove(h.mark) },
	} {
		pgWrite(t, h.mark, "installed "+hostNew+"\n")
		change()
		if code, out := h.setup(t, "host"); code != 1 || !strings.Contains(out, "set up the broker config first") {
			t.Errorf("mark %s: exit %d, output:\n%s", name, code, out)
		}
		_ = os.Remove(h.mark)
	}
	if strings.Count(h.calls(t), "\n") != 1 {
		t.Errorf("calls:\n%s", h.calls(t))
	}
}

// TestPullgateSetupNewHostCut: an install that failed part way goes on at
// the next bootstrap.
func TestPullgateSetupNewHostCut(t *testing.T) {
	h := newNewHost(t)
	pgWrite(t, filepath.Join(h.fake, "playbook-fails"), "")
	code, out := h.setup(t, "host")
	if code != 1 || !h.installed() || !strings.Contains(out, "fatal: the fake playbook fails") || !strings.Contains(out, "PROBLEM: the playbook that installs sealtap "+hostNew+" failed") ||
		!strings.Contains(out, "pullgate wrote no config and enabled no unit") || h.markText(t) != "installing "+hostNew+"\n" {
		t.Fatalf("exit %d, mark %q, output:\n%s", code, h.markText(t), out)
	}
	if err := os.Remove(filepath.Join(h.fake, "playbook-fails")); err != nil {
		t.Fatal(err)
	}
	// The owner wrote the drop-in too early: the fix must not be
	// install.sh, which does not end the cut install.
	h.dropIn(t, "credentials.conf", "[Service]\n")
	if code, out := h.setup(t, "host"); code != 1 || strings.Count(h.calls(t), "\n") != 1 || !strings.Contains(out, "was cut off") ||
		!strings.Contains(out, "then put it back") || strings.Contains(out, "install.sh") {
		t.Errorf("with a drop-in: exit %d, output:\n%s", code, out)
	}
	h.dropIn(t, "credentials.conf", "")
	pgWrite(t, h.unit, "[Unit]\n")
	if code, out := h.setup(t, "host"); code != 1 || strings.Count(h.calls(t), "\n") != 1 || !strings.Contains(out, "was cut off") || strings.Contains(out, "install.sh") {
		t.Errorf("with another unit: exit %d, output:\n%s", code, out)
	}
	if err := os.Remove(h.unit); err != nil {
		t.Fatal(err)
	}
	// The recipe of another version: the one of the mark goes on.
	for _, v := range []string{hostOld, "99.0.0"} {
		pgWrite(t, filepath.Join(h.fake, "version"), v+"\n")
		pgWrite(t, h.mark, "installing "+v+"\n")
		if code, out := h.setup(t, "host"); code != 1 || strings.Count(h.calls(t), "\n") != 1 ||
			!strings.Contains(out, "PROBLEM: the setup of this new host began with sealtap "+v) || !strings.Contains(out, "sealtap_"+v+"_pullgate.tar.gz") {
			t.Errorf("the recipe of another version than %s: exit %d, output:\n%s", v, code, out)
		}
	}
	pgWrite(t, filepath.Join(h.fake, "version"), hostNew+"\n")
	pgWrite(t, h.mark, "installing "+hostNew+"\n")
	if code, out := h.setup(t, "host"); code != 0 || strings.Count(h.calls(t), "\n") != 2 || h.markText(t) != "installed "+hostNew+"\n" {
		t.Errorf("the next run: exit %d, output:\n%s", code, out)
	}
}

// TestPullgateSetupNewHostRefused: a host that is not new, or an install
// that did not do its work, is refused.
func TestPullgateSetupNewHostRefused(t *testing.T) {
	write := func(p, s string) func(*testing.T, *newHost) {
		return func(t *testing.T, h *newHost) { pgWrite(t, filepath.Join(h.dir, p), s) }
	}
	for _, c := range []struct {
		name, role string
		change     func(t *testing.T, h *newHost)
		want       string
		runs       int // runs of the playbook
	}{
		{"the broker instance", "broker", nil, "set up the host instance first, with only the line --instance sealtap-host", 0},
		{"a broker that runs", "host", write("fake/state", "active\n"), "so this is not a new host. This run installed nothing. Fix:", 0},
		{"a broker in a restart loop", "host", write("fake/state", "activating\n"), "systemd tries to start it", 0},
		{"a broker config", "host", write("etc-sealtap/broker.toml", ""), "broker.toml is there, but ", 0},
		{"a known_hosts", "host", write("etc-sealtap/known_hosts", ""), "known_hosts is there, but ", 0},
		{"the state of a broker", "host", write("state/audit.jsonl", ""), "/state is there, but ", 0},
		{"systemd cannot be asked", "host", write("fake/systemctl-fails", ""), "cannot ask systemd", 0},
		{"another unit", "host", write("sealtap.service", "[Unit]\n"), "is not the unit of sealtap " + hostNew, 0},
		{"a drop-in of the role", "host", write("sealtap.service.d/credentials.conf", "[Service]\n"), "a drop-in of an earlier setup", 0},
		{"a drop-in of SSH keys", "host", write("sealtap.service.d/ssh-keys.conf", "[Service]\n"), "a drop-in of an earlier setup", 0},
		{"no recipe", "host", func(t *testing.T, h *newHost) {
			if err := os.RemoveAll(h.recipes[hostNew]); err != nil {
				t.Fatal(err)
			}
		}, "host-get-recipe.sh " + hostNew + " failed (above). This run installed nothing", 0},
		{"the broker instance, a lost binary", "broker", write("etc-sealtap/broker.toml", ""), "not older than the version that this host had", 0},
		{"a broken link", "host", func(t *testing.T, h *newHost) {
			if err := os.Symlink(filepath.Join(h.dir, "no-such-file"), filepath.Join(h.bin, "sealtap")); err != nil {
				t.Fatal(err)
			}
		}, "is missing, or is a link", 0},
		{"a folder that others can write", "host", func(t *testing.T, h *newHost) {
			if err := os.Chmod(h.bin, 0o777); err != nil { //nolint:gosec // G302: the test makes it unsafe on purpose.
				t.Fatal(err)
			}
		}, "can be written by a group or others. This run installed nothing", 0},
		{"another version came", "host", write("fake/version", hostOld+"\n"), "the playbook passed, but sealtap " + hostNew + " is not installed: " + hostOld, 1},
		{"no binary came", "host", write("fake/no-binary", ""), "the playbook passed, but sealtap " + hostNew + " is not installed: ", 1},
		{"no unit came", "host", write("fake/no-unit", ""), "is not the unit of sealtap " + hostNew, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newNewHost(t)
			if c.change != nil {
				c.change(t, h)
			}
			code, out := h.setup(t, c.role)
			if code != 1 || !strings.Contains(out, "PROBLEM: ") || !strings.Contains(out, c.want) || !strings.Contains(out, "Fix") ||
				!strings.Contains(out, "pullgate wrote no config and enabled no unit") || strings.Contains(out, "every check passed") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q", code, out, c.want)
			}
			if n := strings.Count(h.calls(t), "ansible-playbook"); n != c.runs {
				t.Errorf("%d runs of the playbook, want %d", n, c.runs)
			}
			if strings.HasPrefix(h.markText(t), "installed") {
				t.Errorf("mark %q", h.markText(t))
			}
		})
	}
}

// TestPullgateHostNewHostFirstCommit: until the broker of a new host runs,
// host-check.sh fails, so no question comes; when it cannot ask systemd,
// the question says what Apply needs, and host-apply.sh changes nothing.
// The first Apply that passed removes the mark.
func TestPullgateHostNewHostFirstCommit(t *testing.T) {
	h := newNewHost(t)
	if code, out := h.setup(t, "host"); code != 0 {
		t.Fatalf("setup: exit %d, output:\n%s", code, out)
	}
	calls := h.calls(t)
	h.record(t, "sealtap-host", hostNew)
	h.record(t, "sealtap-broker", hostNew)
	// The drop-in of docs/setup.md, "Set up a new host", and the same names
	// in host.yml.
	const handDropIn = "[Service]\nLoadCredentialEncrypted=\n" +
		"LoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred\n" +
		"LoadCredentialEncrypted=telegram-token:/etc/sealtap/credentials/telegram-token.cred\n"
	h.dropIn(t, "credentials.conf", handDropIn)
	tree := h.tree(t, hostYML(hostNew, "sealtap_credentials: [broker-tls-key, telegram-token]\n"))
	r := hostRun{dir: h.dir2, tree: tree, changed: h.changed(t, tree), env: h.env("host")}
	const warn = "⚠ a new host: Apply stops with no change if you did not start the broker yet\n"
	step := func(name, script string, wantCode int, want string) string {
		t.Helper()
		code, out := h.run(t, script, r)
		if code != wantCode || !strings.Contains(out, want) {
			t.Errorf("%s: %s: exit %d, output:\n%s\nwant exit %d and %q", name, script, code, out, wantCode, want)
		}
		return out
	}
	step("no config", "host-check.sh", 1, "This is a new host: sealtap "+hostNew+" is installed, but there is no "+filepath.Join(h.etc, "broker.toml")+" yet")
	pgWrite(t, filepath.Join(h.etc, "broker.toml"), "")
	step("no broker", "host-check.sh", 1, "is installed, but the broker does not run yet")
	step("no broker", "host-apply.sh", 1, "does not run yet (or systemd cannot be asked). Fix: as root")

	// A broker that cannot start: systemd tries again and again.
	pgWrite(t, filepath.Join(h.fake, "state"), "activating\n")
	step("a restart loop", "host-check.sh", 1, "is installed, but the broker does not run yet")
	step("a restart loop", "host-apply.sh", 1, "Nothing was changed")
	if err := os.Remove(filepath.Join(h.fake, "state")); err != nil {
		t.Fatal(err)
	}

	pgWrite(t, filepath.Join(h.fake, "systemctl-fails"), "")
	step("no systemd", "host-check.sh", 0, "passed check-data")
	if out := step("no systemd", "host-summary.sh", 0, warn); !strings.HasPrefix(out, warn) {
		t.Errorf("the line is not the first one:\n%s", out)
	}
	step("no systemd", "host-apply.sh", 1, "Nothing was changed")
	if err := os.Remove(filepath.Join(h.fake, "systemctl-fails")); err != nil {
		t.Fatal(err)
	}
	if h.calls(t) != calls || h.markText(t) != "installed "+hostNew+"\n" {
		t.Errorf("before the broker runs: mark %q, calls:\n%s", h.markText(t), h.calls(t))
	}

	pgWrite(t, filepath.Join(h.fake, "state"), "active\n")
	// host.yml does not list the credentials of the drop-in.
	good := r
	r.tree = h.tree(t, hostYML(hostNew))
	r.changed = h.changed(t, r.tree)
	step("no sealtap_credentials", "host-check.sh", 1, "Fix: list the same credentials in sealtap_credentials")
	step("no sealtap_credentials", "host-apply.sh", 1, "Fix: list the same credentials in sealtap_credentials")
	r = good
	if h.calls(t) != calls {
		t.Errorf("a refused Apply ran something:\n%s", h.calls(t))
	}

	step("a broker", "host-check.sh", 0, "passed check-data")
	// The role writes the drop-in again with its comment lines, and
	// restarts the broker.
	step("a broker", "host-summary.sh", 0, "⚠ broker restart: short grants end\n")
	const header = "# Written by the sealtap role"
	tmpl := string(readFile(t, filepath.Join("contrib", "ansible", "roles", "sealtap", "templates", "sealtap-credentials.conf.j2")))
	if !strings.HasPrefix(tmpl, header) {
		t.Errorf("the template of credentials.conf does not start with %q, as host-summary.sh needs", header)
	}
	h.dropIn(t, "credentials.conf", header+"\n"+handDropIn)
	if out := step("the drop-in of the role", "host-summary.sh", 0, "First apply: the values in host.yml."); strings.Contains(out, "⚠") {
		t.Errorf("a ⚠ line, but Apply changes nothing:\n%s", out)
	}
	pgWrite(t, filepath.Join(h.fake, "playbook-fails"), "")
	step("a failed playbook", "host-apply.sh", 1, "the playbook failed")
	if h.markText(t) == "" {
		t.Error("a failed playbook removed the mark")
	}
	if err := os.Remove(filepath.Join(h.fake, "playbook-fails")); err != nil {
		t.Fatal(err)
	}
	step("a broker", "host-apply.sh", 0, "done, sealtap "+hostNew)
	if h.markText(t) != "" {
		t.Errorf("mark %q after the Apply", h.markText(t))
	}
	pgWrite(t, filepath.Join(h.fake, "state"), "inactive\n")
	step("no mark", "host-check.sh", 0, "passed check-data")
	// A mark of another version (a new version that failed part way) goes
	// too.
	pgWrite(t, h.mark, "installed "+hostOld+"\n")
	step("a mark of another version", "host-apply.sh", 0, "done, sealtap "+hostNew)
	if h.markText(t) != "" {
		t.Errorf("mark %q after the Apply", h.markText(t))
	}
}
