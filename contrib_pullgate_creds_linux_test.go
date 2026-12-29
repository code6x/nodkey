package sealtap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// The tests of credentials/ in the pullgate recipe (docs/setup.md,
// "Credentials from the config repo"). They add to the fakes of
// contrib_pullgate_linux_test.go:
//
//   - the host's age identity, made by the real sealtap broker age-keygen,
//     and values encrypted to it in the test with filippo.io/age;
//   - a fake systemd-creds, whose "credential" holds the name and the
//     SHA-256 of the value it got on stdin, never the value. So the test
//     value may be on no disk at all, and each test greps the whole test
//     folder for it;
//   - a unit file with LoadCredentialEncrypted= lines, and a drop-in.
//
// The tests without credentials/ are the tests of
// contrib_pullgate_linux_test.go: they run as before.

// pgValue is the test value of a credential. No output, argument, trace,
// environment or file of a test may hold it.
const pgValue = "pg-sentinel-5d0c7e91-value"

// pgFakeCreds is the fake systemd-creds. It holds no credential.
//
//nolint:gosec // G101: a fake program, not a credential.
const pgFakeCreds = `[ "$1" != has-tpm2 ] || exit 1
name=
out=
for a in "$@"; do
	case $a in --name=*) name=${a#--name=} ;; esac
	out=$a
done
# The identity, a test key, is kept as it is, so that decrypt can give it
# back.
if [ "$1" = decrypt ]; then
	[ "$name" = age-identity ] && [ "$(head -n 1 "$3")" = "fake-cred name=age-identity" ] || exit 1
	tail -n +2 "$3"
	exit 0
fi
printf 'systemd-creds %s\n' "$*" >> "$FAKE/calls"
env >> "$FAKE/creds-env"
[ "$1" = encrypt ] || exit 2
if [ "$name" = age-identity ]; then
	{ echo "fake-cred name=age-identity"; cat; } > "$out"
	exit 0
fi
if fails creds-fails; then
	echo "fake systemd-creds: refused" >&2
	exit 1
fi
sum=$(sha256sum)
printf 'fake-cred name=%s sha256=%s\n' "$name" "${sum%% *}" > "$out"
`

// pgFakeCredsInstall puts the fake systemd-creds into the PATH of the
// scripts of pg, and makes the credentials folder.
func pgFakeCredsInstall(t *testing.T, pg *pgEnv) {
	t.Helper()
	pgScript(t, filepath.Join(pg.bin, "systemd-creds"), "FAKE='"+pg.fake+"'\n"+pgFakeStatus+pgFakeCreds)
	if err := os.MkdirAll(pg.creds, 0o700); err != nil {
		t.Fatal(err)
	}
}

// pgCred is what the fake systemd-creds writes for a value.
func pgCred(name, value string) string {
	s := sha256.Sum256([]byte(value))
	return "fake-cred name=" + name + " sha256=" + hex.EncodeToString(s[:]) + "\n"
}

// credEnv is a broker host with credentials.
type credEnv struct {
	*pgEnv
	id        *age.HybridIdentity
	recipient string
	unit      string
}

// The names that the unit of the tests loads. ntfy-token has no .cred
// yet: it is a new name.
var pgUnitNames = []string{"broker-tls-key", "telegram-token", "bws-token", "ntfy-token"}

func newCredEnv(t *testing.T) *credEnv {
	t.Helper()
	pg := newPGEnv(t)
	e := &credEnv{pgEnv: pg, unit: filepath.Join(pg.dir, "sealtap.service")}
	pgFakeCredsInstall(t, pg)
	unit := "[Service]\nExecStart=/usr/local/bin/sealtap broker\n"
	for _, n := range pgUnitNames {
		unit += "LoadCredentialEncrypted=" + n + ":" + pg.creds + "/" + n + ".cred\n"
	}
	// A credential of another folder: not one of the recipe.
	unit += "LoadCredentialEncrypted=other:/elsewhere/other.cred\n"
	pgWrite(t, e.unit, unit)
	pgWrite(t, filepath.Join(e.unit+".d", "keys.conf"), "[Service]\nLoadCredentialEncrypted=ssh-deploy:"+pg.creds+"/ssh-deploy.cred\n")
	// The live credentials of the config.
	for _, n := range []string{"broker-tls-key", "telegram-token", "bws-token"} {
		pgCredWrite(t, filepath.Join(pg.creds, n+".cred"), pgCred(n, "old-"+n))
	}
	pg.extra = []string{
		"NKP_CREDENTIALS=" + pg.creds,
		"NKP_SETTINGS=" + pg.settings,
		"NKP_UNIT_FILE=" + e.unit,
		"NKP_ROOT_UID=" + strconv.Itoa(os.Getuid()),
	}
	// The host settings and the identity, as setup.sh makes them.
	pgWrite(t, pg.settings, "credential_signers = []\ncredential_with_key = \"host\"\n")
	keygen := exec.CommandContext(t.Context(), pgSealtap(t), "broker", "age-keygen", "--with-key", "host", //nolint:gosec // G204: the test's own build.
		"--identity", filepath.Join(pg.creds, "age-identity.cred"))
	keygen.Env = []string{"PATH=" + pg.bin + ":/usr/bin:/bin"}
	out, err := keygen.Output()
	if err != nil {
		t.Fatalf("age-keygen: %v", err)
	}
	e.recipient = strings.TrimSpace(string(out))
	pgWrite(t, filepath.Join(pg.etc, "age-recipient"), e.recipient+"\n")
	data, err := os.ReadFile(filepath.Join(pg.creds, "age-identity.cred"))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(bytes.TrimPrefix(data, []byte("fake-cred name=age-identity\n"))))
	if err != nil || len(ids) != 1 {
		t.Fatalf("the identity: %v", err)
	}
	e.id = ids[0].(*age.HybridIdentity) //nolint:forcetypeassert // age-keygen makes a hybrid identity.
	pgWrite(t, filepath.Join(pg.fake, "calls"), "")
	return e
}

func pgCredWrite(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// encrypt returns value encrypted in armor to the recipients (the host's
// one when none is given).
func (e *credEnv) encrypt(t *testing.T, value string, recipients ...age.Recipient) string {
	t.Helper()
	if len(recipients) == 0 {
		recipients = []age.Recipient{e.id.Recipient()}
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(value)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// tree writes a commit with the live config and the files of
// credentials/ (name → content).
func (e *credEnv) tree(t *testing.T, name string, creds map[string]string) string {
	t.Helper()
	tree := e.pgTree(t, name, e.pgConfig(t))
	if err := os.MkdirAll(filepath.Join(tree, "credentials"), 0o700); err != nil {
		t.Fatal(err)
	}
	for f, data := range creds {
		pgWrite(t, filepath.Join(tree, "credentials", f), data)
	}
	return tree
}

func (e *credEnv) cred(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.creds, name+".cred")) //nolint:gosec // G304: a file of the test.
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// noValue fails the test when the test value is in out, or in any file
// under the folder of the test: the trees, the credentials, the record,
// the fakes' logs of arguments and environments.
func (e *credEnv) noValue(t *testing.T, outs ...string) {
	t.Helper()
	for i, out := range outs {
		if strings.Contains(out, pgValue) {
			t.Errorf("output %d holds the value:\n%s", i, out)
		}
	}
	err := filepath.WalkDir(e.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test.
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(pgValue)) {
			t.Errorf("%s holds the value", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestPullgateCredsCheck: check.sh passes good files of credentials/, and
// refuses each wrong one, with a fix.
func TestPullgateCredsCheck(t *testing.T) {
	e := newCredEnv(t)
	good := map[string]string{
		"telegram-token.age": e.encrypt(t, pgValue),
		"ssh-deploy.age":     e.encrypt(t, pgValue),
		"recipient.txt":      e.recipient + "\n",
		"README.md":          "How to encrypt a value.\n",
	}
	code, out := e.run(t, "check.sh", e.tree(t, "good", good), "")
	if code != 0 || !strings.Contains(out, "credentials/ passed the checks") {
		t.Fatalf("good files: exit %d:\n%s", code, out)
	}
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		edit  func(tree string)
		want  string
	}{
		{"a name the unit does not load", map[string]string{"mail-token.age": e.encrypt(t, pgValue)}, nil,
			"the unit loads no credential mail-token"},
		{"a name of another folder", map[string]string{"other.age": e.encrypt(t, pgValue)}, nil,
			"the unit loads no credential other"},
		{"a plain value", map[string]string{"telegram-token": "a-plain-token"}, nil, "A plain value never goes into the repo"},
		{"a bad name", map[string]string{"-x.age": e.encrypt(t, pgValue)}, nil, "a NAME has 1 to 64 letters"},
		{"two recipients", map[string]string{"telegram-token.age": e.encrypt(t, pgValue, e.id.Recipient(), other.Recipient())}, nil,
			"for 2 recipients"},
		{"not armor", map[string]string{"telegram-token.age": "age-encryption.org/v1\n"}, nil, "not in age armor"},
		{"too large", map[string]string{"telegram-token.age": e.encrypt(t, strings.Repeat("x", 16*1024))}, nil, "larger than 16384 bytes"},
		{"a second recipient after 8192 bytes", map[string]string{"recipient.txt": e.recipient + "\n" + strings.Repeat("\n", 8192) +
			other.Recipient().String() + "\n"}, nil, "credentials/recipient.txt is larger than 8192 bytes"},
		{"another recipient.txt", map[string]string{"recipient.txt": other.Recipient().String() + "\n"}, nil,
			"credentials/recipient.txt is not the recipient of this host"},
		{"a signature with no file", map[string]string{"bws-token.age.sig": "x"}, nil, "there is no credentials/bws-token.age"},
		{"a folder", nil, func(tree string) {
			if err := os.MkdirAll(filepath.Join(tree, "credentials", "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "credentials/sub: not a plain file"},
		{"a symlink", nil, func(tree string) {
			if err := os.Symlink(filepath.Join(e.creds, "telegram-token.cred"), filepath.Join(tree, "credentials", "telegram-token.age")); err != nil {
				t.Fatal(err)
			}
		}, "credentials/telegram-token.age: not a plain file"},
		{"credentials is a file", nil, func(tree string) {
			p := filepath.Join(tree, "credentials")
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
			pgWrite(t, p, "")
		}, "credentials/ is not a folder"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := e.tree(t, strings.ReplaceAll(c.name, " ", "-"), c.files)
			if c.edit != nil {
				c.edit(tree)
			}
			code, out := e.run(t, "check.sh", tree, "")
			if code != 1 || !strings.Contains(out, c.want) || !strings.Contains(out, "Refused: credentials/") ||
				!strings.Contains(out, "Fix") {
				t.Errorf("exit %d, want 1 with %q and a fix:\n%s", code, c.want, out)
			}
			e.noValue(t, out)
		})
	}

	// The host settings: only root may write them, and an unknown key is
	// an error.
	tree := e.tree(t, "settings", good)
	for _, c := range []struct {
		name, data string
		mode       os.FileMode
		want       string
	}{
		{"an unknown key", "signers = []\n", 0o644, "unknown key signers"},
		{"group can write", "credential_signers = []\n", 0o664, "can be written by a group or others"},
		{"a broken list", "credential_signers = [\"ssh-ed25519 AAAA\"\n", 0o644, `a "," or "]" is missing`},
		{"not a key", "credential_signers = [\"hello\"]\n", 0o644, "not a public SSH key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			pgWrite(t, e.settings, c.data)
			if err := os.Chmod(e.settings, c.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Dir(e.settings), 0o755); err != nil { //nolint:gosec // G302: the folder of the settings.
				t.Fatal(err)
			}
			code, out := e.run(t, "check.sh", tree, "")
			if code != 1 || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want 1 with %q:\n%s", code, c.want, out)
			}
		})
	}
}

// TestPullgateCredsSummary: one ⚠ line per change, by name only, with
// the role of the approval bot and the TLS key, and the restart first.
func TestPullgateCredsSummary(t *testing.T) {
	e := newCredEnv(t)
	const restart = "⚠ needs a broker restart: short grants end"
	tg := e.encrypt(t, pgValue)
	tree := e.tree(t, "first", map[string]string{"telegram-token.age": tg, "broker-tls-key.age": e.encrypt(t, pgValue),
		"bws-token.age": e.encrypt(t, pgValue)})
	code, out := e.run(t, "summary.sh", tree, tree)
	for _, want := range []string{
		`⚠ credential "telegram-token" (the approval bot): new in the repo (it replaces the value on the host, if there is one)`,
		`⚠ credential "broker-tls-key" (the TLS key of the broker: its pin changes): new in the repo`,
		`⚠ credential "bws-token" (the access of store "main"): new in the repo`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no line %q", want)
		}
	}
	if code != 0 || !strings.HasPrefix(out, restart+"\n") {
		t.Fatalf("new credentials: exit %d:\n%s", code, out)
	}
	e.noValue(t, out)

	// Apply it, then change one, remove one, and bring one back.
	if code, out := e.run(t, "apply.sh", tree, ""); code != 0 {
		t.Fatalf("apply: exit %d:\n%s", code, out)
	}
	if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
		t.Fatalf("health: exit %d:\n%s", code, out)
	}
	same := e.tree(t, "same", map[string]string{"telegram-token.age": tg, "broker-tls-key.age": readTreeFile(t, tree, "broker-tls-key.age"),
		"bws-token.age": readTreeFile(t, tree, "bws-token.age")})
	code, out = e.run(t, "summary.sh", same, tree)
	if code != 0 || strings.Contains(out, "credential") || strings.Contains(out, restart) {
		t.Errorf("no change: exit %d:\n%s", code, out)
	}
	tg2 := e.encrypt(t, pgValue+"-2")
	next := e.tree(t, "next", map[string]string{"telegram-token.age": tg2, "broker-tls-key.age": readTreeFile(t, tree, "broker-tls-key.age")})
	code, out = e.run(t, "summary.sh", next, tree)
	if code != 0 || !strings.HasPrefix(out, restart+"\n") ||
		!strings.Contains(out, `⚠ credential "telegram-token" (the approval bot): changed`+"\n") ||
		!strings.Contains(out, `⚠ credential "bws-token": removed from the repo (the host keeps it)`) {
		t.Errorf("a change and a removal: exit %d:\n%s", code, out)
	}
	if code, out := e.run(t, "apply.sh", next, tree); code != 0 {
		t.Fatalf("apply: exit %d:\n%s", code, out)
	}
	if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
		t.Fatalf("health: exit %d:\n%s", code, out)
	}
	// A revert brings back the first ciphertext: an older value.
	back := e.tree(t, "back", map[string]string{"telegram-token.age": tg, "broker-tls-key.age": readTreeFile(t, tree, "broker-tls-key.age")})
	code, out = e.run(t, "summary.sh", back, next)
	if code != 0 || !strings.Contains(out, `⚠ credential "telegram-token" (the approval bot): changed back to a value that was in use before`) ||
		strings.Contains(out, "bws-token") {
		t.Errorf("a revert: exit %d:\n%s", code, out)
	}
	e.noValue(t, out)

	// A file that cannot be read: no question, not a list with a gap.
	unread := e.tree(t, "unread", map[string]string{"telegram-token.age": tg2, "bws-token.age": e.encrypt(t, pgValue)})
	if err := os.Chmod(filepath.Join(unread, "credentials", "bws-token.age"), 0); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run(t, "summary.sh", unread, next); code != 1 || !strings.Contains(out, "cannot list the changes of credentials/") {
		t.Errorf("an unreadable file: exit %d:\n%s", code, out)
	}
}

func readTreeFile(t *testing.T, tree, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tree, "credentials", name)) //nolint:gosec // G304: a file of the test.
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestPullgateCredsApply: apply.sh installs each changed NAME.age as
// NAME.cred through systemd-creds and restarts, and health.sh then keeps
// it. The value is in no output, trace (sh -x), argument, environment of
// a command or file of the test. A file that this host cannot decrypt
// changes nothing.
func TestPullgateCredsApply(t *testing.T) {
	e := newCredEnv(t)
	e.trace = true
	pgWrite(t, e.settings, "credential_signers = []\ncredential_with_key = \"host+tpm2\"\n") // on a host with a TPM2 chip
	tree := e.tree(t, "new", map[string]string{
		"telegram-token.age": e.encrypt(t, pgValue+"\n"),
		"ntfy-token.age":     e.encrypt(t, pgValue+"-ntfy"),
		"recipient.txt":      e.recipient + "\n",
	})
	code, check := e.run(t, "check.sh", tree, "")
	if code != 0 {
		t.Fatalf("check: exit %d:\n%s", code, check)
	}
	_, summary := e.run(t, "summary.sh", tree, "")
	code, out := e.run(t, "apply.sh", tree, "")
	if code != 0 || !strings.Contains(out, "credential telegram-token: the new value is in") {
		t.Fatalf("apply: exit %d:\n%s", code, out)
	}
	// One line break at the end of the value is dropped.
	if got := e.cred(t, "telegram-token"); got != pgCred("telegram-token", pgValue) {
		t.Errorf("telegram-token.cred is %q", got)
	}
	if got := e.cred(t, "ntfy-token"); got != pgCred("ntfy-token", pgValue+"-ntfy") {
		t.Errorf("ntfy-token.cred is %q", got)
	}
	if got := e.cred(t, "bws-token"); got != pgCred("bws-token", "old-bws-token") {
		t.Errorf("bws-token.cred changed: %q", got)
	}
	calls := e.calls(t)
	if !strings.Contains(calls, "systemd-creds encrypt --name=ntfy-token --with-key=host+tpm2 - "+e.creds+"/pullgate-new/ntfy-token.cred") ||
		!strings.HasSuffix(calls, "restart") {
		t.Errorf("calls %q", calls)
	}
	if _, err := os.Stat(filepath.Join(e.creds, "pullgate-old")); err != nil {
		t.Errorf("no copy of the old credentials before health.sh: %v", err)
	}
	code, health := e.run(t, "health.sh", e.dir, "")
	if code != 0 || !strings.Contains(health, "the new credentials stay") {
		t.Fatalf("health: exit %d:\n%s", code, health)
	}
	for _, d := range []string{"pullgate-old", "pullgate-new"} {
		if _, err := os.Stat(filepath.Join(e.creds, d)); !os.IsNotExist(err) {
			t.Errorf("%s is left: %v", d, err)
		}
	}
	e.noValue(t, check, summary, out, health)
	if !strings.Contains(out, "+ sealtap broker age-to-cred") {
		t.Errorf("the output has no trace; the test of the trace does not work:\n%s", out)
	}

	// The same commit again: nothing to decrypt, and a reload is enough.
	pgWrite(t, filepath.Join(e.fake, "calls"), "")
	e.trace = false
	if code, out := e.run(t, "apply.sh", tree, tree); code != 0 || e.calls(t) != "reload" {
		t.Errorf("the same commit: exit %d, calls %q:\n%s", code, e.calls(t), out)
	}

	// Encrypted to another key: apply fails before any change.
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pgWrite(t, filepath.Join(e.fake, "calls"), "")
	before := e.cred(t, "telegram-token")
	bad := e.tree(t, "bad", map[string]string{"telegram-token.age": e.encrypt(t, pgValue+"-3", other.Recipient())})
	code, out = e.run(t, "apply.sh", bad, tree)
	if code != 1 || !strings.Contains(out, "cannot decrypt it with the identity of this host") ||
		e.cred(t, "telegram-token") != before || strings.Contains(e.calls(t), "restart") {
		t.Errorf("another key: exit %d, calls %q:\n%s", code, e.calls(t), out)
	}
	for _, d := range []string{"pullgate-old", "pullgate-new"} {
		if _, err := os.Stat(filepath.Join(e.creds, d)); !os.IsNotExist(err) {
			t.Errorf("%s is left: %v", d, err)
		}
	}
	// No credential_with_key: nothing is decrypted.
	pgWrite(t, e.settings, "credential_signers = []\n")
	code, out = e.run(t, "apply.sh", e.tree(t, "nokey", map[string]string{"telegram-token.age": e.encrypt(t, pgValue)}), tree)
	if code != 1 || !strings.Contains(out, "there is no credential_with_key") || e.cred(t, "telegram-token") != before {
		t.Errorf("no credential_with_key: exit %d:\n%s", code, out)
	}
	// A rollback runs no check.sh: apply.sh makes its checks again.
	e.rollback = true
	code, out = e.run(t, "apply.sh", e.tree(t, "badname", map[string]string{"mail-token.age": e.encrypt(t, pgValue)}), tree)
	if code != 1 || !strings.Contains(out, "refused credentials/") {
		t.Errorf("a rollback with a wrong name: exit %d:\n%s", code, out)
	}
	e.noValue(t, out)
}

// TestPullgateCredsRollback: a failed health.sh puts the old .cred files
// back, removes the .cred of a name that was new, and restarts; so does a
// failed restart in apply.sh. Then the rollback apply of the old commit
// changes no credential.
func TestPullgateCredsRollback(t *testing.T) {
	t.Run("a failed health check", func(t *testing.T) {
		e := newCredEnv(t)
		old := e.tree(t, "old", nil)
		tree := e.tree(t, "new", map[string]string{
			"telegram-token.age": e.encrypt(t, pgValue),
			"ntfy-token.age":     e.encrypt(t, pgValue),
		})
		if code, out := e.run(t, "apply.sh", tree, old); code != 0 {
			t.Fatalf("apply: exit %d:\n%s", code, out)
		}
		// The broker does not take the new token.
		e.runFake(t, "status", "refused")
		pgWrite(t, filepath.Join(e.fake, "calls"), "")
		code, out := e.run(t, "health.sh", e.dir, "")
		if code != 1 || !strings.Contains(out, "the old credentials are back, and the broker restarted") || e.calls(t) != "restart" {
			t.Fatalf("health: exit %d, calls %q:\n%s", code, e.calls(t), out)
		}
		if got := e.cred(t, "telegram-token"); got != pgCred("telegram-token", "old-telegram-token") {
			t.Errorf("telegram-token.cred is not the old one: %q", got)
		}
		if got := e.cred(t, "ntfy-token"); got != "" {
			t.Errorf("ntfy-token.cred was new, and is still there: %q", got)
		}
		if _, err := os.Stat(filepath.Join(e.etc, "pullgate-credentials")); !os.IsNotExist(err) {
			t.Errorf("the record of the failed commit is left: %v", err)
		}
		if _, err := os.Stat(filepath.Join(e.creds, "pullgate-old")); !os.IsNotExist(err) {
			t.Errorf("pullgate-old is left: %v", err)
		}
		// pullgate's rollback: the old commit, with no credentials.
		e.rollback = true
		pgWrite(t, filepath.Join(e.fake, "calls"), "")
		if code, out := e.run(t, "apply.sh", old, tree); code != 0 || strings.Contains(e.calls(t), "systemd-creds") {
			t.Errorf("the rollback apply: exit %d, calls %q:\n%s", code, e.calls(t), out)
		}
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
			t.Errorf("health after the rollback: exit %d:\n%s", code, out)
		}
		e.noValue(t, out)
	})
	t.Run("a failed health check of the first apply", func(t *testing.T) {
		e := newCredEnv(t)
		before := e.liveSum(t)
		tree := e.tree(t, "new", map[string]string{"telegram-token.age": e.encrypt(t, pgValue)})
		if code, out := e.run(t, "apply.sh", tree, ""); code != 0 {
			t.Fatalf("apply: exit %d:\n%s", code, out)
		}
		e.runFake(t, "status", "refused")
		code, out := e.run(t, "health.sh", e.dir, "")
		if code != 1 || !strings.Contains(out, "the old config files and the old credentials are back, and the broker restarted") {
			t.Fatalf("health: exit %d:\n%s", code, out)
		}
		if got := e.cred(t, "telegram-token"); got != pgCred("telegram-token", "old-telegram-token") || e.liveSum(t) != before {
			t.Errorf("the old files are not back: telegram-token.cred %q", got)
		}
		e.noValue(t, out)
	})
	t.Run("a failed restart", func(t *testing.T) {
		e := newCredEnv(t)
		// The first value is applied; then a change whose restart fails.
		first := e.tree(t, "first", map[string]string{"telegram-token.age": e.encrypt(t, pgValue)})
		if code, out := e.run(t, "apply.sh", first, ""); code != 0 {
			t.Fatalf("apply: exit %d:\n%s", code, out)
		}
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
			t.Fatalf("health: exit %d:\n%s", code, out)
		}
		record := readFile(t, filepath.Join(e.etc, "pullgate-credentials"))
		pgWrite(t, filepath.Join(e.fake, "restart-fails"), "1\n")
		pgWrite(t, filepath.Join(e.fake, "calls"), "")
		next := e.tree(t, "next", map[string]string{"telegram-token.age": e.encrypt(t, pgValue+"-2"), "ntfy-token.age": e.encrypt(t, pgValue)})
		code, out := e.run(t, "apply.sh", next, first)
		if code != 1 || !strings.HasSuffix(e.calls(t), "restart restart") {
			t.Fatalf("exit %d, calls %q:\n%s", code, e.calls(t), out)
		}
		if got := e.cred(t, "telegram-token"); got != pgCred("telegram-token", pgValue) {
			t.Errorf("telegram-token.cred is not the one before: %q", got)
		}
		if got := e.cred(t, "ntfy-token"); got != "" {
			t.Errorf("ntfy-token.cred is left: %q", got)
		}
		if got := readFile(t, filepath.Join(e.etc, "pullgate-credentials")); !bytes.Equal(got, record) {
			t.Errorf("the record is not the one before:\n%s", got)
		}
		e.noValue(t, out)
	})
	t.Run("a failed systemd-creds", func(t *testing.T) {
		e := newCredEnv(t)
		pgWrite(t, filepath.Join(e.fake, "creds-fails"), "1\n")
		tree := e.tree(t, "new", map[string]string{"bws-token.age": e.encrypt(t, pgValue), "ntfy-token.age": e.encrypt(t, pgValue)})
		code, out := e.run(t, "apply.sh", tree, "")
		if code != 1 || strings.Contains(e.calls(t), "restart") || e.cred(t, "ntfy-token") != "" {
			t.Errorf("exit %d, calls %q:\n%s", code, e.calls(t), out)
		}
	})
	t.Run("a failed restore", func(t *testing.T) {
		e := newCredEnv(t)
		record := filepath.Join(e.etc, "pullgate-credentials")
		tree := e.tree(t, "new", map[string]string{"telegram-token.age": e.encrypt(t, pgValue)})
		if code, out := e.run(t, "apply.sh", tree, ""); code != 0 {
			t.Fatalf("apply: exit %d:\n%s", code, out)
		}
		want := readFile(t, record)
		e.runFake(t, "status", "refused")
		// The old file cannot go back into the folder.
		if err := os.Chmod(e.creds, 0o500); err != nil { //nolint:gosec // G302: a folder of the test.
			t.Fatal(err)
		}
		code, out := e.run(t, "health.sh", e.dir, "")
		if err := os.Chmod(e.creds, 0o700); err != nil { //nolint:gosec // G302: a folder of the test.
			t.Fatal(err)
		}
		if code != 1 || !strings.Contains(out, "cannot put the old credentials back") {
			t.Fatalf("health: exit %d:\n%s", code, out)
		}
		// The copy stays, and the record of the new file too: so no
		// script removes the copy, and the next apply stops.
		if got := readFile(t, record); !bytes.Equal(got, want) {
			t.Errorf("the record changed:\n%s", got)
		}
		e.runFake(t, "status", "started")
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 1 || !strings.Contains(out, "is left from a restore that failed") {
			t.Errorf("health again: exit %d:\n%s", code, out)
		}
		e.rollback = true
		if code, out := e.run(t, "apply.sh", e.tree(t, "old", nil), tree); code != 1 || !strings.Contains(out, "is left from an earlier apply") {
			t.Errorf("the rollback: exit %d:\n%s", code, out)
		}
		if _, err := os.Stat(filepath.Join(e.creds, "pullgate-old", "telegram-token.cred")); err != nil {
			t.Errorf("the copy of the old file is gone: %v", err)
		}
	})
	t.Run("a failed copy before the change", func(t *testing.T) {
		e := newCredEnv(t)
		before := e.cred(t, "telegram-token")
		// cp of the old file fails, as on a full disk: the live file has
		// not changed, and must not be replaced by a cut-off copy.
		pgScript(t, filepath.Join(e.bin, "cp"), "case \"$*\" in *telegram-token.cred*) : > \"$3\"; echo 'cp: No space left on device' >&2; exit 1 ;; esac\nexec /bin/cp \"$@\"\n")
		tree := e.tree(t, "new", map[string]string{"telegram-token.age": e.encrypt(t, pgValue)})
		code, out := e.run(t, "apply.sh", tree, "")
		if code != 1 || e.cred(t, "telegram-token") != before || !strings.Contains(out, "No space left on device") {
			t.Errorf("exit %d, telegram-token.cred %q:\n%s", code, e.cred(t, "telegram-token"), out)
		}
		for _, d := range []string{"pullgate-old", "pullgate-new"} {
			if _, err := os.Stat(filepath.Join(e.creds, d)); !os.IsNotExist(err) {
				t.Errorf("%s is left: %v", d, err)
			}
		}
		if _, err := os.Stat(filepath.Join(e.etc, "pullgate-credentials")); !os.IsNotExist(err) {
			t.Errorf("a record was written: %v", err)
		}
	})
	t.Run("only a removal, with no credential_with_key", func(t *testing.T) {
		e := newCredEnv(t)
		tree := e.tree(t, "new", map[string]string{"bws-token.age": e.encrypt(t, pgValue)})
		if code, out := e.run(t, "apply.sh", tree, ""); code != 0 {
			t.Fatalf("apply: exit %d:\n%s", code, out)
		}
		if code, out := e.run(t, "health.sh", e.dir, ""); code != 0 {
			t.Fatalf("health: exit %d:\n%s", code, out)
		}
		pgWrite(t, e.settings, "credential_signers = []\n")
		code, out := e.run(t, "apply.sh", e.tree(t, "none", nil), tree)
		if code != 0 || !strings.Contains(out, "credential bws-token: removed from the repo") {
			t.Errorf("a removal: exit %d:\n%s", code, out)
		}
	})
	t.Run("a copy that is left", func(t *testing.T) {
		e := newCredEnv(t)
		if err := os.Mkdir(filepath.Join(e.creds, "pullgate-old"), 0o700); err != nil {
			t.Fatal(err)
		}
		tree := e.tree(t, "new", map[string]string{"bws-token.age": e.encrypt(t, pgValue)})
		code, out := e.run(t, "apply.sh", tree, "")
		if code != 1 || !strings.Contains(out, "is left from an earlier apply") || e.calls(t) != "" {
			t.Errorf("exit %d, calls %q:\n%s", code, e.calls(t), out)
		}
		if _, err := os.Stat(filepath.Join(e.creds, "pullgate-old")); err != nil {
			t.Errorf("the left copy is gone: %v", err)
		}
	})
}

// TestPullgateCredsSigners: with credential_signers in the host settings,
// check.sh and apply.sh refuse an unsigned file, a signature by another
// key and a signature for another name. A list in the repo counts for
// nothing.
func TestPullgateCredsSigners(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no ssh-keygen")
		}
		t.Skip("no ssh-keygen")
	}
	e := newCredEnv(t)
	keys := t.TempDir()
	keygen := func(name string) string {
		p := filepath.Join(keys, name)
		if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", p).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own key.
			t.Fatalf("ssh-keygen: %v: %s", err, out)
		}
		return p
	}
	owner, stranger := keygen("owner"), keygen("stranger")
	pub := strings.TrimSpace(string(readFile(t, owner+".pub")))
	// The namespace of the signatures that the owner made is in the data of
	// their config repo. Old data must stay valid: never change this value.
	// It is written in parts, so that a search and replace over the
	// repository cannot change it here.
	const namespace = "nod" + "key-credential:"
	// sign signs data as NAME.age with key, for the name ns, and returns
	// the signature.
	sign := func(key, data, ns string) string {
		p := filepath.Join(t.TempDir(), "x.age")
		pgWrite(t, p, data)
		if out, err := exec.CommandContext(t.Context(), "ssh-keygen", "-Y", "sign", "-f", key, "-n", namespace+ns, p).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own key.
			t.Fatalf("ssh-keygen -Y sign: %v: %s", err, out)
		}
		return string(readFile(t, p+".sig"))
	}
	ct := e.encrypt(t, pgValue)

	// Unset: an unsigned file passes.
	if code, out := e.run(t, "check.sh", e.tree(t, "unset", map[string]string{"telegram-token.age": ct}), ""); code != 0 {
		t.Fatalf("no signers: exit %d:\n%s", code, out)
	}
	pgWrite(t, e.settings, "credential_signers = [\""+pub+"\"]  # the owner\ncredential_with_key = \"host\"\n")
	good := e.tree(t, "good", map[string]string{"telegram-token.age": ct, "telegram-token.age.sig": sign(owner, ct, "telegram-token")})
	if code, out := e.run(t, "check.sh", good, ""); code != 0 {
		t.Fatalf("a good signature: exit %d:\n%s", code, out)
	}
	strangerPub := strings.TrimSpace(string(readFile(t, stranger+".pub")))
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"unsigned", map[string]string{"telegram-token.age": ct}, "no signature credentials/telegram-token.age.sig"},
		{"another key", map[string]string{"telegram-token.age": ct, "telegram-token.age.sig": sign(stranger, ct, "telegram-token")},
			"not a good signature"},
		{"another name", map[string]string{"telegram-token.age": ct, "telegram-token.age.sig": sign(owner, ct, "bws-token")},
			"not a good signature"},
		{"another file", map[string]string{"telegram-token.age": ct, "telegram-token.age.sig": sign(owner, e.encrypt(t, pgValue), "telegram-token")},
			"not a good signature"},
		{"a list in the repo", map[string]string{"telegram-token.age": ct, "telegram-token.age.sig": sign(stranger, ct, "telegram-token"),
			"allowed_signers": "nodkey-credential " + strangerPub + "\n"}, "not a good signature"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := e.tree(t, strings.ReplaceAll(c.name, " ", "-"), c.files)
			// The host settings of the repo, at its root: never read.
			pgWrite(t, filepath.Join(tree, "settings.toml"), "credential_signers = [\""+strangerPub+"\"]\n")
			code, out := e.run(t, "check.sh", tree, "")
			if code != 1 || !strings.Contains(out, c.want) {
				t.Errorf("check: exit %d, want 1 with %q:\n%s", code, c.want, out)
			}
			// apply.sh makes the check again, as root (a rollback runs no
			// check.sh), and changes nothing.
			before := e.cred(t, "telegram-token")
			code, out = e.run(t, "apply.sh", tree, "")
			if code != 1 || !strings.Contains(out, c.want) || e.cred(t, "telegram-token") != before {
				t.Errorf("apply: exit %d, want 1 with %q:\n%s", code, c.want, out)
			}
		})
	}
}

// TestPullgateCredsSetup: setup.sh broker makes the age identity and the
// host settings once, and prints the recipient; a second run keeps them,
// and sealtap broker age-recipient prints the same recipient.
func TestPullgateCredsSetup(t *testing.T) {
	pg := newPGEnv(t)
	pgFakeCredsInstall(t, pg)
	e := newHostEnv(t)
	e.recipe(t, "0.0.0")
	pgWrite(t, filepath.Join(e.fake, "version"), "0.0.0\n")
	me, err := exec.CommandContext(t.Context(), "id", "-un").Output()
	if err != nil {
		t.Fatal(err)
	}
	pgWrite(t, filepath.Join(e.pgetc, "sealtap-broker.toml"), "[commands]\ncheck_user = \""+string(bytes.TrimSpace(me))+"\"\n")
	run := func() (int, string) {
		return e.run(t, "setup.sh", hostRun{args: []string{"broker"}, env: []string{
			"PATH=" + pg.bin + ":" + e.bin + ":/usr/local/bin:/usr/bin:/bin",
			"PULLGATE_INSTANCE=sealtap-broker",
			"NKP_ETC=" + pg.etc, "NKP_UNIT=sealtap.service", "NKP_HEALTH_TIMEOUT=2",
			"NKP_CREDENTIALS=" + pg.creds, "NKP_SETTINGS=" + pg.settings, "NKP_ROOT_UID=" + strconv.Itoa(os.Getuid()),
		}})
	}
	code, out := run()
	if code != 0 || !strings.Contains(out, `wrote the default host settings to `+pg.settings+`, with credential_with_key = "host"`) {
		t.Fatalf("setup: exit %d:\n%s", code, out)
	}
	identity := filepath.Join(pg.creds, "age-identity.cred")
	fi, err := os.Stat(identity)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the identity: %v", err)
	}
	recipientCmd := exec.CommandContext(t.Context(), pgSealtap(t), "broker", "age-recipient", "--identity", identity) //nolint:gosec // G204: the test's own build.
	recipientCmd.Env = []string{"PATH=" + pg.bin + ":/usr/bin:/bin"}
	rec, err := recipientCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	recipient := strings.TrimSpace(string(rec))
	if !strings.HasPrefix(recipient, "age1") || !strings.Contains(out, "\n    "+recipient+"\n") ||
		!strings.Contains(out, "credentials/recipient.txt") || strings.Contains(out, "AGE-SECRET-KEY") {
		t.Fatalf("setup does not print the recipient %q:\n%s", recipient, out)
	}
	if got := strings.TrimSpace(string(readFile(t, filepath.Join(pg.etc, "age-recipient")))); got != recipient {
		t.Errorf("age-recipient is %q", got)
	}
	before := readFile(t, identity)
	code, out = run()
	if code != 0 || !bytes.Equal(readFile(t, identity), before) || !strings.Contains(out, recipient) ||
		strings.Contains(out, "wrote the default host settings") {
		t.Fatalf("a second setup: exit %d:\n%s", code, out)
	}
	// Broken host settings are a PROBLEM.
	pgWrite(t, pg.settings, "credential_signers = [\"hello\"]\n")
	if code, out := run(); code != 1 || !strings.Contains(out, "PROBLEM: ") || !strings.Contains(out, "not a public SSH key") {
		t.Errorf("broken settings: exit %d:\n%s", code, out)
	}
}
