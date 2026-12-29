package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// ageSentinel is the test value. A test fails when it is in any output.
const ageSentinel = "sealtap-test-value-8c41f2"

// ageRunCmd runs sealtap with args and returns the exit code, stdout and
// stderr.
func ageRunCmd(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

// ageEncrypt writes value, encrypted to the recipients, to path.
func ageEncrypt(t *testing.T, path, value string, armored bool, recipients ...age.Recipient) {
	t.Helper()
	var buf bytes.Buffer
	var dst io.Writer = &buf
	var aw io.WriteCloser
	if armored {
		aw = armor.NewWriter(&buf)
		dst = aw
	}
	enc, err := age.Encrypt(dst, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Write([]byte(value)); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	if aw != nil {
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil { //nolint:gosec // G306: a ciphertext.
		t.Fatal(err)
	}
}

// ageIdentity makes the identity of a test host in a private directory,
// with the fake systemd-creds.
func ageIdentity(t *testing.T) (string, *age.HybridIdentity) {
	t.Helper()
	ageFakeCreds(t, false)
	path := filepath.Join(privateTestDir(t), "age-identity.cred")
	code, out, errs := ageRunCmd("broker", "age-keygen", "--with-key", "host", "--identity", path)
	if code != 0 {
		t.Fatalf("age-keygen: exit %d: %s", code, errs)
	}
	id, err := readAgeIdentity(path, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != id.Recipient().String() {
		t.Fatalf("age-keygen printed %q, want the recipient", out)
	}
	return path, id
}

// TestBrokerAgeKeygen: age-keygen makes the identity once, with mode
// 0600, and keeps it after; age-recipient prints the same recipient.
// Neither prints the identity.
func TestBrokerAgeKeygen(t *testing.T) {
	path, id := ageIdentity(t)
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the identity: %v, mode %v", err, fi.Mode())
	}
	before, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := ageRunCmd("broker", "age-keygen", "--with-key", "host", "--identity", path)
	after, _ := os.ReadFile(path) //nolint:gosec // G304: the test's own file.
	if code != 0 || strings.TrimSpace(out) != id.Recipient().String() || !strings.Contains(errs, "kept") ||
		!bytes.Equal(before, after) {
		t.Fatalf("a second age-keygen: exit %d, %q, %q", code, out, errs)
	}
	code, out, errs = ageRunCmd("broker", "age-recipient", "--identity", path)
	if code != 0 || strings.TrimSpace(out) != id.Recipient().String() {
		t.Fatalf("age-recipient: exit %d, %q, %q", code, out, errs)
	}
	if strings.Contains(out+errs, "AGE-SECRET-KEY") {
		t.Fatal("the identity is in the output")
	}
	// The identity is a credential: what is on the disk is what the
	// (fake) systemd-creds made of it, under the name age-identity.
	if !bytes.HasPrefix(before, []byte("age-identity:AGE-SECRET-KEY-PQ-1")) {
		t.Errorf("the identity was not made with systemd-creds --name=age-identity")
	}

	// A file that others may read, or that is not an identity, is refused.
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the test of a wrong mode.
		t.Fatal(err)
	}
	if code, _, errs := ageRunCmd("broker", "age-recipient", "--identity", path); code != 1 ||
		!strings.Contains(errs, "mode 0600") {
		t.Errorf("an identity of mode 0644: exit %d, %q", code, errs)
	}
	bad := filepath.Join(privateTestDir(t), "bad")
	if err := os.WriteFile(bad, []byte("age-identity:not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := ageRunCmd("broker", "age-recipient", "--identity", bad); code != 1 ||
		!strings.Contains(errs, "exactly one post-quantum age identity") {
		t.Errorf("not an identity: exit %d, %q", code, errs)
	}
	other := filepath.Join(privateTestDir(t), "other")
	if err := os.WriteFile(other, []byte("telegram-token:x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := ageRunCmd("broker", "age-recipient", "--identity", other); code != 1 ||
		!strings.Contains(errs, "systemd-creds cannot decrypt the age identity") {
		t.Errorf("a credential of another name: exit %d, %q", code, errs)
	}
	if code, _, errs := ageRunCmd("broker", "age-keygen", "--with-key", "host", "--identity", filepath.Join(t.TempDir(), "no", "x")); code != 1 ||
		!strings.Contains(errs, "failed") {
		t.Errorf("no directory: exit %d, %q", code, errs)
	}
	for _, k := range []string{"", "null", "auto"} {
		if code, _, _ := ageRunCmd("broker", "age-keygen", "--with-key", k, "--identity", path); code != exitUsage {
			t.Errorf("--with-key %q: exit %d", k, code)
		}
	}
	if code, _, _ := ageRunCmd("broker", "age-recipient", "extra"); code != exitUsage {
		t.Errorf("an extra argument: exit %d", code)
	}
}

// TestBrokerAgeCheck: age-check passes a file in armor for one
// post-quantum recipient, and refuses every other form.
func TestBrokerAgeCheck(t *testing.T) {
	_, id := ageIdentity(t)
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.age")
	ageEncrypt(t, good, ageSentinel, true, id.Recipient())
	if code, out, errs := ageRunCmd("broker", "age-check", good); code != 0 {
		t.Fatalf("a good file: exit %d, %q %q", code, out, errs)
	}
	scrypt, err := age.NewScryptRecipient("a test passphrase")
	if err != nil {
		t.Fatal(err)
	}
	scrypt.SetWorkFactor(10)
	for _, c := range []struct {
		name string
		make func(path string)
		want string
	}{
		{"binary", func(p string) { ageEncrypt(t, p, ageSentinel, false, id.Recipient()) }, "not in age armor"},
		{"two recipients", func(p string) { ageEncrypt(t, p, ageSentinel, true, id.Recipient(), other.Recipient()) },
			"for 2 recipients"},
		{"a passphrase", func(p string) { ageEncrypt(t, p, ageSentinel, true, scrypt) }, `of type "scrypt"`},
		{"an X25519 recipient", func(p string) {
			x, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: the test of a refused X25519 recipient.
			if err != nil {
				t.Fatal(err)
			}
			ageEncrypt(t, p, ageSentinel, true, x.Recipient())
		}, `of type "X25519"`},
		{"too large", func(p string) { ageEncrypt(t, p, strings.Repeat("x", ageMaxFile), true, id.Recipient()) },
			"larger than 16384 bytes"},
		{"broken armor", func(p string) {
			if err := os.WriteFile(p, []byte(armor.Header+"\n!!!!\n"+armor.Footer+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the armor is broken"},
		{"not age", func(p string) {
			var buf bytes.Buffer
			w := armor.NewWriter(&buf)
			_, _ = w.Write([]byte("hello\n"))
			_ = w.Close()
			if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not a valid age file"},
		{"a symlink", func(p string) {
			if err := os.Symlink(good, p); err != nil {
				t.Fatal(err)
			}
		}, "a symlink is refused"},
		{"missing", func(string) {}, "no such file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".age")
			c.make(p)
			code, out, errs := ageRunCmd("broker", "age-check", good, p)
			if code != 1 || !strings.Contains(errs, c.want) || !strings.Contains(errs, "1 of 2 files failed") {
				t.Errorf("exit %d, %q %q; want exit 1 and %q", code, out, errs, c.want)
			}
		})
	}
	if code, _, _ := ageRunCmd("broker", "age-check"); code != exitUsage {
		t.Errorf("no file: exit %d", code)
	}
}

// ageFakeCreds puts a fake systemd-creds first in PATH. Its encrypt
// writes the name and the value that it got on stdin into OUT, as
// "NAME:VALUE", and its arguments into the file args; with fail, it
// fails. Its decrypt --name=NAME IN - prints VALUE when IN is of NAME.
func ageFakeCreds(t *testing.T, fail bool) string {
	t.Helper()
	bin := t.TempDir()
	body := `#!/bin/sh
name=$2; name=${name#--name=}
if [ "$1" = decrypt ]; then
	v=$(cat "$3") || exit 1
	case $v in "$name":*) printf '%s\n' "${v#"$name":}" ;; *) echo "fake systemd-creds: another name" >&2; exit 1 ;; esac
	exit 0
fi
printf '%s\n' "$*" > "` + bin + `/args"
`
	if fail {
		body += "echo 'fake systemd-creds: no TPM2' >&2\nexit 1\n"
	} else {
		body += `for a in "$@"; do out=$a; done
{ printf '%s:' "$name"; cat; } > "$out"
`
	}
	if err := os.WriteFile(filepath.Join(bin, "systemd-creds"), []byte(body), 0o700); err != nil { //nolint:gosec // G306: a fake program.
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return bin
}

// TestBrokerAgeToCred: age-to-cred gives the value to systemd-creds on
// stdin only, with one line break at the end dropped, and never prints
// it or puts it into an argument. A wrong identity, an empty value, a
// file that fails age-check and a failed systemd-creds all fail, with no
// OUT left.
func TestBrokerAgeToCred(t *testing.T) {
	idPath, id := ageIdentity(t)
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := ageFakeCreds(t, false)
	in := filepath.Join(dir, "telegram-token.age")
	ageEncrypt(t, in, ageSentinel+"\n", true, id.Recipient())
	out := filepath.Join(dir, "telegram-token.cred")
	code, stdout, stderr := ageRunCmd("broker", "age-to-cred", "--identity", idPath, "--name", "telegram-token",
		"--with-key", "host+tpm2", in, out)
	if code != 0 {
		t.Fatalf("exit %d: %q %q", code, stdout, stderr)
	}
	if got, _ := os.ReadFile(out); string(got) != "telegram-token:"+ageSentinel { //nolint:gosec // G304: the test's file.
		t.Fatalf("the fake credential is %q", got)
	}
	args, _ := os.ReadFile(filepath.Join(bin, "args")) //nolint:gosec // G304: the test's file.
	if string(args) != "encrypt --name=telegram-token --with-key=host+tpm2 - "+out+"\n" {
		t.Errorf("the arguments of systemd-creds: %q", args)
	}
	if strings.Contains(stdout+stderr+string(args), ageSentinel) {
		t.Fatal("the value is in the output or the arguments")
	}

	for _, c := range []struct {
		name  string
		value string
		to    age.Recipient
		fail  bool
		want  string
	}{
		{"another recipient", ageSentinel, other.Recipient(), false, "cannot decrypt it with the identity of this host"},
		{"an empty value", "\n", id.Recipient(), false, "the value is empty"},
		{"a failed systemd-creds", ageSentinel, id.Recipient(), true, "systemd-creds encrypt --name=telegram-token failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ageFakeCreds(t, c.fail)
			p := filepath.Join(dir, "case.age")
			ageEncrypt(t, p, c.value, true, c.to)
			o := filepath.Join(dir, "case.cred")
			_ = os.Remove(o)
			code, stdout, stderr := ageRunCmd("broker", "age-to-cred", "--identity", idPath, "--name", "telegram-token",
				"--with-key", "host", p, o)
			if code != 1 || !strings.Contains(stderr, c.want) || strings.Contains(stdout+stderr, ageSentinel) {
				t.Errorf("exit %d, %q %q; want exit 1 and %q", code, stdout, stderr, c.want)
			}
			if _, err := os.Stat(o); !os.IsNotExist(err) {
				t.Errorf("OUT is left: %v", err)
			}
		})
	}
	// Two recipients: age-to-cred makes the checks of age-check too.
	p := filepath.Join(dir, "two.age")
	ageEncrypt(t, p, ageSentinel, true, id.Recipient(), other.Recipient())
	if code, _, stderr := ageRunCmd("broker", "age-to-cred", "--identity", idPath, "--name", "x", "--with-key", "host", p, out); code != 1 ||
		!strings.Contains(stderr, "for 2 recipients") {
		t.Errorf("two recipients: exit %d, %q", code, stderr)
	}
	for _, args := range [][]string{
		{"--name", "../x", "--with-key", "host", in, out},
		{"--name", "age-identity", "--with-key", "host", in, out},
		{"--name", "x", "--with-key", "host;rm", in, out},
		{"--name", "x", "--with-key", "null", in, out},
		{"--name", "x", in, out},
		{"--name", "x", "--with-key", "host", in},
		{in, out},
	} {
		if code, _, _ := ageRunCmd(append([]string{"broker", "age-to-cred"}, args...)...); code != exitUsage {
			t.Errorf("%q: exit %d, want %d", args, code, exitUsage)
		}
	}
}
