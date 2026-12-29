package sealtap

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"

	"sealtap.dev/sealtap/internal/api"
)

// The tests of the seal recipe, contrib/seal/sealtap-seal, with a fake age
// and a fake sops. test/e2e/seal_test.go runs it with the real ones.

// TestSealAge is the fake age: it encrypts with the Go library of age.
// The tests start it as a program.
func TestSealAge(_ *testing.T) {
	if os.Getenv("SEALTAP_TEST_SEAL_AGE") != "1" {
		return
	}
	var to []age.Recipient
	args := os.Args[3:]
	for i := 1; i < len(args); i += 2 {
		r, err := age.ParseX25519Recipient(args[i]) //nolint:staticcheck // SA1019: the usual form of a key.
		if err != nil || args[i-1] != "-r" {
			os.Exit(1)
		}
		to = append(to, r)
	}
	w, err := age.Encrypt(os.Stdout, to...) //nolint:forbidigo // it is a program here.
	if err == nil {
		_, err = io.Copy(w, os.Stdin)
	}
	if err != nil || w.Close() != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// sealer runs sealtap-seal in a directory of its own.
type sealer struct {
	t       *testing.T
	dir     string
	keys    []*age.X25519Identity
	canary  string
	env     []string
	options []string // of sh
}

func newSealer(t *testing.T) *sealer {
	t.Helper()
	s := &sealer{t: t, dir: t.TempDir(), canary: "canary-" + rand.Text()}
	for range 2 {
		k, err := age.GenerateX25519Identity() //nolint:staticcheck // SA1019: the usual form of a key.
		if err != nil {
			t.Fatal(err)
		}
		s.keys = append(s.keys, k)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Each fake writes down its arguments and its environment.
	s.program("age", `SEALTAP_TEST_SEAL_AGE=1 exec '`+self+`' '-test.run=^TestSealAge$' -- "$@"`)
	s.program("sops", `cat >'`+s.dir+`/stdin'
printf 'pass: ENC[AES256_GCM,data:x]\nsops:\n    age:\n        - recipient: age1x\n'`)
	return s
}

func (s *sealer) program(name, body string) {
	s.t.Helper()
	bin := filepath.Join(s.dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		s.t.Fatal(err)
	}
	writeFile(s.t, filepath.Join(bin, name), []byte("#!/bin/sh\n{ printf '%s\\n' \"$@\"; env; } >'"+s.dir+"/seen'\n"+body+"\n"), 0o700)
}

// run returns the exit code and the output of sealtap-seal for the value.
func (s *sealer) run(value string, args ...string) (int, string) {
	s.t.Helper()
	script, err := filepath.Abs("contrib/seal/sealtap-seal")
	if err != nil {
		s.t.Fatal(err)
	}
	//nolint:gosec // G204: the script of this repository.
	cmd := exec.CommandContext(s.t.Context(), "/bin/sh", append(append(s.options, script), args...)...)
	cmd.Dir = s.dir
	cmd.Env = append([]string{"PATH=" + s.dir + "/bin:" + os.Getenv("PATH")}, s.env...)
	if value != "" {
		cmd.Env = append(cmd.Env, "SEAL_VALUE="+value)
	}
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		s.t.Fatal(err)
	}
	left, err := filepath.Glob(filepath.Join(s.dir, "out*.*"))
	if err != nil || len(left) != 0 {
		s.t.Errorf("files are left: %q, %v", left, err)
	}
	// The canary is only in the encrypted file, and in what the fake sops
	// got on stdin.
	seen, _ := os.ReadFile(filepath.Join(s.dir, "seen"))
	if value != "" && strings.Contains(string(out)+string(seen), s.canary) {
		s.t.Errorf("the value is in the output, an argument or the environment of a program:\n%s", out)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

func (s *sealer) open(name string, key int) string {
	s.t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // G304: a file of the test.
	if err != nil {
		s.t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(data), s.keys[key])
	if err != nil {
		s.t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(plain)
}

func (s *sealer) recipient(key int) string { return s.keys[key].Recipient().String() }

// TestSealVariable: sealtap run gives out the variable of the guides, and
// the script reads this one.
func TestSealVariable(t *testing.T) {
	for _, path := range []string{"contrib/seal/README.md", "docs/setup.md", "contrib/seal/sealtap-seal"} {
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file of this repository.
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(`--secret (\w+)=\S+ --reason [^\n]*(?:\\\n +)?[^\n]*sealtap-seal`).FindAllStringSubmatch(string(data), -1)
		if len(found) == 0 {
			t.Errorf("%s: no command with sealtap-seal", path)
		}
		for _, m := range found {
			if _, denied := api.DeniedVar(m[1]); denied || m[1] != "SEAL_VALUE" || !api.ValidVar(m[1]) {
				t.Errorf("%s: sealtap run refuses %s, or sealtap-seal does not read it", path, m[1])
			}
		}
	}
}

// TestSealFileInTheMeantime: a file that comes while age runs stays.
func TestSealFileInTheMeantime(t *testing.T) {
	s := newSealer(t)
	s.program("age", `cat >/dev/null
echo new >'`+s.dir+`/late'
printf 'age-encryption.org/v1\n-> X25519 a\n---\n'`)
	code, out := s.run(s.canary, "--recipient", s.recipient(0), "late")
	got, err := os.ReadFile(filepath.Join(s.dir, "late"))
	if code != 1 || !strings.Contains(out, "a file came there") || err != nil || string(got) != "new\n" {
		t.Errorf("exit %d: %s; the file has %q, %v", code, out, got, err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, "late.*")); len(left) != 0 {
		t.Errorf("files are left: %q", left)
	}
}

// TestSealClosedOutput: nobody reads the output. No second file is left.
func TestSealClosedOutput(t *testing.T) {
	s := newSealer(t)
	script, err := filepath.Abs("contrib/seal/sealtap-seal")
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // G204: the script of this repository.
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `"$0" --recipient "$1" out | true`, script, s.recipient(0))
	cmd.Dir = s.dir
	cmd.Env = []string{"PATH=" + s.dir + "/bin:" + os.Getenv("PATH"), "SEAL_VALUE=" + s.canary}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, "out.*")); len(left) != 0 || s.open("out", 0) != s.canary {
		t.Errorf("files are left: %q, or out is wrong", left)
	}
}

func TestSealSameBytes(t *testing.T) {
	s := newSealer(t)
	// The caller may export these names, or ask for a trace.
	s.env = []string{"value=x", "yaml=x", "seal_input=x", "key=x", "tmp=/nonexistent", "IFS=1ac", "SOPS_PGP_FP=x"}
	s.options = []string{"-x", "-v", "-a"}
	for i, end := range []string{"", "\n", "\n\n", " -n \\n \\c %s \"q\" 'x' `id` $HOME é\t\r\n.", "\x01\xff"} {
		out := fmt.Sprintf("sealed%d", i)
		code, text := s.run(s.canary+end, "--recipient", s.recipient(0), "--recipient", s.recipient(1), out)
		if code != 0 || !strings.Contains(text, "wrote ./"+out+" (") || !strings.Contains(text, s.recipient(0)) || !strings.Contains(text, s.recipient(1)) {
			t.Fatalf("exit %d: %s", code, text)
		}
		for key := range s.keys {
			if s.open(out, key) != s.canary+end {
				t.Errorf("%q: the value has other bytes", end)
			}
		}
	}
	seen, err := os.ReadFile(filepath.Join(s.dir, "seen"))
	if err != nil || strings.Contains(string(seen), "SOPS_PGP_FP") {
		t.Errorf("age got the environment of the caller: %v\n%s", err, seen)
	}
}

func TestSealRefuses(t *testing.T) {
	s := newSealer(t)
	r := s.recipient(0)
	private := s.keys[1].String()
	writeFile(t, filepath.Join(s.dir, "old"), []byte("old"), 0o600)
	for _, tt := range []struct {
		name, want string
		code       int
		empty      bool
		args       []string
	}{
		{"no value", "empty or not set", 1, true, []string{"--recipient", r, "out"}},
		{"no recipient", "at least one --recipient", 64, false, []string{"out"}},
		{"no file", "path of the encrypted file", 64, false, []string{"--recipient", r}},
		{"two files", "one OUT_FILE", 64, false, []string{"--recipient", r, "out", "out2"}},
		{"a private key", "number 2 is not an age public key", 64, false, []string{"--recipient", r, "--recipient", private, "out"}},
		{"an SSH key", "not an age public key", 64, false, []string{"--recipient", "ssh-ed25519 AAAA", "out"}},
		{"a short key", "not an age public key", 64, false, []string{"--recipient", r[:61], "out"}},
		{"an option in a key", "not an age public key", 64, false, []string{"--recipient", r[:50] + " -o /tmp/xx", "out"}},
		{"a wrong checksum", "age did not encrypt", 1, false, []string{"--recipient", r[:61] + map[bool]string{true: "p", false: "q"}[r[61] == 'q'], "out"}},
		{"the same key twice", "there twice", 64, false, []string{"--recipient", r, "--recipient", r, "out"}},
		{"an unknown option", "does not know", 64, false, []string{"--recipient", r, "--value", "out"}},
		{"a file that is there", "give --replace", 1, false, []string{"--recipient", r, "old"}},
		{"a directory", "is a directory", 1, false, []string{"--replace", "--recipient", r, "bin"}},
		{"no directory", "cannot write next to", 1, false, []string{"--recipient", r, "none/out"}},
		{"a bad YAML key", "the YAML key", 64, false, []string{"--sops", "a: b", "--recipient", r, "out"}},
		{"the YAML key of sops", "cannot be sops", 64, false, []string{"--sops", "sops", "--recipient", r, "out"}},
		{"random and a value", "--random makes the value", 64, false, []string{"--random", "--recipient", r, "out"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			value := s.canary
			if tt.empty {
				value = ""
			}
			s.t = t
			code, out := s.run(value, tt.args...)
			if code != tt.code || !strings.Contains(out, tt.want) || strings.Count(out, "\n") != 1 {
				t.Errorf("exit %d, want %d and %q in one line: %s", code, tt.code, tt.want, out)
			}
			if strings.Contains(out, private) {
				t.Error("the output has the private key")
			}
			if _, err := os.Lstat(filepath.Join(s.dir, "out")); err == nil {
				t.Error("there is an output file")
			}
		})
	}
	if old, err := os.ReadFile(filepath.Join(s.dir, "old")); err != nil || string(old) != "old" {
		t.Errorf("the old file changed: %q, %v", old, err)
	}
}

// TestSealBadPrograms: an age or sops that fails, repeats its input, or
// writes something else leaves no file and shows nothing.
func TestSealBadPrograms(t *testing.T) {
	for _, tt := range []struct{ name, body, want string }{
		{"it repeats its input", "cat >&2; exit 1", "did not encrypt"},
		{"it does not encrypt", "cat", "something else"},
		{"it writes nothing", "cat >/dev/null", "something else"},
		{"it adds an SSH key", `cat >/dev/null
printf 'age-encryption.org/v1\n-> X25519 a\n-> ssh-ed25519 b\n---\n'`, "something else"},
		{"it uses other recipients", `cat >/dev/null
printf 'age-encryption.org/v1\n-> X25519 a\n-> X25519 b\n---\n'
printf 'pass: ENC[AES256_GCM,x]\n    - recipient: age1a\n    - recipient: age1b\n'`, "something else"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newSealer(t)
			s.program("age", tt.body)
			s.program("sops", tt.body)
			writeFile(t, filepath.Join(s.dir, "old"), []byte("old"), 0o600)
			for _, mode := range [][]string{nil, {"--sops", "pass"}} {
				code, out := s.run(s.canary, append(mode, "--replace", "--recipient", s.recipient(0), "old")...)
				if code != 1 || !strings.Contains(out, tt.want) {
					t.Errorf("%v: exit %d: %s", mode, code, out)
				}
				if old, err := os.ReadFile(filepath.Join(s.dir, "old")); err != nil || string(old) != "old" {
					t.Errorf("%v: the old file changed: %v", mode, err)
				}
			}
			if left, _ := filepath.Glob(filepath.Join(s.dir, "old.*")); len(left) != 0 {
				t.Errorf("files are left: %q", left)
			}
		})
	}
}

func TestSealSops(t *testing.T) {
	s := newSealer(t)
	value := s.canary + "\\ \"\t\r\n\u0085\u2028\u2029 é: #\n"
	code, out := s.run(value, "--sops", "pass", "--recipient", s.recipient(0), "sealed.yaml")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	got, err := os.ReadFile(filepath.Join(s.dir, "stdin"))
	if want := `"pass": "` + s.canary + `\\ \"\t\r\n\N\L\P é: #\n"` + "\n"; err != nil || string(got) != want {
		t.Errorf("sops got %q, %v", got, err)
	}
	seen, err := os.ReadFile(filepath.Join(s.dir, "seen"))
	if err != nil || !strings.HasPrefix(string(seen), "--config\n/dev/null\n--encrypt\n--encrypted-regex\n.\n") {
		t.Errorf("the arguments of sops are %q, %v", seen, err)
	}
	if code, out := s.run(s.canary+"\x01", "--sops", "pass", "--recipient", s.recipient(0), "out"); code != 1 || !strings.Contains(out, "control character") {
		t.Errorf("a control character: exit %d: %s", code, out)
	}
}

func TestSealRandomAndReplace(t *testing.T) {
	s := newSealer(t)
	var got []string
	for range 2 {
		code, out := s.run("", "--random", "--replace", "--recipient", s.recipient(0), "sealed")
		plain := s.open("sealed", 0)
		if code != 0 || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(plain) {
			t.Fatalf("exit %d, or a value of another form", code)
		}
		if strings.Contains(out, plain) {
			t.Error("the output has the value")
		}
		got = append(got, plain)
	}
	if got[0] == got[1] {
		t.Error("the same value twice")
	}
}
