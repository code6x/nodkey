//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The real programs of the test, each at one version. The sums of sops are
// in the file of checksums of its release. Go checks the sum of the age
// module (sum.golang.org).
const (
	ageVersion  = "v1.4.0"
	sopsVersion = "v3.13.3"
)

var sopsSums = map[string]string{
	"amd64": "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b",
	"arm64": "53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77",
}

// sealTools installs age, age-keygen and sops in a new directory.
func sealTools(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "go", "install", "filippo.io/age/cmd/age@"+ageVersion, "filippo.io/age/cmd/age-keygen@"+ageVersion)
	cmd.Dir = bin
	cmd.Env = append(os.Environ(), "GOBIN="+bin, "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cannot install age: %v\n%s", err, out)
	}
	url := "https://github.com/getsops/sops/releases/download/" + sopsVersion + "/sops-" + sopsVersion + ".linux." + runtime.GOARCH
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != sopsSums[runtime.GOARCH] {
		t.Fatalf("sops has a wrong SHA-256 (status %d)", resp.StatusCode)
	}
	if err := os.WriteFile(filepath.Join(bin, "sops"), data, 0o700); err != nil { //nolint:gosec // G306: a program.
		t.Fatal(err)
	}
	return bin
}

// TestSeal: what sealtap-seal writes with the real age and sops opens to the
// same bytes with each key, also where a .sops.yaml or the name of the key
// says that the value stays in clear.
func TestSeal(t *testing.T) {
	bin := sealTools(t)
	script, err := filepath.Abs("../../contrib/seal/sealtap-seal")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(env []string, name string, args ...string) (string, string, error) {
		//nolint:gosec // G204: the programs of the test.
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Dir = dir
		cmd.Env = append([]string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + dir}, env...)
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	must := func(env []string, name string, args ...string) string {
		t.Helper()
		stdout, stderr, err := run(env, name, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", filepath.Base(name), err, stderr)
		}
		return stdout
	}
	var to []string
	for _, key := range []string{"key1", "key2"} {
		must(nil, filepath.Join(bin, "age-keygen"), "-o", key)
		to = append(to, "--recipient", strings.TrimSpace(must(nil, filepath.Join(bin, "age-keygen"), "-y", key)))
	}
	rules := "creation_rules:\n  - encrypted_regex: ^nothing$\n    age: " + to[1] + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".sops.yaml"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	canary := "made-up-canary"
	for _, value := range []string{canary, canary + "\n", "123", "yes", "\n" + canary + "\\ \"\t\r\n\n é\u0085\u2028\u2029: #'\n ."} {
		env := []string{"SEAL_VALUE=" + value}
		must(env, script, append([]string{"--replace", "plain.age"}, to...)...)
		must(env, script, append([]string{"--replace", "--sops", "pass_unencrypted", "one.yaml"}, to...)...)
		for _, key := range []string{"key1", "key2"} {
			if got := must(nil, filepath.Join(bin, "age"), "-d", "-i", key, "plain.age"); got != value {
				t.Errorf("age: got %q, want %q", got, value)
			}
			var got map[string]any
			out := must([]string{"SOPS_AGE_KEY_FILE=" + filepath.Join(dir, key)}, filepath.Join(bin, "sops"), "decrypt", "--output-type", "json", "one.yaml")
			if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 1 || got["pass_unencrypted"] != value {
				t.Errorf("sops: got %q, want %q (%v)", got, value, err)
			}
		}
		data, err := os.ReadFile(filepath.Join(dir, "one.yaml")) //nolint:gosec // G304: a file of the test.
		if err != nil || strings.Contains(string(data), "canary") {
			t.Errorf("the value is in clear in the file of sops, or %v", err)
		}
	}
	// Not UTF-8: sops fails, and nothing shows the value.
	stdout, stderr, err := run([]string{"SEAL_VALUE=" + canary + "\xff"}, script, append([]string{"--sops", "k", "bad.yaml"}, to...)...)
	if err == nil || strings.Contains(stdout+stderr, canary) {
		t.Errorf("bytes that are not UTF-8: %v, %s%s", err, stdout, stderr)
	}
	if _, err := os.Lstat(filepath.Join(dir, "bad.yaml")); err == nil {
		t.Error("there is a file after an error")
	}
}
