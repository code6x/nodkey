package sealtap

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// goImportPage is the page that sealtap.dev serves for each path of the
// module (docs/releasing.md, "go install").
const goImportPage = `<!doctype html><meta name="go-import" content="sealtap.dev/sealtap git https://github.com/code6x/sealtap">`

// TestGoInstall runs go install sealtap.dev/sealtap/cmd/sealtap@VERSION with
// an empty module cache and no network. A proxy plays sealtap.dev, and git
// takes a local repository in place of the one on GitHub. It has the tags of
// the old name too, as the real one: @latest must take the first sealtap, and
// a nodkey must be refused. The repository has the go.mod of this tree
// without its requirements, so a replace line in it fails here too.
func TestGoInstall(t *testing.T) {
	for _, name := range []string{"go", "git"} {
		if _, err := exec.LookPath(name); err != nil {
			skipOrFail(t, "%s is missing: %v", name, err)
		}
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	config := filepath.Join(dir, "gitconfig")
	writeFile(t, config, []byte("[user]\n\tname = test\n\temail = test@example.com\n"+
		"[url \"file://"+repo+"\"]\n\tinsteadOf = https://github.com/code6x/sealtap\n"+
		"[protocol \"file\"]\n\tallow = always\n"), 0o600)
	proxy := startGoImportProxy(t)
	// The build cache of the user, as each go command of the tests: it saves
	// a build of the standard library. All else is in dir.
	goCache, err := exec.CommandContext(t.Context(), "go", "env", "GOCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir,
		"GIT_CONFIG_GLOBAL=" + config, "GIT_CONFIG_NOSYSTEM=1",
		"GOBIN=" + filepath.Join(dir, "bin"), "GOPATH=" + filepath.Join(dir, "gopath"),
		"GOCACHE=" + strings.TrimSpace(string(goCache)), "GOFLAGS=-modcacherw", "GOENV=off", "GOWORK=off",
		"GOPROXY=direct", "GOSUMDB=off", "GOTOOLCHAIN=local",
		// The certificate of the fake page is of the test.
		"GOINSECURE=sealtap.dev", "HTTPS_PROXY=" + proxy, "HTTP_PROXY=" + proxy, "NO_PROXY=",
	}
	run := func(in, name string, args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // go, git and the program that the test built
		cmd.Dir, cmd.Env = in, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := run(repo, "git", args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	mod = regexp.MustCompile(`(?ms)^require (\(.*?^\)|[^(\n]+)\n`).ReplaceAll(mod, nil)
	commit := func(tag, program string, mod []byte) {
		t.Helper()
		writeFile(t, filepath.Join(repo, "go.mod"), mod, 0o600)
		writeFile(t, filepath.Join(repo, "cmd", program, "main.go"),
			[]byte("package main\n\nfunc main() { println(\""+program+" "+tag+"\") }\n"), 0o600)
		git("add", "go.mod", "cmd")
		git("commit", "-q", "-m", tag)
		git("tag", tag)
	}
	if err := os.MkdirAll(filepath.Join(repo, "cmd", "nodkey"), 0o700); err != nil {
		t.Fatal(err)
	}
	git("init", "-q", "-b", "main")
	oldMod := []byte("module github.com/code6x/nodkey\n\ngo 1.26\n")
	commit("v0.14.0", "nodkey", oldMod)
	commit("v0.15.1", "nodkey", oldMod)
	git("mv", "cmd/nodkey", "cmd/sealtap")
	commit("v0.16.0", "sealtap", mod)

	const path = "sealtap.dev/sealtap/cmd/sealtap@"
	if out, err := run(dir, "go", "install", path+"latest"); err != nil {
		t.Fatalf("go install %slatest: %v\n%s", path, err, out)
	}
	if out, err := run(dir, filepath.Join(dir, "bin", "sealtap")); err != nil || out != "sealtap v0.16.0\n" {
		t.Errorf("the installed program says %q, %v; want sealtap v0.16.0", out, err)
	}
	// The tags of the old name have another program and another module.
	for _, c := range [][2]string{
		{path + "v0.15.1", "does not contain package"},
		{path + "v0.14.0", "does not contain package"},
		{"sealtap.dev/sealtap/cmd/nodkey@v0.15.1", "declares its path as: github.com/code6x/nodkey"},
		{"sealtap.dev/sealtap/cmd/nodkey@latest", "does not contain package"},
	} {
		if out, err := run(dir, "go", "install", c[0]); err == nil || !strings.Contains(out, c[1]) {
			t.Errorf("go install %s: %v\n%s\nwant a refusal with %q", c[0], err, out, c[1])
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "nodkey")); !os.IsNotExist(err) {
		t.Errorf("a program nodkey is there: %v", err)
	}
}

// startGoImportProxy starts an HTTPS proxy that answers each request for
// sealtap.dev with goImportPage and refuses each other host. It returns its URL.
func startGoImportProxy(t *testing.T) string {
	t.Helper()
	page := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "sealtap.dev" || r.URL.Query().Get("go-get") != "1" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, goImportPage)
	}))
	t.Cleanup(page.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "sealtap.dev:443" {
			t.Errorf("a request to another host: %s %s", r.Method, r.Host)
			http.Error(w, "no network in this test", http.StatusForbidden)
			return
		}
		up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", page.Listener.Addr().String())
		if err != nil {
			http.Error(w, "no page", http.StatusBadGateway)
			return
		}
		defer func() { _ = up.Close() }()
		// The answer comes after Hijack: until then, the server reads ahead,
		// and would take the first byte of the client.
		down, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer func() { _ = down.Close() }()
		if _, err := io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		go func() { _, _ = io.Copy(up, buf) }()
		_, _ = io.Copy(down, up)
	}))
	t.Cleanup(proxy.Close)
	return proxy.URL
}
