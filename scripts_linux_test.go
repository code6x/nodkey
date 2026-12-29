package sealtap

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The tests of scripts/build-release.sh and scripts/release-check/ (the
// Release check workflow, docs/releasing.md). The checks themselves run
// in that workflow, with real releases; here are the parts that decide:
// the arguments, N-1 and N-2, and the changelog rules.

// runScript runs sh SCRIPT ARGS in dir with stdin, and returns the
// output and the exit code.
func runScript(t *testing.T, dir, stdin, script string, args ...string) (string, int) {
	t.Helper()
	abs, err := filepath.Abs(script)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{abs}, args...)...) //nolint:gosec // G204: the test runs a script of the repository.
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok { //nolint:errorlint // the error of Run is an *exec.ExitError or another.
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), code
}

func TestBuildReleaseRefuses(t *testing.T) {
	out := filepath.Join(t.TempDir(), "dist")
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no arguments", nil, "give VERSION and OUT_DIR"},
		{"a v before the version", []string{"v1.2.3", out}, "is not X.Y.Z"},
		{"two parts", []string{"1.2", out}, "is not X.Y.Z"},
		{"a leading zero", []string{"01.2.3", out}, "is not X.Y.Z"},
		{"a second line", []string{"1.2.3\nx", out}, "line break"},
		{"an existing folder", []string{"1.2.3", t.TempDir()}, "exists already"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, code := runScript(t, ".", "", "scripts/build-release.sh", c.args...)
			if code != 1 || !strings.Contains(got, c.want) {
				t.Errorf("exit %d, output %q; want exit 1 and %q", code, got, c.want)
			}
		})
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a refused build made %s", out)
	}
}

func TestPreviousReleases(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		skipOrFail(t, "jq is missing: %v", err)
	}
	const list = `[{"tag_name":"v0.9.0","draft":true,"prerelease":false,"published_at":null},
{"tag_name":"v0.8.1","draft":false,"prerelease":true,"published_at":"2026-01-02T00:00:00Z"},
{"tag_name":"v0.10.0","draft":false,"prerelease":false,"published_at":"2026-01-03T00:00:00Z"},
{"tag_name":"v0.2.0","draft":false,"prerelease":false,"published_at":"2026-01-01T00:00:00Z"}]
[{"tag_name":"v0.9.1","draft":false,"prerelease":false,"published_at":"2026-01-04T00:00:00Z"},
{"tag_name":"v0.12.0","draft":false,"prerelease":false,"published_at":"2026-01-05T00:00:00Z"},
{"tag_name":"v0.11.0-rc.1","draft":false,"prerelease":false,"published_at":"2026-01-05T00:00:00Z"},
{"tag_name":"0.10.5","draft":false,"prerelease":false,"published_at":"2026-01-05T00:00:00Z"}]`
	for _, c := range []struct {
		name, version, stdin, want string
		code                       int
	}{
		// A draft, a prerelease, a newer release and odd tags do not count;
		// 0.10.0 is above 0.9.1 (numbers, not text).
		{"two below", "0.11.0", list, "0.10.0 0.9.1\n", 0},
		{"one below", "0.9.0", list, "0.2.0\n", 0},
		{"the candidate is published already", "0.10.0", list, "0.9.1 0.2.0\n", 0},
		{"none below", "0.1.0", list, "no published release below 0.1.0", 1},
		{"no releases", "1.0.0", "[]", "no published release below 1.0.0", 1},
		{"a bad version", "v1.0.0", list, "is not X.Y.Z", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, code := runScript(t, ".", c.stdin, "scripts/release-check/previous.sh", c.version)
			if code != c.code || !strings.Contains(got, c.want) {
				t.Errorf("exit %d, output %q; want exit %d and %q", code, got, c.code, c.want)
			}
		})
	}
}

// changelogRepo makes a git repository with the tag v0.1.0, then the
// commits with the subjects, and CHANGELOG.md and docs/updating.md.
func changelogRepo(t *testing.T, notes, updating string, subjects ...string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // G204: git with the arguments of the test.
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %q: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("commit", "-q", "--allow-empty", "-m", "feat: the first release (#1)")
	git("tag", "v0.1.0")
	for _, s := range subjects {
		git("commit", "-q", "--allow-empty", "-m", s)
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "CHANGELOG.md"), []byte("# Changelog\n\n## [0.2.0](https://example.com) (2026-01-02)\n\n"+notes+
		"\n## [0.1.0](https://example.com) (2026-01-01)\n\n* the first release ([#1](https://example.com/1))\n"), 0o600)
	writeFile(t, filepath.Join(dir, "docs", "updating.md"), []byte("# Updating sealtap\n\n"+updating), 0o600)
	git("add", "CHANGELOG.md", "docs/updating.md")
	git("commit", "-q", "-m", "chore(main): release 0.2.0")
	return dir
}

func TestChangelogCheck(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		skipOrFail(t, "git is missing: %v", err)
	}
	script, err := filepath.Abs("scripts/release-check/changelog.sh")
	if err != nil {
		t.Fatal(err)
	}
	const notes = "### Features\n\n* a feature ([#2](https://example.com/2))\n* a change ([#4](https://example.com/4))\n"
	const updating = "## Updating from 0.1.0\n\n**What changed (0.2.0, #4).** Something.\n"
	for _, c := range []struct {
		name     string
		notes    string
		updating string
		subjects []string
		want     string
		code     int
	}{
		{"all good", notes, updating,
			[]string{"feat: a feature (#2)", "ci: a hidden change (#3)", "feat(run)!: a change (#4)"}, "ok: #4 has its section", 0},
		{"a feature is missing in the notes", notes, updating,
			[]string{"feat: a feature (#2)", "fix: a fix (#5)"}, "FAILED: #5 (fix) is not in the notes of 0.2.0", 1},
		{"no section for a ! change", notes, "",
			[]string{"feat(run)!: a change (#4)"}, `has ! but docs/updating.md has no section "## Updating from 0.1.0"`, 1},
		{"the section does not name the change", notes, "## Updating from 0.1.0\n\nOther.\n",
			[]string{"feat(run)!: a change (#4)"}, "does not name #4", 1},
		{"a hidden type with !", notes, updating,
			[]string{"ci!: a hidden break (#6)"}, "FAILED: #6 has ! but is not in the notes", 1},
		{"a commit without a pull request", notes, updating,
			[]string{"feat: pushed to main"}, "has no (#N) at the end", 1},
		{"a subject that is not a Conventional Commit", "* x (#7)\n", updating,
			[]string{"Add a thing (#7)"}, "not a Conventional Commit title", 1},
		{"#2 does not count for #20", notes, updating,
			[]string{"feat: another feature (#20)"}, "FAILED: #20 (feat)", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := changelogRepo(t, c.notes, c.updating, c.subjects...)
			got, code := runScript(t, dir, "", script, "0.1.0", "0.2.0")
			if code != c.code || !strings.Contains(got, c.want) {
				t.Errorf("exit %d, output:\n%s\nwant exit %d and %q", code, got, c.code, c.want)
			}
		})
	}
	t.Run("no tag of N-1", func(t *testing.T) {
		dir := changelogRepo(t, notes, updating, "feat: a feature (#2)")
		got, code := runScript(t, dir, "", script, "0.0.9", "0.2.0")
		if code != 2 || !strings.Contains(got, "no tag v0.0.9") {
			t.Errorf("exit %d, output %q", code, got)
		}
	})
	t.Run("no section of the version", func(t *testing.T) {
		dir := changelogRepo(t, notes, updating, "feat: a feature (#2)")
		got, code := runScript(t, dir, "", script, "0.1.0", "0.3.0")
		if code != 2 || !strings.Contains(got, "no section for 0.3.0") {
			t.Errorf("exit %d, output %q", code, got)
		}
	})
}

func TestConfigsCheckRefusesAWrongCorpus(t *testing.T) {
	// Fake sealtaps: "old" accepts every config, "new" refuses every one.
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "old"), []byte("#!/bin/sh\nexit 0\n"), 0o700)
	writeFile(t, filepath.Join(bin, "new"), []byte("#!/bin/sh\nexit 1\n"), 0o700)
	corpus := t.TempDir()
	writeFile(t, filepath.Join(corpus, "ok-a.toml"), []byte("x = 1\n"), 0o600)
	writeFile(t, filepath.Join(corpus, "bad-b.toml"), []byte("x = 1\n"), 0o600)
	writeFile(t, filepath.Join(corpus, "c.toml"), []byte("x = 1\n"), 0o600)
	home := t.TempDir()
	t.Setenv("HOME", home)
	got, code := runScript(t, ".", "", "scripts/release-check/configs.sh",
		filepath.Join(bin, "old"), filepath.Join(bin, "new"), corpus)
	for _, want := range []string{
		"FAILED: ok-a.toml: the old sealtap exits with 0, the new one with 1",
		"FAILED: bad-b.toml: the old sealtap exits with 0, want 1; fix the corpus",
		"FAILED: c.toml: the name must start with ok- or bad-",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the output has no %q:\n%s", want, got)
		}
	}
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if left, _ := filepath.Glob(filepath.Join(home, "sealtap-configs.*")); len(left) > 0 {
		t.Errorf("the check left %q", left)
	}
}

func TestFragmentRefusesAnUnknownResult(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	got, code := runScript(t, ".", "", "scripts/release-check/fragment.sh", "1 build", "maybe", "/nonexistent", out)
	if code != 2 || !strings.Contains(got, "RESULT must be pass, fail or report") {
		t.Errorf("exit %d, output %q", code, got)
	}
}

// releaseFacts are the facts about one release, as facts.sh gives them.
type releaseFacts struct {
	version, repository, identity, module, program, files string
	instances                                             [2]string
	binaries                                              string // the systems, as linux_amd64
}

// file is the name of a file of the release: a tarball or a bundle.
func (r releaseFacts) file(end string) string { return r.files + "_" + r.version + end }

// oldName matches the releases with the old name of the project, nodkey:
// up to 0.15.x.
var oldName = regexp.MustCompile(`^0\.([0-9]|1[0-5])\.`)

// noMac matches the releases without files for macOS: up to 0.16.x.
var noMac = regexp.MustCompile(`^0\.([0-9]|1[0-6])\.`)

const (
	linuxBinaries = "linux_amd64 linux_arm64"
	allBinaries   = linuxBinaries + " darwin_amd64 darwin_arm64"
)

// codeFacts returns the facts about the release version, as the code of
// that release has them.
func codeFacts(version string) releaseFacts {
	binaries := allBinaries
	if noMac.MatchString(version) {
		binaries = linuxBinaries
	}
	if oldName.MatchString(version) {
		return releaseFacts{
			version: version, repository: "code6x/nodkey",
			identity: "https://github.com/code6x/nodkey/.github/workflows/release.yml@refs/heads/main",
			module:   "github.com/code6x/nodkey", program: "nodkey", files: "nodkey",
			instances: [2]string{"nodkey-broker", "nodkey-host"}, binaries: binaries,
		}
	}
	return releaseFacts{
		version: version, repository: "code6x/sealtap",
		identity: "https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main",
		module:   "sealtap.dev/sealtap", program: "sealtap", files: "sealtap",
		instances: [2]string{"sealtap-broker", "sealtap-host"}, binaries: binaries,
	}
}

// otherFacts are made up. Each one differs from codeFacts, and none
// follows from another.
var otherFacts = releaseFacts{
	version: "0.9.1", repository: "example/othertool",
	identity: "https://github.com/example/othertool/.github/workflows/build.yml@refs/heads/trunk",
	module:   "example.org/tools/other", program: "othertool", files: "otherfile",
	instances: [2]string{"othertool-a", "othertool-b"}, binaries: linuxBinaries,
}

// otherFactsRoot returns a folder with install.sh and the release scripts
// of this repository. Its facts.sh has more rows: 0.9.* with otherFacts;
// 0.8.*, 0.6.* and 0.5.* with codeFacts but for the identity, the module
// and the instances; and 0.7.* with only a repository.
func otherFactsRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mkdir(t, filepath.Join(root, "scripts"), 0o700)
	mkdir(t, filepath.Join(root, "scripts", "release-check"), 0o700)
	row := func(pattern string, r releaseFacts) string {
		return fmt.Sprintf("\t%s)\n\t\trepository=%s\n\t\tidentity=%s\n\t\tmodule=%s\n\t\tprogram=%s\n\t\tfiles=%s\n\t\tinstances=\"%s %s\"\n\t\tbinaries=\"%s\"\n\t\trow_name='row %s'\n\t\t;;\n",
			pattern, r.repository, r.identity, r.module, r.program, r.files, r.instances[0], r.instances[1], r.binaries, pattern)
	}
	identity, module, instances := codeFacts(""), codeFacts(""), codeFacts("")
	identity.identity = otherFacts.identity
	module.module = otherFacts.module
	instances.instances = otherFacts.instances
	names, err := filepath.Glob("scripts/release-check/*.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(names, "install.sh", "scripts/verify-release.sh", "scripts/release-check/github.py") {
		data := string(readFile(t, name))
		if name == "scripts/release-check/facts.sh" {
			const table = "\tcase $1 in\n\t0."
			if strings.Count(data, table) != 1 {
				t.Fatalf("%s: this test does not find the table of the versions", name)
			}
			rows := row("0.9.*", otherFacts) + row("0.8.*", identity) + row("0.6.*", module) + row("0.5.*", instances) +
				"\t0.7.*) repository=example/othertool ;;\n"
			data = strings.Replace(data, table, "\tcase $1 in\n"+rows+"\t0.", 1)
		}
		writeFile(t, filepath.Join(root, name), []byte(data), 0o600)
	}
	return root
}

// runFacts runs the facts.sh of root. It returns stdout, stderr and the
// exit code.
func runFacts(t *testing.T, root string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{filepath.Join(root, "scripts/release-check/facts.sh")}, args...)...) //nolint:gosec // G204: the test runs a script of the repository.
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if _, ok := err.(*exec.ExitError); err != nil && !ok { //nolint:errorlint // the error of Run is an *exec.ExitError or another.
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()
}

func TestReleaseFacts(t *testing.T) {
	// The environment of the caller never gives or changes an answer.
	for _, name := range []string{"repository", "identity", "module", "program", "files", "instances", "binaries", "row_name", "to", "answer", "release", "version", "GITHUB_REPOSITORY"} {
		t.Setenv(name, "example/attacker")
	}
	root := otherFactsRoot(t)
	for _, c := range []struct {
		root string
		want releaseFacts
	}{
		{".", codeFacts("0.1.0")},
		{".", codeFacts("0.9.1")},
		{".", codeFacts("0.13.0")},
		{".", codeFacts("0.14.0")},
		{".", codeFacts("0.15.0")},
		{".", codeFacts("0.15.12")},
		{".", codeFacts("0.16.0")},
		{".", codeFacts("0.16.12")},
		{".", codeFacts("0.17.0")},
		{".", codeFacts("0.99.0")},
		{".", codeFacts("0.160.0")},
		{".", codeFacts("0.150.0")},
		{".", codeFacts("1.2.3")},
		{".", codeFacts("10.0.0")},
		{root, otherFacts},
		{root, codeFacts("0.10.0")},
	} {
		for fact, want := range map[string]string{
			"repository":      c.want.repository,
			"identity":        c.want.identity,
			"module":          c.want.module,
			"program":         c.want.program,
			"instances":       c.want.instances[0] + " " + c.want.instances[1],
			"by_hand":         "no", // a release and itself
			"binaries":        c.want.binaries,
			"linux_amd64":     c.want.file("_linux_amd64.tar.gz"),
			"linux_arm64":     c.want.file("_linux_arm64.tar.gz"),
			"darwin_amd64":    c.want.file("_darwin_amd64.tar.gz"),
			"darwin_arm64":    c.want.file("_darwin_arm64.tar.gz"),
			"pullgate":        c.want.file("_pullgate.tar.gz"),
			"ansible":         c.want.file("_ansible.tar.gz"),
			"bundle":          c.want.file(".sigstore.json"),
			"pullgate_bundle": c.want.file("_pullgate.sigstore.json"),
		} {
			got, stderr, code := runFacts(t, c.root, c.want.version, fact)
			if code != 0 || got != want+"\n" || stderr != "" {
				t.Errorf("%s %s: exit %d, stdout %q, stderr %q; want %q", c.want.version, fact, code, got, stderr, want)
			}
		}
	}
	// The files that an older program looks for in a newer release: its own
	// facts, with the version of the newer one.
	for fact, want := range map[string]string{
		"linux_amd64": "otherfile_1.2.3_linux_amd64.tar.gz",
		"bundle":      "otherfile_1.2.3.sigstore.json",
		"identity":    otherFacts.identity,
	} {
		if got, stderr, code := runFacts(t, root, "0.9.1", fact, "1.2.3"); code != 0 || got != want+"\n" {
			t.Errorf("0.9.1 %s 1.2.3: exit %d, stdout %q, stderr %q; want %q", fact, code, got, stderr, want)
		}
	}
	// Only a nodkey, up to 0.15.x, gets a sealtap by hand. No other pair, and
	// not the way back.
	for _, c := range []struct{ version, release, want string }{
		{"0.1.0", "0.16.0", "yes"},
		{"0.10.0", "0.16.0", "yes"},
		{"0.15.1", "0.17.0", "yes"},
		{"0.15.1", "0.16.0", "yes"},
		{"0.15.12", "0.99.0", "yes"},
		{"0.15.1", "1.2.3", "yes"},
		{"0.14.0", "0.15.1", "no"},
		{"0.16.0", "0.15.1", "no"},
		{"0.16.0", "0.17.0", "no"},
		{"0.17.0", "0.16.0", "no"},
		{"0.17.0", "0.15.1", "no"},
		{"0.9.1", "1.2.3", "no"},  // otherFacts
		{"0.9.1", "0.14.0", "no"}, // otherFacts and a nodkey
		{"0.14.0", "0.9.1", "no"},
		{"0.8.0", "1.2.3", "no"}, // a sealtap with only another identity
		{"0.6.0", "1.2.3", "no"},
		{"0.5.0", "1.2.3", "no"},
	} {
		if got, stderr, code := runFacts(t, root, c.version, "by_hand", c.release); code != 0 || got != c.want+"\n" {
			t.Errorf("%s by_hand %s: exit %d, stdout %q, stderr %q; want %s", c.version, c.release, code, got, stderr, c.want)
		}
	}
	for version, want := range map[string]string{
		"0.1.0": "linux_amd64 linux_arm64\n", "0.15.1": "linux_amd64 linux_arm64\n", "0.16.0": "linux_amd64 linux_arm64\n",
		"0.17.0": "linux_amd64 linux_arm64 darwin_amd64 darwin_arm64\n", "1.2.3": "linux_amd64 linux_arm64 darwin_amd64 darwin_arm64\n",
	} {
		if got, stderr, code := runFacts(t, ".", version, "binaries"); code != 0 || got != want {
			t.Errorf("%s binaries: exit %d, stdout %q, stderr %q; want %q", version, code, got, stderr, want)
		}
	}
	// by_hand goes by the names of the rows, so no two rows have the same.
	names := regexp.MustCompile(`(?m)^\t\trow_name=(\S+)`).FindAllStringSubmatch(string(readFile(t, "scripts/release-check/facts.sh")), -1)
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name[1]] {
			t.Errorf("two rows of facts.sh have the name %s; give the new row a name of its own", name[1])
		}
		seen[name[1]] = true
	}
	if rows := strings.Count(string(readFile(t, "scripts/release-check/facts.sh")), "\n\t\trepository="); rows != len(names) || rows < 2 {
		t.Errorf("%d rows, and %d of them have a row_name on a line of its own", rows, len(names))
	}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no arguments", nil, "give VERSION FACT [RELEASE]"},
		{"no fact", []string{"1.2.3"}, "give VERSION FACT [RELEASE]"},
		{"too many arguments", []string{"1.2.3", "bundle", "1.2.3", "x"}, "give VERSION FACT [RELEASE]"},
		{"a version below the first release", []string{"0.0.9", "repository"}, "there are no facts about the release 0.0.9"},
		{"0.0.0", []string{"0.0.0", "repository"}, "there are no facts about the release 0.0.0"},
		{"an empty version", []string{"", "repository"}, "is not X.Y.Z"},
		{"a v before the version", []string{"v1.2.3", "repository"}, "is not X.Y.Z"},
		{"two parts", []string{"1.2", "repository"}, "is not X.Y.Z"},
		{"four parts", []string{"1.2.3.4", "repository"}, "is not X.Y.Z"},
		{"a leading zero", []string{"0.014.0", "repository"}, "is not X.Y.Z"},
		{"a prerelease", []string{"1.2.3-rc.1", "repository"}, "is not X.Y.Z"},
		{"a pattern", []string{"0.1*.0", "repository"}, "is not X.Y.Z"},
		{"a path", []string{"1.2.3/../x", "bundle"}, "is not X.Y.Z"},
		{"a second line", []string{"1.2.3\nx", "bundle"}, "line break"},
		{"an unknown fact", []string{"1.2.3", "windows_amd64"}, "unknown fact 'windows_amd64'"},
		{"an empty fact", []string{"1.2.3", ""}, "unknown fact ''"},
		{"a malformed version with a good newer release", []string{"1.2.3-rc.1", "bundle", "1.2.3"}, "is not X.Y.Z"},
		{"an unknown version with a good newer release", []string{"0.0.9", "bundle", "1.2.3"}, "there are no facts about the release 0.0.9"},
		{"an unknown newer release", []string{"1.2.3", "bundle", "0.0.9"}, "there are no facts about the release 0.0.9"},
		{"a malformed newer release", []string{"1.2.3", "bundle", "latest"}, "is not X.Y.Z"},
		{"an empty newer release", []string{"1.2.3", "bundle", ""}, "is not X.Y.Z"},
		{"by hand to an unknown release", []string{"0.15.1", "by_hand", "0.0.9"}, "there are no facts about the release 0.0.9"},
		{"by hand to the newest release", []string{"0.15.1", "by_hand", "latest"}, "is not X.Y.Z"},
		// The row of 0.7.* has no identity. $identity of the caller and the
		// identity of the newer release do not count.
		{"a row that misses a fact", []string{"0.7.0", "identity", "1.2.3"}, "the row of the release 0.7.0 in scripts/release-check/facts.sh misses a fact"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stdout, stderr, code := runFacts(t, root, c.args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, c.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2, no stdout and %q", code, stdout, stderr, c.want)
			}
		})
	}
}

// TestReleaseFactsOfThisCode: the newest row of facts.sh has the values of
// the code of this commit, which has fixed values.
func TestReleaseFactsOfThisCode(t *testing.T) {
	const version = "99999.0.0" // the newest row
	fact := func(name string) string {
		got, stderr, code := runFacts(t, ".", version, name)
		if code != 0 {
			t.Fatalf("%s: exit %d, %s", name, code, stderr)
		}
		return strings.ReplaceAll(strings.TrimSpace(got), version, "${version}")
	}
	build := func(name string) string { return "\nname=\"" + strings.TrimSuffix(fact(name), ".tar.gz") + "\"\n" }
	for file, wants := range map[string][]string{
		"go.mod": {"module " + fact("module") + "\n"},
		"install.sh": {
			"\nrepo=" + fact("repository") + "\n",
			"\ncert_identity=" + fact("identity") + "\n",
			"\ttarball=" + strings.Replace(fact("linux_amd64"), "linux_amd64", "${platform}_${arch}", 1) + "\n",
			"\tbundle=" + fact("bundle") + "\n",
		},
		"scripts/build-release.sh": {
			"\nfor target in " + fact("binaries") + "; do\n",
			"\tname=\"" + strings.Replace(strings.TrimSuffix(fact("linux_amd64"), ".tar.gz"), "linux_amd64", "${target}", 1) + "\"\n",
			"/" + fact("program") + "\" ./cmd/" + fact("program") + "\n",
			build("pullgate"), build("ansible"),
		},
		"contrib/pullgate/host-get-recipe.sh": {
			"\nidentity=" + fact("identity") + "\n",
			" --repo " + fact("repository") + " ",
		},
		"contrib/pullgate/host-lib.sh": {
			"\nNKH_RELEASES=${NKH_RELEASES:-https://github.com/" + fact("repository") + "/releases/download}\n",
			"r.get(\"repo\") == \"" + fact("repository") + "\"",
		},
	} {
		data := string(readFile(t, file))
		for _, want := range wants {
			if !strings.Contains(data, want) {
				t.Errorf("%s has no %q; the newest row of scripts/release-check/facts.sh and the code must have the same values", file, want)
			}
		}
	}
}

// TestReleaseFactsAreInOnePlace: the scripts and the workflows that look at
// several releases ask facts.sh, and have no fact of their own.
func TestReleaseFactsAreInOnePlace(t *testing.T) {
	files, err := filepath.Glob("scripts/release-check/*.sh")
	if err != nil {
		t.Fatal(err)
	}
	ci := string(readFile(t, ".github/workflows/ci.yml"))
	_, scan, ok := strings.Cut(ci, "\n  vuln-release:\n")
	if !ok || strings.Contains(scan, "\n  vuln-release:\n") {
		t.Fatal("ci.yml has no job vuln-release")
	}
	if strings.Contains(scan, "exit 0") || strings.Contains(scan, "sealtap_") {
		t.Error("the weekly check of the newest release in ci.yml ends without a check, or has a file name of its own")
	}
	files = append(files, "scripts/release-check/github.py", "scripts/verify-release.sh", ".github/workflows/release-check.yml", ".github/workflows/verify-release.yml")
	// A repository, also the one of the run; a file name (sealtap_1.2.3 in a
	// usage text is an example); the program in a folder or in the arguments
	// of tar; or an identity that is not an exact match.
	own := regexp.MustCompile(`code6x/|GITHUB_REPOSITORY|github\.repository|sealtap_[^0-9]|/sealtap(["' :;)]|$)|\btar .*[ "']sealtap(["' ;)]|$)|--cert-identity-regex`)
	// The timing report runs the code of the checkout itself, and the result
	// file has a link to the run.
	allowed := strings.NewReplacer("./cmd/sealtap", "", "${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/", "")
	for _, name := range files {
		// macos-install.sh looks at no older release: it runs the install.sh
		// of this commit.
		if name == "scripts/release-check/facts.sh" || name == "scripts/release-check/macos-install.sh" {
			continue
		}
		for i, line := range strings.Split(string(readFile(t, name)), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if got := own.FindString(allowed.Replace(line)); got != "" {
				t.Errorf("%s:%d has %q; ask scripts/release-check/facts.sh for the version", name, i+1, got)
			}
		}
	}
	// The steps of the workflows run in no test. So this checks that each
	// one asks for the facts of the right version, and uses them.
	for file, wants := range map[string]map[string]int{
		".github/workflows/release-check.yml": {
			// Check 1, and check 2 with N-1 and N-2 as $v.
			`recipe="$(sh scripts/release-check/facts.sh "$VERSION" pullgate)"`:    1,
			`sh scripts/release-check/files.sh dist "$VERSION" | tee -a build.txt`: 1,
			`repository="$(fact "$VERSION" repository)"`:                           1,
			`repository="$(fact "$v" repository)"`:                                 1,
			`identity="$(fact "$v" identity)"`:                                     1,
			`program="$(fact "$v" program)"`:                                       1,
			`tarball="$(fact "$v" linux_amd64)"`:                                   1,
			`bundle="$(fact "$v" bundle)"`:                                         1,
			`gh release download "v$v" --repo "$repository" --dir "$d" \`:          1,
			`--repo "$repository" \`:                                               1,
			`--cert-identity "$identity" \`:                                        1,
			`--deny-self-hosted-runners`:                                           1,
			`tar -xzf "$d/$tarball" -C "$d" "$program"`:                            1,
			// Check 3, with N-1 and N-2 as $v.
			`program="$(sh scripts/release-check/facts.sh "$v" program)"`: 1,
			// Check 4, and checks 5 and 6.
			`tarball="$(fact "$VERSION" linux_amd64)"`: 2,
			`new="$(fact "$VERSION" program)"`:         2,
			`old="$(fact "$N1" program)"`:              2,
			`tar -xzf "dist/$tarball" -C dist "$new"`:  2,
			// Check 5: the line of nextBroker in test/e2e.
			`if [ -n "$FIRST" ] && ! grep -qF "next broker: $new $VERSION goes on with the audit log of $old $N1" evidence.txt; then`: 1,
		},
		".github/workflows/verify-release.yml": {
			`repository="$(sh scripts/release-check/facts.sh "$VERSION" repository)"`: 1,
			`pullgate="$(sh scripts/release-check/facts.sh "$VERSION" pullgate)"`:     1,
			`gh release download "v$VERSION" --repo "$repository" --dir draft`:        1,
			// The dry run, and only it, changes what the gate looks at.
			`git show "${SEALTAP_VERIFY_COMMIT}:install.sh" >"$SEALTAP_VERIFY_INSTALL_SH"`: 1,
			`binaries="$(sh scripts/release-check/facts.sh "$VERSION" binaries)"`:          1,
			`unset SEALTAP_VERIFY_COMMIT SEALTAP_VERIFY_INSTALL_SH SEALTAP_VERIFY_KINDS`:   1,
		},
		".github/workflows/ci.yml": {
			// The weekly check of the newest release.
			`version="${tag#v}"`: 1,
			`fact() { sh scripts/release-check/facts.sh "$version" "$1"; }`: 1,
			`program="$(fact program)"`:                                     1,
			`binaries="$(fact binaries)"`:                                   1,
			`tarball="$(fact "$system")"`:                                   1,
			`gh release download "$tag" --repo "$GITHUB_REPOSITORY" --dir "$out" --pattern "$tarball"`: 1,
			`tar -xzf "$out/$tarball" -C "$out" "$program"`:                                            1,
		},
	} {
		lines := map[string]int{}
		for _, line := range strings.Split(string(readFile(t, file)), "\n") {
			lines[strings.TrimSpace(line)]++
		}
		for want, n := range wants {
			if lines[want] != n {
				t.Errorf("%s has %d lines %q, want %d", file, lines[want], want, n)
			}
		}
	}
}

// TestReleaseFilesFitTheVersion: check 1 of the Release check refuses a build
// with other files than its version has. The files of this commit are for
// 0.17.0 or newer: with a version 0.16.x, the error says how to get a higher
// version.
func TestReleaseFilesFitTheVersion(t *testing.T) {
	t.Parallel()
	const (
		tooLow = `The next version must be 0.17.0 or newer, because the client for macOS is a new feature. See docs/releasing.md, "When the version is too low".`
		differ = `Make scripts/build-release.sh and the row of`
	)
	docs := string(readFile(t, "docs/releasing.md"))
	if !strings.Contains(docs, "\n### When the version is too low\n") || !strings.Contains(docs, "\n### The facts about a release\n") {
		t.Error("docs/releasing.md misses a section that the errors of files.sh name")
	}
	// The files that scripts/build-release.sh of this commit makes.
	built := func(version string) []string {
		names := []string{"SHA256SUMS"}
		for _, kind := range append(strings.Fields(codeFacts("99999.0.0").binaries), "pullgate", "ansible") {
			names = append(names, "sealtap_"+version+"_"+kind+".tar.gz")
		}
		return names
	}
	noMacFiles := func(names []string) []string {
		return slices.DeleteFunc(names, func(name string) bool { return strings.Contains(name, "_darwin_") })
	}
	for _, c := range []struct {
		name    string
		files   []string
		version string
		code    int
		want    string
	}{
		{"the first version with files for macOS", built("0.17.0"), "0.17.0", 0, "ok: files: the build has the files of a release 0.17.0\n"},
		{"a newer version", built("1.2.3"), "1.2.3", 0, "ok: "},
		{"a version without files for macOS", noMacFiles(built("0.16.0")), "0.16.0", 0, "ok: "},
		{"a version that is too low for the files", built("0.16.1"), "0.16.1", 1, tooLow},
		{"no files for macOS in a newer version", noMacFiles(built("0.17.0")), "0.17.0", 1, differ},
		{"one more file", append(built("0.17.0"), "other"), "0.17.0", 1, differ},
		{"one more hidden file", append(built("0.17.0"), ".other"), "0.17.0", 1, differ},
		{"no SHA256SUMS", built("0.17.0")[1:], "0.17.0", 1, differ},
		{"files of another version", built("0.17.1"), "0.17.0", 1, differ},
		{"no files", nil, "0.17.0", 1, differ},
		{"a version that is no version", nil, "v0.17.0", 2, "is not X.Y.Z"},
	} {
		dir := t.TempDir()
		for _, name := range c.files {
			writeFile(t, filepath.Join(dir, name), nil, 0o600)
		}
		got, code := runScript(t, ".", "", "scripts/release-check/files.sh", dir, c.version)
		if code != c.code || !strings.Contains(got, c.want) || c.code == 1 && !strings.HasPrefix(got, "FAILED: files: ") {
			t.Errorf("%s: exit %d, %s\nwant exit %d and %q", c.name, code, got, c.code, c.want)
		}
	}
	for _, args := range [][]string{nil, {t.TempDir()}, {filepath.Join(t.TempDir(), "gone"), "0.17.0"}} {
		if got, code := runScript(t, ".", "", "scripts/release-check/files.sh", args...); code != 2 || !strings.Contains(got, "; give") && !strings.Contains(got, ": give") {
			t.Errorf("%q: exit %d, %s\nwant exit 2 and what to give", args, code, got)
		}
	}
}

// TestOnlyTheDryRunChangesTheVerifyGate: the lines of verify-release.yml that
// set a SEALTAP_VERIFY_ variable are all between the test of DRY_RUN and its
// else, and no other workflow names one.
func TestOnlyTheDryRunChangesTheVerifyGate(t *testing.T) {
	workflows, err := filepath.Glob(".github/workflows/*.yml")
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	const gate = ".github/workflows/verify-release.yml"
	for _, name := range workflows {
		data := string(readFile(t, name))
		if name == gate {
			before, rest, ok := strings.Cut(data, "\n          if [ \"$DRY_RUN\" = true ]; then\n")
			block, after, ok2 := strings.Cut(rest, "\n          else\n            unset SEALTAP_VERIFY_COMMIT SEALTAP_VERIFY_INSTALL_SH SEALTAP_VERIFY_KINDS\n          fi\n")
			if !ok || !ok2 || !strings.Contains(block, "SEALTAP_VERIFY_INSTALL_SH=") {
				t.Fatalf("%s does not set the variables only in the dry run", gate)
			}
			data = before + after
		}
		if strings.Contains(data, "SEALTAP_VERIFY_") {
			t.Errorf("%s names a SEALTAP_VERIFY_ variable outside the dry run of the verify gate", name)
		}
	}
}

// updatePathRun runs update-path.sh of root for the candidate version, with
// one old release for each of olds. A fake docker keeps the folder that the
// container gets, in the folder that is returned, with its last arguments
// in the file args. It exits with dockerExit.
func updatePathRun(t *testing.T, root, version string, dockerExit int, olds ...string) (got string, code int, work string) {
	t.Helper()
	dist, bin, work := t.TempDir(), t.TempDir(), t.TempDir()
	tarball := tarGz(t, tarFile{name: codeFacts(version).program, mode: 0o755, data: []byte("the candidate")})
	name := codeFacts(version).file("_linux_amd64.tar.gz")
	writeFile(t, filepath.Join(dist, name), tarball, 0o600)
	writeFile(t, filepath.Join(dist, "SHA256SUMS"), fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(tarball), name), 0o600)
	writeFile(t, filepath.Join(bin, "docker"), fmt.Appendf(nil, `#!/bin/sh
while [ "$1" != -v ]; do shift; done
cp -r "${2%%%%:*}/." '%s/'
shift 3
echo "$*" >'%s/args'
exit %d
`, work, work, dockerExit), 0o700)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	args := []string{dist, version}
	for _, old := range olds {
		p := filepath.Join(t.TempDir(), "old")
		writeFile(t, p, []byte("program "+old), 0o600)
		args = append(args, old+":"+p+":"+filepath.Join(root, "install.sh"))
	}
	got, code = runScript(t, root, "", filepath.Join(root, "scripts/release-check/update-path.sh"), args...)
	return got, code, work
}

func TestUpdatePathServesTheFilesOfEachRelease(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		skipOrFail(t, "openssl is missing: %v", err)
	}
	root := otherFactsRoot(t)
	const code = "web/code6x/sealtap/releases/download/v1.2.3/"
	const old = "web/example/othertool/releases/download/v1.2.3/"
	has := func(t *testing.T, work string, names ...string) {
		t.Helper()
		for _, name := range names {
			if _, err := os.Stat(filepath.Join(work, name)); err != nil {
				t.Errorf("the container does not get %s: %v", name, err)
			}
		}
	}
	t.Run("the same facts", func(t *testing.T) {
		got, exit, work := updatePathRun(t, root, "1.2.3", 0, "1.2.2", "1.2.1")
		if exit != 0 || strings.Contains(got, "FAILED") {
			t.Errorf("exit %d, output:\n%s", exit, got)
		}
		has(t, work, code+"sealtap_1.2.3_linux_amd64.tar.gz", code+"sealtap_1.2.3.sigstore.json", "web/repos/code6x/sealtap/releases/latest",
			"facts.sh", "github.py", "old/program-1.2.2", "old/install-1.2.1.sh", "old/install-1.2.3.sh")
		if got := string(readFile(t, filepath.Join(work, "old/program-1.2.3"))); got != "the candidate" {
			t.Errorf("the program of the candidate is %q", got)
		}
		if moved := string(readFile(t, filepath.Join(work, "moved"))); moved != "" {
			t.Errorf("the server has the redirects %q, want none", moved)
		}
		if n := strings.Count(string(readFile(t, filepath.Join(work, code+"SHA256SUMS"))), "\n"); n != 1 {
			t.Errorf("SHA256SUMS has %d lines, want 1", n)
		}
		if _, err := os.Stat(filepath.Join(work, "web/example")); err == nil {
			t.Error("the server has another repository")
		}
		if args := string(readFile(t, filepath.Join(work, "args"))); !strings.HasSuffix(args, "sh /work/update-path-inside.sh 1.2.3 1.2.2:update 1.2.1:update\n") {
			t.Errorf("the container runs %q", args)
		}
	})
	t.Run("a failed case in the container", func(t *testing.T) {
		if got, exit, _ := updatePathRun(t, root, "1.2.3", 3, "1.2.2"); exit != 3 {
			t.Errorf("exit %d, want the 3 of docker; output:\n%s", exit, got)
		}
	})
	t.Run("the candidate as an older release", func(t *testing.T) {
		got, exit, work := updatePathRun(t, root, "1.2.3", 0, "1.2.2", "1.2.3")
		if _, err := os.Stat(filepath.Join(work, "args")); err == nil || exit != 2 || !strings.Contains(got, "this is the version of the candidate") {
			t.Errorf("exit %d, output:\n%s", exit, got)
		}
	})
	t.Run("from nodkey to sealtap", func(t *testing.T) {
		got, exit, work := updatePathRun(t, root, "1.2.3", 0, "0.15.1", "0.14.0", "1.2.2")
		if exit != 0 || strings.Contains(got, "FAILED") || strings.Count(got, " cannot update itself to sealtap 1.2.3. This is decided") != 2 {
			t.Errorf("exit %d, output:\n%s", exit, got)
		}
		if args := string(readFile(t, filepath.Join(work, "args"))); !strings.HasSuffix(args, "sh /work/update-path-inside.sh 1.2.3 0.15.1:by_hand 0.14.0:by_hand 1.2.2:update\n") {
			t.Errorf("the container runs %q", args)
		}
		// The renamed repository has the candidate under its own names only,
		// and each nodkey with its old names and its old identity.
		const repo = "web/code6x/sealtap/releases/download/"
		has(t, work, code+"sealtap_1.2.3_linux_amd64.tar.gz", repo+"v0.15.1/nodkey_0.15.1_linux_amd64.tar.gz",
			repo+"v0.14.0/SHA256SUMS", repo+"v0.14.0/nodkey_0.14.0.sigstore.json")
		if found, _ := filepath.Glob(filepath.Join(work, code, "nodkey*")); len(found) > 0 {
			t.Errorf("the release of the candidate has %q", found)
		}
		for _, name := range []string{"web/code6x/nodkey", "web/repos/code6x/nodkey"} {
			if _, err := os.Stat(filepath.Join(work, name)); err == nil {
				t.Errorf("the server has %s, want only the redirect", name)
			}
		}
		if moved := string(readFile(t, filepath.Join(work, "moved"))); moved != strings.Repeat("code6x/nodkey code6x/sealtap\n", 2) {
			t.Errorf("the redirects are %q", moved)
		}
		for name, version := range map[string]string{
			code + "sealtap_1.2.3.sigstore.json":         "1.2.3",
			repo + "v0.15.1/nodkey_0.15.1.sigstore.json": "0.15.1",
		} {
			want := "\nrepository " + codeFacts(version).repository + "\nidentity " + codeFacts(version).identity + "\nfile "
			if bundle := string(readFile(t, filepath.Join(work, name))); !strings.Contains(bundle, want) {
				t.Errorf("%s is\n%swant %q", name, bundle, want)
			}
		}
	})
	t.Run("a failed case of the step from nodkey", func(t *testing.T) {
		if got, exit, _ := updatePathRun(t, root, "1.2.3", 1, "0.15.1"); exit != 1 {
			t.Errorf("exit %d, want the 1 of docker; output:\n%s", exit, got)
		}
	})
	// The exception is only for a nodkey that has no fact of a sealtap.
	for fact, change := range map[string][2]string{
		"repository":  {"repository=code6x/nodkey\n", "repository=code6x/sealtap\n"},
		"identity":    {"identity=" + codeFacts("0.15.0").identity, "identity=" + codeFacts("").identity},
		"linux_amd64": {"files=nodkey ", "files=sealtap "},
	} {
		t.Run("a nodkey with the "+fact+" of sealtap", func(t *testing.T) {
			root := otherFactsRoot(t)
			facts := filepath.Join(root, "scripts/release-check/facts.sh")
			data := string(readFile(t, facts))
			if strings.Count(data, change[0]) != 1 {
				t.Fatalf("facts.sh has %d times %q, want 1", strings.Count(data, change[0]), change[0])
			}
			writeFile(t, facts, []byte(strings.Replace(data, change[0], change[1], 1)), 0o600)
			got, exit, _ := updatePathRun(t, root, "1.2.3", 0, "0.15.1")
			if exit != 1 || !strings.Contains(got, "FAILED: facts.sh says that a person installs sealtap 1.2.3 by hand over nodkey 0.15.1, but these facts are the same for both: "+fact) {
				t.Errorf("exit %d, output:\n%s", exit, got)
			}
		})
	}
	t.Run("an older release with other facts", func(t *testing.T) {
		got, exit, work := updatePathRun(t, root, "1.2.3", 0, "1.2.2", "0.9.1", "0.9.0")
		if exit != 1 || strings.Count(got, "FAILED") != 2 {
			t.Errorf("exit %d, want 1 and a FAILED for each older release with other facts; output:\n%s", exit, got)
		}
		for _, want := range []string{
			"FAILED: othertool 0.9.1 has other facts than the candidate 1.2.3; ",
			"; repository: 0.9.1 expects example/othertool, the candidate has code6x/sealtap",
			"; identity: 0.9.1 expects " + otherFacts.identity + ", the candidate has " + codeFacts("").identity,
			"; module: 0.9.1 expects example.org/tools/other, the candidate has sealtap.dev/sealtap",
			"; program: 0.9.1 expects othertool, the candidate has sealtap",
			"; instances: 0.9.1 expects othertool-a othertool-b, the candidate has sealtap-broker sealtap-host",
			"; linux_amd64: 0.9.1 expects otherfile_1.2.3_linux_amd64.tar.gz, the candidate has sealtap_1.2.3_linux_amd64.tar.gz",
			"; bundle: 0.9.1 expects otherfile_1.2.3.sigstore.json, the candidate has sealtap_1.2.3.sigstore.json",
			"A person must decide how the users of 0.9.1 get 1.2.3",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("the output has no %q:\n%s", want, got)
			}
		}
		// The server has the files of the candidate's release, and the files
		// that the older program looks for.
		has(t, work, code+"sealtap_1.2.3_linux_amd64.tar.gz", code+"sealtap_1.2.3.sigstore.json", "web/repos/code6x/sealtap/releases/latest",
			old+"otherfile_1.2.3_linux_amd64.tar.gz", old+"otherfile_1.2.3.sigstore.json", "web/repos/example/othertool/releases/latest")
		sum := sha256.Sum256(readFile(t, filepath.Join(work, old+"otherfile_1.2.3_linux_amd64.tar.gz")))
		want := fmt.Sprintf("%x  otherfile_1.2.3_linux_amd64.tar.gz\n", sum)
		if sums := string(readFile(t, filepath.Join(work, old+"SHA256SUMS"))); strings.Count(sums, want) != 1 {
			t.Errorf("SHA256SUMS for the files that the older program looks for is\n%swant one line %q", sums, want)
		}
	})
	// The cases in the container do not look at these facts, so they pass.
	for old, fact := range map[string]string{"0.8.0": "identity", "0.6.0": "module", "0.5.0": "instances"} {
		t.Run("an older release with only another "+fact, func(t *testing.T) {
			got, exit, _ := updatePathRun(t, root, "1.2.3", 0, old)
			want := "FAILED: sealtap " + old + " has other facts than the candidate 1.2.3; " + fact + ": " + old + " expects "
			if exit != 1 || !strings.Contains(got, want) || strings.Count(got, " expects ") != 1 {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and only %q", exit, got, want)
			}
		})
	}
	for _, c := range []struct{ name, version, old string }{
		{"an older release without facts", "1.2.3", "0.0.9"},
		{"a candidate without facts", "0.0.9", "1.2.2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, exit, work := updatePathRun(t, root, c.version, 0, c.old)
			if exit != 2 || !strings.Contains(got, "there are no facts about the release 0.0.9") {
				t.Errorf("exit %d, output:\n%s", exit, got)
			}
			if _, err := os.Stat(filepath.Join(work, "args")); err == nil {
				t.Error("the container ran")
			}
		})
	}
}

// recipeTarGz returns the pullgate recipe of contrib/pullgate as the
// release build makes it, with the version in the manifest, and edit
// applied to each file (name, data) first.
func recipeTarGz(t *testing.T, version string, edit func(name string, data []byte) []byte) []byte {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("contrib", "pullgate"))
	if err != nil {
		t.Fatal(err)
	}
	var files []tarFile
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		data := readFile(t, filepath.Join("contrib", "pullgate", e.Name()))
		if e.Name() == "pullgate-recipe.toml" {
			data = []byte(strings.Replace(string(data), "\nversion = \"0.0.0\"\n", "\nversion = \""+version+"\"\n", 1))
		}
		if edit != nil {
			data = edit(e.Name(), data)
		}
		files = append(files, tarFile{name: e.Name(), mode: int64(info.Mode().Perm() &^ 0o022), data: data})
	}
	return tarGz(t, files...)
}

// verifyFixture makes the files of a release in a new folder, and fake gh,
// go and docker programs in another, for verify-release.sh. The program of
// each tarball is a script that prints "PROGRAM VERSION"; the pullgate
// tarball is the recipe of contrib/pullgate.
type verifyFixture struct {
	dir, bin, commit string
	head             bool         // run without SEALTAP_VERIFY_COMMIT
	root             string       // the folder of the scripts
	facts            releaseFacts // of the release
}

// newVerifyFixture is the release 1.2.3 of this code.
func newVerifyFixture(t *testing.T) *verifyFixture {
	t.Helper()
	return newVerifyFixtureOf(t, ".", codeFacts("1.2.3"))
}

// newVerifyFixtureOf is a release with the facts r. root is the folder of
// the scripts that check it.
func newVerifyFixtureOf(t *testing.T, root string, r releaseFacts) *verifyFixture {
	t.Helper()
	f := &verifyFixture{dir: t.TempDir(), bin: t.TempDir(), commit: strings.Repeat("ab", 20), root: root, facts: r}
	program := fmt.Appendf(nil, "#!/bin/sh\necho \"%s ${FAKE_VERSION:-%s}\"\n", r.program, r.version)
	var sums, subjects strings.Builder
	kinds := append([]string{"ansible", "pullgate"}, strings.Fields(r.binaries)...)
	slices.Sort(kinds)
	for _, kind := range kinds {
		name := r.file("_" + kind + ".tar.gz")
		data := tarGz(t, tarFile{name: r.program, mode: 0o755, data: program})
		if kind == "pullgate" {
			data = recipeTarGz(t, r.version, func(name string, data []byte) []byte {
				if name != "pullgate-recipe.toml" {
					return data
				}
				for i, instance := range codeFacts("").instances {
					data = bytes.Replace(data, []byte("\nname = \""+instance+"\"\n"), []byte("\nname = \""+r.instances[i]+"\"\n"), 1)
				}
				return data
			})
		}
		writeFile(t, filepath.Join(f.dir, name), data, 0o600)
		sum := sha256.Sum256(data)
		fmt.Fprintf(&sums, "%x  %s\n", sum, name)
		if subjects.Len() > 0 {
			subjects.WriteString(",")
		}
		fmt.Fprintf(&subjects, `{"name":%q,"digest":{"sha256":"%x"}}`, name, sum)
	}
	writeFile(t, filepath.Join(f.dir, "SHA256SUMS"), []byte(sums.String()), 0o600)
	payload := base64.StdEncoding.EncodeToString([]byte(`{"subject":[` + subjects.String() + `]}`))
	writeFile(t, filepath.Join(f.dir, r.file(".sigstore.json")), []byte(`{"dsseEnvelope":{"payload":"`+payload+`"}}`), 0o600)
	writeFile(t, filepath.Join(f.dir, r.file("_pullgate.sigstore.json")), []byte(`{"dsseEnvelope":{"payload":"`+payload+`"}}`), 0o600)
	// gh attestation verify: only the repository, the identity and the
	// commit of this release pass, with a check of the runner.
	writeFile(t, filepath.Join(f.bin, "gh"), fmt.Appendf(nil, `#!/bin/sh
[ ! -e "$FAKE_FAIL/gh" ] || exit 1
repo= identity= commit= hosted=
while [ "$#" -gt 0 ]; do
	case $1 in
	--repo) repo=$2 ;;
	--cert-identity) identity=$2 ;;
	--source-digest) commit=$2 ;;
	--deny-self-hosted-runners) hosted=1 ;;
	esac
	shift
done
[ "$repo" = '%s' ] && [ "$identity" = '%s' ] && [ -n "$hosted" ] &&
	[ "$commit" = "${SEALTAP_VERIFY_COMMIT:-$(git rev-parse HEAD)}" ]
`, r.repository, r.identity), 0o700)
	// go version -m: the system is in the name of the folder of the binary.
	writeFile(t, filepath.Join(f.bin, "go"), fmt.Appendf(nil, `#!/bin/sh
system=${FAKE_SYSTEM:-$(basename "$(dirname "$3")")}
printf '%%s\n\tmod\t%s\tv%s\t\n\tbuild\tGOOS=%%s\n\tbuild\tGOARCH=%%s\n\tbuild\tvcs.revision=%%s\n\tbuild\tvcs.modified=false\n' "$3" "${system%%_*}" "${system#*_}" "$(cat "$FAKE_FAIL/../commit")"
`, r.module, r.version), 0o700)
	// docker run: the server has the files under the repository and the
	// names of this release, and the last argument is its program.
	writeFile(t, filepath.Join(f.bin, "docker"), fmt.Appendf(nil, `#!/bin/sh
[ ! -e "$FAKE_FAIL/docker" ] || exit 1
work=
while [ "$#" -gt 1 ]; do
	[ "$1" != -v ] || work=${2%%%%:*}
	shift
done
cat "$work/web/%[1]s/releases/download/v%[2]s/%[3]s" "$work/web/repos/%[1]s/releases/latest" >/dev/null || exit 1
cmp "$work/install.sh" "${SEALTAP_VERIFY_INSTALL_SH:-install.sh}" || exit 1
echo "$1 ${FAKE_DOCKER_VERSION:-%[2]s}"
`, r.repository, r.version, r.file("_linux_amd64.tar.gz")), 0o700)
	return f
}

// setPullgate puts data as the pullgate tarball, with its SHA-256 in
// SHA256SUMS and in the bundles, so that only the recipe check sees it.
func (f *verifyFixture) setPullgate(t *testing.T, data []byte) {
	t.Helper()
	name := "sealtap_1.2.3_pullgate.tar.gz"
	old := sha256.Sum256(readFile(t, filepath.Join(f.dir, name)))
	sum := sha256.Sum256(data)
	writeFile(t, filepath.Join(f.dir, name), data, 0o600)
	p := filepath.Join(f.dir, "SHA256SUMS")
	writeFile(t, p, []byte(strings.Replace(string(readFile(t, p)), fmt.Sprintf("%x", old), fmt.Sprintf("%x", sum), 1)), 0o600)
	for _, b := range []string{"sealtap_1.2.3.sigstore.json", "sealtap_1.2.3_pullgate.sigstore.json"} {
		p := filepath.Join(f.dir, b)
		var env struct {
			DSSE struct {
				Payload string `json:"payload"`
			} `json:"dsseEnvelope"`
		}
		if err := json.Unmarshal(readFile(t, p), &env); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(env.DSSE.Payload)
		if err != nil {
			t.Fatal(err)
		}
		payload := base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), fmt.Sprintf("%x", old), fmt.Sprintf("%x", sum), 1)))
		writeFile(t, p, []byte(`{"dsseEnvelope":{"payload":"`+payload+`"}}`), 0o600)
	}
}

// run runs verify-release.sh with the fakes first in PATH.
func (f *verifyFixture) run(t *testing.T, fail ...string) (string, int) {
	t.Helper()
	state := t.TempDir()
	failDir := filepath.Join(state, "fail")
	mkdir(t, failDir, 0o700)
	writeFile(t, filepath.Join(state, "commit"), []byte(f.commit), 0o600)
	for _, name := range fail {
		writeFile(t, filepath.Join(failDir, name), nil, 0o600)
	}
	gh := filepath.Join(t.TempDir(), "gh.tar.gz")
	writeFile(t, gh, []byte("gh"), 0o600)
	t.Setenv("PATH", f.bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_FAIL", failDir)
	// The repository never comes from the environment.
	t.Setenv("GITHUB_REPOSITORY", "example/attacker")
	t.Setenv("SEALTAP_VERIFY_COMMIT", strings.Repeat("ab", 20))
	if f.head {
		// The script then takes the commit of HEAD.
		if err := os.Unsetenv("SEALTAP_VERIFY_COMMIT"); err != nil {
			t.Fatal(err)
		}
	}
	return runScript(t, f.root, "", filepath.Join(f.root, "scripts/verify-release.sh"), f.dir, f.facts.version, gh)
}

func TestVerifyRelease(t *testing.T) {
	for _, p := range []string{"jq", "openssl", "base64"} {
		if _, err := exec.LookPath(p); err != nil {
			skipOrFail(t, "%s is missing: %v", p, err)
		}
	}
	t.Run("the default commit is HEAD", func(t *testing.T) {
		head, err := exec.CommandContext(t.Context(), "git", "rev-parse", "HEAD").Output()
		if err != nil {
			skipOrFail(t, "git rev-parse HEAD: %v", err)
		}
		f := newVerifyFixture(t)
		f.commit, f.head = strings.TrimSpace(string(head)), true
		got, code := f.run(t)
		if code != 0 || !strings.Contains(got, "commit "+f.commit) {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("an older release has no recipe", func(t *testing.T) {
		// The dry run of a release before the recipe: no pullgate_recipe,
		// no second bundle, and a pullgate tarball that is no recipe. It
		// has no files for macOS.
		r := codeFacts("1.2.3")
		r.binaries = linuxBinaries
		f := newVerifyFixtureOf(t, ".", r)
		f.setPullgate(t, tarGz(t, tarFile{name: "apply.sh", mode: 0o755, data: []byte("#!/bin/sh\n")}))
		if err := os.Remove(filepath.Join(f.dir, "sealtap_1.2.3_pullgate.sigstore.json")); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SEALTAP_VERIFY_KINDS", "ansible linux_amd64 linux_arm64 pullgate")
		got, code := f.run(t)
		if code != 0 || strings.Contains(got, "FAILED") || strings.Count(got, "ok: ") != 7 {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("the install.sh of an older release", func(t *testing.T) {
		// The dry run gives it, and docker compares it.
		install := filepath.Join(t.TempDir(), "install.sh")
		writeFile(t, install, []byte("#!/bin/sh\n"), 0o600)
		t.Setenv("SEALTAP_VERIFY_INSTALL_SH", install)
		if got, code := newVerifyFixture(t).run(t); code != 0 || strings.Contains(got, "FAILED") {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("a release without the files for macOS", func(t *testing.T) {
		r := codeFacts("1.2.3")
		r.binaries = linuxBinaries
		got, code := newVerifyFixtureOf(t, ".", r).run(t)
		for _, want := range []string{"FAILED: 1 ", "FAILED: 2 ", "FAILED: 3 ", "FAILED: 4 sealtap_1.2.3_darwin_amd64.tar.gz has no file sealtap", "FAILED: 4 sealtap_1.2.3_darwin_arm64.tar.gz has no file sealtap"} {
			if !strings.Contains(got, want) {
				t.Errorf("the output has no %q", want)
			}
		}
		if code != 1 {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("a release from before the files for macOS", func(t *testing.T) {
		got, code := newVerifyFixtureOf(t, ".", codeFacts("0.16.0")).run(t)
		if code != 0 || strings.Contains(got, "FAILED") || strings.Count(got, "ok: ") != 9 || strings.Contains(got, "darwin") {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("files for macOS that the facts do not have", func(t *testing.T) {
		r := codeFacts("0.16.0")
		r.binaries = allBinaries
		got, code := newVerifyFixtureOf(t, ".", r).run(t)
		for _, want := range []string{"FAILED: 1 ", "FAILED: 2 "} {
			if !strings.Contains(got, want) {
				t.Errorf("the output has no %q", want)
			}
		}
		if code != 1 {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("good files pass", func(t *testing.T) {
		got, code := newVerifyFixture(t).run(t)
		if code != 0 || strings.Contains(got, "FAILED") || strings.Count(got, "ok: ") != 11 {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	t.Run("a release with other facts passes", func(t *testing.T) {
		got, code := newVerifyFixtureOf(t, otherFactsRoot(t), otherFacts).run(t)
		if code != 0 || strings.Contains(got, "FAILED") || strings.Count(got, "ok: ") != 9 || strings.Contains(got, "sealtap") {
			t.Errorf("exit %d, want 0 and no fact of another release; output:\n%s", code, got)
		}
		if !strings.Contains(got, "with the identity "+otherFacts.identity+" and the commit") {
			t.Errorf("the output has no identity %s:\n%s", otherFacts.identity, got)
		}
	})
	t.Run("a release with other facts fails with the facts of this code", func(t *testing.T) {
		got, code := newVerifyFixtureOf(t, otherFactsRoot(t), codeFacts(otherFacts.version)).run(t)
		for _, want := range []string{"FAILED: 1 ", "FAILED: 2 ", "FAILED: 3 ", "FAILED: 4 ", "FAILED: 5 ", "FAILED: 6 "} {
			if !strings.Contains(got, want) {
				t.Errorf("the output has no %q", want)
			}
		}
		if code != 1 || strings.Contains(got, "ok: ") {
			t.Errorf("exit %d, output:\n%s", code, got)
		}
	})
	// A release that differs from its row in facts.sh in one fact.
	for _, c := range []struct {
		name   string
		change func(r *releaseFacts)
		want   string
		n      int
	}{
		{"another repository", func(r *releaseFacts) { r.repository = "example/another" }, "FAILED: 3 the attestation does not verify", 4},
		{"another identity", func(r *releaseFacts) { r.identity += "-2" }, "FAILED: 3 the attestation does not verify", 4},
		{"another module", func(r *releaseFacts) { r.module += "/v2" }, "the build info does not say", 2},
		{"a prefix before the module", func(r *releaseFacts) { r.module = "example.com/" + r.module }, "the build info does not say", 2},
		{"another character for a dot of the module", func(r *releaseFacts) { r.module = strings.Replace(r.module, ".", "x", 1) }, "the build info does not say", 2},
		{"another instance", func(r *releaseFacts) { r.instances[1] = "sealtap-host" }, "FAILED: 6 the pullgate tarball is not a good recipe", 1},
	} {
		t.Run("a release with "+c.name, func(t *testing.T) {
			r := otherFacts
			c.change(&r)
			got, code := newVerifyFixtureOf(t, otherFactsRoot(t), r).run(t)
			if code != 1 || strings.Count(got, c.want) != c.n {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %d times %q", code, got, c.n, c.want)
			}
		})
	}
	for _, c := range []struct {
		name   string
		change func(t *testing.T, f *verifyFixture) []string // returns the fakes that fail
		want   string
	}{
		{"an extra file", func(t *testing.T, f *verifyFixture) []string {
			writeFile(t, filepath.Join(f.dir, "extra.txt"), nil, 0o600)
			return nil
		}, "FAILED: 1 the files of the draft are not the expected ones"},
		{"a missing file", func(t *testing.T, f *verifyFixture) []string {
			if err := os.Remove(filepath.Join(f.dir, "sealtap_1.2.3_pullgate.tar.gz")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "FAILED: 1 the files"},
		{"a changed tarball", func(t *testing.T, f *verifyFixture) []string {
			p := filepath.Join(f.dir, "sealtap_1.2.3_pullgate.tar.gz")
			writeFile(t, p, append(readFile(t, p), 'x'), 0o600)
			return nil
		}, "FAILED: 2 a tarball does not match SHA256SUMS"},
		{"SHA256SUMS without a tarball", func(t *testing.T, f *verifyFixture) []string {
			p := filepath.Join(f.dir, "SHA256SUMS")
			lines := strings.SplitAfter(string(readFile(t, p)), "\n")
			writeFile(t, p, []byte(strings.Join(lines[1:], "")), 0o600)
			return nil
		}, "FAILED: 2 SHA256SUMS does not name each tarball exactly once"},
		{"a binary of another system", func(t *testing.T, _ *verifyFixture) []string {
			t.Setenv("FAKE_SYSTEM", "darwin_amd64")
			return nil
		}, "FAILED: 4 sealtap_1.2.3_linux_amd64.tar.gz: the build info does not say"},
		{"a binary of another CPU", func(t *testing.T, _ *verifyFixture) []string {
			t.Setenv("FAKE_SYSTEM", "linux_amd64")
			return nil
		}, "FAILED: 4 sealtap_1.2.3_linux_arm64.tar.gz: the build info does not say"},
		{"the attestation fails", func(*testing.T, *verifyFixture) []string { return []string{"gh"} },
			"FAILED: 3 the attestation does not verify"},
		{"the bundle names other files", func(t *testing.T, f *verifyFixture) []string {
			payload := base64.StdEncoding.EncodeToString([]byte(`{"subject":[{"name":"other.tar.gz","digest":{"sha256":"00"}}]}`))
			writeFile(t, filepath.Join(f.dir, "sealtap_1.2.3.sigstore.json"), []byte(`{"dsseEnvelope":{"payload":"`+payload+`"}}`), 0o600)
			return nil
		}, "FAILED: 3 the bundle does not name exactly the tarballs"},
		{"a binary of another commit", func(_ *testing.T, f *verifyFixture) []string {
			f.commit = strings.Repeat("cd", 20)
			return nil
		}, "FAILED: 4 sealtap_1.2.3_linux_amd64.tar.gz: the build info does not say"},
		{"the install fails", func(*testing.T, *verifyFixture) []string { return []string{"docker"} },
			"FAILED: 5 install.sh does not install"},
		{"the install gives another version", func(t *testing.T, _ *verifyFixture) []string {
			t.Setenv("FAKE_DOCKER_VERSION", "1.2.4")
			return nil
		}, "FAILED: 5 install.sh does not install"},
		{"no bundle for the recipe", func(t *testing.T, f *verifyFixture) []string {
			if err := os.Remove(filepath.Join(f.dir, "sealtap_1.2.3_pullgate.sigstore.json")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, "FAILED: 6 sealtap_1.2.3_pullgate.sigstore.json is missing, or is not the same file"},
		{"another bundle for the recipe", func(t *testing.T, f *verifyFixture) []string {
			writeFile(t, filepath.Join(f.dir, "sealtap_1.2.3_pullgate.sigstore.json"), []byte("{}"), 0o600)
			return nil
		}, "FAILED: 6 sealtap_1.2.3_pullgate.sigstore.json is missing, or is not the same file"},
		{"a recipe of another version", func(t *testing.T, f *verifyFixture) []string {
			f.setPullgate(t, recipeTarGz(t, "1.2.2", nil))
			return nil
		}, "FAILED: 6 the pullgate tarball is not a good recipe: FAILED: recipe: pullgate-recipe.toml: version is '1.2.2', not '1.2.3'"},
		{"a template that sets the mode", func(t *testing.T, f *verifyFixture) []string {
			f.setPullgate(t, recipeTarGz(t, "1.2.3", func(name string, data []byte) []byte {
				if name == "sealtap-host.toml.in" {
					return append([]byte("mode = \"auto\"\n"), data...)
				}
				return data
			}))
			return nil
		}, "sealtap-host.toml.in sets mode, which pullgate sets itself"},
		{"a template that names a missing program", func(t *testing.T, f *verifyFixture) []string {
			f.setPullgate(t, recipeTarGz(t, "1.2.3", func(name string, data []byte) []byte {
				return []byte(strings.ReplaceAll(string(data), "@RECIPE_DIR@/host-check.sh", "@RECIPE_DIR@/no-such.sh"))
			}))
			return nil
		}, "names @RECIPE_DIR@/no-such.sh, which is not a program of the tarball"},
		{"the amd64 binary says another version", func(t *testing.T, _ *verifyFixture) []string {
			t.Setenv("FAKE_VERSION", "1.2.4")
			return nil
		}, "FAILED: 4 the amd64 binary says 'sealtap 1.2.4'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newVerifyFixture(t)
			got, code := f.run(t, c.change(t, f)...)
			if code != 1 || !strings.Contains(got, c.want) {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q", code, got, c.want)
			}
		})
	}
	for _, c := range []struct {
		name string
		env  []string
		args []string
		want string
	}{
		{"a bad version", nil, []string{"v1.2.3"}, "is not X.Y.Z"},
		{"a version without facts", nil, []string{"0.0.9"}, "there are no facts about the release 0.0.9"},
		{"a bad commit", []string{"SEALTAP_VERIFY_COMMIT=abc"}, nil, "is not a full SHA-1"},
		{"an unknown kind", []string{"SEALTAP_VERIFY_KINDS=linux_amd64 windows"}, nil, "unknown kind 'windows'"},
		{"no install.sh", []string{"SEALTAP_VERIFY_INSTALL_SH=/nonexistent/install.sh"}, nil, "there is no /nonexistent/install.sh"},
		{"no amd64", []string{"SEALTAP_VERIFY_KINDS=pullgate"}, nil, "must have linux_amd64"},
		{"a recipe without its tarball", []string{"SEALTAP_VERIFY_KINDS=linux_amd64 pullgate_recipe"}, nil, "pullgate_recipe needs pullgate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newVerifyFixture(t)
			gh := filepath.Join(t.TempDir(), "gh.tar.gz")
			writeFile(t, gh, []byte("gh"), 0o600)
			args := []string{f.dir, "1.2.3", gh}
			if c.args != nil {
				args[1] = c.args[0]
			}
			t.Setenv("SEALTAP_VERIFY_COMMIT", strings.Repeat("ab", 20))
			for _, kv := range c.env {
				k, v, _ := strings.Cut(kv, "=")
				t.Setenv(k, v)
			}
			got, code := runScript(t, ".", "", "scripts/verify-release.sh", args...)
			if code != 2 || !strings.Contains(got, c.want) {
				t.Errorf("exit %d, output %q; want exit 2 and %q", code, got, c.want)
			}
		})
	}
}
