//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSetupBroker runs nodkey setup broker and nodkey setup key as root in a
// container with the real systemd-creds (testdata/setup/test.sh). systemd
// does not run there. Then a broker logs in to an sshd in a container with
// the SSH key that the setup made.
// It runs only in the CI of GitHub: the setup refuses to handle a key while
// the machine has swap on a disk, and the test turns that off first.
func TestSetupBroker(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("runs only in the CI of GitHub: it turns off the swap of the machine")
	}
	requireDocker(t)
	if out, err := exec.CommandContext(t.Context(), "sudo", "-n", "swapoff", "-a").CombinedOutput(); err != nil {
		t.Fatalf("swapoff: %v\n%s", err, out)
	}
	tag := "nodkey-e2e-setup:" + runID
	mustDocker(t, dockerBuildLimit, "build", "--quiet", "--tag", tag, "testdata/setup")
	t.Cleanup(func() {
		if _, stderr, err := runDocker(dockerLimit, "image", "rm", tag); err != nil {
			t.Errorf("cannot remove the image: %v\n%s", err, stderr)
		}
	})
	bin := filepath.Join(t.TempDir(), "nodkey")
	if err := goBuild([]string{"CGO_ENABLED=0"}, "build", "-o", bin, "./cmd/nodkey"); err != nil {
		t.Fatal(err)
	}
	id := mustDocker(t, dockerLimit, "create", "--label", runLabel, "--network", "none", tag)
	t.Cleanup(func() {
		if err := removeContainer(id); err != nil {
			t.Errorf("cannot remove the container: %v", err)
		}
	})
	// docker cp keeps the owner of the file, and it must be root.
	//nolint:gosec // G204: bin is a file of the test.
	if out, err := exec.CommandContext(t.Context(), "sudo", "-n", "chown", "0:0", bin).CombinedOutput(); err != nil {
		t.Fatalf("chown: %v\n%s", err, out)
	}
	if stdout, stderr, err := runDocker(dockerLimit, "cp", "--archive", bin, id+":/usr/local/bin/nodkey"); err != nil {
		t.Fatalf("docker cp: %v\n%s%s", err, stdout, stderr)
	}
	stdout, stderr, err := runDocker(dockerLimit, "start", "--attach", id)
	if err != nil || !strings.HasSuffix(stdout, "PASS\n") {
		t.Fatalf("%v\n%s%s", err, stdout, stderr)
	}

	// The key of nodkey setup key deploy, opened in the container as systemd
	// opens it for the broker. A real broker loads it, and ssh logs in with it.
	made := filepath.Join(t.TempDir(), "ssh-deploy")
	if _, stderr, err := runDocker(dockerLimit, "cp", id+":/made/ssh-deploy", made); err != nil {
		t.Fatalf("docker cp: %v\n%s", err, stderr)
	}
	key, err := os.ReadFile(made) //nolint:gosec // G304: a file of the test.
	if err != nil {
		t.Fatal(err)
	}
	e := newEnvWithKey(t, key)
	e.login(t, "deploy", "web-1", tapOnce)
}
