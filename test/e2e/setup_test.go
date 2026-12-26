//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSetupBroker runs sealtap setup broker and sealtap setup key as root in a
// container with the real systemd-creds (testdata/setup/test.sh). systemd
// does not run there. Then a broker logs in to an sshd in a container with
// the SSH key that the setup made.
// It runs only in the CI of GitHub: the setup refuses to handle a key while
// the machine has swap on a disk, and the test turns that off first.
func TestSetupBroker(t *testing.T) {
	requireSetupMachine(t)
	id := createSetup(t, setupImage(t), nil, "--network", "none")
	stdout, stderr, err := runDocker(dockerLimit, "start", "--attach", id)
	if err != nil || !strings.HasSuffix(stdout, "PASS\n") {
		t.Fatalf("%v\n%s%s", err, stdout, stderr)
	}

	// The key of sealtap setup key deploy, opened in the container as systemd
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
	e.login(t, e.laptop, "deploy", "web-1", tapOnce)
}

// TestSetupFirewall runs sealtap setup broker on a terminal in a container
// with the real nft, and then tries the port from two other containers: one
// has the address that the rules let in. Only the container of the setup may
// change its own network (NET_ADMIN); it cannot change that of the machine.
// It runs only in the CI of GitHub, as TestSetupBroker.
func TestSetupFirewall(t *testing.T) {
	requireSetupMachine(t)
	image := setupImage(t)
	network := setupNetwork(t)
	id := createSetup(t, image, []string{"listen"}, "--network", network, "--ip", "192.0.2.10", "--cap-add", "NET_ADMIN")
	mustDocker(t, dockerLimit, "start", id)
	reach := func(address string) bool {
		t.Helper()
		return reaches(t, image, network, address)
	}
	const agent, other = "192.0.2.21", "192.0.2.22"
	if !reach(agent) || !reach(other) {
		t.Fatal("the port is closed before the rules, so the test shows nothing")
	}
	if stdout, stderr, err := runDocker(dockerLimit, "exec", id, "sh", "/test.sh", "firewall"); err != nil || !strings.HasSuffix(stdout, "PASS\n") {
		t.Fatalf("%v\n%s%s", err, stdout, stderr)
	}
	if !reach(agent) {
		t.Error("the agent machine of the list does not reach the port")
	}
	if reach(other) {
		t.Error("another machine reaches the port")
	}
}

// setupNetwork makes the network of a broker, 192.0.2.10, and of the machines
// that try its port.
func setupNetwork(t *testing.T) (name string) {
	t.Helper()
	name = "sealtap-e2e-setup-" + runID
	mustDocker(t, dockerLimit, "network", "create", "--label", runLabel, "--subnet", "192.0.2.0/24", name)
	t.Cleanup(func() {
		if _, stderr, err := runDocker(dockerLimit, "network", "rm", name); err != nil {
			t.Errorf("cannot remove the network: %v\n%s", err, stderr)
		}
	})
	return name
}

// reaches reports whether a machine with the address gets the hello of
// test.sh listen on 192.0.2.10.
func reaches(t *testing.T, image, network, address string) bool {
	t.Helper()
	out := mustDocker(t, dockerLimit, "run", "--rm", "--label", runLabel, "--network", network, "--ip", address,
		"--entrypoint", "timeout", image, "20", "bash", "-c",
		`for i in 1 2 3; do if timeout 3 bash -c 'exec 3<>/dev/tcp/192.0.2.10/7743 && head -n 1 <&3' 2>/dev/null; then exit; fi; sleep 1; done; echo closed`)
	switch out {
	case "hello":
		return true
	case "closed":
		return false
	}
	t.Fatalf("%s got %q", address, out)
	return false
}

// requireSetupMachine skips the test but in the CI of GitHub, and turns off
// the swap of that machine: the setup refuses to handle a key with swap.
func requireSetupMachine(t *testing.T) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("runs only in the CI of GitHub, on a machine of GitHub: it turns off the swap of the machine")
	}
	requireDocker(t)
	if out, err := exec.CommandContext(t.Context(), "sudo", "-n", "swapoff", "-a").CombinedOutput(); err != nil {
		t.Fatalf("swapoff: %v\n%s", err, out)
	}
}

// setupImage builds the image of testdata/setup, and returns its tag.
func setupImage(t *testing.T) string {
	t.Helper()
	tag := "sealtap-e2e-setup:" + strings.ToLower(t.Name()) + "-" + runID
	mustDocker(t, dockerBuildLimit, "build", "--quiet", "--tag", tag, "testdata/setup")
	t.Cleanup(func() {
		if _, stderr, err := runDocker(dockerLimit, "image", "rm", tag); err != nil {
			t.Errorf("cannot remove the image: %v\n%s", err, stderr)
		}
	})
	return tag
}

// createSetup makes a container of the image that runs test.sh with command,
// with sealtap in it, and does not start it.
func createSetup(t *testing.T, image string, command []string, options ...string) (id string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sealtap")
	if err := goBuild([]string{"CGO_ENABLED=0"}, "build", "-o", bin, "./cmd/sealtap"); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"create", "--label", runLabel}, options...)
	id = mustDocker(t, dockerLimit, append(append(args, image), command...)...)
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
	if stdout, stderr, err := runDocker(dockerLimit, "cp", "--archive", bin, id+":/usr/local/bin/sealtap"); err != nil {
		t.Fatalf("docker cp: %v\n%s%s", err, stdout, stderr)
	}
	return id
}
