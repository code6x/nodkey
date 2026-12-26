//go:build e2e

package e2e

import (
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const firewallUnit = "nodkey-firewall.service"

// firewallAgent is the address that test.sh firewall lets in, and
// firewallOther is another machine of the same network.
const firewallAgent, firewallOther = "192.0.2.21", "192.0.2.22"

// TestFirewallAtBoot shows that systemd loads the rules of nodkey setup
// broker when a machine starts, with the real nft and with nftables.service
// next to them. systemd is PID 1 of a container, and each restart of the
// container gives it a new network without any rule.
//
// It runs only in the CI of GitHub, as TestSetupBroker. systemd needs
// SYS_ADMIN for the sandboxes of the units, and AppArmor of Docker refuses
// its mounts. The network and the cgroups of the container are its own, but
// with these rights its root is as good as root on the machine. So it must
// run only on a machine that is thrown away after the test.
func TestFirewallAtBoot(t *testing.T)           { firewallAtBoot(t, setupImage, "show") }
func TestFirewallAtBootNotEnabled(t *testing.T) { firewallAtBoot(t, setupImage, "disable") }
func TestFirewallAtBootDebian13(t *testing.T)   { firewallAtBoot(t, debian13, "show") }
func TestFirewallAtBootTrial(t *testing.T)      { firewallAtBoot(t, setupImage, "trial") }

func debian13(t *testing.T) string {
	dir := t.TempDir()
	out, err := exec.CommandContext(t.Context(), "sh", "-euc", "cp testdata/setup/* "+dir+"; sed -i 's/^FROM .*/FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2/' "+dir+"/Dockerfile").CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	tag := "nodkey-e2e-setup:trixie-" + runID
	mustDocker(t, dockerBuildLimit, "build", "--quiet", "--tag", tag, dir)
	t.Cleanup(func() { _, _, _ = runDocker(dockerLimit, "image", "rm", tag) })
	return tag
}

func firewallAtBoot(t *testing.T, setupImage func(*testing.T) string, mode string) {
	requireSetupMachine(t)
	image := setupImage(t)
	network := setupNetwork(t)
	m := bootMachine{createSetup(t, image,
		// Docker mounts the cgroups of the container read only.
		[]string{"-c", "mount -o remount,rw /sys/fs/cgroup && exec /lib/systemd/systemd"},
		"--entrypoint", "/bin/sh", "--network", network, "--ip", "192.0.2.10",
		// NET_BROADCAST does nothing, but systemd-networkd asks for it.
		"--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BROADCAST",
		"--security-opt", "apparmor=unconfined", "--cgroupns", "private",
		"--tmpfs", "/run", "--tmpfs", "/run/lock", "--stop-signal", "SIGRTMIN+3", "--stop-timeout", "60")}
	mustDocker(t, dockerLimit, "start", m.id)
	m.booted(t)

	if out := m.run(t, "sh /test.sh firewall"); !strings.HasSuffix(out, "PASS") {
		t.Fatal(out)
	}
	rules := m.table(t, "nodkey")
	if !strings.Contains(rules, firewallAgent) {
		t.Fatalf("the setup loaded %q", rules)
	}
	// The broker is a program that says hello, in the unit that the setup
	// wrote: with its order and its sandbox, but without the credentials.
	m.dropIn(t, "nodkey.service", "LoadCredentialEncrypted=\nExecStart=\nExecStart=/bin/sh /test.sh listen")
	m.run(t, "systemctl enable nodkey.service")
	t.Log(m.run(t, "systemctl --version | head -n 1; nft --version; systemctl is-system-running || true; systemctl --failed --no-legend"))
	if mode == "disable" {
		m.run(t, "systemctl disable nodkey-firewall")
	}
	if mode == "trial" {
		firewallTrial(t, m)
		return
	}

	run := func(name string, f func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			f(t)
			t.Log(m.run(t, "systemctl list-units --no-legend --all nodkey-firewall.service nftables.service nodkey.service systemd-networkd.service network-pre.target network.target network-online.target; nft list tables; journalctl --boot --no-pager --output=short-monotonic -u nodkey-firewall -u nftables | tail -n 12"))
			if mode == "show" {
				t.Error("TEMPORARY: this only shows the log of a case that passes")
			}
		})
	}
	// loaded checks that the rules are there, and that the unit is active.
	loaded := func(t *testing.T, when string) {
		t.Helper()
		m.settle(t)
		t.Logf("%s: the rules are there: %v", when, m.table(t, "nodkey") == rules)
		if got := m.table(t, "nodkey"); got != rules {
			t.Errorf("%s: the table inet nodkey is %q, and not %q", when, got, rules)
		}
		if state := m.show(t, firewallUnit, "ActiveState"); state != "active" {
			t.Errorf("%s: %s is %s", when, firewallUnit, state)
		}
	}
	// closed checks that only the agent machine of the list reaches the port.
	closed := func(t *testing.T) {
		t.Helper()
		if !reaches(t, image, network, firewallAgent) {
			t.Error("the agent machine of the list does not reach the port")
		}
		if reaches(t, image, network, firewallOther) {
			t.Error("another machine reaches the port")
		}
		t.Log("looked at the port from both machines")
	}
	// gone checks that the rules are away and that --check says so, and that
	// the command of docs/setup.md brings them back.
	gone := func(t *testing.T, when string) {
		t.Helper()
		m.settle(t)
		t.Logf("%s: the rules are gone: %v; %s", when, m.table(t, "nodkey") == "", m.check(t))
		if got := m.table(t, "nodkey"); got != "" {
			t.Errorf("%s: the rules are still there, but docs/setup.md says that they go: %s", when, got)
		}
		if check := m.check(t); !strings.HasPrefix(check, "missing    firewall (optional): the rules of /etc/nodkey/firewall.nft are not loaded") ||
			!strings.Contains(check, "fix: run nodkey setup broker") {
			t.Errorf("%s: the check says %s", when, check)
		}
		m.run(t, "systemctl restart nodkey-firewall")
		loaded(t, when+", and systemctl restart nodkey-firewall")
	}

	run("a restart", func(t *testing.T) {
		m.restart(t)
		if state := m.show(t, "nftables.service", "ActiveState"); state != "inactive" {
			t.Fatalf("nftables.service is %s, so the test does not show who loaded the rules", state)
		}
		loaded(t, "after a restart")
		if check := m.check(t); !strings.HasPrefix(check, "done       firewall: the loaded rules let in only "+firewallAgent+" to port 7743") {
			t.Errorf("the check says %s", check)
		}
		closed(t)
	})

	run("the first start of nftables.service since the boot", func(t *testing.T) {
		m.run(t, "systemctl start nftables")
		gone(t, "after the start of nftables.service")
	})

	run("a restart with nftables.service", func(t *testing.T) {
		m.run(t, "grep -qx 'flush ruleset' /etc/nftables.conf; systemctl enable nftables")
		m.restart(t)
		loaded(t, "after a restart with nftables.service")
		if m.table(t, "filter") == "" {
			t.Error("nftables.service did not load its rules")
		}
		if flushed, start := m.time(t, "nftables.service", "ExecMainExitTimestamp"), m.time(t, firewallUnit, "ExecMainStartTimestamp"); start < flushed {
			t.Errorf("the rules were loaded %s before the end of nftables.service", flushed-start)
		}
		closed(t)
		// More than once: a wrong order does not show each time.
		for _, verb := range slices.Repeat([]string{"restart", "reload"}, 5) {
			m.run(t, "nft add table inet marker; systemctl "+verb+" nftables")
			if m.table(t, "marker") != "" {
				t.Fatalf("the %s of nftables.service did not remove all rules, so the test shows nothing", verb)
			}
			loaded(t, "after a "+verb+" of nftables.service")
		}
	})

	run("a stop of nftables.service", func(t *testing.T) {
		m.run(t, "systemctl stop nftables")
		gone(t, "after the stop of nftables.service")
		m.run(t, "systemctl start nftables")
		gone(t, "after the start of nftables.service while the unit is active")
		m.run(t, "nft flush ruleset")
		gone(t, "after nft flush ruleset")
		m.run(t, "nft -f /etc/nftables.conf")
		gone(t, "after nft -f /etc/nftables.conf")
	})

	// A first command holds the rules back for 3 seconds. So what comes after
	// them waits for them, and is not only later by luck.
	const slow = 3 * time.Second
	m.dropIn(t, firewallUnit, "ExecStartPre=/bin/sh /test.sh slow")
	after := func(t *testing.T, events ...[2]string) {
		t.Helper()
		start, end := m.time(t, firewallUnit, "InactiveExitTimestamp"), m.time(t, firewallUnit, "ExecMainExitTimestamp")
		if end-start < slow {
			t.Fatalf("the rules were loaded in %s, so the test shows nothing", end-start)
		}
		for _, e := range events {
			at := m.time(t, e[0], e[1])
			t.Logf("%s of %s: %s after the rules", e[1], e[0], at-end)
			if at < end {
				t.Errorf("%s of %s is %s before the rules are loaded", e[1], e[0], end-at)
			}
			// systemd keeps only the time of the last start.
			if n := m.show(t, e[0], "NRestarts"); n != "" && n != "0" {
				t.Errorf("%s was started again %s times, so an earlier start does not show", e[0], n)
			}
		}
	}

	run("the rules come before the network", func(t *testing.T) {
		m.run(t, "systemctl enable systemd-networkd.service; systemctl mask systemd-networkd-wait-online.service")
		m.restart(t)
		loaded(t, "after a slow start")
		if before := m.show(t, firewallUnit, "Before"); !slices.Contains(strings.Fields(before), "network-pre.target") {
			t.Errorf("%s is only before %s", firewallUnit, before)
		}
		after(t, [2]string{"network-pre.target", "ActiveEnterTimestamp"},
			[2]string{"systemd-networkd.service", "ExecMainStartTimestamp"},
			[2]string{"network.target", "ActiveEnterTimestamp"},
			[2]string{"nodkey.service", "ExecMainStartTimestamp"})
	})

	// Then nothing starts network.target, so the order of the broker after the
	// network says nothing about the rules.
	run("the rules come before the broker without a network service", func(t *testing.T) {
		m.run(t, "systemctl disable systemd-networkd.service systemd-networkd.socket")
		m.restart(t)
		loaded(t, "after a slow start without a network service")
		after(t, [2]string{"nodkey.service", "ExecMainStartTimestamp"})
	})
	m.run(t, "rm -r /etc/systemd/system/"+firewallUnit+".d")

	run("a broken file", func(t *testing.T) {
		m.run(t, "sed -i.good 's/^    tcp dport 7743 drop$/    tcp dport 7743 dropp/' /etc/nodkey/firewall.nft; grep -q dropp /etc/nodkey/firewall.nft")
		m.restart(t)
		if got := m.table(t, "nodkey"); got != "" {
			t.Errorf("a part of a broken file is loaded: %s", got)
		}
		if state, result := m.show(t, firewallUnit, "ActiveState"), m.show(t, firewallUnit, "Result"); state != "failed" || result != "exit-code" {
			t.Errorf("the unit is %s with the result %s", state, result)
		}
		status := m.run(t, "systemctl status --no-pager --full nodkey-firewall || true")
		if !strings.Contains(status, "/etc/nodkey/firewall.nft:") || !strings.Contains(status, "Error: syntax error") {
			t.Error("the status of the unit does not say what is wrong and where")
		}
		check := m.check(t)
		if !strings.HasPrefix(check, "different  firewall (optional): /etc/nodkey/firewall.nft ") || !strings.Contains(check, "fix: ") ||
			!strings.Contains(check, "see: docs/setup.md section 9") {
			t.Error("the check does not say it")
		}
		t.Logf("the status:\n%s\nthe check:\n%s", status, check)
		// The risk that remains in THREAT-MODEL.md T62.
		if !reaches(t, image, network, firewallOther) {
			t.Error("the port is closed without the rules")
		}
		m.run(t, "mv /etc/nodkey/firewall.nft.good /etc/nodkey/firewall.nft; systemctl restart nodkey-firewall")
		loaded(t, "after the file is good again")
	})

	// This shows that the cases above need the unit.
	run("a restart when the unit is not enabled", func(t *testing.T) {
		m.run(t, "systemctl disable nodkey-firewall")
		m.restart(t)
		if got := m.table(t, "nodkey"); got != "" {
			t.Errorf("something else loads the rules: %s", got)
		}
		if !reaches(t, image, network, firewallOther) {
			t.Error("the port is closed without the rules")
		}
		m.run(t, "systemctl enable nodkey-firewall")
		gone(t, "after a restart when the unit is not enabled")
	})
}

// bootMachine is a container where systemd is PID 1.
type bootMachine struct{ id string }

// run runs a script of sh as root in the machine, and returns its output.
func (m bootMachine) run(t *testing.T, script string) string {
	t.Helper()
	stdout, stderr, err := runDocker(dockerLimit, "exec", m.id, "sh", "-euc", script)
	if err != nil {
		t.Fatalf("%s: %v\n%s%s", script, err, stdout, stderr)
	}
	return strings.TrimSpace(stdout)
}

// booted waits until systemd has started everything.
func (m bootMachine) booted(t *testing.T) {
	t.Helper()
	state := ""
	for end := time.Now().Add(dockerLimit); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		stdout, _, _ := runDocker(dockerLimit, "exec", m.id, "systemctl", "is-system-running")
		// Some units of Debian cannot run in a container: degraded.
		if state = strings.TrimSpace(stdout); state == "running" || state == "degraded" {
			return
		}
	}
	jobs, _, _ := runDocker(dockerLimit, "exec", m.id, "systemctl", "list-jobs")
	stdout, stderr, _ := runDocker(dockerLimit, "logs", m.id)
	t.Fatalf("systemd did not start the machine: %q\n%s%s%s", state, jobs, stdout, stderr)
}

// restart restarts the machine, and checks that no rule survived it.
func (m bootMachine) restart(t *testing.T) {
	t.Helper()
	m.run(t, "nft add table inet marker")
	mustDocker(t, dockerLimit, "restart", m.id)
	m.booted(t)
	if m.table(t, "marker") != "" {
		t.Fatal("a table is still there after the restart, so the test shows nothing")
	}
}

// settle waits until systemd has no job left: systemctl does not wait for
// the jobs of other units that follow from its own.
func (m bootMachine) settle(t *testing.T) {
	t.Helper()
	m.run(t, `until jobs=$(systemctl list-jobs --no-legend) && [ -z "$jobs" ]; do sleep 0.1; done`)
}

// dropIn adds settings to the section Service of a unit. A reload of systemd
// or a restart of the machine makes them count.
func (m bootMachine) dropIn(t *testing.T, unit, settings string) {
	t.Helper()
	m.run(t, "mkdir -p /etc/systemd/system/"+unit+".d; echo '[Service]\n"+settings+"' >/etc/systemd/system/"+unit+".d/test.conf")
}

// table returns an nftables table of the family inet, or "" when it is not
// there.
func (m bootMachine) table(t *testing.T, name string) string {
	t.Helper()
	return m.run(t, `tables=$(nft list tables inet); if echo "$tables" | grep -qx 'table inet `+name+`'; then nft list table inet `+name+`; fi`)
}

// check returns what nodkey setup broker --check says about the firewall.
func (m bootMachine) check(t *testing.T) string {
	t.Helper()
	return m.run(t, "nodkey setup broker --check >/tmp/check || true; grep -A 2 '^[a-z]* *firewall' /tmp/check")
}

// show returns a property of a unit.
func (m bootMachine) show(t *testing.T, unit, property string) string {
	t.Helper()
	return m.run(t, "systemctl show --value --property="+property+" -- "+unit)
}

// time returns when something happened to a unit in this boot, from the
// monotonic clock of systemd.
func (m bootMachine) time(t *testing.T, unit, property string) time.Duration {
	t.Helper()
	text := m.show(t, unit, property+"Monotonic")
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n == 0 {
		t.Fatalf("systemd has no %s of %s: %q", property, unit, text)
	}
	return time.Duration(n) * time.Microsecond
}

func firewallTrial(t *testing.T, m bootMachine) {
	unit := "/etc/systemd/system/" + firewallUnit
	times := func(when string) {
		start, end := m.time(t, firewallUnit, "ExecMainStartTimestamp"), m.time(t, firewallUnit, "ExecMainExitTimestamp")
		t.Logf("%s: the broker starts %s after the start of nft and %s after its end", when,
			m.time(t, "nodkey.service", "ExecMainStartTimestamp")-start, m.time(t, "nodkey.service", "ExecMainStartTimestamp")-end)
	}
	there := func(when string) {
		m.settle(t)
		t.Logf("%s: the rules are there: %v", when, m.table(t, "nodkey") != "")
	}
	m.run(t, "cp "+unit+" /root/unit")
	for range 3 {
		m.restart(t)
		times("with the order")
	}
	m.run(t, "sed -i 's/^Before=network-pre.target nodkey.service /Before=network-pre.target /' "+unit)
	for range 3 {
		m.restart(t)
		times("without the order")
	}
	m.run(t, "cp /root/unit "+unit+"; sed -i /^RemainAfterExit/d "+unit+"; systemctl daemon-reload; systemctl enable nftables")
	m.restart(t)
	there("no RemainAfterExit, boot")
	m.run(t, "systemctl restart nftables")
	there("no RemainAfterExit, restart nftables")
	m.run(t, "systemctl reload nftables")
	there("no RemainAfterExit, reload nftables")
	m.run(t, "systemctl stop nftables")
	there("no RemainAfterExit, stop nftables")
	m.run(t, "systemctl start nftables")
	there("no RemainAfterExit, start nftables")
	m.run(t, "cp /root/unit "+unit+"; sed 's/^RemainAfterExit.*//; s/^PartOf.*//; s/^ReloadPropagatedFrom.*//; s/^WantedBy.*/WantedBy=nftables.service/' /root/unit >/etc/systemd/system/nodkey-firewall-again.service; systemctl daemon-reload; systemctl enable nodkey-firewall-again; systemctl disable nftables")
	m.restart(t)
	there("a second unit, boot")
	m.run(t, "systemctl start nftables")
	there("a second unit, first start of nftables")
	m.run(t, "systemctl restart nftables")
	there("a second unit, restart nftables")
	m.run(t, "systemctl reload nftables")
	there("a second unit, reload nftables")
	m.run(t, "systemctl stop nftables")
	there("a second unit, stop nftables")
	m.run(t, "systemctl start nftables")
	there("a second unit, start nftables")
	t.Error("TEMPORARY: this only shows the log")
}
