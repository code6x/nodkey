//go:build e2e

package e2e

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const firewallUnit = "sealtap-firewall.service"

// firewallAgent is the address that test.sh firewall lets in, and
// firewallOther is another machine of the same network.
const firewallAgent, firewallOther = "192.0.2.21", "192.0.2.22"

// TestFirewallAtBoot shows that systemd loads the rules of sealtap setup
// broker when a machine starts, with the real nft and with nftables.service
// next to them. systemd is PID 1 of a container, and each restart of the
// container gives it a new network without any rule.
//
// It runs only in the CI of GitHub, as TestSetupBroker. systemd needs
// SYS_ADMIN for the sandboxes of the units, and AppArmor of Docker refuses
// its mounts. The network and the cgroups of the container are its own, but
// with these rights its root is as good as root on the machine. So it must
// run only on a machine that is thrown away after the test.
func TestFirewallAtBoot(t *testing.T) {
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
	rules := m.table(t, "sealtap")
	if !strings.Contains(rules, firewallAgent) {
		t.Fatalf("the setup loaded %q", rules)
	}
	// The broker is a program that says hello, in the unit that the setup
	// wrote: with its order and its sandbox, but without the credentials.
	m.dropIn(t, "sealtap.service", "LoadCredentialEncrypted=\nExecStart=\nExecStart=/bin/sh /test.sh listen")
	m.run(t, "systemctl enable sealtap.service")

	// loaded checks that the rules are there, and that the unit is active.
	loaded := func(t *testing.T, when string) {
		t.Helper()
		m.settle(t)
		if got := m.table(t, "sealtap"); got != rules {
			t.Errorf("%s: the table inet sealtap is %q, and not %q", when, got, rules)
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
	}
	// gone checks that the rules are away and that --check says so, and that
	// the command of docs/setup.md brings them back.
	gone := func(t *testing.T, when string) {
		t.Helper()
		m.settle(t)
		if got := m.table(t, "sealtap"); got != "" {
			t.Errorf("%s: the rules are still there, but docs/setup.md says that they go: %s", when, got)
		}
		if check := m.check(t); !strings.HasPrefix(check, "missing    firewall (optional): the rules of /etc/sealtap/firewall.nft are NOT loaded, so every address can reach the port") ||
			!strings.Contains(check, "fix: run sealtap setup broker") {
			t.Errorf("%s: the check says %s", when, check)
		}
		m.run(t, "systemctl restart sealtap-firewall")
		loaded(t, when+", and systemctl restart sealtap-firewall")
	}

	t.Run("a restart", func(t *testing.T) {
		m.restart(t)
		if state := m.show(t, "nftables.service", "ActiveState"); state != "inactive" {
			t.Fatalf("nftables.service is %s, so the test does not show who loaded the rules", state)
		}
		loaded(t, "after a restart")
		m.checkDone(t, "7743")
		closed(t)
	})

	t.Run("a new port that the broker does not use yet", func(t *testing.T) {
		m.run(t, "cd /etc/sealtap; cp -p broker.toml firewall.nft /root/; sed -i s/7743/7744/ broker.toml firewall.nft; systemctl restart sealtap-firewall")
		if check := m.check(t); !strings.HasPrefix(check, "different  firewall (optional): the running broker does not use the saved config") ||
			!strings.Contains(check, "fix: when the steps above are done, as root: sealtap broker reload; when it does not load the config, go on as ") {
			t.Errorf("the broker listens on the old port: the check says %s", check)
		}
		if !reaches(t, image, network, firewallOther) {
			t.Error("the old port is closed, so the test does not show the risk")
		}
		m.run(t, "systemctl restart sealtap")
		m.checkDone(t, "7744")
		// Back, in the order of docs/setup.md, which opens no port.
		m.run(t, "cd /root; mv broker.toml firewall.nft /etc/sealtap/; nft -c -f /etc/sealtap/firewall.nft && systemctl stop sealtap && nft -f /etc/sealtap/firewall.nft && systemctl start sealtap")
		m.checkDone(t, "7743")
		loaded(t, "with the old port again")
		closed(t)
	})

	t.Run("the first start of nftables.service since the boot", func(t *testing.T) {
		m.run(t, "systemctl start nftables")
		gone(t, "after the start of nftables.service")
	})

	t.Run("a restart with nftables.service", func(t *testing.T) {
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
		// More than once: a wrong order does not show each time. But systemd
		// starts nftables.service at most 5 times in 10 seconds.
		for _, verb := range slices.Repeat([]string{"restart", "reload"}, 3) {
			m.run(t, "nft add table inet marker; systemctl "+verb+" nftables")
			if m.table(t, "marker") != "" {
				t.Fatalf("the %s of nftables.service did not remove all rules, so the test shows nothing", verb)
			}
			loaded(t, "after a "+verb+" of nftables.service")
		}
	})

	t.Run("many restarts of the unit in a row", func(t *testing.T) {
		m.run(t, "for i in 1 2 3 4 5 6 7 8; do nft delete table inet sealtap; systemctl restart sealtap-firewall; done")
		loaded(t, "after 8 restarts of the unit")
	})

	t.Run("a stop of nftables.service", func(t *testing.T) {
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
	unit := firewallUnit
	after := func(t *testing.T, events ...[2]string) {
		t.Helper()
		start, end := m.time(t, unit, "InactiveExitTimestamp"), m.time(t, unit, "ExecMainExitTimestamp")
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

	t.Run("the rules come before the network", func(t *testing.T) {
		m.run(t, "systemctl enable systemd-networkd.service; systemctl mask systemd-networkd-wait-online.service")
		m.restart(t)
		loaded(t, "after a slow start")
		if before := m.show(t, firewallUnit, "Before"); !slices.Contains(strings.Fields(before), "network-pre.target") {
			t.Errorf("%s is only before %s", firewallUnit, before)
		}
		after(t, [2]string{"network-pre.target", "ActiveEnterTimestamp"},
			[2]string{"systemd-networkd.service", "ExecMainStartTimestamp"},
			[2]string{"network.target", "ActiveEnterTimestamp"},
			[2]string{"sealtap.service", "ExecMainStartTimestamp"})
	})

	// Then nothing starts network.target, so the order of the broker after the
	// network says nothing about the rules.
	t.Run("the rules come before the broker without a network service", func(t *testing.T) {
		m.run(t, "systemctl disable systemd-networkd.service systemd-networkd.socket")
		m.restart(t)
		if state := m.show(t, "network.target", "ActiveState"); state != "inactive" {
			t.Fatalf("network.target is %s, so the test does not show that the broker waits for the rules", state)
		}
		loaded(t, "after a slow start without a network service")
		after(t, [2]string{"sealtap.service", "ExecMainStartTimestamp"})
	})

	// A host that was moved from nodkey keeps the unit, the table and the path
	// of nodkey. This unit is only Before=nodkey.service, so the broker waits
	// for it by the After= in its own unit.
	t.Run("the firewall unit of nodkey on a moved host", func(t *testing.T) {
		const old = "nodkey-firewall.service"
		m.run(t, "ln -s sealtap /etc/nodkey; sed -i 's/table inet sealtap/table inet nodkey/' /etc/sealtap/firewall.nft; "+
			"cd /etc/systemd/system; systemctl disable "+firewallUnit+"; sed s/sealtap/nodkey/g "+firewallUnit+" >"+old+"; "+
			"mv "+firewallUnit+" /root/; mv "+firewallUnit+".d "+old+".d; systemctl daemon-reload; systemctl enable "+old)
		m.restart(t)
		m.settle(t)
		if state := m.show(t, "network.target", "ActiveState"); state != "inactive" {
			t.Fatalf("network.target is %s, so the test does not show that the broker waits for the rules", state)
		}
		if got := m.table(t, "nodkey"); got != strings.ReplaceAll(rules, "sealtap", "nodkey") || m.table(t, "sealtap") != "" {
			t.Errorf("the table inet nodkey is %q", got)
		}
		unit = old
		after(t, [2]string{"sealtap.service", "ExecMainStartTimestamp"})
		unit = firewallUnit
		closed(t)
		// The check takes them as they are, without the slow drop-in.
		m.run(t, "mv /etc/systemd/system/"+old+".d /root/; systemctl daemon-reload")
		m.checkDone(t, "7743")

		m.run(t, "systemctl disable "+old+"; cd /etc/systemd/system; rm "+old+"; mv /root/"+firewallUnit+" .; mv /root/"+old+".d "+firewallUnit+".d; "+
			"sed -i 's/table inet nodkey/table inet sealtap/' /etc/sealtap/firewall.nft; rm /etc/nodkey; systemctl daemon-reload; systemctl enable "+firewallUnit)
		m.restart(t)
		loaded(t, "with the names of sealtap again")
	})
	m.run(t, "rm -r /etc/systemd/system/"+firewallUnit+".d")

	t.Run("a broken file", func(t *testing.T) {
		m.run(t, "sed -i.good 's/^    tcp dport 7743 drop$/    tcp dport 7743 dropp/' /etc/sealtap/firewall.nft; grep -q dropp /etc/sealtap/firewall.nft")
		m.restart(t)
		if got := m.table(t, "sealtap"); got != "" {
			t.Errorf("a part of a broken file is loaded: %s", got)
		}
		if state, result := m.show(t, firewallUnit, "ActiveState"), m.show(t, firewallUnit, "Result"); state != "failed" || result != "exit-code" {
			t.Errorf("the unit is %s with the result %s", state, result)
		}
		status := m.run(t, "systemctl status --no-pager --full sealtap-firewall || true")
		if !strings.Contains(status, "/etc/sealtap/firewall.nft:") || !strings.Contains(status, "Error: syntax error") {
			t.Error("the status of the unit does not say what is wrong and where")
		}
		check := m.check(t)
		const open = "the rules of /etc/sealtap/firewall.nft are NOT loaded, so every address can reach the port of the broker"
		if !strings.HasPrefix(check, "different  firewall (optional): nft refuses /etc/sealtap/firewall.nft; "+open) ||
			!strings.Contains(check, "fix: see why as root: systemctl status sealtap-firewall; correct /etc/sealtap/firewall.nft as root; then load it: systemctl restart sealtap-firewall") ||
			strings.Contains(check, "dropp") {
			t.Error("the check does not say it, or it shows the file")
		}
		// The setup says the same. It takes the unit without the stand-in.
		m.run(t, "mv /etc/systemd/system/sealtap.service.d /root/; systemctl daemon-reload")
		if setup := m.run(t, "sealtap setup broker </dev/null"); !strings.Contains(setup, check) {
			t.Errorf("the setup does not say what the check says: %s", setup)
		}
		m.run(t, "mv /root/sealtap.service.d /etc/systemd/system/; systemctl daemon-reload")
		t.Logf("the status:\n%s\nthe check:\n%s", status, check)
		// The risk that remains in THREAT-MODEL.md T62.
		if !reaches(t, image, network, firewallOther) {
			t.Error("the port is closed without the rules")
		}
		m.run(t, "mv /etc/sealtap/firewall.nft.good /etc/sealtap/firewall.nft")
		if check := m.check(t); !strings.HasPrefix(check, "missing    firewall (optional): sealtap-firewall.service failed; "+open) {
			t.Errorf("the file is good again, and the unit is failed: the check says %s", check)
		}
		m.run(t, "systemctl restart sealtap-firewall")
		loaded(t, "after the file is good again")
	})

	t.Run("a load that hangs", func(t *testing.T) {
		if limit := m.show(t, firewallUnit, "TimeoutStartUSec"); limit != "30s" {
			t.Errorf("a load may take %s, and docs/setup.md says 30 seconds", limit)
		}
		const limit = 4 * time.Second
		m.dropIn(t, firewallUnit, "TimeoutStartSec=4s\nExecStart=\nExecStart=/bin/sleep 300")
		m.restart(t)
		if state, result := m.show(t, firewallUnit, "ActiveState"), m.show(t, firewallUnit, "Result"); state != "failed" || result != "timeout" {
			t.Errorf("the unit is %s with the result %s", state, result)
		}
		start, end := m.time(t, firewallUnit, "InactiveExitTimestamp"), m.time(t, firewallUnit, "InactiveEnterTimestamp")
		// systemd starts the timer of the limit a moment before it writes the
		// start time, so the time between the two is a little shorter.
		if end-start < limit-100*time.Millisecond {
			t.Errorf("the unit failed after %s, so its load did not hang", end-start)
		}
		broker := m.time(t, "sealtap.service", "ExecMainStartTimestamp")
		if state, n := m.show(t, "sealtap.service", "ActiveState"), m.show(t, "sealtap.service", "NRestarts"); state != "active" || n != "0" || broker < end {
			t.Errorf("the broker is %s after %s restarts, and started %s after the unit failed", state, n, broker-end)
		}
		t.Logf("the unit failed after %s; the broker started %s later", end-start, broker-end)
		if m.table(t, "sealtap") != "" || !reaches(t, image, network, firewallOther) {
			t.Error("the port is closed, and docs/setup.md says that it is open")
		}
		m.run(t, "rm -r /etc/systemd/system/"+firewallUnit+".d")
	})

	// This shows that the cases above need the unit.
	t.Run("a restart when the unit is not enabled", func(t *testing.T) {
		m.run(t, "systemctl disable sealtap-firewall")
		m.restart(t)
		if got := m.table(t, "sealtap"); got != "" {
			t.Errorf("something else loads the rules: %s", got)
		}
		if !reaches(t, image, network, firewallOther) {
			t.Error("the port is closed without the rules")
		}
		m.run(t, "systemctl enable sealtap-firewall")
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

// check returns what sealtap setup broker --check says about the firewall.
func (m bootMachine) check(t *testing.T) string {
	t.Helper()
	return m.run(t, "sealtap setup broker --check >/tmp/check || true; grep -A 2 '^[a-z]* *firewall' /tmp/check")
}

// checkDone waits until the check says that only the agent machine reaches the
// port: a broker that starts needs a moment to write which config it uses.
func (m bootMachine) checkDone(t *testing.T, port string) {
	t.Helper()
	check := ""
	for range 20 {
		if check = m.check(t); strings.HasPrefix(check, "done       firewall: the loaded rules let in only "+firewallAgent+" to port "+port) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("the check says %s", check)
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
