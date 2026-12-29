package setup

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/doctor"
)

// oldFirewall is the unit of nodkey 0.15.x.
var oldFirewall = firewallUnit{oldName}

func oldFirewallUnit(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/nodkey-firewall-0.15.service")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// firewall gives the machine what nodkey setup broker of 0.15.x makes: the
// file, the unit, and the loaded table.
func (m *moveHost) firewall() {
	m.t.Helper()
	m.nft, m.firewalled = true, true
	m.write(oldFirewallPath, strings.ReplaceAll(guideRules, userName, oldName), 0o644)
	m.write(oldFirewall.path(), oldFirewallUnit(m.t), 0o644)
	for _, target := range []string{"sysinit.target", "nftables.service"} {
		dir := unitsDir + "/" + target + ".wants"
		if err := os.MkdirAll(m.Root+dir, 0o755); err != nil { //nolint:gosec // G301: like the real folders.
			m.t.Fatal(err)
		}
		m.link("../"+oldFirewall.file(), dir+"/"+oldFirewall.file())
	}
	m.fakeHost.enabled[oldFirewall.file()] = true
	m.startFirewall(oldFirewall)
}

// startFirewall is the start of the unit: it loads the file that its text
// names, through the links that are there.
func (m *moveHost) startFirewall(u firewallUnit) {
	m.t.Helper()
	path := regexp.MustCompile(`(?m)^ExecStart=nft -f (\S+)$`).FindStringSubmatch(m.read(u.path()))[1]
	data, err := os.ReadFile(m.Root + path) //nolint:gosec // G304: a file of the test.
	m.failed = err != nil
	m.active[u.file()] = err == nil
	if err == nil {
		m.load1(string(data))
	}
}

// load1 is nft -f with this text.
func (m *moveHost) load1(text string) {
	m.t.Helper()
	r, ok := parseFile(text)
	if !ok {
		m.t.Fatalf("nft refuses %s", text)
	}
	*m.loadedAs(r.name) = r.table()
}

// bootFirewall loads the rules at the start of the machine, before the broker.
func (m *moveHost) bootFirewall() {
	m.table, m.oldTable, m.failed = "", "", false
	for _, name := range firewallNames {
		if u := (firewallUnit{name}); m.fakeHost.enabled[u.file()] {
			m.startFirewall(u)
		}
	}
}

// protected checks that the rules are loaded, that sealtap setup broker takes
// them as a complete firewall, and that it has nothing to offer.
func (m *moveHost) protected(when string) {
	m.t.Helper()
	cfg, err := m.readConfig(m.Root + etcDir + "/broker.toml")
	if err != nil {
		m.t.Fatal(err)
	}
	m.sum = cfg.Sum
	fw := m.lookFirewall(cfg)
	if fw.step.State != Done || fw.ask || fw.load || fw.boot || !strings.Contains(fw.step.Detail, "only 192.0.2.21, 192.0.2.22 to port 7743") {
		m.t.Errorf("%s: %+v", when, fw)
	}
}

// touched returns the calls that change a firewall or its unit.
func (m *moveHost) touched() []string {
	return slices.DeleteFunc(slices.Clone(m.calls), func(c string) bool {
		return !strings.HasPrefix(c, "nft ") && !strings.Contains(c, "firewall") || strings.HasPrefix(c, "nft list ") ||
			strings.HasPrefix(c, "systemctl is-enabled ") || strings.HasPrefix(c, "systemctl show ")
	})
}

// loadRules does the fix of refuseOpenPort: nft -f with the file.
func (m *moveHost) loadRules() {
	m.t.Helper()
	m.load1(m.read(m.firewallFile()))
}

// TestMoveOpenPort: with the file of the rules, a table of the setup must be
// loaded before the first change of each run and before each start of a broker.
// It is one rule, without a memory of what was there before.
func TestMoveOpenPort(t *testing.T) {
	forth, back := MoveOptions{}, MoveOptions{Back: true}
	points := []struct {
		name  string
		moved bool   // the run begins on a moved host
		stop  string // where a run of the same way, or of the move, stopped before
		undo  bool   // that run was the way back
		opts  MoveOptions
	}{
		{"the begin of the move", false, "", false, forth},
		{"the move goes on after a power cut before the link", false, "renamed " + oldEtc, false, forth},
		{"the move goes on with the start", false, "mark move start", false, forth},
		{"the way back after a power cut before the link", false, "renamed " + oldEtc, false, back},
		{"the way back of a move that did not start", false, "mark move start", false, back},
		{"the begin of the way back", true, "", false, back},
		{"the way back goes on after a power cut without the link", true, "removed " + oldEtc, true, back},
		{"the way back goes on after a power cut after the rename", true, "renamed " + etcDir, true, back},
		{"the way back goes on with the start", true, "mark back stop", true, back},
		{"the move again, after a way back without the link", true, "removed " + oldEtc, true, forth},
	}
	const loopback = "127.0.0.1:7743"
	const none = "the firewall rules in FILE are not loaded, so a broker would start with an open port; fix: look at the file as root, and then load it, as \"Check the rules and load them again\" in docs/setup.md section 9 says"
	const noNft = "nft is missing or fails, so nobody knows whether the firewall rules in FILE are loaded: a broker could start with an open port; fix: see the error as root, and correct it: nft list tables inet (nft is in the package nftables)"
	const isNoFile = "FILE is a link, or something else than a plain file, and a link can lead nowhere when the folder gets its other name: then nothing loads the firewall rules at boot; fix: make it a plain file, as \"Make the file of the rules a plain file\" in docs/setup.md section 9 says"
	// aLink puts a link at the place of the file, and plain does what the docs say.
	aLink := func(dir string) func(m *moveHost) {
		return func(m *moveHost) {
			file := m.firewallFile()
			m.write(dir+"/other.nft", m.read(file), 0o644)
			m.remove(file)
			m.link(dir+"/other.nft", file)
		}
	}
	plain := func(m *moveHost) {
		file := m.firewallFile()
		m.remove(file)
		m.write(file, strings.ReplaceAll(guideRules, userName, oldName), 0o644)
	}
	rules := []struct {
		name string
		set  func(m *moveHost)
		want string // "" when the run goes on
		fix  func(m *moveHost)
	}{
		{"loaded", func(*moveHost) {}, "", nil},
		{"loaded with the new name", func(m *moveHost) { m.table, m.oldTable = strings.ReplaceAll(m.oldTable, oldName, userName), "" }, "", nil},
		{"a link into the folder", func(m *moveHost) { aLink(strings.TrimSuffix(m.firewallFile(), "/firewall.nft"))(m) }, isNoFile, plain},
		{"a link to another folder", aLink("/etc/nftables"), isNoFile, plain},
		{"a link that leads nowhere", func(m *moveHost) { aLink("/etc/nftables")(m); m.remove("/etc/nftables/other.nft") }, isNoFile, plain},
		{"a link, and not loaded", func(m *moveHost) { aLink("/etc/nftables")(m); m.oldTable = "" }, isNoFile, func(m *moveHost) { plain(m); m.loadRules() }},
		{"not loaded", func(m *moveHost) { m.oldTable = "" }, none, (*moveHost).loadRules},
		{"not loaded, and not wanted any more", func(m *moveHost) { m.oldTable = "" }, none, func(m *moveHost) {
			m.firewalled = false
			m.remove(oldFirewall.path())
			m.remove(m.firewallFile())
		}},
		{"nft is missing", func(m *moveHost) { m.nft = false }, noNft, func(m *moveHost) { m.nft = true }},
		{"nft fails", func(m *moveHost) { m.fail["nft list"] = true }, noNft, func(m *moveHost) { delete(m.fail, "nft list") }},
		{"loopback", func(m *moveHost) {
			m.nft, m.oldTable, m.firewalled = false, "", false
			m.write(m.configNow(), strings.Replace(m.read(m.configNow()), "192.0.2.10:7743", loopback, 1), 0o644)
		}, "", nil},
		{"no file, and no nft", func(m *moveHost) {
			m.nft, m.oldTable, m.firewalled = false, "", false
			m.remove(m.firewallFile())
		}, "", nil},
	}
	for _, p := range points {
		for _, tt := range rules {
			t.Run(p.name+": "+tt.name, func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				m.firewall()
				if p.moved {
					m.mustMove(MoveOptions{})
				}
				if p.stop != "" {
					m.stopAt(MoveOptions{Back: p.undo}, p.stop)
				}
				m.alone = false
				file := m.firewallFile()
				tt.set(m)
				if tt.want != "" {
					m.refused(p.opts, strings.ReplaceAll(tt.want, "FILE", file))
					if _, err := m.move(p.opts, -1); err == nil || tt.want == noNft && strings.Contains(err.Error(), "load it") {
						t.Errorf("nobody knows what is loaded, and the fix loads the file: %v", err)
					}
					tt.fix(m)
				}
				m.mustMove(p.opts)
				unit := doctor.Unit
				if p.opts.Back {
					unit = oldUnit
				}
				if m.runs(unit); len(m.touched()) > 0 {
					t.Errorf("the move changed the firewall: %q", m.touched())
				}
			})
		}
	}

	// The rules go away in the middle of a run. No broker starts, and the next
	// run says the same before it changes anything.
	for _, opts := range []MoveOptions{forth, back} {
		for _, what := range []string{map[bool]string{false: "linked " + oldEtc, true: "removed " + oldEtc}[opts.Back],
			map[bool]string{false: "mark move start", true: "mark back stop"}[opts.Back]} {
			m := newMoveHost(t)
			m.firewall()
			if opts.Back {
				m.mustMove(MoveOptions{})
			}
			m.alone = false
			err := m.during(opts, what, func() { m.oldTable = "" })
			if m.runs(""); err == nil || !strings.Contains(err.Error(), "so a broker would start with an open port") {
				t.Errorf("without rules after %q: %v", what, err)
			}
			m.refused(opts, "so a broker would start with an open port")
			m.loadRules()
			m.mustMove(opts)
		}
	}
}

// TestMoveBootOrder: a person repairs sealtap.service after a start that
// failed, and takes the order out. The broker does not start then on a host
// with the unit of the rules, in any folder that systemd reads.
func TestMoveBootOrder(t *testing.T) {
	const line = "After=nodkey-firewall.service\n"
	for name, set := range map[string]func(m *moveHost){
		"in /etc":         func(*moveHost) {},
		"in /usr/lib":     func(m *moveHost) { m.rename(oldFirewall.path(), "/usr/lib/systemd/system/"+oldFirewall.file()) },
		"not on the host": nil,
	} {
		m := newMoveHost(t)
		if set != nil {
			m.firewall()
			if err := os.MkdirAll(m.Root+"/usr/lib/systemd/system", 0o755); err != nil { //nolint:gosec // G301: like the real folder.
				t.Fatal(err)
			}
			set(m)
		}
		m.stopAt(MoveOptions{}, "mark move start")
		m.alone = false
		text := m.read(unitPath)
		if !strings.Contains(text, line) {
			t.Fatal("the new unit has no order")
		}
		m.write(unitPath, strings.Replace(text, line, "", 1), 0o644)
		m.reload()
		if set != nil {
			m.refused(MoveOptions{}, "sealtap.service does not wait for nodkey-firewall.service, so at boot the port of the broker could be open before the firewall rules are loaded; "+
				"fix: as root, write the line After=nodkey-firewall.service into the section [Unit] of /etc/systemd/system/sealtap.service, then run systemctl daemon-reload")
			m.write(unitPath, strings.Replace(m.read(unitPath), "[Unit]\n", "[Unit]\n"+line, 1), 0o644)
			m.reload()
		}
		if m.mustMove(MoveOptions{}); t.Failed() {
			t.Fatal(name)
		}
	}
}

// TestMoveBackNewFirewall: --back refuses before it changes anything when
// something loads the rules from /etc/sealtap at boot, which is gone after it.
func TestMoveBackNewFirewall(t *testing.T) {
	now := firewallUnit{userName}
	conf := func(m *moveHost, path, text string) {
		m.write(path, "flush ruleset\n"+text+"\n", 0o644)
		m.nftConf, m.fakeHost.enabled["nftables.service"] = path, true
	}
	const debian, fedora, include = "/etc/nftables.conf", "/etc/sysconfig/nftables.conf", `include "/etc/sealtap/firewall.nft"`
	const named = "nftables.service names /etc/sealtap/, in its ExecStart= or in the file that it loads, or this file cannot be read, and after the way back there is no /etc/sealtap"
	for _, tt := range []struct {
		name, want string // want is "" when the way back goes on
		set        func(m *moveHost)
	}{
		{"the unit of the setup", "the unit sealtap-firewall.service is there", func(m *moveHost) { m.write(now.path(), now.text(), 0o644) }},
		{"the unit in another folder", "the unit sealtap-firewall.service is there", func(m *moveHost) { m.write("/usr/lib/systemd/system/"+now.file(), now.text(), 0o644) }},
		{"systemd does not say", "systemctl show sealtap-firewall.service failed", func(m *moveHost) {
			run := m.Run
			m.Run = func(name string, args []string, in []byte) ([]byte, error) {
				if name == "systemctl" && args[len(args)-1] == now.file() {
					return nil, errors.New("exit status 1")
				}
				return run(name, args, in)
			}
		}},
		{"nftables.conf", named, func(m *moveHost) { conf(m, debian, include) }},
		{"nftables.conf of Fedora", named, func(m *moveHost) { conf(m, fedora, include) }},
		{"another file of the person there", named, func(m *moveHost) { conf(m, debian, `include "/etc/sealtap/*.nft"`) }},
		{"--file=", named, func(m *moveHost) { conf(m, debian, include); m.nftArgs = "--file=" + debian }},
		{"--file", named, func(m *moveHost) { conf(m, debian, include); m.nftArgs = "--file " + debian }},
		{"in quotes", named, func(m *moveHost) { conf(m, debian, include); m.nftArgs = `-f "` + debian + `"` }},
		{"the service loads the file itself", named, func(m *moveHost) { conf(m, debian, ""); m.nftArgs = "-f /etc/sealtap/firewall.nft" }},
		{"the service loads the file itself, without -f", named, func(m *moveHost) { conf(m, debian, ""); m.nftArgs = `include "/etc/sealtap/firewall.nft"` }},
		{"the second file", named, func(m *moveHost) {
			conf(m, fedora, include)
			conf(m, debian, "")
			m.nftArgs = "-f " + debian + " ; } ExecStart={ argv[]=/usr/sbin/nft -f " + fedora
		}},
		{"no file in the start", named, func(m *moveHost) { conf(m, debian, ""); m.nftArgs = "flush ruleset" }},
		{"a file without its folder", named, func(m *moveHost) {
			// The file is there, so only the missing folder is the reason.
			if err := os.WriteFile(m.Root+"nftables.conf", []byte("flush ruleset\n"), 0o600); err != nil {
				m.t.Fatal(err)
			}
			conf(m, debian, "")
			m.nftArgs = "-I /etc -f nftables.conf"
		}},
		{"rules from a pipe", named, func(m *moveHost) { conf(m, debian, ""); m.nftArgs = "-f -" }},
		{"it cannot be read", named, func(m *moveHost) { conf(m, debian, ""); m.remove(debian) }},
		{"a folder for other files", "", func(m *moveHost) {
			conf(m, debian, "")
			if err := os.MkdirAll(m.Root+"/etc/nftables.d", 0o755); err != nil { //nolint:gosec // G301: like the real folder.
				m.t.Fatal(err)
			}
			m.nftArgs = "-I /etc/nftables.d -o -f " + debian
		}},
		{"the old path", "", func(m *moveHost) { conf(m, debian, `include "/etc/nodkey/firewall.nft"`) }},
		{"a comment", "", func(m *moveHost) { conf(m, debian, "# "+include) }},
		{"the service is off", "", func(m *moveHost) { conf(m, debian, include); m.fakeHost.enabled["nftables.service"] = false }},
		{"the service loads another file", "", func(m *moveHost) { conf(m, debian, include); conf(m, fedora, "") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := newMoveHost(t)
			m.firewall()
			m.mustMove(MoveOptions{})
			m.alone = false
			tt.set(m)
			if tt.want != "" {
				m.refused(MoveOptions{Back: true}, tt.want)
				_, err := m.move(MoveOptions{Back: true}, -1)
				if m.runs(doctor.Unit); err == nil || !strings.Contains(err.Error(), "\"Go back when the firewall uses the new names\" in docs/setup.md section 13") &&
					!strings.Contains(err.Error(), "check systemd as root") {
					t.Errorf("the fix: %v", err)
				}
				return
			}
			m.mustMove(MoveOptions{Back: true})
			m.runs(oldUnit)
		})
	}
}

// TestMoveFirewallStays: the move and the way back keep the table, the file and
// the unit of nodkey, and touch none of them. The rules are there at each
// moment, and at each boot before the broker.
func TestMoveFirewallStays(t *testing.T) {
	m := newMoveHost(t)
	m.firewall()
	before, table := m.tree(), m.oldTable
	r, err := m.MoveCheck(nil)
	const note = "the firewall of the setup stays as it is, and keeps its names: the loaded table inet nodkey, the file /etc/nodkey/firewall.nft, the unit nodkey-firewall.service. To check it after this, run as root: "
	if err != nil || len(r.Refusals) > 0 || !slices.Contains(r.Notes, note+"sealtap setup broker --check") {
		t.Fatalf("--check: %+v, %v", r, err)
	}
	stays := func(when string) {
		t.Helper()
		if m.oldTable != table || m.table != "" || len(m.touched()) > 0 || m.read(oldFirewall.path()) != oldFirewallUnit(t) || m.exists((firewallUnit{userName}).path()) {
			t.Errorf("%s: the firewall changed: %q", when, m.touched())
		}
	}
	m.mustMove(MoveOptions{})
	stays("after the move")
	if said := strings.Join(m.said, "\n"); strings.Count(said, "Note: the firewall of the setup stays") != 1 {
		t.Errorf("the move said\n%s", said)
	}
	if m.read(firewallPath) != m.read(oldFirewallPath) {
		t.Error("the old path does not lead to the file")
	}
	m.protected("after the move")
	m.reboot()
	m.runs(doctor.Unit)
	stays("after a restart of the machine")
	m.protected("after a restart of the machine")

	m.mustMove(MoveOptions{Back: true})
	stays("after the way back")
	if d := diff(before, m.tree()); len(d) > 0 {
		t.Errorf("after --back: %q", d)
	}
	if said := strings.Join(m.said, "\n"); !strings.Contains(said, "Note: "+note+"nodkey setup broker --check") {
		t.Errorf("the way back said\n%s", said)
	}
	m.reboot()
	m.runs(oldUnit)
	stays("after a restart of the machine with nodkey")
}

// TestMoveFirewallStops stops the move and the way back after each change and
// restarts the machine. The next run goes on, or it says how to load the rules
// first. No broker ever starts without them.
func TestMoveFirewallStops(t *testing.T) {
	ref := newMoveHost(t)
	ref.firewall()
	forth := ref.mustMove(MoveOptions{})
	back := ref.mustMove(MoveOptions{Back: true})
	for _, undo := range []bool{false, true} {
		changes := forth
		if undo {
			changes = back
		}
		for i, what := range changes {
			// The other steps change nothing that the unit needs.
			if !strings.HasSuffix(what, " "+oldEtc) && !strings.Contains(what, oldState) && what != "mark move user" && what != "mark back folders" {
				continue
			}
			t.Run(what, func(t *testing.T) {
				t.Parallel()
				m := newMoveHost(t)
				m.firewall()
				if undo {
					m.mustMove(MoveOptions{})
				}
				_, _ = m.move(MoveOptions{Back: undo}, i)
				m.reboot()
				_, err := m.move(MoveOptions{Back: undo}, -1)
				if err != nil {
					if m.exists(oldEtc) || !strings.Contains(err.Error(), "the firewall rules in "+m.firewallFile()+" are not loaded") {
						t.Fatal(err)
					}
					m.loadRules()
					m.mustMove(MoveOptions{Back: undo})
				}
				if m.oldTable == "" {
					t.Error("the rules are not loaded at the end")
				}
			})
		}
	}
}

// TestMoveFirewallNote: the line names what is there, and promises nothing.
func TestMoveFirewallNote(t *testing.T) {
	m := newMoveHost(t)
	if got := m.firewallNote(userName); got != "" {
		t.Errorf("a host without nft and without a firewall: %q", got)
	}
	m.firewall()
	m.nft = false
	const want = "the firewall of the setup stays as it is, and keeps its names: the file /etc/nodkey/firewall.nft, the unit nodkey-firewall.service. To check it after this, run as root: sealtap setup broker --check"
	if got := m.firewallNote(userName); got != want {
		t.Errorf("got %q", got)
	}
}

// TestOldFirewallUnit: the setup knows the unit of nodkey 0.15.x byte for
// byte. When the unit of sealtap gets another text, firewallUnit.text needs
// the old one from this file.
func TestOldFirewallUnit(t *testing.T) {
	old := oldFirewallUnit(t)
	if got := oldFirewall.text(); got != old {
		t.Errorf("the text of nodkey-firewall.service is another one:\n%s", got)
	}
	// Its order is only for nodkey.service, so sealtap.service has the other
	// side of it.
	if !strings.Contains(old, "\nBefore=network-pre.target nodkey.service shutdown.target\n") || !strings.Contains(old, "\nDefaultDependencies=no\n") {
		t.Error("the order of the unit is not as oldUnitLines says")
	}
	if !strings.Contains(newUnitText(oldStockUnit(t)), "\nAfter=nodkey-firewall.service\n") {
		t.Error("the moved broker does not wait for the rules")
	}
}
