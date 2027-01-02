package setup

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"sealtap.dev/sealtap/contrib/systemd"
	"sealtap.dev/sealtap/internal/config"
)

// The unit that the setup makes.
var (
	firewallUnitName = firewallUnit{userName}.file()
	firewallUnitPath = firewallUnit{userName}.path()
)

// names runs a test with a firewall of the setup, and with one of nodkey on
// a host that was moved. Then to changes the names in a text of the test.
func names(t *testing.T, test func(t *testing.T, old bool, to func(string) string)) {
	t.Run("sealtap", func(t *testing.T) { test(t, false, func(s string) string { return s }) })
	t.Run("nodkey", func(t *testing.T) {
		test(t, true, strings.NewReplacer("sealtap-firewall", "nodkey-firewall", "table inet sealtap", "table inet nodkey").Replace)
	})
}

// tables are the loaded tables of both names.
func (f *fakeHost) tables() string { return f.table + "\n--\n" + f.oldTable }

// guideRules are the rules as docs/setup.md section 9 has them.
const guideRules = `# The first two lines remove the old version of this table, if there is one.
table inet sealtap
delete table inet sealtap

table inet sealtap {
  set agents {
    type ipv4_addr
    elements = { 192.0.2.21, 192.0.2.22 }
  }
  chain input {
    type filter hook input priority filter; policy accept;
    tcp dport 7743 ip saddr @agents accept
    tcp dport 7743 drop
  }
}
`

// firewallHost is a set up machine with nft and a config, and a person at
// the terminal who gives answers.
func firewallHost(t *testing.T, listen string, answers ...string) *fakeHost {
	t.Helper()
	f := keyHost(t)
	f.write("/etc/sealtap/broker.toml", "x = 1\n", 0o644)
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{Sum: "saved", Listen: netip.MustParseAddrPort(listen), TLSKey: f.Doctor.CredDir + "/broker-tls-key",
			Telegram: config.Telegram{TokenFile: "/srv/token"}}, nil
	}
	f.Interactive, f.nft, f.answers = true, true, answers
	return f
}

// port gives the saved config another port.
func (f *fakeHost) port(port uint16) {
	f.listen(netip.AddrPortFrom(f.saved().Listen.Addr(), port).String())
}

// listen gives the saved config another address and port.
func (f *fakeHost) listen(listen string) {
	c := f.saved()
	c.Listen = netip.MustParseAddrPort(listen)
	c.Sum = "saved, with " + listen
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return c, nil }
}

func (f *fakeHost) saved() *config.Broker {
	f.t.Helper()
	c, err := f.Doctor.ReadConfig("")
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// broken makes the saved config one that does not load.
func (f *fakeHost) broken() {
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return nil, errors.New("marker") }
}

// changes returns the calls that change a firewall or the start at boot.
func (f *fakeHost) changes() string {
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "nft -f") || strings.HasPrefix(c, "systemctl enable") {
			out = append(out, c)
		}
	}
	return strings.Join(out, "\n")
}

func (f *fakeHost) noFirewall(t *testing.T) {
	t.Helper()
	for _, p := range []string{firewallPath, firewallUnitPath} {
		if _, err := os.Lstat(f.Root + p); err == nil {
			t.Errorf("%s is there", p)
		}
	}
	if f.table != "" || f.oldTable != "" || f.changes() != "" {
		t.Errorf("a table is loaded, or something was changed: %q", f.changes())
	}
	f.noTemps(t)
}

func (f *fakeHost) noTemps(t *testing.T) {
	t.Helper()
	for _, dir := range []string{etcDir, "/etc/systemd/system"} {
		for _, n := range f.names(dir) {
			if strings.HasPrefix(n, tempPrefix) {
				t.Errorf("%s is left in %s", n, dir)
			}
		}
	}
}

func TestMakeFirewall(t *testing.T) {
	for _, tt := range []struct {
		name, listen string
		answers      []string
		want         string
	}{
		{"IPv4", "192.0.2.10:7743", []string{"192.0.2.22", " 192.0.2.21 ", "192.0.2.22", "", "y"}, "only 192.0.2.21, 192.0.2.22 to port 7743"},
		{"IPv6 and another port", "[2001:db8::1]:7000", []string{"2001:DB8:0::21", "", "yes"}, "only 2001:db8::21 to port 7000"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := firewallHost(t, tt.listen, tt.answers...)
			if s := step(t, f.Check(), "firewall"); s.State != Missing || !s.Optional || !strings.Contains(s.Fix, "sealtap setup broker") {
				t.Errorf("before: %+v", s)
			}
			said, err := f.make(Options{})
			if err != nil {
				t.Fatalf("%v\n%s", err, said)
			}
			shown, _, _ := strings.Cut(said, "cannot reach the broker any more")
			if r, ok := parseFile(f.read(firewallPath)); !ok || !strings.Contains(shown, strings.TrimSpace(r.table())) || !strings.Contains(said, tt.want) {
				t.Errorf("the rules were not shown whole before the yes:\n%s", said)
			}
			if f.read(firewallUnitPath) != systemd.FirewallUnit || !f.enabled[firewallUnitName] || f.table == "" {
				t.Error("the rules are not loaded now and at boot")
			}
			if fi, err := os.Stat(f.Root + firewallPath); err != nil || fi.Mode().Perm() != 0o644 {
				t.Errorf("the file: %v, %v", fi, err)
			}
			f.noTemps(t)
			if s := step(t, f.Check(), "firewall"); s.State != Done || !strings.Contains(s.Detail, tt.want) {
				t.Errorf("after: %+v", s)
			}
			// The rules are checked before the file has its name, and it is loaded after.
			calls := strings.Join(f.calls, "\n")
			if c, l := strings.Index(calls, "nft -c -f -"), strings.Index(calls, "nft -f "+firewallPath); c < 0 || l < c {
				t.Errorf("no check before the load:\n%s", calls)
			}
			// A second run asks nothing and changes nothing.
			before := f.snapshot()
			f.calls, f.questions = nil, nil
			if _, err := f.make(Options{}); err != nil || f.snapshot() != before || f.changes() != "" || len(f.questions) != 0 {
				t.Errorf("the second run: %v, asked %q, changed %q", err, f.questions, f.changes())
			}
		})
	}
}

// TestMakeFirewallNo: without a yes, or on no terminal, nothing is made.
func TestMakeFirewallNo(t *testing.T) {
	for _, tt := range []struct {
		name    string
		answers []string
		bad     bool
	}{
		{"no", []string{"192.0.2.21", "", "n"}, false},
		{"only Enter at the end", []string{"192.0.2.21", "", ""}, false},
		{"no address", []string{""}, false},
		{"wrong addresses", []string{"192.0.2.0/24", "2001:db8::1", "laptop"}, true},
		{"the input ends", []string{"192.0.2.21"}, true},
		{"the input ends before the yes", []string{"192.0.2.21", ""}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", tt.answers...)
			if said, err := f.make(Options{}); (err != nil) != tt.bad {
				t.Errorf("%v\n%s", err, said)
			}
			f.noFirewall(t)
		})
	}
	for _, line := range []string{"0.0.0.0", "255.255.255.255", "::ffff:192.0.2.21%eth0", "127.0.0.1", "224.0.0.1", "192.0.2.21:80", "192.0.2.21; accept", "192.0.2.21 }"} {
		f := firewallHost(t, "192.0.2.10:7743", line, "")
		if said, err := f.make(Options{}); err != nil || !strings.Contains(said, "not one IPv4 address") {
			t.Errorf("%q: %v\n%s", line, err, said)
		}
		f.noFirewall(t)
	}
	f := firewallHost(t, "[2001:db8::1]:7743", "fe80::1%eth0", "")
	if said, err := f.make(Options{}); err != nil || !strings.Contains(said, "not one IPv6 address") {
		t.Errorf("%v\n%s", err, said)
	}
	f = firewallHost(t, "192.0.2.10:7743")
	f.Interactive = false
	if said, err := f.make(Options{}); err != nil {
		t.Errorf("%v\n%s", err, said)
	}
	f.noFirewall(t)
	f = firewallHost(t, "127.0.0.1:7743")
	if said, err := f.make(Options{}); err != nil || step(t, f.Check(), "firewall").State != Done {
		t.Errorf("%v\n%s", err, said)
	}
	f.noFirewall(t)
}

// TestMakeFirewallFails: an error at each step leaves nothing half there,
// and the next run goes on.
func TestMakeFirewallFails(t *testing.T) {
	answers := []string{"192.0.2.21", "", "y"}
	for _, tt := range []struct {
		name, want string
		file       bool     // the file is there after the error
		loaded     bool     // the rules are too
		next       []string // the answers of the next run
		breakIt    func(f *fakeHost) (repair func())
	}{
		{"nft -c", "refuses the rules", false, false, answers, func(f *fakeHost) func() {
			f.fail["nft -c"] = true
			return func() { f.fail["nft -c"] = false }
		}},
		{"the write", "cannot write " + firewallPath, false, false, answers, func(f *fakeHost) func() {
			// After the check of the folders.
			real, repair := f.Run, func() {}
			f.Run = func(name string, args []string, in []byte) ([]byte, error) {
				if name == "nft" && args[0] == "-c" {
					repair = f.readOnly(etcDir)
				}
				return real(name, args, in)
			}
			return func() { f.Run = real; repair() }
		}},
		{"the load", "did not load", true, false, []string{"y"}, func(f *fakeHost) func() {
			f.fail["nft -f"] = true
			return func() { f.fail["nft -f"] = false }
		}},
		{"the write of the unit", "cannot write " + firewallUnitPath, true, true, []string{"y"}, func(f *fakeHost) func() { return f.readOnly("/etc/systemd/system") }},
		{"systemctl enable", "cannot enable", true, true, []string{"y"}, func(f *fakeHost) func() {
			f.fail["systemctl enable"] = true
			return func() { f.fail["systemctl enable"] = false }
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", answers...)
			repair := tt.breakIt(f)
			_, err := f.make(Options{})
			repair()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
			f.noTemps(t)
			if _, err := os.Lstat(f.Root + firewallPath); (err == nil) != tt.file || (f.table != "") != tt.loaded {
				t.Errorf("the file: %v; the table: %q", err, f.table)
			}
			if s := step(t, f.Check(), "firewall"); s.State != Missing {
				t.Errorf("after the error: %+v", s)
			}
			f.answers = tt.next
			if said, err := f.make(Options{}); err != nil || step(t, f.Check(), "firewall").State != Done {
				t.Errorf("the next run: %v\n%s", err, said)
			}
		})
	}
	f := firewallHost(t, "192.0.2.10:7743", answers...)
	f.badLoad = true
	if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "is not as") {
		t.Errorf("a table without the drop: %v", err)
	}
	if s := step(t, f.Check(), "firewall"); s.State != Different {
		t.Errorf("a table without the drop: %+v", s)
	}
}

// TestMakeFirewallMeanwhile: a table that comes while the setup waits for the
// yes is not replaced.
func TestMakeFirewallMeanwhile(t *testing.T) {
	f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
	real := f.Line
	f.Line = func(q string) (string, error) {
		if strings.HasPrefix(q, "Load these rules? They let in only 192.0.2.21 to port 7743.") {
			f.table = "table inet sealtap {\n}\n"
		}
		return real(q)
	}
	if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Lstat(f.Root + firewallPath); err == nil || f.changes() != "" || f.table != "table inet sealtap {\n}\n" {
		t.Errorf("something was changed: %q", f.changes())
	}
}

// TestMakeFirewallConfigMeanwhile: rules for a port that the saved config does
// not have any more are not loaded.
func TestMakeFirewallConfigMeanwhile(t *testing.T) {
	for name, change := range map[string]func(f *fakeHost){
		"another port":                    func(f *fakeHost) { f.port(7744) },
		"a config that does not load":     (*fakeHost).broken,
		"a broker that uses an older one": func(f *fakeHost) { f.state, f.sum = "active", "old" },
	} {
		t.Run(name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			real := f.Line
			f.Line = func(q string) (string, error) {
				if strings.HasPrefix(q, "Load these rules?") {
					change(f)
				}
				return real(q)
			}
			if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "changed while the setup asked, so it changed nothing; fix: run the setup again") || strings.Contains(err.Error(), "marker") {
				t.Errorf("got %v", err)
			}
			f.noFirewall(t)
		})
	}
}

// readOnly takes the right to write into dir away until repair runs.
func (f *fakeHost) readOnly(dir string) (repair func()) {
	f.t.Helper()
	set := func(mode fs.FileMode) {
		if err := os.Chmod(f.Root+dir, mode); err != nil {
			f.t.Fatal(err)
		}
	}
	set(0o555)
	return func() { set(0o755) }
}

// TestFirewallOfThePerson: what is there and different is never changed, and
// the check says what is different.
func TestFirewallOfThePerson(t *testing.T) {
	loaded := strings.SplitN(guideRules, "\n\n", 2)[1]
	enable := func(f *fakeHost) {
		f.write(firewallUnitPath, systemd.FirewallUnit, 0o644)
		f.enabled[firewallUnitName], f.active[firewallUnitName] = true, true
	}
	for _, tt := range []struct {
		name    string
		state   State
		want    string // in the detail or the fix
		prepare func(f *fakeHost)
	}{
		{"the guide, loaded by nftables.conf", Done, "only 192.0.2.21, 192.0.2.22 to port 7743", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o644)
			f.write("/etc/nftables.conf", "flush ruleset\ninclude \"/etc/sealtap/firewall.nft\"\n", 0o644)
			f.table, f.enabled["nftables.service"] = loaded, true
		}},
		{"an old nft", Done, "only 192.0.2.21", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o644)
			f.table = strings.Replace(loaded, "priority filter", "priority 0", 1)
			enable(f)
		}},
		{"another address is loaded", Different, "192.0.2.99", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o644)
			f.table = strings.Replace(loaded, "192.0.2.22", "192.0.2.99", 1)
			enable(f)
		}},
		{"a rule more is loaded", Different, "other rules", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o644)
			f.table = strings.Replace(loaded, "    tcp dport 7743 ip", "    accept\n    tcp dport 7743 ip", 1)
			enable(f)
		}},
		{"a file with other rules", Different, "every address can reach", func(f *fakeHost) {
			f.write(firewallPath, strings.Replace(guideRules, "drop", "accept", 1), 0o644)
		}},
		{"a file that adds to the old table", Different, "every address can reach", func(f *fakeHost) {
			f.write(firewallPath, loaded, 0o644)
		}},
		{"a file that others can change", Different, "not only root", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o666)
		}},
		{"a file for another port", Different, "port 7000", func(f *fakeHost) {
			f.write(firewallPath, strings.ReplaceAll(guideRules, "7743", "7000"), 0o644)
		}},
		{"a file for IPv6", Different, "is for port 7743 and IPv6, but the saved config has port 7743 and IPv4", func(f *fakeHost) {
			f.write(firewallPath, strings.NewReplacer("192.0.2.21, 192.0.2.22", "2001:db8::1", "ipv4", "ipv6", "ip saddr", "ip6 saddr").Replace(guideRules), 0o644)
		}},
		{"a table without a file", Different, "is not there", func(f *fakeHost) { f.table = loaded }},
		{"another unit", Different, "not the unit of this version", func(f *fakeHost) {
			f.write(firewallUnitPath, "[Service]\nExecStart=true\n", 0o644)
		}},
		{"another unit, with the rules loaded", Different, "not the unit of this version", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o644)
			f.table = loaded
			f.write(firewallUnitPath, "[Service]\nExecStart=true\n", 0o644)
		}},
		{"a drop-in of the unit", Different, "a drop-in", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o644)
			f.table = loaded
			enable(f)
			f.write(firewallUnitPath+".d/x.conf", "[Service]\nExecStart=\nExecStart=true\n", 0o644)
		}},
		{"a unit in another folder", Different, "another unit", func(f *fakeHost) {
			f.write("/usr/lib/systemd/system/"+firewallUnitName, "[Service]\nExecStart=true\n", 0o644)
		}},
		{"ufw", Missing, "ufw allow proto tcp from ADDRESS to any port 7743", func(f *fakeHost) { f.write(ufwConfPath, "# x\nENABLED=yes\n", 0o644) }},
		{"ufw, unclear", Missing, "ufw is active", func(f *fakeHost) { f.write(ufwConfPath, "", 0o644) }},
		{"ufw, and a file", Missing, "are NOT loaded", func(f *fakeHost) {
			f.write(ufwConfPath, "ENABLED=yes\n", 0o644)
			f.write(firewallPath, guideRules, 0o644)
		}},
		{"ufw without nft", Missing, "ufw is active", func(f *fakeHost) {
			f.nft = false
			f.write(ufwConfPath, "ENABLED=yes\n", 0o644)
		}},
		{"firewalld", Missing, `port port="7743" protocol="tcp" accept`, func(f *fakeHost) { f.firewalld = "active" }},
		{"firewalld, starting", Missing, "firewalld is active", func(f *fakeHost) { f.firewalld = "activating" }},
		{"systemd does not say", Missing, "cannot ask systemd", func(f *fakeHost) { f.fail["systemctl show"] = true }},
		{"no nft", Missing, "nft is not installed", func(f *fakeHost) { f.nft = false }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names(t, func(t *testing.T, old bool, to func(string) string) {
				f := firewallHost(t, "192.0.2.10:7743")
				tt.prepare(f)
				if old {
					f.oldNames()
				}
				before, tables := f.snapshot(), f.tables()
				s := step(t, f.Check(), "firewall")
				if s.State != tt.state || !strings.Contains(s.Detail+"\n"+s.Fix, to(tt.want)) || !s.Optional {
					t.Errorf("got %+v, want %s and %q", s, tt.state, to(tt.want))
				}
				if s.State != Done && (s.Fix == "" || s.Docs == "") {
					t.Errorf("no fix: %+v", s)
				}
				// There are no answers: a question would be an error. The unit gives
				// no reason to ask systemctl here.
				if said, err := f.make(Options{}); err != nil && !f.fail["systemctl show"] {
					t.Errorf("%v\n%s", err, said)
				}
				if f.snapshot() != before || f.tables() != tables || f.changes() != "" || len(f.questions) != 0 {
					t.Errorf("the setup asked %q or changed something: %q", f.questions, f.changes())
				}
			})
		})
	}
	// ufw is installed and off: the setup offers its rules.
	f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
	f.write(ufwConfPath, "ENABLED=no\n", 0o644)
	if said, err := f.make(Options{}); err != nil || f.table == "" {
		t.Errorf("%v\n%s", err, said)
	}
}

// TestFirewallAtBoot: the check does not say that the rules come back after a
// restart when that is not so, and a yes repairs it.
func TestFirewallAtBoot(t *testing.T) {
	const include = "include \"/etc/sealtap/firewall.nft\"\n"
	for _, tt := range []struct {
		name, want string
		prepare    func(f *fakeHost)
	}{
		{"the unit is stopped, and the rules are gone", "are NOT loaded", func(f *fakeHost) { f.table, f.active[firewallUnitName] = "", false }},
		{"the unit is stopped", "not enabled and active", func(f *fakeHost) { f.active[firewallUnitName] = false }},
		{"the unit is not enabled", "not enabled and active", func(f *fakeHost) { f.enabled[firewallUnitName] = false }},
		{"nftables.conf flushes after the line", "not enabled and active", func(f *fakeHost) {
			f.enabled[firewallUnitName], f.enabled["nftables.service"] = false, true
			f.write("/etc/nftables.conf", include+"flush ruleset\n", 0o644)
		}},
		{"nftables.conf has another file after the line", "not enabled and active", func(f *fakeHost) {
			f.enabled[firewallUnitName], f.enabled["nftables.service"] = false, true
			f.write("/etc/nftables.conf", include+"include \"/etc/other.nft\"\n", 0o644)
		}},
		{"a file that the service does not load", "not enabled and active", func(f *fakeHost) {
			f.enabled[firewallUnitName], f.enabled["nftables.service"] = false, true
			f.write("/etc/sysconfig/nftables.conf", include, 0o644)
		}},
		{"a drop-in gives the service another file", "not enabled and active", func(f *fakeHost) {
			f.enabled[firewallUnitName], f.enabled["nftables.service"] = false, true
			f.write("/etc/nftables.conf", include, 0o644)
			f.nftConf = "/etc/other.nft"
		}},
		{"the nftables service is off", "not enabled and active", func(f *fakeHost) {
			f.enabled[firewallUnitName] = false
			f.write("/etc/nftables.conf", include, 0o644)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names(t, func(t *testing.T, old bool, to func(string) string) {
				f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
				if _, err := f.make(Options{}); err != nil {
					t.Fatal(err)
				}
				tt.prepare(f)
				if old {
					f.oldNames()
				}
				if s := step(t, f.Check(), "firewall"); s.State != Missing || !strings.Contains(s.Detail, to(tt.want)) {
					t.Errorf("got %+v, want %q", s, to(tt.want))
				}
				f.answers = []string{"y"}
				said, err := f.make(Options{})
				unit := to(firewallUnitName)
				if err != nil || !strings.Contains(said, "makes and starts the unit "+unit) || !f.enabled[unit] || !f.active[unit] || (f.oldTable != "") != old || (f.table != "") == old {
					t.Errorf("the repair: %v\n%s", err, said)
				}
				if s := step(t, f.Check(), "firewall"); s.State != Done {
					t.Errorf("after the repair: %+v", s)
				}
				if _, err := os.Lstat(f.Root + firewallUnitPath); old && err == nil {
					t.Error("the setup made a second unit")
				}
			})
		})
	}
	// nftables.conf loads the rules at boot: the setup promises no unit.
	f := firewallHost(t, "192.0.2.10:7743", "y")
	f.write(firewallPath, guideRules, 0o644)
	f.write("/etc/nftables.conf", "flush ruleset\n"+include, 0o644)
	f.enabled["nftables.service"] = true
	if said, err := f.make(Options{}); err != nil || strings.Contains(said, firewallUnitName) || f.table == "" || f.enabled[firewallUnitName] {
		t.Errorf("%v\n%s", err, said)
	}
}

// TestFirewallNotLoaded: the check and the setup say plainly that the port is
// open when the rules are not loaded, and how to repair that. They show no
// text of nft or of the file.
func TestFirewallNotLoaded(t *testing.T) {
	const open = "the rules of /etc/sealtap/firewall.nft are NOT loaded, so every address can reach the port of the broker"
	const unitFix = "see why as root: systemctl status sealtap-firewall; correct /etc/sealtap/firewall.nft as root; then load it: systemctl restart sealtap-firewall"
	const other = "has other rules than those of the setup"
	broken := "# marker\n" + strings.Replace(guideRules, "7743 drop", "7743 marker", 1)
	for _, tt := range []struct {
		name      string
		state     State
		want, not string // in the detail, and not in it
		fix       string // in the fix
		prepare   func(f *fakeHost)
	}{
		{"nft refuses the file, and the unit failed", Different, "nft refuses /etc/sealtap/firewall.nft; " + open, other, unitFix, func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.table, f.failed, f.fail["nft -c"] = "", true, true
		}},
		{"nft refuses the file, and the old table is there", Different, "nft refuses /etc/sealtap/firewall.nft; the loaded rules let in only 192.0.2.21 to port 7743; they can be gone after a restart", open, unitFix, func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.fail["nft -c"] = true
		}},
		{"nft refuses the file, and the old table has other rules", Different, "has other rules too, and they are not checked; they can be gone", "let in", unitFix, func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.table, f.fail["nft -c"] = strings.Replace(f.table, "drop", "accept", 1), true
		}},
		{"a table of the person with another name", Different, other, "every address", "never replaces it", func(f *fakeHost) {
			f.write(firewallPath, "table ip marker {\n}\n", 0o644)
			f.table = ""
		}},
		{"a table of the person with another name, and the unit failed", Different, "look whether they are loaded; sealtap-firewall.service failed", "every address", unitFix, func(f *fakeHost) {
			f.write(firewallPath, "table ip marker {\n}\n", 0o644)
			f.table, f.failed = "", true
		}},
		{"nft refuses a file of the person with a table of another name", Different, "its rules are NOT loaded, but an older version of them can still be", "every address", unitFix, func(f *fakeHost) {
			f.write(firewallPath, "table ip marker {\n", 0o644)
			f.table, f.fail["nft -c"] = "", true
		}},
		{"other rules, and nft does not work", Different, "nobody knows whether rules are loaded", "every address", "install the package nftables", func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.nft = false
		}},
		{"another port in the config, and no file", Different, "the loaded rules are for port 7743 and IPv4, but the saved config has port 7744 and IPv4, so every address can reach that port, unless another firewall stops it; /etc/sealtap/firewall.nft is not there", "the broker listens on", "put the rules for the saved config into that file, as docs/setup.md section 9 says, then load it", func(f *fakeHost) {
			f.port(7744)
			if err := os.Remove(f.Root + firewallPath); err != nil {
				t.Fatal(err)
			}
		}},
		{"another port and an IPv6 address in the config, and no file", Different, "the loaded rules are for port 7743 and IPv4, but the saved config has port 7744 and IPv6, so every address can reach that port", other, "put the rules for the saved config into that file", func(f *fakeHost) {
			f.listen("[2001:db8::1]:7744")
			if err := os.Remove(f.Root + firewallPath); err != nil {
				t.Fatal(err)
			}
		}},
		{"another port in the config", Different, "firewall.nft is for port 7743 and IPv4, but the saved config has port 7744 and IPv4; the loaded rules are for port 7743 and IPv4, but the saved config has port 7744 and IPv4, so every address can reach that port", "the broker listens on", "correct the file for the saved config, as docs/setup.md section 9 says, then load it as root: nft -f /etc/sealtap/firewall.nft", func(f *fakeHost) {
			f.port(7744)
		}},
		{"an IPv6 address in the config", Different, "firewall.nft is for port 7743 and IPv4, but the saved config has port 7743 and IPv6", "every address", "correct the file for the saved config", func(f *fakeHost) {
			f.listen("[2001:db8::1]:7743")
		}},
		{"a loopback address in the config, and a file of the person", Different, "but the loaded rules drop the connections from this machine to port 7743 too", "no other machine", "remove the firewall, as docs/setup.md section 9 says", func(f *fakeHost) {
			f.listen("127.0.0.1:7743")
			f.write(firewallPath, "table ip marker {\n}\n", 0o644)
		}},
		{"a loopback address in the config that the old rules let in", Done, "so no other machine reaches it", "drop", "", func(f *fakeHost) {
			f.listen("127.0.0.1:7743")
			f.table = strings.Replace(f.table, "{ 192.0.2.21", "{ 127.0.0.1, 192.0.2.21", 1)
		}},
		{"a file that others can change, and rules are loaded", Different, "the loaded rules let in", "NOT loaded", "because others could change them; then run sealtap setup broker --check again", func(f *fakeHost) {
			if err := os.Chmod(f.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the wrong mode is the case.
				t.Fatal(err)
			}
		}},
		{"another port in the config and the file, not loaded yet", Different, "the loaded rules are for port 7743 and IPv4, but the saved config has port 7744 and IPv4, so every address can reach that port, unless another firewall stops it; but /etc/sealtap/firewall.nft says", other, "nft -f", func(f *fakeHost) {
			f.port(7744)
			f.write(firewallPath, strings.ReplaceAll(f.read(firewallPath), "7743", "7744"), 0o644)
		}},
		{"nft refuses the file, and there is no unit", Different, open, other, "nft -c -f /etc/sealtap/firewall.nft; ", func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.table, f.fail["nft -c"] = "", true
			if err := os.Remove(f.Root + firewallUnitPath); err != nil {
				t.Fatal(err)
			}
		}},
		{"other rules that nft takes, not loaded", Different, open, "refuses", unitFix, func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.table = ""
		}},
		{"other rules that nft takes, and a table is loaded", Different, other, "NOT loaded", "never replaces it", func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
		}},
		{"a file that others can change, not loaded", Different, open, "refuses", "only root may own", func(f *fakeHost) {
			if err := os.Chmod(f.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the wrong mode is the case.
				t.Fatal(err)
			}
			f.table = ""
		}},
		{"a file that others can change, not loaded: the fix loads it", Different, open, "refuses", "(chown root:root, chmod 0644), then look at its rules, because others could change them; when its rules are right, load it as root: nft -f /etc/sealtap/firewall.nft", func(f *fakeHost) {
			if err := os.Chmod(f.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the wrong mode is the case.
				t.Fatal(err)
			}
			f.table = ""
		}},
		{"a file that others can change, and ufw is on", Different, "mode 0666", "every address", "only root may own /etc/sealtap/firewall.nft", func(f *fakeHost) {
			if err := os.Chmod(f.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the wrong mode is the case.
				t.Fatal(err)
			}
			f.write(ufwConfPath, "ENABLED=yes\n", 0o644)
			f.table = ""
		}},
		{"a file that others can change, and firewalld is on", Different, "; its rules are NOT loaded; firewalld is active", "every address", "firewall-cmd --reload", func(f *fakeHost) {
			if err := os.Chmod(f.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the wrong mode is the case.
				t.Fatal(err)
			}
			f.table, f.firewalld = "", "active"
		}},
		{"other rules that nft takes, good rules are loaded, and the unit failed", Different, "the loaded rules let in only 192.0.2.21 to port 7743; sealtap-firewall.service failed", "NOT loaded", "first correct /etc/sealtap/firewall.nft as root, because a restart of the unit puts its rules in place of the loaded ones; then: systemctl restart sealtap-firewall", func(f *fakeHost) {
			f.write(firewallPath, strings.Replace(guideRules, "7743 drop", "7743 accept", 1), 0o644)
			f.failed = true
		}},
		{"a good file, nft does not work, and the unit failed", Missing, "nobody knows whether the rules of /etc/sealtap/firewall.nft are loaded; sealtap-firewall.service failed, and without nft it cannot load them at boot", "every address", "install the package nftables", func(f *fakeHost) {
			f.nft, f.failed = false, true
		}},
		{"another unit, and nothing is loaded", Different, open, "refuses", "never replaces it", func(f *fakeHost) {
			f.write(firewallUnitPath, "[Service]\nExecStart=true\n", 0o644)
			f.table = ""
		}},
		{"nft refuses the file, and ufw is on", Different, "nft refuses /etc/sealtap/firewall.nft; its rules are NOT loaded; ufw is active", "every address", "restart sealtap-firewall; as root, for each agent machine: ufw allow", func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.write(ufwConfPath, "ENABLED=yes\n", 0o644)
			f.table, f.fail["nft -c"] = "", true
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names(t, func(t *testing.T, old bool, to func(string) string) {
				f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
				if _, err := f.make(Options{}); err != nil {
					t.Fatal(err)
				}
				tt.prepare(f)
				if old {
					f.oldNames()
				}
				before, tables := f.snapshot(), f.tables()
				look := func(when string) {
					t.Helper()
					s := step(t, f.Check(), "firewall")
					if s.State != tt.state || !s.Optional || !strings.Contains(s.Detail, to(tt.want)) || strings.Contains(s.Detail, to(tt.not)) || !strings.Contains(s.Fix, to(tt.fix)) {
						t.Errorf("%s: got %+v", when, s)
					}
					if len(s.Detail) > maxText || len(s.Fix) > maxText {
						t.Errorf("%s: the text is cut: %+v", when, s)
					}
					if strings.Contains(s.Detail+s.Fix, "marker") {
						t.Errorf("%s: a text of the file is shown: %+v", when, s)
					}
				}
				look("the check")
				f.calls, f.questions = nil, nil
				if said, err := f.make(Options{}); err != nil || strings.Contains(said, "marker") {
					t.Errorf("%v\n%s", err, said)
				}
				look("after a run of the setup")
				if f.snapshot() != before || f.tables() != tables || f.changes() != "" || len(f.questions) != 0 {
					t.Errorf("the setup asked %q or changed something: %q", f.questions, f.changes())
				}
			})
		})
	}

	// A good file: the setup also offers the repair.
	for _, tt := range []struct {
		name, want string
		loaded     bool
	}{
		{"the unit failed", "sealtap-firewall.service failed; " + open, false},
		{"the unit failed, and the rules are there", "sealtap-firewall.service failed, so they can be gone after a restart", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names(t, func(t *testing.T, old bool, to func(string) string) {
				f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
				if _, err := f.make(Options{}); err != nil {
					t.Fatal(err)
				}
				f.failed, f.active[firewallUnitName] = true, false
				if !tt.loaded {
					f.table = ""
				}
				if old {
					f.oldNames()
				}
				if s := step(t, f.Check(), "firewall"); s.State != Missing || !strings.Contains(s.Detail, to(tt.want)) || s.Fix != to(unitFix) {
					t.Errorf("got %+v", s)
				}
				f.answers = []string{"y"}
				if said, err := f.make(Options{}); err != nil || (f.oldTable != "") != old || (f.table != "") == old || step(t, f.Check(), "firewall").State != Done {
					t.Errorf("the repair: %v\n%s", err, said)
				}
			})
		})
	}
}

// The texts of the check about the running broker.
const (
	stepsFirst   = "when the steps above are done, "
	otherFix     = "as root, see who started it: systemctl status 4242; when it is a part of sealtap.service, change the unit so that its ExecStart= starts sealtap itself, run systemctl daemon-reload, and restart in the order of \"Change the port or the address\" in docs/setup.md section 9; else correct audit_log in the saved config if it is wrong, or stop that broker; then run sealtap setup broker --check again"
	waitFirst    = "if the broker just started, check again in a moment; else, "
	changeRules  = "make the rules right for the saved config before the broker restarts, in the order of \"Change the port or the address\" in docs/setup.md section 9"
	stopFirst    = "before the steps above, stop the service as root, because it starts again by itself: systemctl stop sealtap; then "
	loadsFix     = "when the config loads, run sealtap setup broker --check again, before the broker starts"
	byHandFix    = "find that broker as root (pgrep -af \"sealtap broker\") and stop it; then run sealtap setup broker --check again"
	moveFix      = "as root: look for one (pgrep -af \"sealtap broker\") and stop it; move that file away; then run sealtap setup broker again"
	badStatus    = "/var/lib/sealtap/reload-status.json is not a status file of the broker"
	loadRulesFix = "correct the file if it is wrong, then load it as root: nft -f /etc/sealtap/firewall.nft"
)

// TestFirewallRunningBroker: only a restart changes where the broker listens.
// So the step is never done while the running broker uses another config than
// the saved one, or when nobody can see which one it uses.
func TestFirewallRunningBroker(t *testing.T) {
	const differs = "the running broker does not use the saved config, so it can listen on another address or port"
	const unknown = "cannot see which config the running broker uses"
	for _, tt := range []struct {
		name    string
		want    string // the start of the detail; "" when the step is done
		fix     string // when the rules are right for the saved config
		wrong   string // when other rules are loaded
		prepare func(f *fakeHost)
	}{
		{"no broker runs", "", "", loadRulesFix, func(*fakeHost) {}},
		{"the service failed", "", "", loadRulesFix, func(f *fakeHost) { f.state = "failed" }},
		// The next start uses the saved config, and can come at any moment.
		{"the service starts again and again", "", "", stopFirst + loadRulesFix, func(f *fakeHost) { f.state = "activating" }},
		{"the broker uses the saved config", "", "", loadRulesFix, func(f *fakeHost) { f.state, f.sum = "active", "saved" }},
		{"the port changed, and the rules too", differs, stepsFirst + restartFix, stepsFirst + changeRules, func(f *fakeHost) {
			f.state, f.sum = "active", "saved"
			f.port(7744)
			f.write(firewallPath, strings.ReplaceAll(f.read(firewallPath), "7743", "7744"), 0o644)
			f.table = strings.ReplaceAll(f.table, "7743", "7744")
		}},
		{"the config has a loopback address and another port now", differs, stepsFirst + restartFix, stepsFirst + restartFix, func(f *fakeHost) {
			f.state, f.sum = "active", "saved"
			f.listen("127.0.0.1:7744")
		}},
		{"the config has a loopback address now", differs, stepsFirst + changeRules, stepsFirst + changeRules, func(f *fakeHost) {
			f.state, f.sum = "active", "saved"
			f.listen("127.0.0.1:7743")
		}},
		{"a broker that no service runs", "a broker runs without sealtap.service, and it does not use the saved config", byHandFix, byHandFix, func(f *fakeHost) { f.sum = "old" }},
		{"the broker runs and wrote no status yet", unknown + ", so it can listen", waitFirst + stepsFirst + restartFix, waitFirst + stepsFirst + changeRules, func(f *fakeHost) { f.state = "active" }},
		{"systemd does not say", unknown + ", so it can listen", waitFirst + stepsFirst + restartFix, waitFirst + stepsFirst + changeRules, func(f *fakeHost) {
			f.Doctor.Service = func() (string, []string, error) { return "", nil, errors.New("marker") }
		}},
		{"a file that is no status", unknown + " (" + badStatus + ")", waitFirst + stepsFirst + restartFix, waitFirst + stepsFirst + changeRules, func(f *fakeHost) {
			f.state, f.sumErr = "active", errors.New(badStatus)
		}},
		{"a file that is no status, and no service runs", badStatus + ", so nobody knows whether a broker runs", moveFix, moveFix, func(f *fakeHost) { f.sumErr = errors.New(badStatus) }},
		// The config can have another port when it loads again.
		{"no config loads", "no config loads, so nobody can compare its port", loadsFix, loadsFix, (*fakeHost).broken},
		{"no config loads, and a broker runs", "no config loads, so nobody can compare its port", loadsFix, loadsFix, func(f *fakeHost) {
			f.state = "active"
			f.broken()
		}},
		{"no config loads, and the service starts again and again", "no config loads, so nobody can compare its port", stopFirst + loadsFix, stopFirst + loadsFix, func(f *fakeHost) {
			f.state = "activating"
			f.broken()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names(t, func(t *testing.T, old bool, _ func(string) string) {
				f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
				if _, err := f.make(Options{}); err != nil {
					t.Fatal(err)
				}
				tt.prepare(f)
				if old {
					f.oldNames()
				}
				s := step(t, f.Check(), "firewall")
				if tt.want == "" && s.State != Done || tt.want != "" && s.State != Different || !strings.HasPrefix(s.Detail, tt.want) || s.Fix != tt.fix || !s.Optional || s.Docs == "" {
					t.Errorf("got %+v", s)
				}
				f.table, f.oldTable = strings.ReplaceAll(f.table, "192.0.2.21", "192.0.2.22"), strings.ReplaceAll(f.oldTable, "192.0.2.21", "192.0.2.22")
				if w := step(t, f.Check(), "firewall"); w.State != Different || !strings.HasPrefix(w.Detail, tt.want) || w.Fix != tt.wrong || strings.Contains(s.Detail+w.Detail, "marker") {
					t.Errorf("with other rules in the table: got %+v", w)
				}
			})
		})
	}
}

// TestFirewallPipe: with a loopback address, nothing opens the file of the
// rules, because a pipe there would hold the setup forever.
func TestFirewallPipe(t *testing.T) {
	f := firewallHost(t, "127.0.0.1:7743", "192.0.2.21", "", "y")
	if err := syscall.Mkfifo(f.Root+firewallPath, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan firewall, 1)
	go func() { done <- f.lookFirewall(f.saved()) }()
	select {
	case fw := <-done:
		if fw.step.State != Done {
			t.Errorf("got %+v", fw.step)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the look at the firewall hangs")
	}
}

// TestFirewallAdvice follows the advice of the check, one step after the other:
// each one goes on, the setup offers nothing before its turn, and the way ends
// with rules for the port before the broker starts on it.
func TestFirewallAdvice(t *testing.T) {
	want := func(t *testing.T, f *fakeHost, fix string) {
		t.Helper()
		if s := step(t, f.Check(), "firewall"); s.State == Done || s.Fix != fix {
			t.Fatalf("got %+v, want the fix %q", s, fix)
		}
		// The setup would protect the new port, and the open one can be another.
		before, table := f.snapshot(), f.table
		f.answers, f.calls, f.questions = []string{"192.0.2.21", "", "y"}, nil, nil
		if said, err := f.make(Options{}); err != nil || len(f.questions) != 0 || f.snapshot() != before || f.table != table || f.changes() != "" {
			t.Fatalf("%v, asked %q, changed %q\n%s", err, f.questions, f.changes(), said)
		}
	}
	ends := func(t *testing.T, f *fakeHost) {
		t.Helper()
		f.answers = []string{"192.0.2.21", "", "y"}
		if said, err := f.make(Options{}); err != nil || step(t, f.Check(), "firewall").State != Done {
			t.Fatalf("the way does not end: %v\n%s", err, said)
		}
	}
	const correct = "correct the file for the saved config, as docs/setup.md section 9 says, then load it as root: nft -f /etc/sealtap/firewall.nft"
	t.Run("another port, no rules, and a file that is no status", func(t *testing.T) {
		f := firewallHost(t, "192.0.2.10:7743")
		f.port(7744)
		f.state, f.sum = "active", "old"
		want(t, f, stepsFirst+changeRules)
		f.sum, f.sumErr = "", errors.New(badStatus)
		want(t, f, waitFirst+stepsFirst+changeRules)
		f.state = "inactive"
		want(t, f, moveFix)
		f.sumErr = nil
		ends(t, f)
	})
	// The broker would start on port 7744, and the rules are for 7743.
	for _, state := range []string{"inactive", "failed", "activating"} {
		t.Run("another port, a config that does not load, and the service is "+state, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			if _, err := f.make(Options{}); err != nil {
				t.Fatal(err)
			}
			f.port(7744)
			good := f.Doctor.ReadConfig
			f.broken()
			if f.state = state; state == "activating" {
				want(t, f, stopFirst+loadsFix)
				f.Doctor.ReadConfig = good
				want(t, f, stopFirst+correct)
				f.state = "inactive"
			} else {
				want(t, f, loadsFix)
				f.Doctor.ReadConfig = good
			}
			want(t, f, correct)
			f.write(firewallPath, strings.ReplaceAll(f.read(firewallPath), "7743", "7744"), 0o644)
			if _, err := f.Run("nft", []string{"-f", firewallPath}, nil); err != nil {
				t.Fatal(err)
			}
			ends(t, f)
		})
	}
}

// TestFirewallFixes looks at every mix of a file, a table, a unit, another
// firewall and a broker: each text fits, none deletes a file, and none opens a
// port. It does so with the names of the setup, and with those of nodkey.
func TestFirewallFixes(t *testing.T) {
	t.Run("new names", func(t *testing.T) { testFirewallFixes(t, false) })
	t.Run("old names", func(t *testing.T) { testFirewallFixes(t, true) })
}

func testFirewallFixes(t *testing.T, old bool) {
	f := firewallHost(t, "192.0.2.10:65535", "192.0.2.21", "", "y")
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	unit, loaded := firewallUnitName, &f.table
	if old {
		unit, loaded = oldFirewall.file(), &f.oldTable
		f.oldNames()
	}
	good, table := f.read(firewallPath), *loaded
	six := strings.NewReplacer("192.0.2.21", "2001:db8::1", "ipv4", "ipv6", "ip saddr", "ip6 saddr")
	files := map[string]string{"no file": "", "a good file": good, "another port": strings.ReplaceAll(good, "65535", "65534"), "IPv6": six.Replace(good),
		"other rules": strings.Replace(good, "drop", "accept", 1), "another table": "table ip other {\n}\n", "others can change it": good}
	tables := map[string]string{"nothing loaded": "", "loaded": table, "another port loaded": strings.ReplaceAll(table, "65535", "65534"),
		"IPv6 loaded": six.Replace(table), "other rules loaded": strings.Replace(table, "drop", "accept", 1)}
	others := map[string]func(){
		"nft":                 func() {},
		"nft, failed unit":    func() { f.enabled[unit], f.active[unit], f.failed = true, false, true },
		"nft, no unit":        func() { f.enabled[unit], f.active[unit] = false, false },
		"nft refuses":         func() { f.fail["nft -c"] = true },
		"refuses, and failed": func() { f.fail["nft -c"], f.failed = true, true },
		"no nft":              func() { f.nft = false },
		"firewalld":           func() { f.firewalld, f.failed = "active", true },
		"firewalld, refuses":  func() { f.firewalld, f.fail["nft -c"], f.failed = "active", true, true },
		"ufw":                 func() { f.write(ufwConfPath, "ENABLED=yes\n", 0o644) },
	}
	brokers := []struct {
		name, state, sum string // the sum "saved" is that of the saved config
		bad              bool   // the file is no status of a broker
	}{
		{"none", "inactive", "", false}, {"failed", "failed", "", false}, {"starts again", "activating", "", false}, {"the same config", "active", "saved", false},
		{"another config", "active", "old", false}, {"no status", "active", "", false}, {"a bad file, running", "active", "", true},
		{"a bad file", "inactive", "", true}, {"a bad file, starts again", "activating", "", true}, {"by hand", "inactive", "old", false},
		{"another process", "active", "saved", false},
	}
	for _, listen := range []string{"192.0.2.10:65535", "127.0.0.1:65535", ""} {
		for file, text := range files {
			for tab, now := range tables {
				for other, set := range others {
					for _, b := range brokers {
						f.nft, f.fail["nft -c"], f.failed, f.firewalld, *loaded = true, false, false, "inactive", now
						f.enabled[unit], f.active[unit] = true, true
						for _, p := range []string{firewallPath, ufwConfPath} {
							if err := os.RemoveAll(f.Root + p); err != nil {
								t.Fatal(err)
							}
						}
						if text != "" {
							f.write(firewallPath, text, map[bool]os.FileMode{false: 0o644, true: 0o666}[file == "others can change it"])
						}
						set()
						var cfg *config.Broker // "" is a config that does not load
						if f.state, f.sum, f.sumErr = b.state, b.sum, nil; listen != "" {
							f.listen(listen)
							if cfg = f.saved(); b.sum == "saved" {
								f.sum = cfg.Sum
							}
						}
						f.mainPID = "4242"
						if b.name == "another process" {
							f.mainPID = "4141"
						}
						if b.bad {
							f.sumErr = errors.New(badStatus)
						}
						fw := f.lookFirewall(cfg)
						s, name := fw.step, strings.Join([]string{listen, file, tab, other, b.name}, ", ")
						if len(s.Detail) > maxText || len(s.Fix) > maxText || s.State != Done && (s.Fix == "" || s.Detail == "") {
							t.Errorf("%s: %d and %d characters: %+v", name, len(s.Detail), len(s.Fix), s)
						}
						if strings.Contains(s.Fix, "rm ") || strings.Contains(s.Fix, "delete") || strings.Contains(s.Fix, "&&") {
							t.Errorf("%s: a command that deletes, or a chain: %s", name, s.Fix)
						}
						if (b.state == "activating" && s.State != Done) != strings.HasPrefix(s.Fix, stopFirst) {
							t.Errorf("%s: the stop of a service that starts again: %s", name, s.Fix)
						}
						if now != "" && other != "no nft" && strings.Contains(s.Detail, notLoaded) {
							t.Errorf("%s: the port is not open: %s", name, s.Detail)
						}
						right := listen == "192.0.2.10:65535" && file == "a good file" && tab == "loaded" || listen == "127.0.0.1:65535"
						moved := cfg != nil && (b.bad || b.state == "active" && b.sum != "saved" || b.name == "by hand" || b.name == "another process")
						if moved && (s.State != Different || fw.ask || fw.load || fw.boot || strings.Contains(s.Fix, "nft -f")) {
							t.Errorf("%s: done, or it loads or offers rules: %+v", name, fw)
						}
						restart := moved && b.state == "active" && right
						if s.State == Done && !right || strings.Contains(s.Fix, restartFix) && !restart {
							t.Errorf("%s: the broker starts without the right rules: %+v", name, s)
						}
					}
				}
			}
		}
	}
}

// TestFirewallTwoNames: with a second name for the table, the check says only
// that, and where the docs are. It names no command that loads or removes a
// table, and the setup changes nothing.
func TestFirewallTwoNames(t *testing.T) {
	const both = "the nftables tables inet sealtap and inet nodkey are both loaded, so nobody compared their rules with the config"
	for name, tt := range map[string]struct {
		want    string
		prepare func(f *fakeHost)
	}{
		"both are loaded": {both, func(*fakeHost) {}},
		"both are loaded, and there is no file": {both, func(f *fakeHost) {
			if err := os.Remove(f.Root + firewallPath); err != nil {
				t.Fatal(err)
			}
		}},
		"both are loaded, and the address is a loopback address": {both, func(f *fakeHost) { f.listen("127.0.0.1:7743") }},
		"both are loaded, and the broker uses another config":    {both, func(f *fakeHost) { f.state, f.sum = "active", "old" }},
		"both are loaded, and the config does not load": {both, func(f *fakeHost) {
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return nil, errors.New("made-up") }
		}},
		"the file has the other name": {"the loaded table is inet nodkey, and /etc/sealtap/firewall.nft has the table inet sealtap, so nobody compared the rules", func(f *fakeHost) { f.table = "" }},
		"the file has the other name, and other rules": {"the loaded table is inet nodkey, and /etc/sealtap/firewall.nft has the table inet sealtap, so nobody compared the rules", func(f *fakeHost) {
			f.table = ""
			f.write(firewallPath, f.read(firewallPath)+"table ip other {\n}\n", 0o644)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			if _, err := f.make(Options{}); err != nil {
				t.Fatal(err)
			}
			f.oldTable = strings.ReplaceAll(f.table, userName, oldName)
			tt.prepare(f)
			if s := step(t, f.Check(), "firewall"); s.State != Different || s.Detail != tt.want || s.Fix != "see \"On a host that was moved from nodkey\" in docs/setup.md section 9" {
				t.Errorf("got %+v", s)
			}
			before, tables := f.snapshot(), f.tables()
			f.calls, f.questions = nil, nil
			if said, _ := f.make(Options{}); f.snapshot() != before || f.tables() != tables || f.changes() != "" || len(f.questions) != 0 {
				t.Errorf("the setup asked %q or changed something: %q\n%s", f.questions, f.changes(), said)
			}
		})
	}
}

// TestFirewallOldUnit: the unit of nodkey counts only when it can load the
// file at the next boot, and the setup never makes a second one next to it.
func TestFirewallOldUnit(t *testing.T) {
	const include = "flush ruleset\ninclude \"/etc/nodkey/firewall.nft\"\n"
	moved := func(t *testing.T, answers ...string) *fakeHost {
		t.Helper()
		f := firewallHost(t, "192.0.2.10:7743", append([]string{"192.0.2.21", "", "y"}, answers...)...)
		if _, err := f.make(Options{}); err != nil {
			t.Fatal(err)
		}
		f.oldNames()
		f.questions, f.calls = nil, nil
		return f
	}
	noLink := func(f *fakeHost) {
		if err := os.Remove(f.Root + oldEtc); err != nil {
			f.t.Fatal(err)
		}
	}
	noUnit := func(f *fakeHost) {
		if err := os.Remove(f.Root + oldFirewall.path()); err != nil {
			f.t.Fatal(err)
		}
		f.enabled[oldFirewall.file()] = false
	}
	for _, tt := range []struct {
		name      string
		state     State
		want, fix string
		prepare   func(f *fakeHost)
	}{
		{"the link is gone", Different, "nodkey-firewall.service loads /etc/nodkey/firewall.nft, and /etc/nodkey does not lead to /etc/sealtap", "Move it away as root", noLink},
		{"the link leads to another place", Different, "/etc/nodkey does not lead to /etc/sealtap", "Move it away as root", func(f *fakeHost) {
			noLink(f)
			if err := os.Symlink("systemd", f.Root+oldEtc); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"the link is gone, and the rules too", Different, notLoaded, "Move it away as root", func(f *fakeHost) { noLink(f); f.oldTable = "" }},
		{"nftables.conf has the old path, and the link is gone", Missing, "sealtap-firewall.service is not enabled and active", "run sealtap setup broker on a terminal", func(f *fakeHost) {
			noLink(f)
			noUnit(f)
			f.write("/etc/nftables.conf", include, 0o644)
			f.enabled["nftables.service"] = true
		}},
		{"the unit has another text", Different, "/etc/systemd/system/nodkey-firewall.service is not the unit of this version", "the setup never replaces it", func(f *fakeHost) {
			f.write(oldFirewall.path(), strings.Replace(oldFirewall.text(), "nodkey.service", "x.service", 1), 0o644)
		}},
		{"nftables.conf has the old path", Done, "also after a restart", "", func(f *fakeHost) {
			noUnit(f)
			f.write("/etc/nftables.conf", include, 0o644)
			f.enabled["nftables.service"] = true
		}},
		{"both units", Different, "there is another unit sealtap-firewall.service next to nodkey-firewall.service", "Move it away as root", func(f *fakeHost) {
			f.write(firewallUnitPath, systemd.FirewallUnit, 0o644)
		}},
		{"both units, and nftables.conf loads the rules", Different, "there is another unit sealtap-firewall.service next to nodkey-firewall.service", "Move it away as root", func(f *fakeHost) {
			f.write(firewallUnitPath, systemd.FirewallUnit, 0o644)
			f.write("/etc/nftables.conf", include, 0o644)
			f.enabled["nftables.service"] = true
		}},
		{"the names of nodkey", Done, "only 192.0.2.21 to port 7743, as /etc/sealtap/firewall.nft says, also after a restart", "", func(*fakeHost) {}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := moved(t)
			tt.prepare(f)
			if s := step(t, f.Check(), "firewall"); s.State != tt.state || !strings.Contains(s.Detail, tt.want) || !strings.Contains(s.Fix, tt.fix) {
				t.Errorf("got %+v", s)
			}
			if _, err := f.make(Options{}); tt.state != Missing && (err != nil || len(f.questions) != 0 || f.changes() != "") {
				t.Errorf("the setup asked %q or changed %q: %v", f.questions, f.changes(), err)
			}
		})
	}

	// Without a file and without rules, the setup asks for the agent machines.
	// The new rules get the new name, and the unit that is there loads them.
	f := moved(t, "192.0.2.22", "", "y")
	f.oldTable = ""
	if err := os.Remove(f.Root + firewallPath); err != nil {
		t.Fatal(err)
	}
	said, err := f.make(Options{})
	if err != nil || !strings.Contains(said, "starts the unit nodkey-firewall.service") || f.oldTable != "" || !strings.Contains(f.table, "192.0.2.22") {
		t.Errorf("%v\n%s", err, said)
	}
	if _, err := os.Lstat(f.Root + firewallUnitPath); err == nil || step(t, f.Check(), "firewall").State != Done {
		t.Errorf("a second unit, or %+v", step(t, f.Check(), "firewall"))
	}
}

// TestFirewallUnit: a load that hangs must end, because the network and the
// broker wait for it, and many starts in a row must not be refused.
func TestFirewallUnit(t *testing.T) {
	for _, line := range []string{"TimeoutStartSec=30s", "StartLimitIntervalSec=0", "Before=network-pre.target sealtap.service shutdown.target"} {
		if !strings.Contains(systemd.FirewallUnit, "\n"+line+"\n") {
			t.Errorf("the unit has no %s", line)
		}
	}
	// The docs say what that means for the port, with the time of the unit.
	// They also give the order for a new port that opens no port.
	for _, tt := range [][2]string{
		{"docs/setup.md", "or when its own load hangs for 30 seconds, the broker still starts, and its port is open. A start of `nftables.service` that hangs still holds back the network and the broker"},
		{"docs/setup.md", "nft -c -f /etc/sealtap/firewall.nft && systemctl stop sealtap && nft -f /etc/sealtap/firewall.nft && systemctl start sealtap"},
		{"docs/setup.md", "The rules let in only the agent machines, so they also drop the connections from the broker host itself."},
		// The texts of the check point to these.
		{"docs/setup.md", "**Change the port or the address.** When you change"},
		{"docs/setup.md", "**Remove the firewall.** Look at `/etc/sealtap/firewall.nft` first. When it holds nothing but the rules of the setup, do this"},
		{"docs/setup.md", "**On a host that was moved from nodkey**, the firewall"},
		{"docs/setup.md", "3. Remove the file and the unit"},
		{"docs/setup.md", "**Check the rules and load them again.** Before you load"},
		{"docs/setup.md", "**Make the file of the rules a plain file.** `sealtap setup move`"},
		{"docs/setup.md", "**Go back when the firewall uses the new names.** The command also refuses"},
		{"docs/setup.md", "When the file also has rules of your own, keep the file, the unit and the `include` line."},
		{"docs/setup.md", "from `/etc/nftables.conf` and from `/etc/sysconfig/nftables.conf`"},
		{"THREAT-MODEL.md", "for a moment at each restart or reload of `nftables.service`"},
		{"THREAT-MODEL.md", "the old port is open until the broker stops"},
		{"THREAT-MODEL.md", "`--check` trusts the status file, which the user `sealtap` writes"},
	} {
		path, want := tt[0], tt[1]
		data, err := os.ReadFile("../../" + path) //nolint:gosec // G304: a file of the repository.
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(string(data)), " "), want) {
			t.Errorf("%s does not say: %s", path, want)
		}
	}
}

// TestParseTable: only the exact rules are taken.
func TestParseTable(t *testing.T) {
	table := strings.SplitN(guideRules, "\n\n", 2)[1]
	if r, ok := parseTable(table); !ok || r.port != 7743 || len(r.agents) != 2 || r.name != userName {
		t.Fatalf("%+v, %v", r, ok)
	}
	if r, ok := parseFile(strings.ReplaceAll(guideRules, "inet sealtap", "inet nodkey")); !ok || r.name != oldName || r.port != 7743 {
		t.Errorf("the rules of nodkey: %+v, %v", r, ok)
	}
	for _, change := range [][2]string{
		{"policy accept;", "policy accept; tcp dport 7743 accept"},
		{"192.0.2.22", "192.0.2.0/24"},
		{"192.0.2.22", "192.0.2.22-192.0.2.99"},
		{"7743 drop", "7744 drop"},
		{"7743 drop", "7743 counter"},
		{"ip saddr", "ip6 saddr"},
		{"table inet sealtap {", "table inet sealtap { flags dormant"},
		{"table inet sealtap {", "table inet sealtap2 {"},
		{"table inet sealtap {", "table inet other {"},
		{"table inet sealtap {", "table ip nodkey {"},
		{"hook input", "hook output"},
		{"7743", "0"},
		{"7743", "77430"},
		{"{ 192.0.2.21, 192.0.2.22 }", "{ }"},
		{"@agents accept", "@agents\naccept"},
		{"7743 drop", "7743\ndrop"},
		{"tcp dport 7743 ip", "tcp dport 7743\nip"},
		{"@agents accept", "@agents # accept"},
	} {
		if r, ok := parseTable(strings.ReplaceAll(table, change[0], change[1])); ok {
			t.Errorf("%q in place of %q is taken: %+v", change[1], change[0], r)
		}
	}
	if _, ok := parseFile(guideRules + "table inet other { }\n"); ok {
		t.Error("a file with another table is taken")
	}
	// The first two lines are for another table, so each load would add to
	// this one.
	if _, ok := parseFile(strings.Replace(guideRules, "table inet sealtap {", "table inet nodkey {", 1)); ok {
		t.Error("a file that removes another table than the one that it makes is taken")
	}
}
