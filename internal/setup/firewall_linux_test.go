package setup

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/code6x/nodkey/contrib/systemd"
	"github.com/code6x/nodkey/internal/config"
)

// guideRules are the rules as docs/setup.md section 9 has them.
const guideRules = `# The first two lines remove the old version of this table, if there is one.
table inet nodkey
delete table inet nodkey

table inet nodkey {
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
	f.write("/etc/nodkey/broker.toml", "x = 1\n", 0o644)
	f.Doctor.ReadConfig = func(string) (*config.Broker, error) {
		return &config.Broker{Sum: "saved", Listen: netip.MustParseAddrPort(listen), TLSKey: f.Doctor.CredDir + "/broker-tls-key",
			Telegram: config.Telegram{TokenFile: "/srv/token"}}, nil
	}
	f.Interactive, f.nft, f.answers = true, true, answers
	return f
}

// port gives the broker another port.
func (f *fakeHost) port(port uint16) {
	real := f.Doctor.ReadConfig
	f.Doctor.ReadConfig = func(p string) (*config.Broker, error) {
		c, err := real(p)
		if err == nil {
			c.Listen = netip.AddrPortFrom(c.Listen.Addr(), port)
		}
		return c, err
	}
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
	if f.table != "" || f.changes() != "" {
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
			if s := step(t, f.Check(), "firewall"); s.State != Missing || !s.Optional || !strings.Contains(s.Fix, "nodkey setup broker") {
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
			f.table = "table inet nodkey {\n}\n"
		}
		return real(q)
	}
	if _, err := f.make(Options{}); err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Lstat(f.Root + firewallPath); err == nil || f.changes() != "" || f.table != "table inet nodkey {\n}\n" {
		t.Errorf("something was changed: %q", f.changes())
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
			f.write("/etc/nftables.conf", "flush ruleset\ninclude \"/etc/nodkey/firewall.nft\"\n", 0o644)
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
		{"a file for IPv6", Different, "another kind (IPv4 or IPv6) than the address in the saved config", func(f *fakeHost) {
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
			f := firewallHost(t, "192.0.2.10:7743")
			tt.prepare(f)
			before, table := f.snapshot(), f.table
			s := step(t, f.Check(), "firewall")
			if s.State != tt.state || !strings.Contains(s.Detail+"\n"+s.Fix, tt.want) || !s.Optional {
				t.Errorf("got %+v, want %s and %q", s, tt.state, tt.want)
			}
			if s.State != Done && (s.Fix == "" || s.Docs == "") {
				t.Errorf("no fix: %+v", s)
			}
			// There are no answers: a question would be an error. The unit gives
			// no reason to ask systemctl here.
			if said, err := f.make(Options{}); err != nil && !f.fail["systemctl show"] {
				t.Errorf("%v\n%s", err, said)
			}
			if f.snapshot() != before || f.table != table || f.changes() != "" || len(f.questions) != 0 {
				t.Errorf("the setup asked %q or changed something: %q", f.questions, f.changes())
			}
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
	const include = "include \"/etc/nodkey/firewall.nft\"\n"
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
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			if _, err := f.make(Options{}); err != nil {
				t.Fatal(err)
			}
			tt.prepare(f)
			if s := step(t, f.Check(), "firewall"); s.State != Missing || !strings.Contains(s.Detail, tt.want) {
				t.Errorf("got %+v, want %q", s, tt.want)
			}
			f.answers = []string{"y"}
			said, err := f.make(Options{})
			if err != nil || !strings.Contains(said, "makes and starts the unit") || !f.enabled[firewallUnitName] || !f.active[firewallUnitName] || f.table == "" {
				t.Errorf("the repair: %v\n%s", err, said)
			}
			if s := step(t, f.Check(), "firewall"); s.State != Done {
				t.Errorf("after the repair: %+v", s)
			}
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
	const open = "the rules of /etc/nodkey/firewall.nft are NOT loaded, so every address can reach the port of the broker"
	const unitFix = "see why as root: systemctl status nodkey-firewall; correct /etc/nodkey/firewall.nft as root; then load it: systemctl restart nodkey-firewall"
	const other = "has other rules than those of the setup"
	broken := "# marker\n" + strings.Replace(guideRules, "7743 drop", "7743 marker", 1)
	for _, tt := range []struct {
		name      string
		state     State
		want, not string // in the detail, and not in it
		fix       string // in the fix
		prepare   func(f *fakeHost)
	}{
		{"nft refuses the file, and the unit failed", Different, "nft refuses /etc/nodkey/firewall.nft; " + open, other, unitFix, func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.table, f.failed, f.fail["nft -c"] = "", true, true
		}},
		{"nft refuses the file, and the old table is there", Different, "nft refuses /etc/nodkey/firewall.nft; the loaded rules let in only 192.0.2.21 to port 7743; they can be gone after a restart", open, unitFix, func(f *fakeHost) {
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
		{"a table of the person with another name, and the unit failed", Different, "look whether they are loaded; nodkey-firewall.service failed", "every address", unitFix, func(f *fakeHost) {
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
		{"another port in the config, and no file", Different, "so every address can reach port 7744 of the saved config", "the broker listens on", "with the port of the saved config, then load it", func(f *fakeHost) {
			f.port(7744)
			if err := os.Remove(f.Root + firewallPath); err != nil {
				t.Fatal(err)
			}
		}},
		{"another port in the config", Different, "but the saved config says port 7744; the loaded rules are for port 7743, so every address can reach port 7744 of the saved config", "the broker listens on", "put that port into both rules", func(f *fakeHost) {
			f.port(7744)
		}},
		{"another port in the config and the file, not loaded yet", Different, "the loaded rules are for port 7743, so every address can reach port 7744 of the saved config, unless another firewall stops it; but /etc/nodkey/firewall.nft says", other, "nft -f", func(f *fakeHost) {
			f.port(7744)
			f.write(firewallPath, strings.ReplaceAll(f.read(firewallPath), "7743", "7744"), 0o644)
		}},
		{"nft refuses the file, and there is no unit", Different, open, other, "nft -c -f /etc/nodkey/firewall.nft; ", func(f *fakeHost) {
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
		{"a file that others can change, not loaded: the fix loads it", Different, open, "refuses", "(chown root:root, chmod 0644), then look at its rules, because others could change them; when its rules are right, load it as root: nft -f /etc/nodkey/firewall.nft", func(f *fakeHost) {
			if err := os.Chmod(f.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the wrong mode is the case.
				t.Fatal(err)
			}
			f.table = ""
		}},
		{"a file that others can change, and ufw is on", Different, "mode 0666", "every address", "only root may own /etc/nodkey/firewall.nft", func(f *fakeHost) {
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
		{"other rules that nft takes, good rules are loaded, and the unit failed", Different, "the loaded rules let in only 192.0.2.21 to port 7743; nodkey-firewall.service failed", "NOT loaded", "first correct /etc/nodkey/firewall.nft as root, because a restart of the unit puts its rules in place of the loaded ones; then: systemctl restart nodkey-firewall", func(f *fakeHost) {
			f.write(firewallPath, strings.Replace(guideRules, "7743 drop", "7743 accept", 1), 0o644)
			f.failed = true
		}},
		{"a good file, nft does not work, and the unit failed", Missing, "nobody knows whether the rules of /etc/nodkey/firewall.nft are loaded; nodkey-firewall.service failed, and without nft it cannot load them at boot", "every address", "install the package nftables", func(f *fakeHost) {
			f.nft, f.failed = false, true
		}},
		{"another unit, and nothing is loaded", Different, open, "refuses", "never replaces it", func(f *fakeHost) {
			f.write(firewallUnitPath, "[Service]\nExecStart=true\n", 0o644)
			f.table = ""
		}},
		{"nft refuses the file, and ufw is on", Different, "nft refuses /etc/nodkey/firewall.nft; its rules are NOT loaded; ufw is active", "every address", "restart nodkey-firewall; as root, for each agent machine: ufw allow", func(f *fakeHost) {
			f.write(firewallPath, broken, 0o644)
			f.write(ufwConfPath, "ENABLED=yes\n", 0o644)
			f.table, f.fail["nft -c"] = "", true
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			if _, err := f.make(Options{}); err != nil {
				t.Fatal(err)
			}
			tt.prepare(f)
			before, table := f.snapshot(), f.table
			look := func(when string) {
				t.Helper()
				s := step(t, f.Check(), "firewall")
				if s.State != tt.state || !s.Optional || !strings.Contains(s.Detail, tt.want) || strings.Contains(s.Detail, tt.not) || !strings.Contains(s.Fix, tt.fix) {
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
			if f.snapshot() != before || f.table != table || f.changes() != "" || len(f.questions) != 0 {
				t.Errorf("the setup asked %q or changed something: %q", f.questions, f.changes())
			}
		})
	}

	// A good file: the setup also offers the repair.
	for _, tt := range []struct {
		name, want string
		loaded     bool
	}{
		{"the unit failed", "nodkey-firewall.service failed; " + open, false},
		{"the unit failed, and the rules are there", "nodkey-firewall.service failed, so they can be gone after a restart", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			if _, err := f.make(Options{}); err != nil {
				t.Fatal(err)
			}
			f.failed, f.active[firewallUnitName] = true, false
			if !tt.loaded {
				f.table = ""
			}
			if s := step(t, f.Check(), "firewall"); s.State != Missing || !strings.Contains(s.Detail, tt.want) || s.Fix != unitFix {
				t.Errorf("got %+v", s)
			}
			f.answers = []string{"y"}
			if said, err := f.make(Options{}); err != nil || f.table == "" || step(t, f.Check(), "firewall").State != Done {
				t.Errorf("the repair: %v\n%s", err, said)
			}
		})
	}
}

// TestFirewallRunningBroker: only a restart changes where the broker listens.
// So the step is never done while the running broker uses another config than
// the saved one, or when nobody can see which one it uses.
func TestFirewallRunningBroker(t *testing.T) {
	const differs = "the running broker does not use the saved config, so it can listen on another address or port"
	const unknown = "cannot see which config the running broker uses, so it can listen on another address or port"
	// A restart with a config, a file or a credential that is not right stops
	// a broker that works, so the fix starts with the steps above.
	const steps, restart = "when the steps above are done, ", "restart the broker as root: systemctl restart nodkey"
	// The old port must not be open while the rules are only for the new one,
	// and the new one not when nft refuses the rules.
	const stop, start = "as root: systemctl stop nodkey; ", "; if all is right, systemctl start nodkey"
	// The broker writes its status only at the end of its start.
	const wait = "if the broker started just now, wait for \"the broker is ready\" in journalctl -fu nodkey and check again; else, " + steps
	// systemctl does not stop a broker that no service runs.
	const alone = "when the steps above are done (service can wait), if a broker runs without nodkey.service, stop it; then "
	first := "" // the start of the fix
	for _, tt := range []struct {
		name    string
		want    string // the start of the detail; "" when the step is done
		prepare func(f *fakeHost)
	}{
		{"no broker runs", "", func(*fakeHost) {}},
		{"the service failed", "", func(f *fakeHost) { f.state = "failed" }},
		{"the broker uses the saved config", "", func(f *fakeHost) { f.state, f.sum = "active", "saved" }},
		{"the port changed, and the rules too", differs, func(f *fakeHost) {
			f.state, f.sum = "active", "old"
			f.port(7744)
			f.write(firewallPath, strings.ReplaceAll(f.read(firewallPath), "7743", "7744"), 0o644)
			f.table = strings.ReplaceAll(f.table, "7743", "7744")
		}},
		{"a broker that no service runs", differs, func(f *fakeHost) { f.sum, first = "old", alone }},
		{"the config has a loopback address now", differs, func(f *fakeHost) {
			f.state, f.sum = "active", "old"
			real := f.Doctor.ReadConfig
			f.Doctor.ReadConfig = func(p string) (*config.Broker, error) {
				c, err := real(p)
				c.Listen = netip.MustParseAddrPort("127.0.0.1:7743")
				return c, err
			}
		}},
		{"the broker runs and wrote no status yet", unknown, func(f *fakeHost) { f.state, first = "active", wait }},
		{"the broker starts", unknown, func(f *fakeHost) { f.state, first = "activating", wait }},
		{"the status is not readable", unknown, func(f *fakeHost) { f.state, f.sumErr = "active", errors.New("marker") }},
		{"the status is not readable, and no service runs", unknown, func(f *fakeHost) { f.sumErr, first = errors.New("marker"), alone }},
		{"systemd does not say", unknown, func(f *fakeHost) {
			first = wait
			f.Doctor.Service = func() (string, []string, error) { return "", nil, errors.New("marker") }
		}},
		{"the saved config does not load", "a broker runs, but the saved config does not load, so it can listen", func(f *fakeHost) {
			f.state, f.sum = "active", "old"
			f.Doctor.ReadConfig = func(string) (*config.Broker, error) { return nil, errors.New("marker") }
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
			if _, err := f.make(Options{}); err != nil {
				t.Fatal(err)
			}
			first = steps
			tt.prepare(f)
			s := step(t, f.Check(), "firewall")
			if tt.want == "" {
				if s.State != Done {
					t.Errorf("got %+v", s)
				}
				return
			}
			if s.State != Different || !s.Optional || !strings.HasPrefix(s.Detail, tt.want) || s.Fix != first+restart || s.Docs == "" {
				t.Errorf("got %+v", s)
			}
			if strings.Contains(s.Detail+s.Fix, "marker") {
				t.Errorf("an error is shown: %+v", s)
			}
			// Rules to load too: the broker is away until they are there.
			f.table = strings.ReplaceAll(f.table, "192.0.2.21", "192.0.2.22")
			s = step(t, f.Check(), "firewall")
			if tt.name == "the config has a loopback address now" {
				if s.Fix != first+restart {
					t.Errorf("no rules are needed: got %+v", s)
				}
				return
			}
			if s.State != Different || !strings.HasPrefix(s.Detail, tt.want) || !strings.Contains(s.Detail, "; the loaded rules let in") || !strings.HasPrefix(s.Fix, first+stop) || !strings.HasSuffix(s.Fix, "nft -f "+firewallPath+start) {
				t.Errorf("with other rules in the table: got %+v", s)
			}
		})
	}

	// Each text fits, also the longest ones.
	f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	f.write(firewallPath, strings.Replace(guideRules, "7743 drop", "7743 marker", 1), 0o644)
	f.port(65535)
	f.table, f.failed, f.fail["nft -c"], f.firewalld, f.state, f.sum = "", true, true, "active", "active", ""
	for _, mode := range []os.FileMode{0o644, 0o666} {
		if err := os.Chmod(f.Root+firewallPath, mode); err != nil {
			t.Fatal(err)
		}
		s := step(t, f.Check(), "firewall")
		if len(s.Detail) > maxText || len(s.Fix) > maxText || !strings.Contains(s.Detail, "firewalld is active") || !strings.HasPrefix(s.Fix, wait+stop) || !strings.HasSuffix(s.Fix, start) {
			t.Errorf("mode %v, %d and %d characters: %+v", mode, len(s.Detail), len(s.Fix), s)
		}
	}
}

// TestFirewallUnit: a load that hangs must end, because the network and the
// broker wait for it, and many starts in a row must not be refused.
func TestFirewallUnit(t *testing.T) {
	for _, line := range []string{"TimeoutStartSec=30s", "StartLimitIntervalSec=0", "Before=network-pre.target nodkey.service shutdown.target"} {
		if !strings.Contains(systemd.FirewallUnit, "\n"+line+"\n") {
			t.Errorf("the unit has no %s", line)
		}
	}
	// The docs say what that means for the port, with the time of the unit.
	// They also give the order for a new port that opens no port.
	for _, tt := range [][2]string{
		{"docs/setup.md", "or when its own load hangs for 30 seconds, the broker still starts, and its port is open. A start of `nftables.service` that hangs still holds back the network and the broker"},
		{"docs/setup.md", "nft -c -f /etc/nodkey/firewall.nft && systemctl stop nodkey && nft -f /etc/nodkey/firewall.nft && systemctl start nodkey"},
		{"THREAT-MODEL.md", "for a moment at each restart or reload of `nftables.service`"},
		{"THREAT-MODEL.md", "the old port is open until the broker stops"},
		{"THREAT-MODEL.md", "`--check` trusts the status file, which the user `nodkey` writes"},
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
	if r, ok := parseTable(table); !ok || r.port != 7743 || len(r.agents) != 2 {
		t.Fatalf("%+v, %v", r, ok)
	}
	for _, change := range [][2]string{
		{"policy accept;", "policy accept; tcp dport 7743 accept"},
		{"192.0.2.22", "192.0.2.0/24"},
		{"192.0.2.22", "192.0.2.22-192.0.2.99"},
		{"7743 drop", "7744 drop"},
		{"7743 drop", "7743 counter"},
		{"ip saddr", "ip6 saddr"},
		{"table inet nodkey {", "table inet nodkey { flags dormant"},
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
}
