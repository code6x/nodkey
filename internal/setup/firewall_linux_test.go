package setup

import (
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
		return &config.Broker{Listen: netip.MustParseAddrPort(listen), TLSKey: f.Doctor.CredDir + "/broker-tls-key",
			Telegram: config.Telegram{TokenFile: "/srv/token"}}, nil
	}
	f.Interactive, f.nft, f.answers = true, true, answers
	return f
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
		{"a file with other rules", Different, "never replaces it", func(f *fakeHost) {
			f.write(firewallPath, strings.Replace(guideRules, "drop", "accept", 1), 0o644)
		}},
		{"a file that adds to the old table", Different, "never replaces it", func(f *fakeHost) {
			f.write(firewallPath, loaded, 0o644)
		}},
		{"a file that others can change", Different, "not only root", func(f *fakeHost) {
			f.write(firewallPath, guideRules, 0o666)
		}},
		{"a file for another port", Different, "port 7000", func(f *fakeHost) {
			f.write(firewallPath, strings.ReplaceAll(guideRules, "7743", "7000"), 0o644)
		}},
		{"a file for IPv6", Different, "another kind", func(f *fakeHost) {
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
		{"ufw, and a file", Missing, "are not loaded", func(f *fakeHost) {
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
		{"the unit is stopped, and the rules are gone", "are not loaded", func(f *fakeHost) { f.table, f.active[firewallUnitName] = "", false }},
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
