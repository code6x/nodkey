package setup

import (
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/code6x/nodkey/contrib/systemd"
	"github.com/code6x/nodkey/internal/config"
)

// The firewall for the broker port: the file with the rules, and the unit
// that loads them at boot. /etc/nftables.conf belongs to the person, so the
// setup does not change it.
const (
	firewallPath     = etcDir + "/firewall.nft"
	firewallUnitName = "nodkey-firewall.service"
	firewallUnitPath = "/etc/systemd/system/" + firewallUnitName
	firewallTable    = "table inet nodkey"
	firewallDocs     = "docs/setup.md section 9"
	ufwConfPath      = "/etc/ufw/ufw.conf"
)

// rules are the firewall rules of docs/setup.md section 9: only the agent
// machines reach the port of the broker. All agents are of one family.
type rules struct {
	port   uint16
	agents []netip.Addr // sorted
}

// table returns the table as nft reads it.
func (r rules) table() string {
	family := "ip"
	if r.agents[0].Is6() {
		family = "ip6"
	}
	names := make([]string, len(r.agents))
	for i, a := range r.agents {
		names[i] = a.String()
	}
	port := strconv.Itoa(int(r.port))
	return firewallTable + " {\n" +
		"  set agents {\n" +
		"    type " + map[string]string{"ip": "ipv4_addr", "ip6": "ipv6_addr"}[family] + "\n" +
		"    elements = {\n      " + strings.Join(names, ",\n      ") + "\n    }\n" +
		"  }\n" +
		"  chain input {\n" +
		"    type filter hook input priority filter; policy accept;\n" +
		"    tcp dport " + port + " " + family + " saddr @agents accept\n" +
		"    tcp dport " + port + " drop\n" +
		"  }\n" +
		"}\n"
}

// firewallHead comes before the table in the file: nft loads the whole file
// in one step, so the old table goes when the new one is there.
const firewallHead = firewallTable + "\ndelete " + firewallTable + "\n"

// file returns the text of firewallPath.
func (r rules) file() string {
	return "# Only these agent machines reach the port of the nodkey broker\n" +
		"# (docs/setup.md section 9). After a change, load it as root:\n" +
		"# nft -f " + firewallPath + "\n" +
		"# The first two lines remove the old version of this table, if there is one.\n" +
		firewallHead + "\n" + r.table()
}

func (r rules) equal(o rules) bool {
	return r.port == o.port && slices.Equal(r.agents, o.agents)
}

// say names the agents and the port.
func (r rules) say() string {
	const most = 10
	names := make([]string, 0, most+1)
	for i, a := range r.agents {
		if i == most {
			names = append(names, strconv.Itoa(len(r.agents)-most)+" more")
			break
		}
		names = append(names, a.String())
	}
	return "only " + strings.Join(names, ", ") + " to port " + strconv.Itoa(int(r.port))
}

// tablePattern is the table in the form of cleanLines, as the file has it and
// as nft list writes it. A line end ends a rule: "accept" on a line of its own
// lets in everybody. So only the addresses may go over more lines. An old nft
// writes the priority as a number.
var tablePattern = regexp.MustCompile(`^table inet nodkey \{\n` +
	`set agents \{\ntype (ipv4_addr|ipv6_addr)\nelements = \{\s([0-9a-f.:,\s]+)\s\}\n\}\n` +
	`chain input \{\ntype filter hook input priority (?:filter|0); policy accept;\n` +
	`tcp dport ([0-9]{1,5}) (ip|ip6) saddr @agents accept\ntcp dport ([0-9]{1,5}) drop\n\}\n\}$`)

// cleanLines returns the lines of text that are not empty, each with one
// space between its words, and without the lines that are a comment.
func cleanLines(text string) string {
	var out []string
	for line := range strings.Lines(text) {
		if line = strings.Join(strings.Fields(line), " "); line != "" && line[0] != '#' {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// parseTable reads the table. It takes only the rules of the setup, so ok
// means that no other machine reaches the port through this table.
func parseTable(text string) (r rules, ok bool) {
	m := tablePattern.FindStringSubmatch(cleanLines(text))
	if m == nil || m[3] != m[5] || (m[1] == "ipv6_addr") != (m[4] == "ip6") {
		return rules{}, false
	}
	port, err := strconv.ParseUint(m[3], 10, 16)
	if err != nil || port == 0 {
		return rules{}, false
	}
	r.port = uint16(port)
	for s := range strings.SplitSeq(m[2], ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || a.Is6() != (m[4] == "ip6") {
			return rules{}, false
		}
		r.agents = append(r.agents, a)
	}
	slices.SortFunc(r.agents, netip.Addr.Compare)
	return r, true
}

// parseFile reads firewallPath: the table after firewallHead, with comments
// on lines of their own.
func parseFile(text string) (rules, bool) {
	rest, ok := strings.CutPrefix(cleanLines(text), firewallHead)
	if !ok {
		return rules{}, false
	}
	return parseTable(rest)
}

// firewall is what the setup knows about the firewall for the broker port.
type firewall struct {
	step Step
	// ask says that nothing is there, so the setup can offer new rules.
	ask bool
	// rules are those of the file; load says that the setup can offer to
	// load them now, and boot that it can offer the unit that loads them at
	// boot.
	rules      rules
	load, boot bool
}

// checkFirewall is the step of the firewall for --check.
func (h *Host) checkFirewall(cfg *config.Broker) Step { return h.lookFirewall(cfg).step }

// lookFirewall looks at the file, at the loaded table and at the start at
// boot. It changes nothing. The step is optional: the person may have another
// firewall, which cannot be checked here.
func (h *Host) lookFirewall(cfg *config.Broker) firewall {
	s := Step{Name: "firewall", State: Different, Optional: true, Docs: firewallDocs}
	if cfg != nil && cfg.Listen.Addr().IsLoopback() {
		s.State, s.Detail = Done, "the broker listens on a loopback address, so no other machine reaches it"
		return firewall{step: s}
	}
	different := func(detail, fix string) firewall {
		s.State, s.Detail, s.Fix = Different, detail, fix
		return firewall{step: s}
	}
	missing := func(detail, fix string) firewall {
		s.State, s.Detail, s.Fix = Missing, detail, fix
		return firewall{step: s}
	}

	// The file.
	var file rules
	state, detail := h.rootFile(firewallPath)
	switch state {
	case Different:
		return different(detail, "only root may own "+firewallPath+" and write to it; look at it as root")
	case Done:
		data, err := readCapped(h.Root + firewallPath)
		if err != nil {
			return different("cannot read "+firewallPath, "look at the file as root")
		}
		var ok bool
		if file, ok = parseFile(string(data)); !ok {
			return different(firewallPath+" has other rules than those of the setup, so they are not checked",
				"compare it with \"A firewall for the broker port\"; the setup never replaces it")
		}
		if cfg != nil && file.port != cfg.Listen.Port() {
			return different(firewallPath+" is for port "+strconv.Itoa(int(file.port))+", but the broker listens on port "+strconv.Itoa(int(cfg.Listen.Port())),
				"put the port of the broker into both rules of the file, then load it as root: nft -f "+firewallPath)
		}
		if cfg != nil && file.agents[0].Is6() != cfg.Listen.Addr().Is6() {
			return different(firewallPath+" has addresses of another kind (IPv4 or IPv6) than the address of the broker, so no agent machine gets in",
				"put the addresses of the agent machines into the file that they reach the broker from")
		}
	}

	// The loaded table.
	other, otherFix := h.otherFirewall(cfg)
	tables, err := h.Run("nft", []string{"list", "tables", "inet"}, nil)
	if err != nil {
		if other != "" {
			return missing(other, otherFix)
		}
		return missing("cannot list the nftables tables: nft is not installed, or it does not work here, so the setup cannot check or make rules",
			"install the package nftables as root and run nodkey setup broker again on a terminal; or let only the agent machines reach the broker port with your own firewall")
	}
	loaded := slices.ContainsFunc(strings.Split(string(tables), "\n"), func(l string) bool { return strings.TrimSpace(l) == firewallTable })
	if loaded {
		out, err := h.Run("nft", []string{"list", "table", "inet", "nodkey"}, nil)
		if err != nil {
			return different("cannot list the nftables table inet nodkey", "look at it as root: nft list table inet nodkey")
		}
		now, ok := parseTable(string(out))
		switch {
		case !ok:
			return different("the loaded nftables table inet nodkey has other rules than those of the setup, so they are not checked",
				"compare nft list table inet nodkey with \"A firewall for the broker port\"; the setup never replaces it")
		case state == Missing:
			return different("the rules are loaded and let in "+now.say()+", but "+firewallPath+" is not there",
				"put the rules into that file, as the docs show, so that this check can compare them")
		case !now.equal(file):
			return different("the loaded rules let in "+now.say()+", but "+firewallPath+" says "+file.say(),
				"correct the file if it is wrong, then load it as root: nft -f "+firewallPath)
		}
	}
	if other != "" && !loaded {
		if state == Done {
			other += "; the rules of " + firewallPath + " are not loaded"
		}
		return missing(other, otherFix)
	}
	if state == Missing {
		fw := missing("no rules for the broker port: there is no nftables table inet nodkey; another firewall is not checked",
			"run nodkey setup broker on a terminal: it asks for the agent machines, shows the rules and loads them after a yes")
		if fw.step.State, fw.step.Detail = h.freeUnit(fw.step.Detail); fw.step.State == Different {
			fw.step.Fix = otherUnitFix
			return fw
		}
		fw.ask = cfg != nil
		return fw
	}

	// The start at boot.
	boot, unit := h.firewallBoot()
	again := "run nodkey setup broker on a terminal: it shows the rules and asks for a yes"
	switch {
	case unit == Different:
		_, why := h.freeUnit("")
		fw := different(why, otherUnitFix)
		return fw
	case !loaded:
		fw := missing("the rules of "+firewallPath+" are not loaded", again+"; or load them as root: nft -f "+firewallPath)
		fw.rules, fw.load, fw.boot = file, true, !boot
		return fw
	case !boot:
		fw := missing("the loaded rules let in "+file.say()+", but "+firewallUnitName+" is not enabled and active, so they can be gone after a restart", again)
		if other != "" {
			fw.step.Fix = "load " + firewallPath + " at boot, or use the other firewall"
			return fw
		}
		fw.rules, fw.boot = file, true
		return fw
	}
	s.State, s.Detail = Done, "the loaded rules let in "+file.say()+", as "+firewallPath+" says, also after a restart; other firewalls are not checked"
	return firewall{step: s, rules: file}
}

const otherUnitFix = "look at it; the setup never replaces it. Move it away as root, run systemctl daemon-reload, then run nodkey setup broker again on a terminal"

// freeUnit looks at the unit of the firewall. It returns Missing and detail
// when it is not there, and else says what is wrong with it.
func (h *Host) freeUnit(detail string) (State, string) {
	for _, dir := range []string{"/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib"} {
		path := dir + "/systemd/system/" + firewallUnitName
		if _, err := os.Lstat(h.Root + path + ".d"); err == nil {
			return Different, "a drop-in in " + path + ".d changes " + firewallUnitName
		}
		if _, err := os.Lstat(h.Root + path); err == nil && path != firewallUnitPath {
			return Different, "there is another unit " + path
		}
	}
	switch state, why := h.rootFile(firewallUnitPath); state {
	case Missing:
		if _, err := os.Lstat(h.Root + firewallUnitPath); err == nil {
			return Different, firewallUnitPath + " is a link to a file that is not there"
		}
		return Missing, detail
	case Different:
		return Different, why
	}
	if data, err := readCapped(h.Root + firewallUnitPath); err != nil || string(data) != systemd.FirewallUnit {
		return Different, firewallUnitPath + " is not the unit of this version"
	}
	return Missing, detail
}

// includeRules finds the line of docs/setup.md section 9 for
// /etc/nftables.conf, and dropRules what can remove the rules after it: also
// another file can.
var (
	includeRules = regexp.MustCompile(`(?m)^[ \t]*include[ \t]+"/etc/nodkey/firewall\.nft"`)
	dropRules    = regexp.MustCompile(`\b(?:flush|delete|destroy|include)\b`)
)

// firewallBoot reports whether the rules are loaded at boot: by the unit of
// the setup, which must be active too, so that it follows a restart of the
// nftables service; or by that service, with the line of the docs in the file
// that it loads. unit is Different when another unit has the name.
func (h *Host) firewallBoot() (ok bool, unit State) {
	enabled := func(name string) bool {
		out, err := h.Run("systemctl", []string{"is-enabled", "--", name}, nil)
		return err == nil && strings.TrimSpace(string(out)) == "enabled"
	}
	for _, conf := range []string{"/etc/nftables.conf", "/etc/sysconfig/nftables.conf"} {
		data, err := readCapped(h.Root + conf)
		if err != nil {
			continue
		}
		at := includeRules.FindIndex(data)
		if at == nil || dropRules.Match(data[at[1]:]) || !enabled("nftables.service") {
			continue
		}
		text, err := h.Run("systemctl", []string{"show", "--property=ExecStart", "--value", "--", "nftables.service"}, nil)
		if err == nil && slices.Contains(strings.FieldsFunc(string(text), func(r rune) bool { return strings.ContainsRune(" \t\n;'\"", r) }), conf) {
			return true, Done
		}
	}
	if state, _ := h.freeUnit(""); state == Different {
		return false, Different
	}
	if _, err := os.Lstat(h.Root + firewallUnitPath); err != nil {
		return false, Missing
	}
	if !enabled(firewallUnitName) {
		return false, Done
	}
	if !h.systemdRuns() {
		return true, Done
	}
	out, err := h.Run("systemctl", []string{"show", "--property=ActiveState", "--value", "--", firewallUnitName}, nil)
	return err == nil && strings.TrimSpace(string(out)) == "active", Done
}

// ufwOff is the line of ufw.conf when ufw is off.
var ufwOff = regexp.MustCompile(`(?mi)^[ \t]*ENABLED[ \t]*=[ \t]*["']?no["']?[ \t]*$`)

// otherFirewall returns what to say, and the command, when ufw or firewalld
// is active on this machine. Then the setup makes no rules: they belong into
// that firewall. When it cannot tell, it says so, and the setup makes none
// either. It runs neither of them.
func (h *Host) otherFirewall(cfg *config.Broker) (detail, fix string) {
	port, family, note := "PORT", "ipv4", " (PORT is the port of the broker, ADDRESS the address of the agent machine)"
	if cfg != nil {
		port, note = strconv.Itoa(int(cfg.Listen.Port())), " (ADDRESS is the address of the agent machine)"
		if cfg.Listen.Addr().Is6() {
			family = "ipv6"
		}
	}
	if _, err := os.Lstat(h.Root + ufwConfPath); err == nil {
		if data, err := readCapped(h.Root + ufwConfPath); err != nil || !ufwOff.Match(data) {
			return "ufw is active, so the setup makes no rules, and the rules of ufw are not checked",
				"as root, for each agent machine: ufw allow proto tcp from ADDRESS to any port " + port + note
		}
	}
	if !h.systemdRuns() {
		return "", ""
	}
	out, err := h.Run("systemctl", []string{"show", "--property=ActiveState", "--value", "--", "firewalld.service"}, nil)
	if err != nil {
		return "cannot ask systemd whether firewalld is active, so the setup makes no rules", "see what systemctl status firewalld says, as root"
	}
	if s := strings.TrimSpace(string(out)); s != "inactive" && s != "failed" {
		return "firewalld is active, so the setup makes no rules, and the rules of firewalld are not checked",
			"as root, for each agent machine: firewall-cmd --permanent --add-rich-rule='rule family=\"" + family +
				"\" source address=\"ADDRESS\" port port=\"" + port + "\" protocol=\"tcp\" accept', and then: firewall-cmd --reload" + note
	}
	return "", ""
}

// systemdRuns reports whether systemd runs this machine, as sd_booted(3)
// does. It does not while an image is built.
func (h *Host) systemdRuns() bool {
	fi, err := os.Lstat(h.Root + "/run/systemd/system")
	return err == nil && fi.IsDir()
}
