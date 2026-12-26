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

// hasTable finds the table in a file that has other rules, after cleanLines.
var hasTable = regexp.MustCompile(`(?m)^(?:add )?table inet nodkey(?: ?\{|$)`)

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

// lookFirewall looks at the rules for the saved config, and whether the
// running broker uses that config. It changes nothing. Only a restart of the
// broker changes where it listens. So until then, the rules can be for another
// port than the open one, and the step is not done. The fix never stops a
// broker that works before the steps above are done, and never loads the
// rules of a new port while the old one is open.
func (h *Host) lookFirewall(cfg *config.Broker) firewall {
	fw := h.lookRules(cfg)
	why, first := h.otherConfig(cfg)
	switch {
	case why == "":
		return fw
	case fw.step.State == Done:
		fw.step.Detail, fw.step.Fix = why, "restart the broker as root: systemctl restart nodkey"
	default:
		// why comes first, because a long list of addresses can cut the end.
		fw.step.Detail = why + "; " + fw.step.Detail
		fw.step.Fix = "as root: systemctl stop nodkey; " + fw.step.Fix + "; if all is right, systemctl start nodkey"
	}
	fw.step.State, fw.step.Fix = Different, first+fw.step.Fix
	return fw
}

// otherConfig says why the running broker can listen on another address or
// port than cfg says, or "" when it cannot. When no broker runs, the next one
// uses the saved config. It finds a broker that is not nodkey.service only by
// the status file next to the audit log of cfg. first is the start of the fix,
// before a restart of nodkey.service. The broker writes the status file at the
// end of its start, and systemd says before that the service is active. So
// when the file is not there, a restart may not be needed.
func (h *Host) otherConfig(cfg *config.Broker) (why, first string) {
	const steps = "when the steps above are done, "
	const so = ", so it can listen on another address or port, which was not checked"
	const unknown = "cannot see which config the running broker uses" + so
	service := h.serviceRuns()
	if cfg == nil {
		if service {
			return "a broker runs, but the saved config does not load" + so, steps
		}
		return "", ""
	}
	first = steps
	if !service {
		// The service cannot start while the other broker runs.
		first = "when the steps above are done (service can wait), if a broker runs without nodkey.service, stop it; then "
	}
	sum, runs, err := h.RunningSum(cfg)
	switch {
	case err != nil:
		return unknown, first
	case service && !runs:
		return unknown, "if the broker started just now, wait for \"the broker is ready\" in journalctl -fu nodkey and check again; else, " + steps
	case runs && sum != cfg.Sum:
		return "the running broker does not use the saved config" + so, first
	}
	return "", ""
}

// serviceRuns reports whether the service of the broker runs or starts, and
// also when systemd does not say.
func (h *Host) serviceRuns() bool {
	if !h.systemdRuns() {
		return false
	}
	state, _, err := h.Doctor.Service()
	return err != nil || state != "inactive" && state != "failed"
}

// lookRules looks at the file, at the loaded table and at the start at boot.
// The step is optional: the person may have another firewall, which cannot be
// checked here.
func (h *Host) lookRules(cfg *config.Broker) firewall {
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

	// The file. wrong and wrongFix say what is not as the setup makes it.
	// unread is a file that others can change, or that cannot be read.
	var file rules
	var wrong, wrongFix string
	otherRules, sameTable, unread := false, true, true
	state, detail := h.rootFile(firewallPath)
	switch state {
	case Different:
		wrong, wrongFix = detail, "only root may own "+firewallPath+" and write to it: correct that as root (chown root:root, chmod 0644), then look at its rules, because others could change them"
	case Done:
		data, err := readCapped(h.Root + firewallPath)
		if err != nil {
			wrong, wrongFix = "cannot read "+firewallPath, "look at the file as root"
			break
		}
		var ok bool
		unread = false
		if file, ok = parseFile(string(data)); !ok {
			otherRules, sameTable = true, hasTable.MatchString(cleanLines(string(data)))
			wrong, wrongFix = firewallPath+" has other rules than those of the setup, so they are not checked",
				"compare it with \"A firewall for the broker port\"; the setup never replaces it"
		} else if cfg != nil && file.port != cfg.Listen.Port() {
			wrong, wrongFix = firewallPath+" is for port "+strconv.Itoa(int(file.port))+", but the saved config says port "+strconv.Itoa(int(cfg.Listen.Port())),
				"put that port into both rules of the file, then load it as root: nft -f "+firewallPath
		} else if cfg != nil && file.agents[0].Is6() != cfg.Listen.Addr().Is6() {
			wrong, wrongFix = firewallPath+" has addresses of another kind (IPv4 or IPv6) than the address in the saved config, so it lets in no agent machine",
				"put the addresses of the agent machines into the file that they reach the broker from, then load it as root: nft -f "+firewallPath
		}
	}

	// The loaded table.
	other, otherFix := h.otherFirewall(cfg)
	tables, err := h.Run("nft", []string{"list", "tables", "inet"}, nil)
	loaded := err == nil && slices.ContainsFunc(strings.Split(string(tables), "\n"), func(l string) bool { return strings.TrimSpace(l) == firewallTable })
	var now rules
	known := false // the table has the rules of the setup
	if loaded {
		out, err := h.Run("nft", []string{"list", "table", "inet", "nodkey"}, nil)
		if err != nil {
			return different("cannot list the nftables table inet nodkey", "look at it as root: nft list table inet nodkey")
		}
		now, known = parseTable(string(out))
	}
	lets := "the loaded rules let in " + now.say()
	if known && cfg != nil && now.port != cfg.Listen.Port() {
		lets = "the loaded rules are for port " + strconv.Itoa(int(now.port)) + ", so every address can reach port " + strconv.Itoa(int(cfg.Listen.Port())) + " of the saved config, unless another firewall stops it"
	}
	failed := h.unitFailed()

	if wrong != "" {
		refused, unitSays := false, ""
		if failed {
			unitSays = "; " + firewallUnitName + " failed"
		}
		if otherRules && err == nil {
			// It only checks the file. What it says is never shown.
			if _, err := h.Run("nft", []string{"-c", "-f", firewallPath}, nil); err != nil {
				refused, wrong, unitSays = true, "nft refuses "+firewallPath, ""
			}
			switch {
			case refused, sameTable && !loaded, failed && !loaded:
				wrongFix = h.repairFile()
			case failed:
				wrongFix = "first correct " + firewallPath + " as root, because a restart of the unit puts its rules in place of the loaded ones; then: systemctl restart nodkey-firewall"
			}
		}
		// A file of the person can have a table with another name. Then nobody
		// knows whether it is loaded.
		away := !loaded && (refused || sameTable)
		switch {
		case err != nil:
			wrong += "; nft is not installed, or it does not work here, so nobody knows whether rules are loaded"
			wrongFix += "; install the package nftables as root, if it is not there"
		case !loaded && other != "":
			// The file still counts: an enabled unit loads it at boot.
			if away {
				wrong += "; its rules are NOT loaded"
			}
			wrong += "; " + other
			wrongFix += "; " + otherFix
		case away && sameTable:
			wrong += "; " + notLoaded
			if unread {
				wrongFix += "; when its rules are right, load it as root: nft -f " + firewallPath
			}
		case away:
			wrong += "; its rules are NOT loaded, but an older version of them can still be"
		case !loaded && failed:
			wrong += "; look whether they are loaded"
		case loaded && known:
			wrong += "; " + lets
		case loaded:
			wrong += "; the loaded nftables table inet nodkey has other rules too, and they are not checked"
		}
		if loaded && refused {
			wrong += "; they can be gone after a restart"
		}
		return different(wrong+unitSays, wrongFix)
	}
	if err != nil {
		more := ""
		if state == Done {
			more = "; nobody knows whether the rules of " + firewallPath + " are loaded"
			if failed {
				more += "; " + firewallUnitName + " failed, and without nft it cannot load them at boot"
			}
		}
		if other != "" {
			return missing(other+more, otherFix)
		}
		return missing("cannot list the nftables tables: nft is not installed, or it does not work here, so the setup cannot check or make rules"+more,
			"install the package nftables as root and run nodkey setup broker again on a terminal; or let only the agent machines reach the broker port with your own firewall")
	}
	switch {
	case !loaded:
	case !known:
		return different("the loaded nftables table inet nodkey has other rules than those of the setup, so they are not checked",
			"compare nft list table inet nodkey with \"A firewall for the broker port\"; the setup never replaces it")
	case state == Missing:
		fix := "put the rules into that file, as the docs show, so that this check can compare them"
		if cfg != nil && now.port != cfg.Listen.Port() {
			fix = "put the rules into that file, as the docs show, with the port of the saved config, then load it as root: nft -f " + firewallPath
		}
		return different(lets+"; "+firewallPath+" is not there", fix)
	case !now.equal(file):
		return different(lets+"; but "+firewallPath+" says "+file.say(),
			"correct the file if it is wrong, then load it as root: nft -f "+firewallPath)
	}
	if other != "" && !loaded {
		if state == Done {
			other += "; the rules of " + firewallPath + " are NOT loaded"
		}
		return missing(other, otherFix)
	}
	if state == Missing {
		fw := missing("no rules for the broker port: there is no nftables table inet nodkey; another firewall is not checked",
			"run nodkey setup broker on a terminal: it asks for the agent machines, shows the rules and loads them after a yes")
		if state, why := h.freeUnit(); state == Different {
			return different(why+"; "+fw.step.Detail, otherUnitFix)
		}
		fw.ask = cfg != nil
		return fw
	}

	// The start at boot.
	boot, unit := h.firewallBoot()
	again := "run nodkey setup broker on a terminal: it shows the rules and asks for a yes"
	switch {
	case unit == Different:
		_, why := h.freeUnit()
		if !loaded {
			why += "; " + notLoaded
		}
		return different(why, otherUnitFix)
	case !loaded:
		fw := missing(notLoaded, again+"; or load them as root: nft -f "+firewallPath)
		if failed {
			fw = missing(firewallUnitName+" failed; "+notLoaded, h.repairFile())
		}
		fw.rules, fw.load, fw.boot = file, true, !boot
		return fw
	case !boot && failed && other == "":
		fw := missing("the loaded rules let in "+file.say()+", but "+firewallUnitName+" failed, so they can be gone after a restart", h.repairFile())
		fw.rules, fw.boot = file, true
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

// notLoaded says that the port is open.
const notLoaded = "the rules of " + firewallPath + " are NOT loaded, so every address can reach the port of the broker, unless another firewall stops it"

const otherUnitFix = "look at it; the setup never replaces it. Move it away as root, run systemctl daemon-reload, then run nodkey setup broker again on a terminal"

// repairFile returns how to find out why nft or the unit does not load the
// file, and how to load it then.
func (h *Host) repairFile() string {
	see, load := "nft -c -f "+firewallPath, "nft -f "+firewallPath
	if _, err := os.Lstat(h.Root + firewallUnitPath); err == nil {
		see, load = "systemctl status nodkey-firewall", "systemctl restart nodkey-firewall"
	}
	return "see why as root: " + see + "; correct " + firewallPath + " as root; then load it: " + load
}

// unitFailed reports whether systemd says that the unit of the setup failed.
func (h *Host) unitFailed() bool {
	if !h.systemdRuns() {
		return false
	}
	out, err := h.Run("systemctl", []string{"show", "--property=ActiveState", "--value", "--", firewallUnitName}, nil)
	return err == nil && strings.TrimSpace(string(out)) == "failed"
}

// freeUnit looks at the unit of the firewall. It returns Missing when it is
// not there or the one of the setup, and else says what is wrong with it.
func (h *Host) freeUnit() (State, string) {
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
		return Missing, ""
	case Different:
		return Different, why
	}
	if data, err := readCapped(h.Root + firewallUnitPath); err != nil || string(data) != systemd.FirewallUnit {
		return Different, firewallUnitPath + " is not the unit of this version"
	}
	return Missing, ""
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
	if state, _ := h.freeUnit(); state == Different {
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
		port, note = strconv.Itoa(int(cfg.Listen.Port())), " (ADDRESS is its address)"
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
				"\" source address=\"ADDRESS\" port port=\"" + port + "\" protocol=\"tcp\" accept', then: firewall-cmd --reload" + note
	}
	return "", ""
}

// systemdRuns reports whether systemd runs this machine, as sd_booted(3)
// does. It does not while an image is built.
func (h *Host) systemdRuns() bool {
	fi, err := os.Lstat(h.Root + "/run/systemd/system")
	return err == nil && fi.IsDir()
}
