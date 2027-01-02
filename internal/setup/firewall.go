package setup

import (
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"sealtap.dev/sealtap/contrib/systemd"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// The firewall for the broker port: the file with the rules, and the unit
// that loads them at boot. /etc/nftables.conf belongs to the person, so the
// setup does not change it.
//
// A host that was moved from nodkey has the table and the unit with the old
// names (DESIGN.md section 15, "The move from nodkey"). The setup uses the
// names that the host has, and never makes a second set.
const (
	firewallPath    = etcDir + "/firewall.nft"
	oldFirewallPath = oldEtc + "/firewall.nft"
	firewallDocs    = "docs/setup.md section 9"
	ufwConfPath     = "/etc/ufw/ufw.conf"
)

// firewallNames are the names of the table, the new one first.
var firewallNames = []string{userName, oldName}

// tableOf is the nftables table with this name.
func tableOf(name string) string { return "table inet " + name }

// firewallUnit is the unit that loads the rules at boot, by its name without
// "-firewall.service".
type firewallUnit struct{ name string }

func (u firewallUnit) file() string { return u.name + "-firewall.service" }
func (u firewallUnit) path() string { return "/etc/systemd/system/" + u.file() }

// short is the unit in a command for the person.
func (u firewallUnit) short() string { return u.name + "-firewall" }

// text is the text of the unit: that of nodkey 0.15.x is the same but for the
// name.
func (u firewallUnit) text() string {
	return strings.ReplaceAll(systemd.FirewallUnit, userName, u.name)
}

// rules are the firewall rules of docs/setup.md section 9: only the agent
// machines reach the port of the broker. All agents are of one family.
type rules struct {
	name   string // of the table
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
	return tableOf(r.name) + " {\n" +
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
func firewallHead(name string) string {
	return tableOf(name) + "\ndelete " + tableOf(name) + "\n"
}

// file returns the text of firewallPath.
func (r rules) file() string {
	return "# Only these agent machines reach the port of the sealtap broker\n" +
		"# (docs/setup.md section 9). After a change, load it as root:\n" +
		"# nft -f " + firewallPath + "\n" +
		"# The first two lines remove the old version of this table, if there is one.\n" +
		firewallHead(r.name) + "\n" + r.table()
}

// equal does not look at the name of the table.
func (r rules) equal(o rules) bool {
	return r.port == o.port && slices.Equal(r.agents, o.agents)
}

// unlike says for which port and kind of address the rules are, when the broker
// of the saved config listens on another one, and else "".
func (r rules) unlike(listen netip.AddrPort) string {
	kind := map[bool]string{false: " and IPv4", true: " and IPv6"}
	is := "port " + strconv.Itoa(int(r.port)) + kind[r.agents[0].Is6()]
	want := "port " + strconv.Itoa(int(listen.Port())) + kind[listen.Addr().Is6()]
	if is == want {
		return ""
	}
	return "for " + is + ", but the saved config has " + want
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
var tablePattern = regexp.MustCompile(`^table inet (sealtap|nodkey) \{\n` +
	`set agents \{\ntype (ipv4_addr|ipv6_addr)\nelements = \{\s([0-9a-f.:,\s]+)\s\}\n\}\n` +
	`chain input \{\ntype filter hook input priority (?:filter|0); policy accept;\n` +
	`tcp dport ([0-9]{1,5}) (ip|ip6) saddr @agents accept\ntcp dport ([0-9]{1,5}) drop\n\}\n\}$`)

// hasTable finds the table in a file that has other rules, after cleanLines.
var hasTable = regexp.MustCompile(`(?m)^(?:add )?table inet (sealtap|nodkey)(?: ?\{|$)`)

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
	if m == nil || m[4] != m[6] || (m[2] == "ipv6_addr") != (m[5] == "ip6") {
		return rules{}, false
	}
	port, err := strconv.ParseUint(m[4], 10, 16)
	if err != nil || port == 0 {
		return rules{}, false
	}
	r.name, r.port = m[1], uint16(port)
	for s := range strings.SplitSeq(m[3], ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || a.Is6() != (m[5] == "ip6") {
			return rules{}, false
		}
		r.agents = append(r.agents, a)
	}
	slices.SortFunc(r.agents, netip.Addr.Compare)
	return r, true
}

// parseFile reads firewallPath: the table after its own firewallHead, with
// comments on lines of their own.
func parseFile(text string) (rules, bool) {
	text = cleanLines(text)
	for _, name := range firewallNames {
		if rest, ok := strings.CutPrefix(text, firewallHead(name)); ok {
			r, ok := parseTable(rest)
			return r, ok && r.name == name
		}
	}
	return rules{}, false
}

// loadedTables returns the names of the tables of the setup that are loaded:
// the new name, the old one, or both, in this order.
func (h *Host) loadedTables() ([]string, error) {
	out, err := h.Run("nft", []string{"list", "tables", "inet"}, nil)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range firewallNames {
		if slices.ContainsFunc(strings.Split(string(out), "\n"), func(l string) bool { return strings.TrimSpace(l) == tableOf(name) }) {
			names = append(names, name)
		}
	}
	return names, nil
}

// loadedTable returns the table with this name, as nft lists it.
func (h *Host) loadedTable(name string) (string, error) {
	out, err := h.Run("nft", []string{"list", "table", "inet", name}, nil)
	return string(out), err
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
	unit       firewallUnit
}

// checkFirewall is the step of the firewall for --check.
func (h *Host) checkFirewall(cfg *config.Broker) Step { return h.lookFirewall(cfg).step }

const checkAgain = "run sealtap setup broker --check again"

// restartFix begins with a reload, and names no restart: a broker that runs
// refuses a config with a fault and goes on, also with a fault that this check
// cannot see, such as a chat that Telegram does not open. A restart would end
// it. A reload stops at its first reason, so the docs have the whole order.
const restartFix = "as root: sealtap broker reload; when it does not load the config, go on as \"Before you restart the broker\" in " +
	firewallDocs + " says, because a restart can end the broker"

// lookFirewall looks at the rules for the saved config, and whether the
// running broker uses that config. It changes nothing. Only a restart changes
// where the broker listens. So until then the open port can be another one:
// the step is not done, and the setup offers nothing.
func (h *Host) lookFirewall(cfg *config.Broker) firewall {
	if names, _ := h.loadedTables(); len(names) > 1 {
		return firewall{step: Step{Name: "firewall", State: Different, Optional: true, Docs: firewallDocs,
			Detail: "the nftables tables inet " + strings.Join(names, " and inet ") + " are both loaded, so nobody compared their rules with the config", Fix: twoNames}}
	}
	fw := h.lookRules(cfg)
	s := &fw.step
	different := func(detail, fix string) {
		s.State, s.Detail, s.Fix = Different, detail, fix
		fw.ask, fw.load, fw.boot = false, false, false
	}
	state := h.serviceState()
	if cfg == nil {
		if s.State != Missing || fw.load || fw.boot {
			different("no config loads, so nobody can compare its port with the rules; "+s.Detail,
				"when the config loads, "+checkAgain+", before the broker starts")
		}
	} else {
		// The status file finds also a broker that is not sealtap.service.
		sum, pid, err := h.RunningSum(cfg)
		runs, main := pid != 0, pid
		service := state != "inactive" && state != "failed" && state != "activating"
		if service && runs {
			// Another broker can have the saved audit_log, and so this file.
			main = h.mainPID()
		}
		switch {
		case err != nil && !service:
			different(err.Error()+", so nobody knows whether a broker runs without sealtap.service",
				"as root: look for one (pgrep -af \"sealtap broker\") and stop it; move that file away; then run sealtap setup broker again")
		case main != 0 && main != pid:
			who := strconv.Itoa(pid)
			why := "process " + who + " wrote the status file of the broker, and it is not the main process of sealtap.service, so the service can listen on another address or port, which was not checked"
			if s.State != Done {
				why += "; " + s.Detail
			}
			different(why, "as root, see who started it: systemctl status "+who+"; when it is a part of sealtap.service, change the unit so that its ExecStart= starts sealtap itself, run systemctl daemon-reload, "+
				"and restart in the order of \"Change the port or the address\" in "+firewallDocs+"; else correct audit_log in the saved config if it is wrong, or stop that broker; then "+checkAgain)
		case service && (err != nil || main == 0 || sum != cfg.Sum):
			why, first := "the running broker does not use the saved config", "when the steps above are done, "
			if err != nil || main == 0 {
				// It writes the status file at the end of its start.
				why, first = "cannot see which config the running broker uses", "if the broker just started, check again in a moment; else, "+first
			}
			if err != nil {
				why += " (" + err.Error() + ")"
			}
			why += ", so it can listen on another address or port, which was not checked"
			if s.State == Done {
				different(why, first+restartFix)
			} else {
				different(why+"; "+s.Detail, first+"make the rules right for the saved config before the broker restarts, in the order of \"Change the port or the address\" in "+firewallDocs)
			}
		case runs && sum != cfg.Sum:
			different("a broker runs without sealtap.service, and it does not use the saved config", "find that broker as root (pgrep -af \"sealtap broker\") and stop it; then "+checkAgain)
		}
	}
	if state == "activating" && s.State != Done {
		s.Fix = "before the steps above, stop the service as root, because it starts again by itself: systemctl stop sealtap; then " + s.Fix
	}
	return fw
}

// serviceState returns the state of the service of the broker, as systemd says
// it: "activating" also between two starts of one that fails, when no broker
// runs. It is "" when systemd does not answer.
func (h *Host) serviceState() string {
	if !h.systemdRuns() {
		return "inactive"
	}
	state, _, err := h.Doctor.Service()
	if err != nil {
		return ""
	}
	return state
}

// mainPID returns the process ID of the broker that the service runs, and 0
// when systemd does not say it.
func (h *Host) mainPID() int {
	out, err := h.Run("systemctl", []string{"show", "--property=MainPID", "--value", "--", doctor.Unit}, nil)
	pid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || perr != nil || pid < 0 {
		return 0
	}
	return pid
}

// serviceRuns reports whether the service of the broker runs or starts, and
// also when systemd does not say.
func (h *Host) serviceRuns() bool {
	state := h.serviceState()
	return state != "inactive" && state != "failed"
}

// lookRules looks at the file, at the loaded table and at the start at boot.
// The step is optional: the person may have another firewall, which cannot be
// checked here.
func (h *Host) lookRules(cfg *config.Broker) firewall {
	s := Step{Name: "firewall", State: Different, Optional: true, Docs: firewallDocs}
	if cfg != nil && cfg.Listen.Addr().IsLoopback() {
		s.State, s.Detail = Done, "the broker listens on a loopback address, so no other machine reaches it"
		names, _ := h.loadedTables()
		for _, name := range names {
			text, err := h.loadedTable(name)
			if r, ok := parseTable(text); err == nil && ok && r.port == cfg.Listen.Port() && !slices.Contains(r.agents, cfg.Listen.Addr()) {
				s.State, s.Detail = Different, "the saved config has a loopback address, but the loaded rules drop the connections from this machine to port "+strconv.Itoa(int(r.port))+" too"
				s.Fix = "remove the firewall, as " + firewallDocs + " says"
			}
		}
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
	// name is the name of the table in it, and table that of the loaded one.
	var file rules
	name, table := "", ""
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
		if m := hasTable.FindStringSubmatch(cleanLines(string(data))); m != nil {
			name = m[1]
		}
		if file, ok = parseFile(string(data)); !ok {
			otherRules, sameTable = true, name != ""
			wrong, wrongFix = firewallPath+" has other rules than those of the setup, so they are not checked",
				"compare it with \"A firewall for the broker port\"; the setup never replaces it"
		} else if cfg != nil && file.unlike(cfg.Listen) != "" {
			wrong, wrongFix = firewallPath+" is "+file.unlike(cfg.Listen),
				"correct the file for the saved config, as "+firewallDocs+" says, then load it as root: nft -f "+firewallPath
		}
	}

	// The loaded table.
	other, otherFix := h.otherFirewall(cfg)
	names, err := h.loadedTables()
	loaded := len(names) > 0
	var now rules
	known := false // the table has the rules of the setup
	if loaded {
		table = names[0]
		if name != "" && name != table {
			return different("the loaded table is inet "+table+", and "+firewallPath+" has the table inet "+name+", so nobody compared the rules", twoNames)
		}
		text, err := h.loadedTable(table)
		if err != nil {
			return different("cannot list the nftables table inet "+table, "look at it as root: nft list table inet "+table)
		}
		now, known = parseTable(text)
	}
	u := h.firewallUnit()
	lets := "the loaded rules let in " + now.say()
	forOther := known && cfg != nil && now.unlike(cfg.Listen) != ""
	if forOther {
		if lets = "the loaded rules are " + now.unlike(cfg.Listen); now.port != cfg.Listen.Port() {
			lets += ", so every address can reach that port, unless another firewall stops it"
		}
	}
	failed := h.unitFailed(u)

	if wrong != "" {
		refused, unitSays := false, ""
		if failed {
			unitSays = "; " + u.file() + " failed"
		}
		if otherRules && err == nil {
			// It only checks the file. What it says is never shown.
			if _, err := h.Run("nft", []string{"-c", "-f", firewallPath}, nil); err != nil {
				refused, wrong, unitSays = true, "nft refuses "+firewallPath, ""
			}
			switch {
			case refused, sameTable && !loaded, failed && !loaded:
				wrongFix = h.repairFile(u)
			case failed:
				wrongFix = "first correct " + firewallPath + " as root, because a restart of the unit puts its rules in place of the loaded ones; then: systemctl restart " + u.short()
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
			wrong += "; the loaded nftables table inet " + table + " has other rules too, and they are not checked"
		}
		if loaded && refused {
			wrong += "; they can be gone after a restart"
		}
		if loaded && unread {
			wrongFix += "; then " + checkAgain
		}
		return different(wrong+unitSays, wrongFix)
	}
	if err != nil {
		more := ""
		if state == Done {
			more = "; nobody knows whether the rules of " + firewallPath + " are loaded"
			if failed {
				more += "; " + u.file() + " failed, and without nft it cannot load them at boot"
			}
		}
		if other != "" {
			return missing(other+more, otherFix)
		}
		return missing("cannot list the nftables tables: nft is not installed, or it does not work here, so the setup cannot check or make rules"+more,
			"install the package nftables as root and run sealtap setup broker again on a terminal; or let only the agent machines reach the broker port with your own firewall")
	}
	switch {
	case !loaded:
	case !known:
		return different("the loaded nftables table inet "+table+" has other rules than those of the setup, so they are not checked",
			"compare nft list table inet "+table+" with \"A firewall for the broker port\"; the setup never replaces it")
	case state == Missing:
		fix := "put the rules into that file, as the docs show, so that this check can compare them"
		if forOther {
			fix = "put the rules for the saved config into that file, as " + firewallDocs + " says, then load it as root: nft -f " + firewallPath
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
		fw := missing("no rules for the broker port: there is no nftables table inet sealtap; another firewall is not checked",
			"run sealtap setup broker on a terminal: it asks for the agent machines, shows the rules and loads them after a yes")
		if state, why := h.freeUnit(u); state == Different {
			return different(why+"; "+fw.step.Detail, otherUnitFix)
		}
		fw.ask, fw.unit = cfg != nil, u
		return fw
	}

	// The start at boot.
	boot, unit := h.firewallBoot(u)
	again := "run sealtap setup broker on a terminal: it shows the rules and asks for a yes"
	switch {
	case unit == Different:
		_, why := h.freeUnit(u)
		if !loaded {
			why += "; " + notLoaded
		}
		return different(why, otherUnitFix)
	case !loaded:
		fw := missing(notLoaded, again+"; or load them as root: nft -f "+firewallPath)
		if failed {
			fw = missing(u.file()+" failed; "+notLoaded, h.repairFile(u))
		}
		fw.rules, fw.load, fw.boot, fw.unit = file, true, !boot, u
		return fw
	case !boot && failed && other == "":
		fw := missing("the loaded rules let in "+file.say()+", but "+u.file()+" failed, so they can be gone after a restart", h.repairFile(u))
		fw.rules, fw.boot, fw.unit = file, true, u
		return fw
	case !boot:
		fw := missing("the loaded rules let in "+file.say()+", but "+u.file()+" is not enabled and active, so they can be gone after a restart", again)
		if other != "" {
			fw.step.Fix = "load " + firewallPath + " at boot, or use the other firewall"
			return fw
		}
		fw.rules, fw.boot, fw.unit = file, true, u
		return fw
	}
	s.State, s.Detail = Done, "the loaded rules let in "+file.say()+", as "+firewallPath+" says, also after a restart; other firewalls are not checked"
	return firewall{step: s, rules: file}
}

// notLoaded says that the port is open.
const notLoaded = "the rules of " + firewallPath + " are NOT loaded, so every address can reach the port of the broker, unless another firewall stops it"

// twoNames is the fix when the table has both names on this host.
const twoNames = "see \"On a host that was moved from nodkey\" in " + firewallDocs

const otherUnitFix = "look at it; the setup never replaces it. Move it away as root, run systemctl daemon-reload, then run sealtap setup broker again on a terminal"

// repairFile returns how to find out why nft or the unit does not load the
// file, and how to load it then.
func (h *Host) repairFile(u firewallUnit) string {
	see, load := "nft -c -f "+firewallPath, "nft -f "+firewallPath
	if _, err := os.Lstat(h.Root + u.path()); err == nil {
		see, load = "systemctl status "+u.short(), "systemctl restart "+u.short()
	}
	return "see why as root: " + see + "; correct " + firewallPath + " as root; then load it: " + load
}

// unitDirs are the folders with units that freeUnit looks at.
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// hasFile reports whether a folder with units has this one.
func (h *Host) hasFile(u firewallUnit) bool {
	return slices.ContainsFunc(unitDirs, func(dir string) bool {
		_, err := os.Lstat(h.Root + dir + "/" + u.file())
		return err == nil
	})
}

func (h *Host) bothUnits() bool {
	return h.hasFile(firewallUnit{oldName}) && h.hasFile(firewallUnit{userName})
}

// firewallUnit returns the unit that this host has for the rules, or the one
// that the setup makes. With both, freeUnit says so.
func (h *Host) firewallUnit() firewallUnit {
	if h.hasFile(firewallUnit{oldName}) {
		return firewallUnit{oldName}
	}
	return firewallUnit{userName}
}

func (h *Host) enabled(unit string) bool {
	out, err := h.Run("systemctl", []string{"is-enabled", "--", unit}, nil)
	return err == nil && strings.TrimSpace(string(out)) == "enabled"
}

// oldPathWorks reports whether /etc/nodkey is the link that the move left, so
// that the unit of nodkey finds the file with the rules.
func (h *Host) oldPathWorks() bool {
	old, _ := os.Stat(h.Root + oldEtc)
	now, _ := os.Stat(h.Root + etcDir)
	return os.SameFile(old, now)
}

// unitFailed reports whether systemd says that the unit of the setup failed.
func (h *Host) unitFailed(u firewallUnit) bool {
	if !h.systemdRuns() {
		return false
	}
	out, err := h.Run("systemctl", []string{"show", "--property=ActiveState", "--value", "--", u.file()}, nil)
	return err == nil && strings.TrimSpace(string(out)) == "failed"
}

// freeUnit looks at the unit of the firewall. It returns Missing when it is
// not there or the one of the setup, and else says what is wrong with it.
func (h *Host) freeUnit(u firewallUnit) (State, string) {
	if h.bothUnits() {
		return Different, "there is another unit " + (firewallUnit{userName}).file() + " next to " + u.file()
	}
	for _, dir := range unitDirs {
		path := dir + "/" + u.file()
		if _, err := os.Lstat(h.Root + path + ".d"); err == nil {
			return Different, "a drop-in in " + path + ".d changes " + u.file()
		}
		if _, err := os.Lstat(h.Root + path); err == nil && path != u.path() {
			return Different, "there is another unit " + path
		}
	}
	switch state, why := h.rootFile(u.path()); state {
	case Missing:
		if _, err := os.Lstat(h.Root + u.path()); err == nil {
			return Different, u.path() + " is a link to a file that is not there"
		}
		return Missing, ""
	case Different:
		return Different, why
	}
	if data, err := readCapped(h.Root + u.path()); err != nil || string(data) != u.text() {
		return Different, u.path() + " is not the unit of this version"
	}
	if u.name == oldName && !h.oldPathWorks() {
		return Different, u.file() + " loads " + oldFirewallPath + ", and " + oldEtc + " does not lead to " + etcDir
	}
	return Missing, ""
}

// includeRules finds the line of docs/setup.md section 9 for
// /etc/nftables.conf, also with the old path, and dropRules what can remove
// the rules after it: also another file can.
var (
	includeRules = regexp.MustCompile(`(?m)^[ \t]*include[ \t]+"/etc/(sealtap|nodkey)/firewall\.nft"`)
	dropRules    = regexp.MustCompile(`\b(?:flush|delete|destroy|include)\b`)
)

// firewallBoot reports whether the rules are loaded at boot: by the unit of
// the setup, which must be active too, so that it follows a restart of the
// nftables service; or by that service, with the line of the docs in the file
// that it loads. unit is Different when another unit has the name.
func (h *Host) firewallBoot(u firewallUnit) (ok bool, unit State) {
	if h.bothUnits() {
		return false, Different
	}
	for _, conf := range []string{"/etc/nftables.conf", "/etc/sysconfig/nftables.conf"} {
		data, err := readCapped(h.Root + conf)
		if err != nil {
			continue
		}
		at := includeRules.FindSubmatchIndex(data)
		if at == nil || dropRules.Match(data[at[1]:]) || string(data[at[2]:at[3]]) == oldName && !h.oldPathWorks() || !h.enabled("nftables.service") {
			continue
		}
		text, err := h.Run("systemctl", []string{"show", "--property=ExecStart", "--value", "--", "nftables.service"}, nil)
		if err == nil && slices.Contains(strings.FieldsFunc(string(text), func(r rune) bool { return strings.ContainsRune(" \t\n;'\"", r) }), conf) {
			return true, Done
		}
	}
	if state, _ := h.freeUnit(u); state == Different {
		return false, Different
	}
	if _, err := os.Lstat(h.Root + u.path()); err != nil {
		return false, Missing
	}
	if !h.enabled(u.file()) {
		return false, Done
	}
	if !h.systemdRuns() {
		return true, Done
	}
	out, err := h.Run("systemctl", []string{"show", "--property=ActiveState", "--value", "--", u.file()}, nil)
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
