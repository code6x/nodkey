package setup

import (
	"regexp"
	"slices"
	"strings"

	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// The firewall in the move (DESIGN.md section 15). nodkey setup broker made up
// to three things: the file /etc/nodkey/firewall.nft, the unit
// nodkey-firewall.service, which loads it at boot, and the loaded table inet
// nodkey. The move and the way back keep them, with their names, and never
// load, unload or replace a rule. They remember nothing about them either:
// what counts is what is there before the first change, and before each start.

// firewallFile returns the path of the file with the rules, or "". Between a
// rename and its link, only one of the two paths leads to it.
func (h *Host) firewallFile() string {
	for _, path := range []string{firewallPath, oldFirewallPath} {
		if h.exists(path) {
			return path
		}
	}
	return ""
}

// refuseOpenPort refuses when the setup made rules for the port of the broker
// and none are loaded, or when their file is a link, which the move can break.
// It does not compare them with the config: the move does not change it. A host
// without the file needs no nft, and a broker on a loopback address no rules.
func (h *Host) refuseOpenPort(r *refusals) {
	file := h.firewallFile()
	data, _ := readCapped(h.Root + h.configNow())
	if listen, _ := config.PeekBroker(data); file == "" || listen.Addr().IsLoopback() {
		return
	}
	if !h.isPlain(file) {
		r.add(file+" is a link, or something else than a plain file, and a link can lead nowhere when the folder gets its other name: then nothing loads the firewall rules at boot",
			"make it a plain file, as \"Make the file of the rules a plain file\" in "+firewallDocs+" says")
	}
	const noRules = ". If you do not want these rules any more, first remove them as \"Remove the firewall\" in " + firewallDocs + " says"
	if names, err := h.loadedTables(); err != nil {
		r.add("nft is missing or fails, so nobody knows whether the firewall rules in "+file+" are loaded: a broker could start with an open port",
			"see the error as root, and correct it: nft list tables inet (nft is in the package nftables)"+noRules)
	} else if len(names) == 0 {
		r.add("the firewall rules in "+file+" are not loaded, so a broker would start with an open port",
			"look at the file as root, and then load it, as \"Check the rules and load them again\" in "+firewallDocs+" says"+noRules)
	}
}

// refuseBootOrder refuses a sealtap.service that does not wait for the unit
// with the rules, such as one that a person has repaired (oldUnitLines).
func (h *Host) refuseBootOrder(r *refusals) {
	unit := firewallUnit{oldName}.file()
	if p, _ := h.show(doctor.Unit, "After"); !slices.Contains(strings.Fields(p.first("After")), unit) && h.hasUnit(unit, r) {
		r.add(doctor.Unit+" does not wait for "+unit+", so at boot the port of the broker could be open before the firewall rules are loaded",
			"as root, write the line After="+unit+" into the section [Unit] of "+unitPath+", then run systemctl daemon-reload")
	}
}

// nftFile finds the file that nft loads, in the ExecStart= of a unit.
var nftFile = regexp.MustCompile(`\s(?:-f\s*|--file[\s=])["']?([^\s;"']+)`)

// refuseNewNames refuses the way back when something loads the rules from
// /etc/sealtap at boot: after the way back, that folder is not there.
func (h *Host) refuseNewNames(r *refusals) {
	refuse := func(what string) {
		r.add(what+", and after the way back there is no "+etcDir+": the port of the broker could be open after a restart of the machine",
			"do first what \"Go back when the firewall uses the new names\" in docs/setup.md section 13 says")
	}
	if unit := (firewallUnit{userName}).file(); h.hasUnit(unit, r) {
		refuse("the unit " + unit + " is there")
	}
	p, err := h.show("nftables.service", "UnitFileState", "ExecStart")
	if err != nil {
		r.err(err, "check systemd as root")
	}
	if slices.Contains([]string{"", "disabled", "masked"}, p.first("UnitFileState")) {
		return
	}
	exec := strings.Join(p["ExecStart"], "\n")
	files := nftFile.FindAllStringSubmatch(exec, -1)
	bad := len(files) == 0 || strings.Contains(exec, etcDir+"/")
	for _, conf := range files {
		data, err := readCapped(h.Root + conf[1])
		bad = bad || err != nil || conf[1][0] != '/' || strings.Contains(cleanLines(string(data)), etcDir+"/")
	}
	if bad {
		refuse("nftables.service names " + etcDir + "/, in its ExecStart= or in the file that it loads, or this file cannot be read")
	}
}

// firewallNote says what of the firewall stays, or "" when there is nothing.
// It has not checked any of it. program is the one that the host has after
// this run.
func (h *Host) firewallNote(program string) string {
	var parts []string
	names, _ := h.loadedTables()
	for _, name := range names {
		parts = append(parts, "the loaded table inet "+name)
	}
	if file := h.firewallFile(); file != "" {
		parts = append(parts, "the file "+file)
	}
	if unit := (firewallUnit{oldName}).file(); h.hasUnit(unit, new(refusals)) {
		parts = append(parts, "the unit "+unit)
	}
	if len(parts) == 0 {
		return ""
	}
	return "the firewall of the setup stays as it is, and keeps its names: " + strings.Join(parts, ", ") + ". To check it after this, run as root: " + program + " setup broker --check"
}
