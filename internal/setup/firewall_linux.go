package setup

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/code6x/nodkey/contrib/systemd"
)

// maxAgents is the most agent machines that the setup asks for.
const maxAgents = 64

// makeFirewall offers the firewall rules for the broker port, and loads them
// after a yes. It changes nothing when there are other rules in the file or in
// the table, when ufw or firewalld is active, or when the running broker can
// use another config than the saved one: the check says that.
func (h *Host) makeFirewall(say func(string)) error {
	cfg, _ := h.checkConfig()
	if cfg == nil {
		return nil
	}
	fw := h.lookFirewall(cfg)
	r := fw.rules
	switch {
	case fw.ask:
		say("A firewall for port " + strconv.Itoa(int(cfg.Listen.Port())) + " of the broker (nftables): only the agent machines reach it. The rules do not touch another port, such as that of SSH. They are for this port on every address of this machine.")
		var err error
		if r.agents, err = h.askAgents(cfg.Listen.Addr(), say); err != nil {
			return err
		}
		if len(r.agents) == 0 {
			say("no firewall rules were made")
			return nil
		}
		r.port = cfg.Listen.Port()
	case !fw.load && !fw.boot:
		return nil
	}
	say("The rules, for " + firewallPath + ":")
	for line := range strings.Lines(r.table()) {
		say(strings.TrimRight(line, "\n"))
	}
	next := "The setup loads the rules now."
	if fw.ask || fw.boot {
		next = "The setup loads the rules now, and makes and starts the unit " + firewallUnitName + ", which loads them at boot."
	}
	say("A machine that is not in this list cannot reach the broker any more, also an agent machine that works now. " + next)
	if yes, err := h.yes("Load these rules? They let in " + r.say() + "."); err != nil || !yes {
		if err == nil {
			say("nothing about the firewall was changed")
		}
		return err
	}
	// The person took some time: look again, so that nothing that came
	// meanwhile is replaced, and the rules are for the config that is there now.
	const meanwhile = " changed while the setup asked, so it changed nothing; fix: run the setup again"
	if now, _ := h.checkConfig(); now == nil || now.Sum != cfg.Sum {
		return errors.New("firewall: the config of the broker" + meanwhile)
	}
	if now := h.lookFirewall(cfg); now.ask != fw.ask || now.load != fw.load || now.boot != fw.boot || !now.rules.equal(fw.rules) {
		return errors.New("firewall: the rules on this machine, or the config of the running broker," + meanwhile)
	}
	if fw.ask {
		// nft reads them from its stdin, so rules that it refuses are in no file.
		if _, err := h.Run("nft", []string{"-c", "-f", "-"}, []byte(r.file())); err != nil {
			return errors.New("firewall: nft -c refuses the rules, so none were written or loaded; fix: write them by hand, " +
				"and see what nft -c -f says about them as root; see " + firewallDocs)
		}
		if err := h.writeFile(firewallPath, []byte(r.file()), 0o644, false); err != nil {
			return err
		}
		say("wrote the firewall rules " + firewallPath)
	}
	if fw.ask || fw.load {
		if err := h.loadFirewall(r); err != nil {
			return err
		}
		say("loaded the firewall rules: they let in " + r.say())
	}
	if !fw.ask && !fw.boot {
		return nil
	}
	return h.enableFirewall(say)
}

var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// askAgents asks for the address of each agent machine, one by one.
func (h *Host) askAgents(listen netip.Addr, say func(string)) ([]netip.Addr, error) {
	var agents []netip.Addr
	kind := "IPv4"
	if listen.Is6() {
		kind = "IPv6"
	}
	wrong := 0
	for len(agents) < maxAgents {
		question := "Address of the first agent machine, as the broker sees it (Enter for no rules): "
		if len(agents) > 0 {
			question = "Address of the next agent machine (Enter when there is no other): "
		}
		line, err := h.Line(question)
		if err != nil {
			return nil, err
		}
		if line = strings.TrimSpace(line); line == "" {
			return agents, nil
		}
		a, err := netip.ParseAddr(line)
		zone := a.Zone()
		a = a.Unmap()
		if err != nil || zone != "" || a == broadcast || a.Is6() != listen.Is6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			if wrong++; wrong == maxTries {
				return nil, errors.New("firewall: no address of an agent machine, so no rules were made; run the setup again")
			}
			say("this is not one " + kind + " address of a machine; the broker has an " + kind + " address, so give that of the agent machine in the same network, with no range and no port")
			continue
		}
		if !slices.Contains(agents, a) {
			agents = append(agents, a)
			slices.SortFunc(agents, netip.Addr.Compare)
		}
	}
	say("these are " + strconv.Itoa(maxAgents) + " machines, the most that the setup asks for; add others to the file later")
	return agents, nil
}

// loadFirewall loads the file and looks whether nft has its rules then. nft
// takes the whole file or nothing.
func (h *Host) loadFirewall(r rules) error {
	see := "; fix: see what this says as root: nft -f " + firewallPath + "; then run the setup again; see " + firewallDocs
	if _, err := h.Run("nft", []string{"-c", "-f", firewallPath}, nil); err != nil {
		return errors.New("firewall: nft -c refuses " + firewallPath + ", so the rules are not loaded" + see)
	}
	if _, err := h.Run("nft", []string{"-f", firewallPath}, nil); err != nil {
		return errors.New("firewall: nft did not load " + firewallPath + ", so the port of the broker has no rules" + see)
	}
	out, err := h.Run("nft", []string{"list", "table", "inet", "nodkey"}, nil)
	if now, ok := parseTable(string(out)); err != nil || !ok || !now.equal(r) {
		return errors.New("firewall: the loaded table inet nodkey is not as " + firewallPath + " says; fix: compare it as root with nft list table inet nodkey; see " + firewallDocs)
	}
	return nil
}

// enableFirewall makes the unit that loads the rules at boot. A unit that is
// there is the one of this version: lookFirewall checked it.
func (h *Host) enableFirewall(say func(string)) error {
	if _, err := readCapped(h.Root + firewallUnitPath); err != nil {
		if err := h.writeFile(firewallUnitPath, []byte(systemd.FirewallUnit), 0o644, false); err != nil {
			return err
		}
		say("wrote the unit " + firewallUnitPath)
	}
	args := []string{"enable", "--", firewallUnitName}
	if h.systemdRuns() {
		if err := h.reloadSystemd(); err != nil {
			return err
		}
		// Started, so that it loads the rules again when nftables.service
		// starts again.
		args = []string{"enable", "--now", "--", firewallUnitName}
	}
	if _, err := h.Run("systemctl", args, nil); err != nil {
		return errors.New("firewall: the rules are loaded now, but systemctl cannot enable or start " + firewallUnitName +
			", so they may be gone after a restart; fix: see as root what this says: systemctl " + strings.Join(args, " ") + "; then run the setup again; see " + firewallDocs)
	}
	say("the unit " + firewallUnitName + " loads the rules at boot")
	return nil
}
