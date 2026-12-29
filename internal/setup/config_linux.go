package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"sealtap.dev/sealtap/internal/config"
)

// listenPort is the port of the broker in the docs.
const listenPort = 7743

const (
	knownHostsPath = etcDir + "/known_hosts"
	auditPath      = stateDir + "/audit.jsonl"
)

// checkCommand checks the config as the user of the broker: the check
// refuses files of that user when root runs it.
const checkCommand = "runuser -u " + userName + " -- sealtap broker check"

// FirstConfig is what the setup knows for the first config.
type FirstConfig struct {
	Listen     netip.AddrPort
	UserID     int64
	ClientName string     // "" when there is no client yet
	ClientPin  config.Pin // of ClientName
	BWS        bool       // the store main, of type bws
}

// clientNamePattern is the rule of a client name, as in package config.
var clientNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Text returns the config file.
func (c FirstConfig) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, `# The config of the sealtap broker, begun by sealtap setup broker.
# docs/setup.md section 7 explains each section. After a change, run as
# root: %s
# and then: sealtap broker reload

listen = "%s"
tls_key = "${CREDENTIALS_DIRECTORY}/%s"
audit_log = "%s"
known_hosts = "%s"

[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/%s"
user_id = %d

`, checkCommand, c.Listen, tlsKeyName, auditPath, knownHostsPath, telegramTokenName, c.UserID)
	client := c.ClientName
	if client == "" {
		client = "laptop"
		b.WriteString(`# Still to do: one section for each agent machine, with the pin that
# sealtap keygen prints there. When the broker runs, sealtap broker pair NAME
# adds it for you.
#[client.laptop]
#pin = "sha256:..."

#[access.laptop]
#clients = ["laptop"]
#ask = "always"

`)
	} else {
		fmt.Fprintf(&b, `[client.%q]
pin = "%s"

# These machines, this rule.
[access.%q]
clients = [%q]
ask = "always"

`, client, c.ClientPin, client, client)
	}
	if c.BWS {
		fmt.Fprintf(&b, `[store.%s]
type = "bws"
program = "%s"
token_file = "${CREDENTIALS_DIRECTORY}/%s"

`, bwsStoreName, bwsPath, bwsTokenName)
	} else {
		b.WriteString("# Still to do: a store, such as [store.main] (docs/setup.md section 5).\n\n")
	}
	fmt.Fprintf(&b, `# Still to do: one section for each secret that an agent may ask for.
#[secret.github-token]
#store = "%s"
#id = "..."
#access = [%q]
`, bwsStoreName, client)
	return b.String()
}

// makeConfig writes the first config. It asks for what it needs.
func (h *Host) makeConfig(say func(string)) error {
	var c FirstConfig
	var err error
	if c.UserID, err = h.findApprover(say); err != nil {
		return err
	}
	if c.UserID == 0 {
		say("the config was not written: it needs the user ID of the approver; run the setup again when the bot is ready")
		return nil
	}
	if c.Listen, err = h.askListen(say); err != nil {
		return err
	}
	if c.ClientName, c.ClientPin, err = h.askClient(say); err != nil {
		return err
	}
	// checkCommand needs the folder of the audit log before the first start.
	if _, err = h.makeState(); err != nil {
		return err
	}
	_, err = os.Lstat(h.Root + defaultCredPath(bwsTokenName))
	c.BWS = err == nil
	if _, err := os.Lstat(h.Root + knownHostsPath); errors.Is(err, fs.ErrNotExist) {
		// Empty: no SSH hosts yet.
		if err := h.writeFile(knownHostsPath, nil, 0o644, false); err != nil {
			return err
		}
		say("made the file " + knownHostsPath + ", empty: there are no SSH hosts yet")
	}
	path := h.Doctor.ConfigPath
	if err := h.writeFile(path, []byte(c.Text()), 0o644, false); err != nil {
		return err
	}
	if _, err := h.Doctor.ReadConfig(h.Root + path); err != nil {
		return errors.New("the new config does not load: " + err.Error())
	}
	say("wrote the config " + path)
	say("Still to add there: " + strings.Join(c.missing(), ", ") + ". Then run as root: " + checkCommand)
	return nil
}

// missing says what the config needs before it is of use.
func (c FirstConfig) missing() []string {
	var m []string
	if c.ClientName == "" {
		m = append(m, "a [client.NAME] section with the pin of each agent machine, and an [access.NAME] block")
	}
	if !c.BWS {
		m = append(m, "a [store.NAME] section")
	}
	return append(m, "a [secret.NAME] section for each secret")
}

// askListen asks for the address of the broker: one of this machine.
func (h *Host) askListen(say func(string)) (netip.AddrPort, error) {
	var own []netip.Addr
	for _, a := range h.Addresses() {
		if a = a.Unmap(); !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified() {
			own = append(own, a)
		}
	}
	names := make([]string, len(own))
	for i, a := range own {
		names[i] = a.String()
	}
	if len(own) == 0 {
		return netip.AddrPort{}, errors.New("this machine has no address on a network; set up the private network, then run the setup again")
	}
	say("The broker listens on one address of this machine, on your private network only. This machine has: " + strings.Join(names, ", "))
	for range maxTries {
		a, err := h.Line("Address for the broker (port " + strconv.Itoa(listenPort) + "): ")
		if err != nil {
			return netip.AddrPort{}, err
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil || !slices.Contains(own, addr.Unmap()) {
			say("this is not one of these addresses")
			continue
		}
		addr = addr.Unmap()
		if !addr.IsPrivate() && !sharedNet.Contains(addr) {
			ok, err := h.yes(addr.String() + " is a public address: everyone on the internet could reach the port of the broker. Use it all the same?")
			if err != nil {
				return netip.AddrPort{}, err
			}
			if !ok {
				continue
			}
		}
		return netip.AddrPortFrom(addr, listenPort), nil
	}
	return netip.AddrPort{}, errors.New("no address for the broker; run the setup again")
}

// sharedNet is the range of many VPNs (RFC 6598).
var sharedNet = netip.MustParsePrefix("100.64.0.0/10")

// askClient asks for the first agent machine. The name is "" when the
// person has none yet.
func (h *Host) askClient(say func(string)) (string, config.Pin, error) {
	say("On the agent machine, sealtap keygen makes the key of the client and prints its pin (docs/setup.md section 11). Or press Enter now, and use sealtap broker pair once the broker runs: it copies the pins for you.")
	for range maxTries {
		name, err := h.Line("Name of the first agent machine, such as laptop (Enter to add it later): ")
		if err != nil {
			return "", config.Pin{}, err
		}
		if name = strings.TrimSpace(name); name == "" {
			return "", config.Pin{}, nil
		}
		if !clientNamePattern.MatchString(name) {
			say("a name has letters, digits, \".\", \"_\" and \"-\" only")
			continue
		}
		text, err := h.Line("Pin of its key (sha256:...): ")
		if err != nil {
			return "", config.Pin{}, err
		}
		pin, err := config.ParsePin(strings.TrimSpace(text))
		if err != nil {
			say("this is not a pin: copy the whole line that sealtap keygen printed")
			continue
		}
		return name, pin, nil
	}
	return "", config.Pin{}, errors.New("no client; run the setup again")
}
