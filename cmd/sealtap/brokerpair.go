package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"sealtap.dev/sealtap/internal/broker"
	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
	"sealtap.dev/sealtap/internal/pair"
)

// sealtap broker pair (DESIGN.md section 10, "Pairing a new client"). It
// asks the running broker, over a socket that only root and the broker's
// user can use, to open a pairing, and adds the new client to the config.

// pairSocketName is the name of the socket in the directory of the audit
// log.
const pairSocketName = "pair.sock"

func pairSocketPath(cfg *config.Broker) string {
	return filepath.Join(filepath.Dir(cfg.AuditLog), pairSocketName)
}

// maxPairLine is the longest line on the socket.
const maxPairLine = 4 << 10

// pairOpen is the one line that sealtap broker pair sends.
type pairOpen struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// pairState is a line of the broker: Open first, then Pin or Error.
type pairState struct {
	Open  bool   `json:"open,omitempty"`
	Pin   string `json:"pin,omitempty"`
	Error string `json:"error,omitempty"`
}

// servePairing answers one connection on the socket. The pairing ends when
// the other side closes the connection.
func servePairing(ctx context.Context, c net.Conn, svc *broker.Service, srv broker.PairServer) {
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	send := func(st pairState) error {
		data, err := json.Marshal(st)
		if err == nil {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err = c.Write(append(data, '\n'))
		}
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReaderSize(c, maxPairLine)
	line, err := r.ReadSlice('\n')
	var req pairOpen
	if err != nil || json.Unmarshal(line, &req) != nil {
		return
	}
	code, err := pair.Parse(req.Code)
	if err != nil {
		_ = send(pairState{Error: err.Error()})
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	go func() {
		_, _ = r.ReadByte() // the other side sends nothing more: this is its end
		cancel()
	}()
	pin, err := svc.Pair(ctx, srv, req.Name, code, func() error { return send(pairState{Open: true}) })
	if err != nil {
		_ = send(pairState{Error: err.Error()})
		return
	}
	_ = send(pairState{Pin: pin.String()})
}

const brokerPairUsage = `Usage: sealtap broker pair [--config FILE] [--print] NAME

Pair a new agent machine with this broker, so that nobody copies a pin by
hand. Run it as root on the broker host, while the broker runs. It prints a
code that is valid once and for 5 minutes. On the agent machine, run
"sealtap pair --broker HOST:PORT" and give it the code. Then your phone shows
NAME and the pin of that machine's key: compare the pin with the one on the
agent machine, and tap Approve.

Then this command adds the section of the client to the config and reloads
the broker. The new client may ask for nothing until you add NAME to an
[access.*] block or to the clients of a secret or a key.

  --config FILE   the broker config (default /etc/sealtap/broker.toml)
  --print         do not change the config: print the section of the client.
                  Use it when a tool or a git repo writes the config. It is
                  on by itself when the config is a symbolic link, or when
                  the pullgate recipe writes it.

Exit codes: 0 the client is paired, 1 it is not, 64 wrong usage.
`

// pullgateBrokers are the folders of the pullgate recipe that writes the
// broker config from git. A host that was moved from nodkey can keep the
// instance with the old name.
var pullgateBrokers = []string{"/etc/pullgate-recipes/sealtap-broker", "/etc/pullgate-recipes/nodkey-broker"}

// managedConfigs are the paths of the config that this recipe writes. On a
// host that was moved, /etc/nodkey is a link to /etc/sealtap.
var managedConfigs = []string{defaultBrokerConfig, "/etc/nodkey/broker.toml"}

// isManagedConfig reports whether path is one of managedConfigs, also by
// another name of the same file.
func isManagedConfig(path string) bool {
	fi, err := os.Stat(path)
	return slices.ContainsFunc(managedConfigs, func(managed string) bool {
		other, oerr := os.Stat(managed)
		return path == managed || err == nil && oerr == nil && os.SameFile(fi, other)
	})
}

// pullgateWritesConfig reports whether one of these folders is there. When
// it cannot tell, it says yes: then the config stays as it is.
func pullgateWritesConfig(folders []string) bool {
	return slices.ContainsFunc(folders, func(dir string) bool {
		_, err := os.Stat(dir)
		return !errors.Is(err, fs.ErrNotExist)
	})
}

// runBrokerPair runs sealtap broker pair.
func runBrokerPair(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sealtap broker pair", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", defaultBrokerConfig, "the broker config")
	printOnly := flags.Bool("print", false, "print the section only")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, brokerPairUsage)
			return exitOK
		}
		return parseErrorCode(stderr, "broker pair", err)
	}
	if flags.NArg() != 1 {
		return usageFail(stderr, "broker pair", "give the name of the new machine, such as laptop, after the options")
	}
	name := flags.Arg(0)
	no := func(msg string) int {
		_, _ = fmt.Fprintf(stderr, "sealtap broker pair: %s\n", claim.Line(msg, 1500))
		return exitFailure
	}
	if os.Getenv("CREDENTIALS_DIRECTORY") == "" { // as in sealtap broker reload
		_ = os.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/"+doctor.Unit)
	}
	cfg, err := config.ReadBroker(*path)
	if err != nil {
		return no(err.Error() + "; fix the config, then run sealtap broker reload")
	}
	st, uid, err := readReloadStatus(reloadStatusPath(cfg))
	if err != nil {
		return no(err.Error())
	}
	if st.ConfigSHA256 != cfg.Sum {
		return no("the broker does not use the config that is in " + *path + " now; run sealtap broker reload first (or restart " +
			"the broker), so that this command adds only the new client")
	}
	if fi, err := os.Lstat(*path); err != nil || !fi.Mode().IsRegular() {
		*printOnly = true
	}
	if isManagedConfig(*path) && pullgateWritesConfig(pullgateBrokers) {
		*printOnly = true
	}
	if tmp := *path + pairTempSuffix; !*printOnly {
		if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
			return no("the file " + tmp + " of an earlier run that was cut off is there; remove it as root, then run this command again")
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	pin, err := askPairing(ctx, pairSocketPath(cfg), uid, name, func(code pair.Code) {
		_, _ = fmt.Fprintf(stdout, "The code, valid once and for 5 minutes: %s\n\n"+
			"On the machine %s, run this and give it the code:\n  sealtap pair --broker %s\n\n"+
			"(Use the address at which that machine reaches this host.) Then compare the pin on your phone with the one\n"+
			"on that machine, and tap Approve only if they are the same.\n", code.Reveal(), name, cfg.Listen)
	})
	if err != nil {
		return no(err.Error())
	}
	section := clientSection(name, pin)
	if *printOnly {
		_, _ = fmt.Fprintf(stdout, "\nApproved. This command does not change the config. Add this section to it, then reload the broker:\n\n%s", section)
		return exitOK
	}
	if err := addClient(*path, cfg, name, pin, section, func() error {
		var out, errOut bytes.Buffer
		if runBrokerReload([]string{"--config", *path}, &out, &errOut) != exitOK {
			return errors.New(strings.TrimSpace(errOut.String()))
		}
		return nil
	}); errors.Is(err, errStillAdded) {
		return no(err.Error() + "; check the new section of " + name + " at the end of the file, fix what the broker says, then run " +
			"sealtap broker reload, or remove the section first if you do not want this client")
	} else if err != nil {
		return no(err.Error() + "; " + name + " was approved, but it is not in the config. To add it by hand, put " +
			strings.ReplaceAll(strings.TrimSpace(section), "\n", " and the line ") + " into the config and run sealtap broker reload")
	}
	_, _ = fmt.Fprintf(stdout, "\nPaired: the config %s has the client %s now, and the broker uses it.\n"+
		"It may ask for nothing yet: add %q to an [access.*] block or to the clients of a secret or a key "+
		"(docs/setup.md section 7).\n", *path, name, name)
	return exitOK
}

// clientSection is the section of a new client. The name is always quoted:
// it can hold a dot.
func clientSection(name string, pin config.Pin) string {
	return fmt.Sprintf("[client.%q]\npin = %q\n", name, pin.String())
}

// askPairing asks the broker, whose user is uid, to open a pairing. It
// calls show with the code once the pairing is open.
func askPairing(ctx context.Context, socket string, uid uint32, name string, show func(pair.Code)) (config.Pin, error) {
	code, err := pair.New()
	if err != nil {
		return config.Pin{}, err
	}
	c, err := dialPairSocket(socket, uid)
	if err != nil {
		return config.Pin{}, err
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(pair.Life + 30*time.Second))
	data, err := json.Marshal(pairOpen{Name: name, Code: code.Reveal()})
	if err != nil {
		return config.Pin{}, err
	}
	if _, err := c.Write(append(data, '\n')); err != nil {
		return config.Pin{}, errPairSocket
	}
	r := bufio.NewReaderSize(c, maxPairLine)
	for shown := false; ; {
		line, err := r.ReadSlice('\n')
		var st pairState
		if err != nil || json.Unmarshal(line, &st) != nil {
			if ctx.Err() != nil {
				return config.Pin{}, errors.New("stopped; the code is not valid any more")
			}
			return config.Pin{}, errPairSocket
		}
		switch {
		case st.Error != "":
			return config.Pin{}, errors.New(st.Error)
		case st.Open && !shown:
			shown = true
			show(code)
		case shown && st.Pin != "":
			return config.ParsePin(st.Pin)
		default:
			return config.Pin{}, errPairSocket
		}
	}
}

var errPairSocket = errors.New("the broker ended the pairing without an answer; its journal says why (journalctl -u sealtap)")

// errStillAdded: the new section is still in the config after a reload that
// failed.
var errStillAdded = errors.New("the config may still have the new section")

// pairTempSuffix is the end of the name of the new file next to the config.
const pairTempSuffix = ".sealtap-pair"

// addClient adds section to the config at path, which the broker uses as
// cfg, and calls reload. The new file must differ from the old one in this
// one client only. When the reload fails, the old file comes back.
func addClient(path string, cfg *config.Broker, name string, pin config.Pin, section string, reload func() error) error {
	old, err := config.ReadConfigFile(path)
	if err != nil {
		return err
	}
	text := append(bytes.TrimRight(bytes.Clone(old), "\n"), "\n\n"+section...)
	if err := swapConfig(path, cfg.Sum, text, func(next *config.Broker) error {
		changes := config.Diff(cfg, next)
		if len(changes) != 1 || next.Clients[name].Pin != pin || len(next.Clients) != len(cfg.Clients)+1 {
			return errors.New("the config with the new section would change more than this one client")
		}
		return nil
	}); err != nil {
		return err
	}
	rerr := reload()
	if rerr == nil {
		return nil
	}
	next, err := config.ReadBroker(path)
	if err == nil {
		err = swapConfig(path, next.Sum, old, func(back *config.Broker) error {
			if back.Sum != cfg.Sum || next.Clients[name].Pin != pin {
				return errors.New("the config changed")
			}
			return nil
		})
	}
	if err != nil {
		return fmt.Errorf("%w; the old config is not back (%w): %w", rerr, err, errStillAdded)
	}
	// The reload can fail after the broker took the config, such as when it
	// answers too late. So it must load the old one again.
	if err := reload(); err != nil {
		return fmt.Errorf("%w; the old config is back, but the broker may still use the new client: restart it "+
			"(systemctl restart sealtap), as root", rerr)
	}
	return fmt.Errorf("%w; the old config is back, and the broker uses it", rerr)
}

// swapConfig puts text into the config at path: into a new file next to
// it with the same owner and mode, which it checks, then renames. It
// refuses when the file at path does not have the SHA-256 sum any more.
func swapConfig(path, sum string, text []byte, check func(*config.Broker) error) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	tmp := path + pairTempSuffix
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600) //nolint:gosec // G304: next to the config that root named.
	if err != nil {
		return fmt.Errorf("cannot make a new file next to the config: %w; run this as root, and remove %s if it is left over", err, tmp)
	}
	defer func() { _ = os.Remove(tmp) }()
	err = copyOwner(f, fi)
	if err == nil {
		err = f.Chmod(fi.Mode().Perm())
	}
	if err == nil {
		_, err = f.Write(text)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("cannot write the new config: %w", err)
	}
	next, err := config.ReadBroker(tmp)
	if err != nil {
		return err
	}
	if err := check(next); err != nil {
		return err
	}
	if now, err := config.ReadBroker(path); err != nil || now.Sum != sum {
		return errors.New("the config changed in the meantime")
	}
	return os.Rename(tmp, path)
}
