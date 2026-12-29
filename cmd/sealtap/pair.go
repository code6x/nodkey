package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/client"
	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/pair"
	"sealtap.dev/sealtap/internal/transport"
)

const pairUsage = `Usage: sealtap pair --broker HOST:PORT [--config FILE] [--key FILE]

Pair this machine with a broker, so that nobody copies a pin by hand. First
run "sealtap broker pair NAME" as root on the broker host: it prints a code.
This command asks for the code on the terminal, or reads it from stdin. It
makes the TLS key of this machine if there is none, and prints its pin. The
phone shows a pin too: tap Approve only if it is the same.

Then it writes the client config, with the address and the pin of the
broker. It never replaces a config.

  --broker HOST:PORT  the address of the broker, such as 192.0.2.10:7743
  --config FILE       the client config to write (default
                      ~/.config/sealtap/client.toml, or the same file in the
                      old folder ~/.config/nodkey when the files of this
                      client are there; it never uses both folders)
  --key FILE          the TLS key (default client.key next to the config)

Exit codes: 0 paired, 1 not paired, 64 wrong usage.
`

// runPair runs sealtap pair.
func runPair(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("sealtap pair", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	addr := flags.String("broker", "", "the address")
	path := flags.String("config", "", "the client config")
	key := flags.String("key", "", "the TLS key")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, pairUsage)
			return exitOK
		}
		return parseErrorCode(stderr, "pair", err)
	}
	if flags.NArg() > 0 {
		return usageFail(stderr, "pair", "unexpected argument; never give the code as an argument, the command asks for it")
	}
	if _, port, err := net.SplitHostPort(*addr); err != nil || port == "" || !config.CleanAddress(*addr) {
		return usageFail(stderr, "pair", `give --broker HOST:PORT, such as --broker 192.0.2.10:7743`)
	}
	no := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "sealtap pair: %s\n", claim.Line(err.Error(), 1200))
		return exitFailure
	}
	if *path == "" {
		var err error
		if *path, err = client.ConfigPath(); err != nil {
			return no(err)
		}
	}
	var err error
	if *path, err = filepath.Abs(*path); err != nil {
		return no(err)
	}
	if *key == "" {
		*key = filepath.Join(filepath.Dir(*path), "client.key")
	}
	if *key, err = filepath.Abs(*key); err != nil {
		return no(err)
	}
	have, err := pairedConfig(*path, *addr, *key)
	if err != nil {
		return no(err)
	}
	cert, pin, err := pairKey(*path, *key)
	if err != nil {
		return no(err)
	}
	_, _ = fmt.Fprintf(stdout, "The pin of this machine's key: %s\n", pin)
	code, err := readPairCode(stdin)
	if err != nil {
		return no(err)
	}
	_, _ = fmt.Fprintf(stdout, "Now your phone shows a pin. Tap Approve only if it is the pin above.\n")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx, cancel2 := context.WithTimeout(ctx, pair.Life+10*time.Second)
	defer cancel2()
	broker, ans, err := transport.SendPair(ctx, *addr, cert, func(b config.Pin) ([]byte, error) {
		if have != nil && have.BrokerPin != b {
			return nil, errOtherBroker
		}
		return code.ClientProof(pin, b), nil
	})
	var refused *transport.PairError
	switch {
	case errors.Is(err, errOtherBroker):
		return no(fmt.Errorf("the config %s has another broker_pin than the key that answers at %s, so nothing was sent. If the broker "+
			"has a new key, move that file away and run this command again; the code is still valid. If not, find out what answers there", *path, *addr))
	case errors.As(err, &refused) && refused.Status == http.StatusNotFound:
		return no(fmt.Errorf("the answer at %s is HTTP 404: if this is your broker, the key %s is in its config already, and the "+
			"code is still valid. For a second name, give a new key with --key FILE and --config FILE; to write only the client config, "+
			"see \"By hand\" in docs/setup.md section 11. If the phone asks now, tap Deny", *addr, *key))
	case errors.As(err, &refused) && refused.Status != http.StatusForbidden:
		return no(fmt.Errorf("the answer at %s is HTTP %d, not one of a pairing: check the address, and read the journal of the broker "+
			"(journalctl -u sealtap). If the phone asks now, tap Deny", *addr, refused.Status))
	case errors.As(err, &refused):
		return no(errors.New("the broker refused the pairing: the code is wrong, used up or too old, or it was not approved. If the " +
			"phone asks now, tap Deny: someone else used the code. For a new code, run sealtap broker pair NAME again on the broker host"))
	case err != nil:
		// The error may hold text of the other side, which is not proven.
		return no(errors.New("cannot reach a broker that waits for a pairing at " + *addr + ", or it ended the connection: check the " +
			"address, and that sealtap broker pair still waits on the broker host. If the phone asks now, tap Deny: someone else used the code"))
	case !code.Equal(ans.Proof, code.BrokerProof(pin, broker, ans.Name)):
		return no(errors.New("the other side did not prove that it is the broker with this code, so nothing was written; check the " +
			"address, and find out what answers there. If the phone asks now, tap Deny"))
	}
	if have == nil {
		err = writeClientConfig(*path, *addr, *key, broker)
	}
	if err != nil {
		return no(err)
	}
	_, _ = fmt.Fprintf(stdout, "Paired as %s; the config is %s.\nIt works when sealtap broker pair on the broker host says "+
		"that it is done. Then check it here: sealtap doctor\nIf that command says something else, or if you did not tap "+
		"Approve, someone else has the code: delete the config here.\n", claim.Line(ans.Name, 64), *path)
	return exitOK
}

// errOtherBroker: the config that is there pins another broker key.
var errOtherBroker = errors.New("another broker")

// pairedConfig returns the config at path when it is of this broker and
// key already, such as after a pairing that failed at the end on the broker
// host; nil when there is none; and an error for any other file.
func pairedConfig(path, addr, key string) (*config.ClientConfig, error) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // no config is the usual case.
	}
	c, err := config.LoadClient(path)
	if err != nil {
		return nil, err
	}
	if c.Broker != addr || c.TLSKey != key {
		return nil, fmt.Errorf("the client config %s is there already, for another broker or key; this command never replaces it: "+
			"give --config FILE for a second broker, or move the file away", path)
	}
	return c, nil
}

// pairKey loads the key at key, or makes it.
func pairKey(path, key string) (tls.Certificate, config.Pin, error) {
	for _, dir := range []string{filepath.Dir(path), filepath.Dir(key)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return tls.Certificate{}, config.Pin{}, fmt.Errorf("cannot make the directory of the config or the key: %w; "+
				"check that this path is a folder, not a link that leads nowhere, and that you may write there", err)
		}
	}
	if _, err := os.Lstat(key); errors.Is(err, fs.ErrNotExist) {
		if _, err := transport.GenerateKeyFile(key); err != nil {
			return tls.Certificate{}, config.Pin{}, err
		}
	}
	cert, err := transport.LoadKeyFile(key)
	if err != nil {
		return tls.Certificate{}, config.Pin{}, err
	}
	return cert, transport.PinOf(cert.Leaf), nil
}

// readPairCode asks for the code on the terminal, hidden, or reads one
// line of stdin.
func readPairCode(stdin io.Reader) (pair.Code, error) {
	var line []byte
	if tty, ok := stdin.(*os.File); ok && isTerminal(tty) {
		c, err := openConsole(tty, os.Exit)
		if err != nil {
			return pair.Code{}, err
		}
		line, err = c.ask("The code from sealtap broker pair, hidden: ", true)
		c.close()
		if err != nil {
			return pair.Code{}, errors.New("there was no code; run the command again")
		}
	} else {
		s, _ := bufio.NewReader(io.LimitReader(stdin, 256)).ReadString('\n')
		line = []byte(s)
	}
	return pair.Parse(string(line))
}

// writeClientConfig writes a new client config and loads it again.
func writeClientConfig(path, addr, key string, broker config.Pin) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o600) //nolint:gosec // G304: the path that the user chose.
	if err != nil {
		return fmt.Errorf("cannot write the client config: %w", err)
	}
	_, err = fmt.Fprintf(f, "# Written by sealtap pair.\nbroker = %q\nbroker_pin = %q\ntls_key = %q\n", addr, broker.String(), key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		var c *config.ClientConfig
		if c, err = config.LoadClient(path); err == nil && (c.Broker != addr || c.BrokerPin != broker || c.TLSKey != key) {
			err = errors.New("the new client config does not read back as it was written; use a path with plain letters")
		}
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
