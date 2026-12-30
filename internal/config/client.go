package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ClientConfig is the client config, such as ~/.config/sealtap/client.toml.
type ClientConfig struct {
	Broker    string // the broker's address, host:port
	BrokerPin Pin    // the broker's TLS key
	TLSKey    string // the client's TLS private key; expanded and absolute
}

// clientFile is the client config as it is written.
type clientFile struct {
	Broker    string `toml:"broker"`
	BrokerPin string `toml:"broker_pin"`
	TLSKey    string `toml:"tls_key"`
}

// LoadClient reads the client config file at path and checks it. It reads
// the file with ReadConfigFile, as the broker reads its config: broker_pin
// is the client's only trust in the broker, so others must not be able to
// change it. It also checks the TLS key file with CheckPrivateFile; read
// that file later with ReadPrivateFile, never by path.
func LoadClient(path string) (*ClientConfig, error) {
	data, err := ReadConfigFile(path)
	if err != nil {
		if missing, ok := errors.AsType[*fs.PathError](err); ok && errors.Is(err, fs.ErrNotExist) && hasDeadLink(path) {
			// The error is not fs.ErrNotExist: to make a new config is not
			// the fix.
			return nil, fmt.Errorf("config %s: a link in this path leads to %s, which is not there; correct the link "+
				"(docs/setup.md, section 11 \"A client on the agent machine\")", path, missing.Path)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("config: %w; make the client config as in docs/setup.md, section 11 \"A client on the agent machine\"", err)
		}
		return nil, fmt.Errorf("config: %w", err) // the error names the path
	}
	var f clientFile
	if err := decode(data, &f); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	c, err := newClientConfig(&f)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if err := CheckPrivateFile(c.TLSKey); err != nil {
		return nil, fmt.Errorf("config %s: tls_key: %w", path, err)
	}
	return c, nil
}

// hasDeadLink reports whether a directory on the way to path, or path
// itself, is a symbolic link whose target is not there. A link that leads to
// something, such as a home directory behind a link, or /var on macOS, does
// not count. It only looks at names, and only the text of an error depends
// on it.
func hasDeadLink(path string) bool {
	for i := 1; i <= len(path); i++ {
		if (i < len(path) && path[i] != filepath.Separator) || path[i-1] == filepath.Separator {
			continue // no end of a part
		}
		fi, err := os.Lstat(path[:i])
		if err != nil {
			return false // the first part that is not there is no link
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if _, err := os.Stat(path[:i]); errors.Is(err, fs.ErrNotExist) {
				return true
			}
		}
	}
	return false
}

func newClientConfig(f *clientFile) (*ClientConfig, error) {
	if f.Broker == "" {
		return nil, errors.New("broker: is missing")
	}
	if f.BrokerPin == "" {
		return nil, errors.New("broker_pin: is missing")
	}
	pin, err := ParsePin(f.BrokerPin)
	if err != nil {
		return nil, fmt.Errorf("broker_pin: %w", err)
	}
	key, err := parsePath("", "tls_key", f.TLSKey)
	if err != nil {
		return nil, err
	}
	return &ClientConfig{Broker: f.Broker, BrokerPin: pin, TLSKey: key}, nil
}

// CleanAddress reports whether addr has only characters of a host and a
// port, so that it can go into a config file as it is.
func CleanAddress(addr string) bool {
	return addr != "" && len(addr) <= 300 && strings.Trim(addr, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]%") == ""
}
