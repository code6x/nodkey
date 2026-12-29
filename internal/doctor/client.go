package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"sealtap.dev/sealtap/internal/release"
	"sealtap.dev/sealtap/internal/version"
)

// probeTimeout bounds the call to the broker, and lookupTimeout the call
// to GitHub.
const (
	probeTimeout  = 15 * time.Second
	lookupTimeout = 10 * time.Second
)

// Prober is the broker of a client config: *client.Broker.
type Prober interface {
	Probe(ctx context.Context, own string) (keys int, warnings []string, err error)
}

// ClientEnv is what the client checks use. Tests use fakes, so that no
// test needs the network, ssh or a home directory.
type ClientEnv struct {
	Version string // this sealtap's version
	// Lookup asks GitHub for the newest release. Nil means --offline.
	Lookup     func(ctx context.Context, own version.Release) (release.Info, error)
	ConfigPath string // the client config; "" when the home directory is not known
	// ConfigFrom says what chose ConfigPath: "--config", "SEALTAP_CONFIG",
	// its old name "NODKEY_CONFIG", or "the default file"
	// (client.ConfigSource).
	ConfigFrom string
	// ConfigNote is one line about another client config that a variable
	// names, and that sealtap does not use, or "". It holds only fixed text
	// and paths.
	ConfigNote string
	// UnusedConfig is the path of the default client config in the old
	// folder when sealtap does not use it, or "" (client.UnusedConfig).
	UnusedConfig string
	// ConfigErr is set when --config or a variable gave a path that cannot
	// be used, such as a relative path. ConfigPath is "" then.
	ConfigErr  error
	Load       func(path string) (Prober, error) // client.Load
	SSHVersion func() (string, error)            // the output of ssh -V
	Getenv     func(string) string
	Lstat      func(string) (fs.FileInfo, error)
	// Socket is the default socket of sealtap ssh-agent; "" when it is not
	// known. SocketText is how a person writes it in a shell.
	Socket     string
	SocketText string
	// OldSocket is the default socket of the old name, nodkey; "" when
	// sealtap ssh-agent does not serve one.
	OldSocket string
}

// ClientChecks returns the checks of sealtap doctor on a client.
func ClientChecks(ctx context.Context, env ClientEnv) []Check {
	var broker Prober
	var warnings []string
	return []Check{
		{Name: "version", Run: func() (string, *Problem) { return checkVersion(ctx, env) }},
		{Name: "config", Run: func() (string, *Problem) {
			var p *Problem
			broker, p = loadClient(env)
			if p != nil {
				return "", p
			}
			return env.ConfigPath + configFrom(env, true), nil
		}},
		{Name: "broker", Needs: []string{"config"}, Run: func() (string, *Problem) {
			ctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			keys, w, err := broker.Probe(ctx, env.Version)
			warnings = w
			var refused interface{ Paused() bool }
			if errors.As(err, &refused) && refused.Paused() {
				return "", &Problem{
					What: "the broker answers, but it is paused",
					Why:  "an approver paused it from the phone, so it refuses every request",
					Fix:  "ask the first approver to send /resume to the bot in Telegram, once it is safe (with ntfy: put [telegram] back into the broker config first)",
					Docs: "DESIGN.md section 8, \"The pause\"",
				}
			}
			if err != nil {
				return "", &Problem{
					What: err.Error(),
					Why:  "sealtap run, ssh-agent, ssh-grant and preapprove need the broker",
					Fix: "check that the broker runs (systemctl status sealtap on the broker host, or nodkey for a " +
						"broker with the old name), " +
						"broker and broker_pin in the client config, and that the pin of this client's " +
						"TLS key is in the broker config",
					Docs: "docs/setup.md section 14",
				}
			}
			return "the broker answers; SSH keys for this client: " + strconv.Itoa(keys), nil
		}},
		{Name: "broker version", Needs: []string{"broker"}, Run: func() (string, *Problem) {
			if len(warnings) > 0 {
				return "", &Problem{
					What: strings.TrimPrefix(strings.Join(warnings, "; "), "warning: "),
					Why:  "a client and a broker of different versions can disagree on what a request means",
					Fix: "run sealtap update as root on the side with the older version, from a root shell that does " +
						"not come from the agent's account (docs/setup.md section 2); a side that runs nodkey, the old " +
						"name of sealtap, has no sealtap update: install sealtap there as docs/setup.md section 13, " +
						"\"From nodkey to sealtap\", says",
					Docs: "docs/setup.md section 13",
				}
			}
			return "the same as this client", nil
		}},
		{Name: "ssh", Run: func() (string, *Problem) { return checkSSH(env) }},
		{Name: "ssh agent", Run: func() (string, *Problem) { return checkAgentSocket(env) }},
	}
}

// checkVersion is the check of this sealtap's version, as sealtap version.
func checkVersion(ctx context.Context, env ClientEnv) (string, *Problem) {
	detail := "sealtap " + env.Version
	own, isRelease := version.ParseRelease(env.Version)
	if env.Lookup == nil || !isRelease {
		return detail + "; no check for a newer release", nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	info, err := env.Lookup(ctx, own)
	if err != nil {
		return "", &Problem{
			What: "cannot check for a newer release: " + err.Error(),
			Why:  "a newer release can fix a security problem",
			Fix:  "check the connection to github.com, or run sealtap doctor --offline",
			Docs: "docs/setup.md section 13",
		}
	}
	if fixes, _ := info.SecurityNewer(own); len(fixes) > 0 {
		return "", &Problem{
			What: detail + "; " + release.SecurityFixes(fixes),
			Why:  "this sealtap has a known security problem",
			Fix:  "run sealtap update as root, from a root shell that does not come from the agent's account (docs/setup.md section 2)",
			Docs: "docs/setup.md section 13",
		}
	}
	if info.Newest.Compare(own) > 0 {
		return detail + "; a newer release is out: sealtap " + info.Newest.String() + "; run sealtap update as root (docs/setup.md section 2)", nil
	}
	return detail + "; the newest release", nil
}

// loadClient loads the client config and the client's TLS key.
func loadClient(env ClientEnv) (Prober, *Problem) {
	p := &Problem{
		Why:  "every sealtap command on this machine needs the client config and the TLS key",
		Docs: "docs/setup.md section 11",
	}
	if env.ConfigErr != nil {
		p.What = env.ConfigErr.Error()
		p.Fix = "give the absolute path of the client config with --config FILE or " + configVar
		return nil, p
	}
	if env.ConfigPath == "" {
		p.What = "the home directory is not known, so the client config cannot be found"
		p.Fix = "run sealtap doctor as the user of the agent, with HOME set"
		return nil, p
	}
	b, err := env.Load(env.ConfigPath)
	if err != nil {
		// The errors of client.Load never hold a value from the files.
		p.What = err.Error() + configFrom(env, false)
		p.Fix = "fix the client config or the key file as the error says"
		if errors.Is(err, fs.ErrNotExist) {
			p.Fix = "make the client config and the key with sealtap keygen"
		}
		return nil, p
	}
	return b, nil
}

// configVar is client.ConfigVar; doctor does not import client.
const configVar = "SEALTAP_CONFIG"

// configFrom says where the choice of the client config came from, as
// " (chosen by --config)" or " (chosen by SEALTAP_CONFIG)", and then names
// a config that sealtap does not use. For the default file with no such
// config it is "", so the detail stays the bare path, as before. loads
// says that the chosen config loads: only then the text gives the advice
// to remove the unused one, which may else be the only good one.
func configFrom(env ClientEnv, loads bool) string {
	text := ""
	switch env.ConfigFrom {
	case "", "the default file":
	default:
		text = " (chosen by " + env.ConfigFrom + ")"
	}
	if env.ConfigNote != "" {
		text += "; " + env.ConfigNote
	}
	if env.UnusedConfig != "" {
		text += fmt.Sprintf("; sealtap does not use %.256q, the config in the old folder, "+
			"but a nodkey that still runs on this machine does", env.UnusedConfig)
		if loads {
			text += "; when none runs here any more, remove it, or move what you need out of it"
		}
	}
	return text
}

// sshVersionPattern finds the version of OpenSSH in the output of ssh -V.
var sshVersionPattern = regexp.MustCompile(`OpenSSH_([0-9]+)\.([0-9]+)`)

// checkSSH checks that ssh is OpenSSH 8.9 or newer: it must send
// session-bind@openssh.com.
func checkSSH(env ClientEnv) (string, *Problem) {
	p := &Problem{
		Why:  "sealtap ssh-agent signs only for an ssh that sends session-bind@openssh.com, which OpenSSH 8.9 added",
		Fix:  "install OpenSSH 8.9 or newer",
		Docs: "docs/setup.md section 1",
	}
	out, err := env.SSHVersion()
	if err != nil {
		p.What = "cannot run ssh -V"
		return "", p
	}
	m := sshVersionPattern.FindStringSubmatch(out)
	if m == nil {
		p.What = "ssh is not OpenSSH"
		return "", p
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil || major < 8 || major == 8 && minor < 9 {
		p.What = "ssh is OpenSSH " + m[1] + "." + m[2] + ", older than 8.9"
		return "", p
	}
	return "OpenSSH " + m[1] + "." + m[2], nil
}

// checkAgentSocket checks that SSH_AUTH_SOCK names a socket, and says
// whether it is the default socket of sealtap ssh-agent, or the one of its
// old name, nodkey, which the agent also serves.
func checkAgentSocket(env ClientEnv) (string, *Problem) {
	p := &Problem{
		Why: "ssh finds sealtap ssh-agent by SSH_AUTH_SOCK",
		Fix: `start sealtap ssh-agent, and export SSH_AUTH_SOCK="` + env.SocketText + `"; ` +
			"skip this when this machine uses no SSH keys of sealtap",
		Docs: "docs/setup.md section 11",
	}
	sock := env.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		p.What = "SSH_AUTH_SOCK is not set"
		return "", p
	}
	fi, err := env.Lstat(sock)
	if err != nil || fi.Mode().Type() != fs.ModeSocket {
		p.What = "SSH_AUTH_SOCK is not a socket: " + strconv.Quote(sock)
		return "", p
	}
	switch sock {
	case env.Socket:
		return "the socket of sealtap ssh-agent", nil
	case env.OldSocket:
		// A nodkey ssh-agent that still runs may serve it instead.
		return "the socket of nodkey, the old name of sealtap; sealtap ssh-agent serves it for a time " +
			"(docs/updating.md, \"Updating from 0.15.1 or older\"); set SSH_AUTH_SOCK to " + strconv.Quote(env.Socket), nil
	}
	return "SSH_AUTH_SOCK is not the default socket of sealtap ssh-agent: " + strconv.Quote(sock), nil
}
