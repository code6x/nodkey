package client

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// The old names. Up to 0.15.x, sealtap had the name nodkey. The scripts,
// the units and the files of a client may still have it, so the client
// commands know both names (DESIGN.md section 14, "The old names").
// docs/updating.md, "Updating from 0.15.1 or older", is the one place that says how
// long. The new name wins each time.
//
// This is the one list of what to change when the support for the old
// names ends:
//
//   - OldConfigVar and oldReasonVar: sealtap no longer reads them, and
//     Warning of ConfigChoice goes away. sealtap run then gives its command
//     the config and the reason under the new names (passReason and
//     passConfig), and NODKEY_* stays a refused VAR;
//   - oldSocketDirName: the second socket of sealtap ssh-agent;
//   - oldPluginList and oldPluginTOTP: the old request types of the plugin;
//   - oldMachines in internal/release/check.go: the sentence about nodkey
//     in the notices about a newer release;
//   - the help texts and the documents that name them.
//
// oldConfigDir stays for good.

const (
	// OldConfigVar is the old name of ConfigVar.
	OldConfigVar = "NODKEY_CONFIG"
	// oldReasonVar is the old name of reasonVar.
	oldReasonVar = "NODKEY_REASON"
	// oldConfigDir is the old name of configDir. It is read for good: root
	// must not write into the home of the agent, so nobody moves the files.
	oldConfigDir = ".config/nodkey"
	// oldSocketDirName is the old name of socketDirName.
	oldSocketDirName = "nodkey"
	// The old names of pluginList and pluginTOTP.
	oldPluginList = "nodkey.list"
	oldPluginTOTP = "nodkey.totp"
)

// envReason returns the reason that the environment getenv gives:
// SEALTAP_REASON, or NODKEY_REASON when the first is not set or empty.
// When both are set, the message shows SEALTAP_REASON. No line says so: a
// reason is only a claim, and the person reads it.
func envReason(getenv func(string) string) string {
	if v := getenv(reasonVar); v != "" {
		return v
	}
	return getenv(oldReasonVar)
}

// pluginType returns the type of a request of agent-browser under its name
// of today. Any other type stays as it is.
func pluginType(asked string) string {
	switch asked {
	case oldPluginList:
		return pluginList
	case oldPluginTOTP:
		return pluginTOTP
	}
	return asked
}

// passReason returns env, the environment of the command of sealtap run,
// with the reason of env only under its old name. A sealtap and an old
// nodkey inside the command both read that name. The new name must not be
// there: it wins, so it would hide a NODKEY_REASON that a script in the
// command sets for a call of its own. Without a reason, env does not
// change.
func passReason(env []string) []string {
	reason := envReason(func(name string) string { return lookupEnv(env, name) })
	if reason == "" {
		return env
	}
	return setEnv(dropEnv(env, reasonVar), oldReasonVar, reason)
}

// passConfig returns env, the environment of the command of sealtap run,
// with path, the config that --config or a variable chose, only under the
// old name, as passReason.
func passConfig(env []string, path string) []string {
	return setEnv(dropEnv(env, ConfigVar), OldConfigVar, path)
}

// clientConfigPath returns the path of the default client config in the
// home directory home. The files of one client stay in one folder, so all
// commands use the same rule, those that read the config and sealtap pair,
// which writes it. The path is client.toml in the first folder of
//
//  1. ~/.config/sealtap, then ~/.config/nodkey, if it has client.toml;
//  2. the same two, if it has client.key: sealtap keygen made the key, and
//     the config comes next;
//  3. the same two, if the folder is there;
//  4. ~/.config/sealtap.
//
// It only looks at names. The checks of the owner and the modes come when
// a file is read (config.LoadClient), and they are the same in both
// folders. A file that is there but does not pass them is an error: the
// other folder never takes its place. The same holds for a path that
// cannot be looked at, and for a new folder that is a link which leads
// nowhere: the path is then the one in the new folder, so the error names
// it.
func clientConfigPath(home string) string {
	dirs := []string{filepath.Join(home, configDir), filepath.Join(home, oldConfigDir)}
	if _, err := os.Stat(dirs[0]); err != nil { //nolint:gosec // G703: a fixed name in the user's home directory; only its presence counts.
		_, linkErr := os.Lstat(dirs[0]) //nolint:gosec // G703: as above.
		if !errors.Is(err, fs.ErrNotExist) || !errors.Is(linkErr, fs.ErrNotExist) {
			return filepath.Join(dirs[0], configName)
		}
	}
	for _, name := range []string{configName, keyName, "."} {
		for _, dir := range dirs {
			if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // G703: a fixed name in the user's home directory; only its presence counts.
				return filepath.Join(dir, configName)
			}
		}
	}
	return filepath.Join(dirs[0], configName)
}

// UnusedConfig returns the path of the default client config in the old
// folder, ~/.config/nodkey, when sealtap does not read it, because the
// default config is the one in the new folder, also when that one cannot
// be used. It returns "" when there is no such file, or when both paths
// are the same file. sealtap doctor names it.
func UnusedConfig() string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	chosen, path := clientConfigPath(home), filepath.Join(home, oldConfigDir, configName)
	old, err := os.Stat(path) //nolint:gosec // G703: a fixed name in the user's home directory; only its presence counts.
	if err != nil || chosen == path {
		return ""
	}
	if used, err := os.Stat(chosen); err == nil && os.SameFile(used, old) { //nolint:gosec // G703: as above.
		return ""
	}
	return path
}
