package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/client"
	"sealtap.dev/sealtap/internal/doctor"
)

// TestDoctorConfigChoice: sealtap doctor chooses the client config as the
// other client commands do, and its config check says where the choice
// came from: --config, SEALTAP_CONFIG or the default file.
func TestDoctorConfigChoice(t *testing.T) {
	const def = "/home/agent/.config/sealtap/client.toml"
	defaultPath := func() (string, error) { return def, nil }
	cases := []struct {
		name, flag, env string
		wantPath        string
		wantDetail      string // in the config check's line
	}{
		{"default", "", "", def, ""},
		{"variable", "", "/etc/team/client.toml", "/etc/team/client.toml", "(chosen by SEALTAP_CONFIG)"},
		{"flag", "/srv/a.toml", "", "/srv/a.toml", "(chosen by --config)"},
		{"the flag wins over the variable", "/srv/a.toml", "/etc/team/client.toml", "/srv/a.toml", "(chosen by --config)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := okDoctorEnv()
			getenv := func(name string) string {
				if name == client.ConfigVar {
					return c.env
				}
				return ""
			}
			chooseDoctorConfig(&env, c.flag, getenv, defaultPath, noUnusedConfig)
			var loaded string
			env.Load = func(path string) (doctor.Prober, error) { loaded = path; return nil, fs.ErrNotExist }
			if env.ConfigPath != c.wantPath || env.ConfigErr != nil {
				t.Fatalf("path %q, error %v; want %q", env.ConfigPath, env.ConfigErr, c.wantPath)
			}
			var out bytes.Buffer
			_ = doctor.Run(doctor.ClientChecks(context.Background(), env)).WriteText(&out)
			if loaded != c.wantPath {
				t.Errorf("loaded %q, want %q", loaded, c.wantPath)
			}
			if c.wantDetail == "" && strings.Contains(out.String(), "chosen by") {
				t.Errorf("the default file says what chose it:\n%s", out.String())
			}
			if !strings.Contains(out.String(), c.wantDetail) {
				t.Errorf("the output does not say %q:\n%s", c.wantDetail, out.String())
			}
		})
	}
	t.Run("a relative path", func(t *testing.T) {
		for _, flag := range []string{"team.toml", ""} {
			env := okDoctorEnv()
			getenv := func(name string) string {
				if name == client.ConfigVar {
					return "team.toml"
				}
				return ""
			}
			chooseDoctorConfig(&env, flag, getenv, defaultPath, noUnusedConfig)
			if env.ConfigErr == nil || env.ConfigPath != "" {
				t.Fatalf("flag %q: path %q, error %v; want an error", flag, env.ConfigPath, env.ConfigErr)
			}
			env.Load = func(string) (doctor.Prober, error) {
				t.Fatal("a relative path was loaded")
				return nil, nil
			}
			var out bytes.Buffer
			_ = doctor.Run(doctor.ClientChecks(context.Background(), env)).WriteText(&out)
			if !strings.Contains(out.String(), "FAIL config: the client config must be an absolute path") ||
				!strings.Contains(out.String(), `"team.toml"`) {
				t.Errorf("flag %q: output:\n%s", flag, out.String())
			}
		}
	})
	t.Run("no home directory", func(t *testing.T) {
		env := okDoctorEnv()
		chooseDoctorConfig(&env, "", func(string) string { return "" },
			func() (string, error) { return "", errors.New("no home") }, noUnusedConfig)
		if env.ConfigErr != nil || env.ConfigPath != "" {
			t.Fatalf("path %q, error %v", env.ConfigPath, env.ConfigErr)
		}
	})
}

// noUnusedConfig is client.UnusedConfig when only one folder has a config.
func noUnusedConfig() string { return "" }

// TestDoctorOldNames: sealtap doctor reads NODKEY_CONFIG as the other
// client commands do, and says which file it used. It names a config that
// was set or is in the old folder, and that no command uses.
func TestDoctorOldNames(t *testing.T) {
	const def, unused = "/home/agent/.config/sealtap/client.toml", "/home/agent/.config/nodkey/client.toml"
	for _, c := range []struct {
		name, flag, vNew, vOld, unused string
		wantPath, wantFrom, wantNote   string
		wantUnused                     string
	}{
		{"the old variable", "", "", "/etc/old.toml", unused, "/etc/old.toml", "NODKEY_CONFIG", "", ""},
		{"both, the same", "", "/etc/a.toml", "/etc/a.toml", unused, "/etc/a.toml", "SEALTAP_CONFIG", "", ""},
		{"both, two files", "", "/etc/new.toml", "/etc/old.toml", unused, "/etc/new.toml", "SEALTAP_CONFIG",
			`sealtap uses "/etc/new.toml" (from SEALTAP_CONFIG), not "/etc/old.toml"`, ""},
		{"the flag", "/srv/a.toml", "/etc/new.toml", "/etc/old.toml", unused, "/srv/a.toml", "--config", "", ""},
		{"both folders", "", "", "", unused, def, "the default file", "", unused},
		{"one folder", "", "", "", "", def, "the default file", "", ""},
	} {
		env := okDoctorEnv()
		getenv := func(name string) string {
			return map[string]string{client.ConfigVar: c.vNew, client.OldConfigVar: c.vOld}[name]
		}
		chooseDoctorConfig(&env, c.flag, getenv, func() (string, error) { return def, nil }, func() string { return c.unused })
		if env.ConfigErr != nil || env.ConfigPath != c.wantPath || env.ConfigFrom != c.wantFrom ||
			(c.wantNote == "") != (env.ConfigNote == "") || !strings.Contains(env.ConfigNote, c.wantNote) ||
			env.UnusedConfig != c.wantUnused {
			t.Errorf("%s: path %q, from %q, note %q, unused %q, error %v", c.name, env.ConfigPath, env.ConfigFrom, env.ConfigNote,
				env.UnusedConfig, env.ConfigErr)
		}
		env.Load = func(string) (doctor.Prober, error) { return nil, fs.ErrNotExist }
		var out bytes.Buffer
		_ = doctor.Run(doctor.ClientChecks(context.Background(), env)).WriteText(&out)
		if !strings.Contains(out.String(), c.wantNote) || !strings.Contains(out.String(), c.wantUnused) {
			t.Errorf("%s: the output does not say %q and %q:\n%s", c.name, c.wantNote, c.wantUnused, out.String())
		}
	}
	env := okDoctorEnv()
	chooseDoctorConfig(&env, "", func(name string) string { return map[string]string{client.OldConfigVar: "team.toml"}[name] },
		func() (string, error) { t.Fatal("the default was read"); return "", nil }, noUnusedConfig)
	if env.ConfigErr == nil || !strings.Contains(env.ConfigErr.Error(), "(from NODKEY_CONFIG)") || env.ConfigPath != "" {
		t.Errorf("a relative path in NODKEY_CONFIG: path %q, error %v", env.ConfigPath, env.ConfigErr)
	}
}

// TestDoctorConfigFlag: runDoctor passes --config to the client checks,
// refuses an empty one, and sealtap doctor broker never reads
// SEALTAP_CONFIG: its --config is the broker config.
func TestDoctorConfigFlag(t *testing.T) {
	var gotFlag string
	env := func(_ bool, flag string) doctor.ClientEnv {
		gotFlag = flag
		return okDoctorEnv()
	}
	var stdout, stderr bytes.Buffer
	_ = runDoctor([]string{"--config", "/srv/a.toml", "--offline"}, &stdout, &stderr, env, fakeBrokerDoctorEnv)
	if gotFlag != "/srv/a.toml" {
		t.Errorf("the client checks got --config %q", gotFlag)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runDoctor([]string{"--config="}, &stdout, &stderr, env, fakeBrokerDoctorEnv); code != exitUsage ||
		!strings.Contains(stderr.String(), "--config needs the path") || strings.Count(stderr.String(), "\n") != 1 {
		t.Errorf("--config=: exit %d, stderr %q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runDoctor([]string{"--config", "/a.toml", "--config", "/b.toml"}, &stdout, &stderr, env,
		fakeBrokerDoctorEnv); code != exitUsage || !strings.Contains(stderr.String(), "--config is given twice") ||
		strings.Count(stderr.String(), "\n") != 1 {
		t.Errorf("--config twice: exit %d, stderr %q", code, stderr.String())
	}

	t.Setenv(client.ConfigVar, "/etc/team/client.toml")
	var brokerPath string
	brokerEnv := func(path string) doctor.BrokerEnv { brokerPath = path; return fakeBrokerDoctorEnv(path) }
	_ = runDoctor([]string{"broker"}, &stdout, &stderr, env, brokerEnv)
	if brokerPath != defaultBrokerConfig {
		t.Errorf("sealtap doctor broker checks %q, want %q", brokerPath, defaultBrokerConfig)
	}
	_ = runDoctor([]string{"broker", "--config", "/etc/x.toml"}, &stdout, &stderr, env, brokerEnv)
	if brokerPath != "/etc/x.toml" {
		t.Errorf("sealtap doctor broker --config /etc/x.toml checks %q", brokerPath)
	}
}

// okDoctorEnv is a ClientEnv with no config yet, for chooseDoctorConfig.
func okDoctorEnv() doctor.ClientEnv {
	return doctor.ClientEnv{
		Version:    "dev",
		SSHVersion: func() (string, error) { return "OpenSSH_9.6p1", nil },
		Getenv:     func(string) string { return "" },
		Lstat:      func(string) (fs.FileInfo, error) { return nil, errors.New("no") },
	}
}

// TestDoctorHelpNamesTheConfigChoice: sealtap doctor --help lists
// --config FILE and SEALTAP_CONFIG for the client checks.
func TestDoctorHelpNamesTheConfigChoice(t *testing.T) {
	if !strings.Contains(doctorUsage, "Usage: sealtap doctor [--config FILE]") ||
		!strings.Contains(doctorUsage, client.ConfigVar) {
		t.Errorf("sealtap doctor --help does not list --config FILE and %s", client.ConfigVar)
	}
}
