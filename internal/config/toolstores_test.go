package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// toolStores are a sops and a command store, each with a secret.
const toolStores = `
[store.files]
type = "sops"
program = "{{dir}}/bin/sops"
file = "{{dir}}/secrets.enc.yaml"
age_key_file = "${CREDENTIALS_DIRECTORY}/sops-age-key"

[store.tool]
type = "command"
program = "{{dir}}/bin/tool"
args = ["show", "{id}"]
token_file = "${CREDENTIALS_DIRECTORY}/tool-token"
token_env = "TOOL_TOKEN"

[secret.sops-token]
store = "files"
key = "db/password"
clients = ["laptop"]
ask = "always"

[secret.tool-token]
store = "tool"
id = "infra/db"
clients = ["laptop"]
ask = "always"
`

func toolEdits(edits ...edit) []edit {
	s := toolStores
	for _, ed := range edits {
		if !strings.Contains(s, ed.old) {
			panic("toolStores does not hold " + ed.old)
		}
		s = strings.Replace(s, ed.old, ed.new, 1)
	}
	return []edit{{"[key.deploy]", s + "\n[key.deploy]"}}
}

func newToolEnv(t *testing.T) *brokerEnv {
	t.Helper()
	e := newBrokerEnv(t)
	writeFile(t, e.creds, "sops-age-key", "made-up test content\n", 0o600)
	writeFile(t, e.creds, "tool-token", "made-up test content\n", 0o600)
	writeFile(t, e.dir, "secrets.enc.yaml", "made-up test content\n", 0o644)
	writeFile(t, filepath.Join(e.dir, "bin"), "sops", "#!/bin/sh\nexit 1\n", 0o755)
	writeFile(t, filepath.Join(e.dir, "bin"), "tool", "#!/bin/sh\nexit 1\n", 0o755)
	return e
}

func TestLoadBrokerTools(t *testing.T) {
	e := newToolEnv(t)
	b, err := LoadBroker(e.write(t, toolEdits()...))
	if err != nil {
		t.Fatal(err)
	}
	if st := b.Stores["files"]; st.Type != StoreSOPS || st.Program != e.dir+"/bin/sops" ||
		st.File != e.dir+"/secrets.enc.yaml" || st.AgeKeyFile != e.creds+"/sops-age-key" || st.TokenFile != "" || st.Args != nil {
		t.Errorf("sops store = %+v", st)
	}
	if st := b.Stores["tool"]; st.Type != StoreCommand || st.Program != e.dir+"/bin/tool" ||
		!slices.Equal(st.Args, []string{"show", IDArg}) || st.TokenFile != e.creds+"/tool-token" || st.TokenEnv != "TOOL_TOKEN" {
		t.Errorf("command store = %+v", st)
	}
	if s := b.Secrets["sops-token"]; s.FileKey != "db/password" || s.ID != "" || s.CommandID != "" {
		t.Errorf("sops secret = %+v", s)
	}
	if s := b.Secrets["tool-token"]; s.CommandID != "infra/db" || s.ID != "" || s.FileKey != "" {
		t.Errorf("command secret = %+v", s)
	}
	// Without args and a token, the program gets only the id.
	b, err = LoadBroker(e.write(t, toolEdits(edit{"args = [\"show\", \"{id}\"]\n", ""},
		edit{"token_file = \"${CREDENTIALS_DIRECTORY}/tool-token\"\ntoken_env = \"TOOL_TOKEN\"\n", ""})...))
	if err != nil {
		t.Fatal(err)
	}
	if st := b.Stores["tool"]; !slices.Equal(st.Args, []string{IDArg}) || st.TokenFile != "" || st.TokenEnv != "" {
		t.Errorf("command store = %+v", st)
	}
}

func TestLoadBrokerToolsErrors(t *testing.T) {
	const (
		file   = "file = \"{{dir}}/secrets.enc.yaml\"\n"
		ageKey = "age_key_file = \"${CREDENTIALS_DIRECTORY}/sops-age-key\"\n"
		args   = `args = ["show", "{id}"]`
		env    = "token_env = \"TOOL_TOKEN\"\n"
		key    = `key = "db/password"`
		id     = `id = "infra/db"`
	)
	never := edit{"ask = \"always\"\n\n[secret.tool-token]", "ask = \"never\"\n\n[secret.tool-token]"}
	tests := []struct {
		name  string
		edits []edit
		want  string
	}{
		{"no file", toolEdits(edit{file, ""}), `[store.files] file: is missing; type = "sops" needs it`},
		{"no age_key_file", toolEdits(edit{ageKey, ""}), `[store.files] age_key_file: is missing; type = "sops" needs it`},
		{"relative file", toolEdits(edit{file, "file = \"secrets.yaml\"\n"}), `[store.files] file: must be an absolute path`},
		{"file is a credential", toolEdits(edit{file, "file = \"${CREDENTIALS_DIRECTORY}/files-a\"\n"}), `[store.files] file: must not be a credential`},
		{"file is a credential of systemd", toolEdits(edit{file, "file = \"//run/x/../credentials/sealtap.service/files-a\"\n"}),
			`[store.files] file: must not be a credential`},
		{"no sops program", toolEdits(edit{"program = \"{{dir}}/bin/sops\"\n", ""}), `[store.files] program: is missing`},
		{"token_file on sops", toolEdits(edit{file, file + "token_file = \"/x\"\n"}), `[store.files] token_file: is not allowed with type = "sops"`},
		{"args on sops", toolEdits(edit{file, file + "args = [\"{id}\"]\n"}), `[store.files] args: is not allowed with type = "sops"`},
		{"vault on sops", toolEdits(edit{file, file + "vault = \"x\"\n"}), `[store.files] vault: is not allowed with type = "sops"`},
		{"file on command", toolEdits(edit{env, env + "file = \"/x\"\n"}), `[store.tool] file: is not allowed with type = "command"`},
		{"password_file on command", toolEdits(edit{env, env + "password_file = \"/x\"\n"}),
			`[store.tool] password_file: is not allowed with type = "command"`},
		{"file on bws", []edit{{`type = "bws"`, "type = \"bws\"\nfile = \"/x\""}}, `[store.main] file: is not allowed with type = "bws"`},
		{"args on bw", []edit{{`type = "bw"`, "type = \"bw\"\nargs = []"}}, `[store.vault] args: is not allowed with type = "bw"`},
		{"relative program", toolEdits(edit{`"{{dir}}/bin/tool"`, `"tool"`}), `[store.tool] program: must be an absolute path`},
		{"no id argument", toolEdits(edit{args, `args = ["show"]`}), `[store.tool] args: must have the argument "{id}" exactly once`},
		{"no arguments", toolEdits(edit{args, `args = []`}), `[store.tool] args: must have the argument "{id}" exactly once`},
		{"two id arguments", toolEdits(edit{args, `args = ["{id}", "{id}"]`}), `[store.tool] args: must have the argument "{id}" exactly once`},
		{"id inside an argument", toolEdits(edit{args, `args = ["--item={id}"]`}), `[store.tool] args: argument 1 must be`},
		{"empty argument", toolEdits(edit{args, `args = ["{id}", ""]`}), `[store.tool] args: argument 2 must be`},
		{"control character", toolEdits(edit{args, `args = ["{id}", "a\nb"]`}), `[store.tool] args: argument 2 must be`},
		{"two spaces in an argument", toolEdits(edit{args, `args = ["{id}", "a  b"]`}), `[store.tool] args: argument 2 must be`},
		{"arguments too long in all", toolEdits(edit{args, `args = ["{id}"` + strings.Repeat(`, "`+strings.Repeat("a", 250)+`"`, 3) + `]`}),
			`[store.tool] args: must be at most 600 characters in all`},
		{"arguments too long with the quotes", toolEdits(edit{args, `args = ["{id}", '` + strings.Repeat(`"`, 250) + `', '` + strings.Repeat(`\`, 60) + `']`}),
			`[store.tool] args: must be at most 600 characters in all`},
		{"too many arguments", toolEdits(edit{args, `args = ["{id}"` + strings.Repeat(`, "a"`, maxArgs) + `]`}),
			`[store.tool] args: at most 16 arguments`},
		{"no token_env", toolEdits(edit{env, ""}), `[store.tool]: token_file and token_env go together`},
		{"token_env PATH", toolEdits(edit{env, "token_env = \"PATH\"\n"}), `[store.tool] token_env: must be the variable`},
		{"token_env LD_PRELOAD", toolEdits(edit{env, "token_env = \"LD_PRELOAD\"\n"}), `[store.tool] token_env: must be the variable`},
		{"token_env with =", toolEdits(edit{env, "token_env = \"A=B\"\n"}), `[store.tool] token_env: must be the variable`},
		{"id on sops", toolEdits(edit{key, id}), `[secret.sops-token] id: is not allowed with a store of type = "sops"; use key`},
		{"no key", toolEdits(edit{key + "\n", ""}), `[secret.sops-token] key: is missing`},
		{"empty key part", toolEdits(edit{key, `key = "db//password"`}), `[secret.sops-token] key: must be the place`},
		{"key too long", toolEdits(edit{key, `key = "` + strings.Repeat(strings.Repeat("a", 64)+"/", 3) + strings.Repeat("a", 62) + `"`}),
			`[secret.sops-token] key: must be the place`},
		{"key with a space", toolEdits(edit{key, `key = "db pass"`}), `[secret.sops-token] key: must be the place`},
		{"key on command", toolEdits(edit{id, id + "\n" + key}), `[secret.tool-token] key: is allowed only with a store of type = "sops"`},
		{"key on bws", []edit{{`window = "15m"`, "window = \"15m\"\nkey = \"a\""}}, `[secret.github-token] key: is allowed only with a store of type = "sops"`},
		{"no id", toolEdits(edit{id + "\n", ""}), `[secret.tool-token] id: is missing`},
		{"id is an option", toolEdits(edit{id, `id = "--all"`}), `[secret.tool-token] id: must be`},
		{"id with a space", toolEdits(edit{id, `id = "a b"`}), `[secret.tool-token] id: must be`},
		{"id is a file for curl", toolEdits(edit{id, `id = "@/etc/sealtap/broker.toml"`}), `[secret.tool-token] id: must be`},
		{"id with an empty part", toolEdits(edit{id, `id = "infra//db"`}), `[secret.tool-token] id: must be`},
		{"id with a . part", toolEdits(edit{id, `id = "infra/./db"`}), `[secret.tool-token] id: must be`},
		{"id with a .. part", toolEdits(edit{id, `id = "infra/x/../db"`}), `[secret.tool-token] id: must be`},
		{"id with a / at the end", toolEdits(edit{id, `id = "infra/db/"`}), `[secret.tool-token] id: must be`},
		{"program too long", toolEdits(edit{"{{dir}}/bin/tool", "/" + strings.Repeat("a", 500)}), `[store.tool] program: must be at most 500 characters`},
		{"token_file too long", toolEdits(edit{"${CREDENTIALS_DIRECTORY}/tool-token", "/" + strings.Repeat("a", 500)}),
			`[store.tool] token_file: must be at most 500 characters`},
		{"sops program too long", toolEdits(edit{"{{dir}}/bin/sops", "/" + strings.Repeat("a", 500)}), `[store.files] program: must be at most 500 characters`},
		{"file too long as config-diff shows it", toolEdits(edit{"{{dir}}/secrets.enc.yaml", "/" + strings.Repeat("\u044f", 80)}),
			`[store.files] file: must be at most 500 characters`},
		{"age_key_file too long", toolEdits(edit{"${CREDENTIALS_DIRECTORY}/sops-age-key", "/" + strings.Repeat("a", 500)}),
			`[store.files] age_key_file: must be at most 500 characters`},
		{"field on command", toolEdits(edit{id, id + "\nfield = \"x\""}), `[secret.tool-token] field: is allowed only with`},
		{"totp on sops", toolEdits(edit{key, key + "\ntotp = true"}), `[secret.sops-token] totp: is allowed only with a store of type = "bw"`},
		{"path on sops", toolEdits(edit{key, key + "\npath = \"/\""}), `[secret.sops-token] path: is allowed only with a store of type = "infisical"`},
		{"two never secrets for one key", toolEdits(never, edit{"[secret.sops-token]",
			"[secret.a]\nstore = \"files\"\nkey = \"db/password\"\nclients = [\"backup-box\"]\nask = \"never\"\n\n[secret.sops-token]"}),
			`also has ask = "never" for this value in the file`},
		// Two stores that run one program with one id, one of them with
		// other arguments.
		{"two never secrets for one id", toolEdits(
			edit{"[secret.tool-token]", "[store.tool2]\ntype = \"command\"\nprogram = \"{{dir}}/bin/tool\"\n\n" +
				"[secret.a]\nstore = \"tool2\"\nid = \"infra/db\"\nclients = [\"backup-box\"]\nask = \"never\"\n\n[secret.tool-token]"},
			edit{id + "\nclients = [\"laptop\"]\nask = \"always\"", id + "\nclients = [\"laptop\"]\nask = \"never\""}),
			`also has ask = "never" for this id of the program`},
		{"two never secrets for one id, with and without the first /", toolEdits(
			edit{"[secret.tool-token]", "[secret.a]\nstore = \"tool\"\nid = \"/infra/db\"\nclients = [\"backup-box\"]\nask = \"never\"\n\n[secret.tool-token]"},
			edit{id + "\nclients = [\"laptop\"]\nask = \"always\"", id + "\nclients = [\"laptop\"]\nask = \"never\""}),
			`also has ask = "never" for this id of the program`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newToolEnv(t)
			b, err := LoadBroker(e.write(t, tt.edits...))
			if b != nil {
				t.Errorf("LoadBroker returned a config with the error")
			}
			checkError(t, err, tt.want, "")
		})
	}
}

// TestCommandID: the ids that the programs of a command store may get. An
// id must not be an option, or a file for a program such as curl. Two ids
// that a program can read as one path must not hide from the strong and
// "never" rules, so an id has only one spelling, but for the first "/".
func TestCommandID(t *testing.T) {
	for _, id := range []string{"infra/db", "/a", "/prod/db", ".a", "..a/b..", "_a", "7", "user@example.com", "a@b/c", "team:db", "a+b=c,d", strings.Repeat("a", 256)} {
		if !ValidCommandID(id) {
			t.Errorf("%q is refused", id)
		}
	}
	for _, id := range []string{"", "-a", "--all", "@a", "@/etc/sealtap/broker.toml", "@-", "=a", "a b", "a\n", "$(a)", strings.Repeat("a", 257),
		"/", "//", ".", "..", "/.", "/..", "//prod/db", "infra//db", "infra/./db", "infra/x/../db", "../db", "./db", "infra/db/", "infra/db/.", "infra/db/.."} {
		if ValidCommandID(id) {
			t.Errorf("%q is allowed", id)
		}
	}
}

// TestSOPSKeyFileSize: the age key file has the limit of every key, token
// and password file, 1 MiB.
func TestSOPSKeyFileSize(t *testing.T) {
	e := newToolEnv(t)
	path := e.write(t, toolEdits()...)
	key := filepath.Join(e.creds, "sops-age-key")
	if err := os.Truncate(key, maxFileSize); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBroker(path); err != nil {
		t.Errorf("an age key file of 1 MiB: %v", err)
	}
	if err := os.Truncate(key, maxFileSize+1); err != nil {
		t.Fatal(err)
	}
	_, err := LoadBroker(path)
	checkError(t, err, "[store.files] age_key_file: "+key+": is larger than 1 MiB", "")
	checkError(t, CheckPrivateFile(key), "is larger than 1 MiB", "") // the check before each run
}

// TestToolsStrong: a second section for the same value gets the warning of
// a strong one, also through a second store of the same file or program.
func TestToolsStrong(t *testing.T) {
	const more = `[store.files2]
type = "sops"
program = "{{dir}}/bin/sops"
file = "{{dir}}/secrets.enc.yaml"
age_key_file = "${CREDENTIALS_DIRECTORY}/sops-age-key"

[store.tool2]
type = "command"
program = "{{dir}}/bin/tool"

[secret.sops-strong]
store = "files2"
key = "db/password"
clients = ["laptop"]
ask = "always"
strong = "Opens the database"

[secret.tool-strong]
store = "tool2"
id = "infra/db"
clients = ["laptop"]
ask = "always"
strong = "Opens everything"

[secret.tool-slash]
store = "tool"
id = "/infra/db"
clients = ["laptop"]
ask = "always"

[secret.tool-case]
store = "tool"
id = "Infra/DB"
clients = ["laptop"]
ask = "always"

[secret.sops-token]`
	e := newToolEnv(t)
	b, err := LoadBroker(e.write(t, toolEdits(edit{"[secret.sops-token]", more})...))
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Secrets["sops-token"].Rule.Strong; got != "Opens the database" {
		t.Errorf("sops-token has the warning %q", got)
	}
	if got := b.Secrets["tool-token"].Rule.Strong; got != "Opens everything" {
		t.Errorf("tool-token has the warning %q", got)
	}
	// "/infra/db" can be the same secret as "infra/db", but the program
	// still gets the id of the config.
	if s := b.Secrets["tool-slash"]; s.Rule.Strong != "Opens everything" || s.CommandID != "/infra/db" {
		t.Errorf("tool-slash has the warning %q and the id %q", s.Rule.Strong, s.CommandID)
	}
	// So can an id in other case.
	if s := b.Secrets["tool-case"]; s.Rule.Strong != "Opens everything" || s.CommandID != "Infra/DB" {
		t.Errorf("tool-case has the warning %q and the id %q", s.Rule.Strong, s.CommandID)
	}
}

// TestCheckFilesTools: the files and the programs of the two stores are
// checked as those of bws.
func TestCheckFilesTools(t *testing.T) {
	for _, tt := range []struct {
		path string
		mode os.FileMode
		want string
	}{
		{"{{creds}}/sops-age-key", 0o644, "[store.files] age_key_file"},
		{"{{creds}}/tool-token", 0o644, "[store.tool] token_file"},
		{"{{dir}}/secrets.enc.yaml", 0o666, "[store.files] file"},
		{"{{dir}}/bin/sops", 0o775, "[store.files] program"},
		{"{{dir}}/bin/tool", 0o777, "[store.tool] program"},
	} {
		t.Run(tt.want, func(t *testing.T) {
			e := newToolEnv(t)
			path := e.write(t, toolEdits()...)
			bad := strings.NewReplacer("{{dir}}", e.dir, "{{creds}}", e.creds).Replace(tt.path)
			if err := os.Chmod(bad, tt.mode); err != nil {
				t.Fatal(err)
			}
			b, err := LoadBroker(path)
			if b != nil {
				t.Error("LoadBroker returned a config with the error")
			}
			checkError(t, err, tt.want, "")
		})
	}
}

// TestCheckConfigFileDirs: before each run, the check of the encrypted file
// refuses a file, or a link to one, that another user could swap. So after
// the start, only root or the broker's user can put another file there.
func TestCheckConfigFileDirs(t *testing.T) {
	dir := privateTempDir(t)
	open := mkdir(t, dir, "open", 0o770)
	file := writeFile(t, dir, "a.yaml", "made-up test content\n", 0o644)
	if err := CheckConfigFile(file); err != nil {
		t.Errorf("a good file: %v", err)
	}
	if err := CheckConfigFile(symlink(t, file, filepath.Join(dir, "link.yaml"))); err != nil {
		t.Errorf("a link in a good directory: %v", err)
	}
	const want = "/open: group or others can write to this directory"
	checkError(t, CheckConfigFile(writeFile(t, open, "b.yaml", "made-up test content\n", 0o644)), want, "")
	checkError(t, CheckConfigFile(symlink(t, file, filepath.Join(open, "link.yaml"))), want, "")
}

// TestSOPSOneFileTwoPaths: two stores may name one file, but only by the
// same path. A link would hide that two sections reach one value.
func TestSOPSOneFileTwoPaths(t *testing.T) {
	second := func(file string) []edit {
		return toolEdits(edit{"[secret.sops-token]", `[store.files2]
type = "sops"
program = "{{dir}}/bin/sops"
file = "{{dir}}/` + file + `"
age_key_file = "${CREDENTIALS_DIRECTORY}/sops-age-key"

[secret.sops-token]`})
	}
	e := newToolEnv(t)
	if err := os.Symlink("secrets.enc.yaml", filepath.Join(e.dir, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBroker(e.write(t, second("secrets.enc.yaml")...)); err != nil {
		t.Errorf("two stores with one path: %v", err)
	}
	b, err := LoadBroker(e.write(t, second("link.yaml")...))
	if b != nil {
		t.Error("LoadBroker returned a config with the error")
	}
	checkError(t, err, "[store.files2] file: is the same file as [store.files] file, by another path", "")
}

// TestSOPSFileNoCredential: the encrypted file must not be a credential,
// also through a link. A commit of a config repo can put a copy of one
// credential in place of another one (THREAT-MODEL.md T56), and then two
// sections would reach one value, and the checks would not see it.
func TestSOPSFileNoCredential(t *testing.T) {
	e := newToolEnv(t)
	cred := writeFile(t, e.creds, "files-a", "made-up test content\n", 0o600)
	link := symlink(t, cred, filepath.Join(e.dir, "a.yaml"))
	for name, file := range map[string]string{
		"a credential":                      "${CREDENTIALS_DIRECTORY}/files-a",
		"the full path of a credential":     cred,
		"another spelling of the full path": e.dir + "/..//" + filepath.Base(e.dir) + "/." + "/../" + strings.TrimPrefix(cred, filepath.Dir(e.dir)+"/"),
		"a link to a credential":            link,
		"a link to a link to a credential":  symlink(t, link, filepath.Join(e.dir, "b.yaml")),
	} {
		t.Run(name, func(t *testing.T) {
			b, err := LoadBroker(e.write(t, toolEdits(edit{"{{dir}}/secrets.enc.yaml", file})...))
			if b != nil {
				t.Error("LoadBroker returned a config with the error")
			}
			checkError(t, err, "[store.files] file: must not be a credential", "")
			checkError(t, err, "put it in /etc/sealtap/", "")
		})
	}
	if _, err := LoadBroker(e.write(t, toolEdits()...)); err != nil {
		t.Errorf("a file outside the credentials: %v", err)
	}
}
