package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The keys of the stores "sops" and "command" (DESIGN.md sections 14 and
// 16).

// IDArg is the argument of a command store that stands for the id of the
// secret.
const IDArg = "{id}"

// Limits of the keys of a command store. maxArgsText is for all arguments
// as config-diff shows them, with the quotes: the old and the new list
// must fit in one line of config-diff, which it cuts at 2000 characters.
const (
	maxArgs     = 16
	maxArgLen   = 256
	maxArgsText = 600
)

// commandIDPattern is the form of the id of a secret of a command store.
// It goes into the arguments of the program, so it never starts with "-".
var commandIDPattern = regexp.MustCompile(`^[A-Za-z0-9/_.@][A-Za-z0-9/_.@:+=,-]{0,255}$`)

// ValidCommandID reports whether id can be the id of a secret of a command
// store.
func ValidCommandID(id string) bool { return commandIDPattern.MatchString(id) }

// sopsKeyPattern is the form of the key of a secret of a sops store: 1 to
// 16 names with "/" between them, and at most maxSOPSKeyLen characters.
var sopsKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_.@:+-]{1,64}(/[A-Za-z0-9_.@:+-]{1,64}){0,15}$`)

// maxSOPSKeyLen lets config-diff show an old and a new key in one line.
const maxSOPSKeyLen = 256

// ValidSOPSKey reports whether key can name a value in the file of a sops
// store.
func ValidSOPSKey(key string) bool {
	return len(key) <= maxSOPSKeyLen && sopsKeyPattern.MatchString(key)
}

// tokenEnvPattern is the form of the variable for the token of a command
// store.
var tokenEnvPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// ValidTokenEnv reports whether name can be the variable that holds the
// token of a command store: not one that the broker sets itself, or that
// makes a shell or the dynamic loader load the value.
func ValidTokenEnv(name string) bool {
	return tokenEnvPattern.MatchString(name) && !strings.HasPrefix(name, "LD_") &&
		!slices.Contains([]string{"HOME", "PATH", "ENV", "BASH_ENV", "SHELLOPTS"}, name)
}

// checkToolKeys refuses the keys that only a sops or a command store has
// in a [store.*] section of another type.
func checkToolKeys(sec string, s storeSection, t StoreType) error {
	for _, k := range []struct {
		key  string
		set  bool
		only StoreType
	}{
		{"file", s.File != nil, StoreSOPS},
		{"age_key_file", s.AgeKeyFile != nil, StoreSOPS},
		{"args", s.Args != nil, StoreCommand},
		{"token_env", s.TokenEnv != nil, StoreCommand},
	} {
		if k.set && t != k.only {
			return fmt.Errorf("%s: is not allowed with type = %q", place(sec, k.key), t)
		}
	}
	return nil
}

// sopsStore checks the keys of a [store.*] section of type "sops", and
// sets them in st.
func sopsStore(sec string, s storeSection, st *Store) error {
	for _, k := range []struct {
		key string
		v   *string
	}{{"token_file", s.TokenFile}, {"password_file", s.PasswordFile}} {
		if k.v != nil {
			return fmt.Errorf(`%s: is not allowed with type = "sops"`, place(sec, k.key))
		}
	}
	for _, k := range []struct {
		key string
		v   *string
		to  *string
	}{{"file", s.File, &st.File}, {"age_key_file", s.AgeKeyFile, &st.AgeKeyFile}} {
		if k.v == nil {
			return fmt.Errorf(`%s: is missing; type = "sops" needs it`, place(sec, k.key))
		}
		p, err := parsePath(sec, k.key, *k.v)
		if err != nil {
			return err
		}
		*k.to = p
	}
	return nil
}

// commandStore checks the keys of a [store.*] section of type "command",
// and sets them in st. An error never shows an argument: a token may have
// been pasted there.
func commandStore(sec string, s storeSection, st *Store) error {
	if s.PasswordFile != nil {
		return fmt.Errorf(`%s: is not allowed with type = "command"`, place(sec, "password_file"))
	}
	st.Args = []string{IDArg}
	if s.Args != nil {
		st.Args = slices.Clone(*s.Args)
	}
	if len(st.Args) > maxArgs {
		return fmt.Errorf("%s: at most %d arguments", place(sec, "args"), maxArgs)
	}
	ids := 0
	for i, a := range st.Args {
		if a == IDArg {
			ids++
			continue
		}
		if a == "" || len(a) > maxArgLen || strings.ContainsFunc(a, func(r rune) bool { return r < ' ' || r > '~' }) ||
			strings.Contains(a, IDArg) || strings.Contains(a, "  ") {
			// config-diff shows two spaces as one, so it could not show a
			// change of them.
			return fmt.Errorf(`%s: argument %d must be 1 to %d printable ASCII characters with no two spaces in a row, `+
				`and "{id}" must be an argument of its own`, place(sec, "args"), i+1, maxArgLen)
		}
	}
	if ids != 1 {
		return fmt.Errorf(`%s: must have the argument "{id}" exactly once; the broker puts the id of the secret there`,
			place(sec, "args"))
	}
	if len(argsText(st.Args)) > maxArgsText {
		return fmt.Errorf("%s: must be at most %d characters in all, with the quotes, so that config-diff can show them; "+
			"put long arguments into a small script and name it in program", place(sec, "args"), maxArgsText)
	}
	if (s.TokenFile == nil) != (s.TokenEnv == nil) {
		return fmt.Errorf("%s: token_file and token_env go together: the file of the token, and the variable "+
			"that the program reads it from; set both or none", sec)
	}
	if s.TokenFile == nil {
		return nil
	}
	if !ValidTokenEnv(*s.TokenEnv) {
		return fmt.Errorf(`%s: must be the variable that the program reads its token from, such as "VAULT_TOKEN": `+
			`capital letters, digits and "_", and not HOME, PATH, ENV, BASH_ENV, SHELLOPTS or LD_*`, place(sec, "token_env"))
	}
	var err error
	st.TokenEnv = *s.TokenEnv
	st.TokenFile, err = parsePath(sec, "token_file", *s.TokenFile)
	return err
}

// toolSecret checks the item keys of a [secret.*] section of a sops or a
// command store st.
func toolSecret(sec string, s secretSection, st Store) (Secret, error) {
	if s.Field != nil {
		return Secret{}, fmt.Errorf(`%s: is allowed only with a store of type = "1password"`, place(sec, "field"))
	}
	if st.Type == StoreSOPS {
		switch {
		case s.ID != "":
			return Secret{}, fmt.Errorf(`%s: is not allowed with a store of type = "sops"; use key`, place(sec, "id"))
		case s.Key == nil:
			return Secret{}, fmt.Errorf(`%s: is missing; a store of type = "sops" needs it`, place(sec, "key"))
		case !ValidSOPSKey(*s.Key):
			return Secret{}, fmt.Errorf(`%s: must be the place of the value in the file, such as "db/password": 1 to 16 `+
				`names with "/" between them, each 1 to 64 letters, digits, "_", ".", "@", ":", "+" and "-", and at most 256 `+
				`characters in all`, place(sec, "key"))
		}
		return Secret{FileKey: *s.Key}, nil
	}
	switch {
	case s.ID == "":
		return Secret{}, fmt.Errorf("%s: is missing", place(sec, "id"))
	case !ValidCommandID(s.ID):
		return Secret{}, fmt.Errorf(`%s: must be 1 to 256 letters, digits and "/", "_", ".", "@", ":", "+", "=", "," `+
			`and "-", and must not start with "-", ":", "+", "=" or ","`, place(sec, "id"))
	}
	return Secret{CommandID: s.ID}, nil
}

// toolItem names a secret of a sops or a command store, for the checks of
// "never" and strong rules: two sections with one item reach the same
// secret. For a command, the program and the id count, not the other
// arguments: two stores that run one program with one id may read the same
// secret.
func toolItem(s Secret, st Store) string {
	if st.Type == StoreSOPS {
		return "sops:" + st.File + "\x00" + s.FileKey
	}
	return "command:" + st.Program + "\x00" + s.CommandID
}

// toolText says what a new sops or command store runs or reads, for
// config-diff; "" for another type.
func toolText(st Store) string {
	switch st.Type {
	case StoreSOPS:
		return fmt.Sprintf(", file %s, age_key_file %s, program %s", q(st.File), q(st.AgeKeyFile), q(st.Program))
	case StoreCommand:
		s := fmt.Sprintf(", program %s, args %s", q(st.Program), argsText(st.Args))
		if st.TokenEnv != "" {
			s += fmt.Sprintf(", token_file %s in %s", q(st.TokenFile), st.TokenEnv)
		}
		return s
	}
	return ""
}

func argsText(args []string) string { return fmt.Sprintf("%q", args) }
