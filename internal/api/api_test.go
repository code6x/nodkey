package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"sealtap.dev/sealtap/internal/approval"
	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/sshauth"
	"sealtap.dev/sealtap/internal/transport"
)

// allTypes are the types of the protocol: every request, answer, and type
// inside them.
var allTypes = []any{
	KeysRequest{}, KeysAnswer{}, Key{},
	SecretsRequest{}, SecretRef{}, SecretsAnswer{}, SecretValue{},
	SignRequest{}, SignAnswer{},
	GrantRequest{}, GrantAnswer{},
	PreapproveRequest{}, Window{}, PreapproveAnswer{}, PreapproveCancelRequest{}, PreapproveCancelAnswer{},
	ErrorAnswer{},
}

// tagPattern is the form of a JSON field name: lower case, as the broker's
// JSON reader requires (transport.ReadJSON).
var tagPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// TestFieldNamesAreLowerCase walks every field of every type, also inside
// lists, and checks that it has a JSON name in lower case, without
// options such as omitempty: every field is always written.
func TestFieldNamesAreLowerCase(t *testing.T) {
	seen := make(map[reflect.Type]bool)
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		for typ.Kind() == reflect.Slice || typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := range typ.NumField() {
			f := typ.Field(i)
			tag, ok := f.Tag.Lookup("json")
			if !ok || !tagPattern.MatchString(tag) {
				t.Errorf("%s.%s: json tag %q; want a lower-case name and nothing else", typ.Name(), f.Name, tag)
			}
			if !f.IsExported() {
				t.Errorf("%s.%s: the field is not exported, so JSON skips it", typ.Name(), f.Name)
			}
			walk(f.Type)
		}
	}
	for _, v := range allTypes {
		walk(reflect.TypeOf(v))
	}
	if len(seen) != len(allTypes) {
		t.Errorf("walked %d types, want %d: a type is missing from allTypes", len(seen), len(allTypes))
	}
}

// fullValues returns a value of each type with every field set, so that a
// round trip uses every field name.
func fullValues() []any {
	return []any{
		&KeysRequest{},
		&KeysAnswer{Keys: []Key{{Name: "deploy", PublicKey: []byte{1, 2}}, {Name: "web", PublicKey: []byte{3}}}},
		&Key{Name: "deploy", PublicKey: []byte{1, 2, 3}},
		&SecretsRequest{
			Secrets: []SecretRef{{Var: "GH_TOKEN", Name: "github-token"}, {Var: "NPM_TOKEN", Name: "npm-token"}},
			Command: []string{"gh", "release", "create", "v1.2.0"}, Dir: "/home/dev/src/app", Reason: "publish",
		},
		&SecretRef{Var: "GH_TOKEN", Name: "github-token"},
		&SecretsAnswer{Secrets: []SecretValue{{Var: "GH_TOKEN", Value: []byte("made-up value")}}},
		&SecretValue{Var: "GH_TOKEN", Value: []byte("made-up value")},
		&SignRequest{
			PublicKey: []byte{1}, Data: []byte{2}, Flags: 4, Binds: [][]byte{{3}, {4}},
			Commands: [][]string{{"ssh", "web-1"}, {"ansible-playbook", "site.yml"}}, Reason: "apply the fix",
		},
		&SignAnswer{Format: "ssh-ed25519", Blob: []byte{5, 6}},
		&GrantRequest{Key: "deploy", User: "deploy", Hosts: []string{"web-1", "web-2"}, Seconds: 900, Reason: "r"},
		&GrantAnswer{Minutes: 15},
		&PreapproveRequest{
			Secrets: []string{"backup-token"}, Key: "k", User: "u", Hosts: []string{"web-1"},
			From: "2026-10-28T03:00", Until: "2026-10-28T04:00+02:00", Uses: 2, Reason: "r",
		},
		&PreapproveRequest{
			Secrets: []string{"backup-token"}, Hosts: []string{}, From: "2026-10-28T03:00", Until: "2026-12-28T04:00+02:00", Uses: 1,
			Windows: []Window{{Kind: "daily", Days: []string{}, From: "03:00", To: "05:00"},
				{Kind: "weekly", Days: []string{"mon", "thu"}, From: "00:00", To: "23:59"}},
		},
		&Window{Kind: "weekly", Days: []string{"sun"}, From: "01:05", To: "02:10"},
		&PreapproveAnswer{ID: "AAAAAAAAAAAAAAAAAAAAAA", From: "2026-10-28T03:00:00+02:00", Until: "2026-10-28T04:00:00+02:00"},
		&PreapproveAnswer{ID: "AAAAAAAAAAAAAAAAAAAAAA", From: "2026-10-28T03:00:00+02:00", Until: "2026-10-28T04:00:00+02:00",
			GrantToken: "not-a-real-token"},
		&PreapproveCancelRequest{ID: "AAAAAAAAAAAAAAAAAAAAAA"},
		&PreapproveCancelAnswer{ID: "AAAAAAAAAAAAAAAAAAAAAA"},
		&ErrorAnswer{Error: "Forbidden"},
	}
}

// decodeInto decodes data into a new value of the type of v, with the
// type's own strict decoder.
func decodeInto(v any, data []byte) (any, error) {
	n := reflect.New(reflect.TypeOf(v).Elem()).Interface()
	err := json.Unmarshal(data, n)
	return n, err
}

func TestRoundTrip(t *testing.T) {
	for _, v := range fullValues() {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%T: Marshal: %v", v, err)
		}
		got, err := decodeInto(v, data)
		if err != nil {
			t.Errorf("%T: Unmarshal(%s): %v", v, data, err)
			continue
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("%T: round trip gave %#v, want %#v", v, got, v)
		}
	}
}

// TestZeroValuesRoundTrip: a nil list is written as an empty list, not as
// null, so the other side takes it.
func TestZeroValuesRoundTrip(t *testing.T) {
	for _, v := range []any{
		&KeysAnswer{}, &SecretsRequest{}, &SecretsAnswer{Secrets: []SecretValue{{Var: "A", Value: []byte{}}}},
		&SignRequest{Binds: [][]byte{nil}, Commands: [][]string{nil}}, &SignAnswer{}, &GrantRequest{}, &PreapproveRequest{},
		&KeysAnswer{Keys: []Key{{Name: "deploy"}}},
	} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%T: Marshal: %v", v, err)
		}
		if bytes.Contains(data, []byte("null")) {
			t.Errorf("%T: %s holds null", v, data)
		}
		if _, err := decodeInto(v, data); err != nil {
			t.Errorf("%T: Unmarshal(%s): %v", v, data, err)
		}
	}
}

// TestStrictDecoding shows that a missing or null field, a null list item,
// an unknown or repeated field, a name in another case, a value of the
// wrong type, or more after the object is refused. The errors never hold
// the data.
func TestStrictDecoding(t *testing.T) {
	const marker = "Zq9marker"
	tests := []struct {
		name string
		v    any
		data string
	}{
		{"missing field", &SecretsRequest{}, `{"secrets":[],"command":[],"dir":"` + marker + `"}`},
		{"null field", &SecretsRequest{}, `{"secrets":[],"command":[],"dir":"` + marker + `","reason":null}`},
		{"null list", &SecretsRequest{}, `{"secrets":null,"command":[],"dir":"` + marker + `","reason":""}`},
		{"null in a text list", &SecretsRequest{}, `{"secrets":[],"command":["` + marker + `",null],"dir":"","reason":""}`},
		{"null in an object list", &SecretsRequest{}, `{"secrets":[null],"command":[],"dir":"","reason":""}`},
		{"field of an item missing", &SecretsRequest{}, `{"secrets":[{"var":"` + marker + `"}],"command":[],"dir":"","reason":""}`},
		{"null field of an item", &SecretsRequest{}, `{"secrets":[{"var":"A","name":null}],"command":[],"dir":"","reason":""}`},
		{"unknown field", &SecretsRequest{}, `{"secrets":[],"command":[],"dir":"","reason":"","user":"` + marker + `"}`},
		{"unknown field of an item", &SecretsRequest{}, `{"secrets":[{"var":"A","name":"b","x":1}],"command":[],"dir":"","reason":""}`},
		{"repeated field", &SecretsRequest{}, `{"secrets":[],"command":[],"dir":"","reason":"","reason":"` + marker + `"}`},
		{"name in upper case", &SecretsRequest{}, `{"Secrets":[],"command":[],"dir":"","reason":""}`},
		{"name with a long s", &SecretsRequest{}, `{"ſecrets":[],"command":[],"dir":"","reason":""}`},
		{"wrong type", &SecretsRequest{}, `{"secrets":[],"command":"` + marker + `","dir":"","reason":""}`},
		{"number for text", &SecretsRequest{}, `{"secrets":[],"command":[],"dir":1,"reason":""}`},
		{"more after the object", &SecretsRequest{}, `{"secrets":[],"command":[],"dir":"","reason":""} {}`},
		{"not an object", &SecretsRequest{}, `["` + marker + `"]`},
		{"null", &SecretsRequest{}, `null`},
		{"bytes as numbers", &SignRequest{}, `{"public_key":[1,2],"data":"","flags":0,"binds":[],"commands":[],"reason":""}`},
		{"bytes not base64", &SignRequest{}, `{"public_key":"` + marker + `!","data":"","flags":0,"binds":[],"commands":[],"reason":""}`},
		{"negative flags", &SignRequest{}, `{"public_key":"","data":"","flags":-1,"binds":[],"commands":[],"reason":""}`},
		{"flags with a fraction", &SignRequest{}, `{"public_key":"","data":"","flags":1.5,"binds":[],"commands":[],"reason":""}`},
		{"flags as text", &SignRequest{}, `{"public_key":"","data":"","flags":"1","binds":[],"commands":[],"reason":""}`},
		{"null bind", &SignRequest{}, `{"public_key":"","data":"","flags":0,"binds":[null],"commands":[],"reason":""}`},
		{"null command line", &SignRequest{}, `{"public_key":"","data":"","flags":0,"binds":[],"commands":[null],"reason":""}`},
		{"seconds with an exponent", &GrantRequest{}, `{"key":"","user":"","hosts":[],"seconds":9e2,"reason":""}`},
		{"a field in KeysRequest", &KeysRequest{}, `{"keys":[]}`},
		{"null value", &SecretsAnswer{}, `{"secrets":[{"var":"A","value":null}]}`},
	}
	for _, tt := range tests {
		_, err := decodeInto(tt.v, []byte(tt.data))
		if err == nil {
			t.Errorf("%s: no error", tt.name)
			continue
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error holds the data: %v", tt.name, err)
		}
	}
}

// TestCaps shows that each cap of the request budget (DESIGN.md section
// 10) is enforced, and that one item less is taken.
func TestCaps(t *testing.T) {
	long := strings.Repeat("a", MaxName+1)
	tests := []struct {
		name     string
		ok, over any
	}{
		{"secrets", &SecretsRequest{Secrets: make([]SecretRef, MaxSecrets)},
			&SecretsRequest{Secrets: make([]SecretRef, MaxSecrets+1)}},
		{"variable name", &SecretsRequest{Secrets: []SecretRef{{Var: long[1:]}}},
			&SecretsRequest{Secrets: []SecretRef{{Var: long}}}},
		// A secret name may be SECTION/KEY of a project: 129 bytes.
		{"secret name", &SecretsRequest{Secrets: []SecretRef{{Name: strings.Repeat("a", MaxSecretName)}}},
			&SecretsRequest{Secrets: []SecretRef{{Name: strings.Repeat("a", MaxSecretName+1)}}}},
		{"arguments", &SecretsRequest{Command: make([]string, MaxArgs)},
			&SecretsRequest{Command: make([]string, MaxArgs+1)}},
		{"command lines", &SignRequest{Commands: make([][]string, MaxCommands)},
			&SignRequest{Commands: make([][]string, MaxCommands+1)}},
		{"arguments of an SSH command line", &SignRequest{Commands: [][]string{make([]string, MaxArgs)}},
			&SignRequest{Commands: [][]string{make([]string, MaxArgs+1)}}},
		{"binds", &SignRequest{Binds: make([][]byte, MaxBinds)}, &SignRequest{Binds: make([][]byte, MaxBinds+1)}},
		{"bind length", &SignRequest{Binds: [][]byte{make([]byte, MaxBind)}},
			&SignRequest{Binds: [][]byte{make([]byte, MaxBind+1)}}},
		{"data", &SignRequest{Data: make([]byte, MaxData)}, &SignRequest{Data: make([]byte, MaxData+1)}},
		{"public key", &SignRequest{PublicKey: make([]byte, MaxKey)}, &SignRequest{PublicKey: make([]byte, MaxKey+1)}},
		{"hosts", &GrantRequest{Hosts: make([]string, MaxGrantHosts)},
			&GrantRequest{Hosts: make([]string, MaxGrantHosts+1)}},
		{"host name", &GrantRequest{Hosts: []string{long[1:]}}, &GrantRequest{Hosts: []string{long}}},
		{"key name", &GrantRequest{Key: long[1:]}, &GrantRequest{Key: long}},
		{"remote user", &GrantRequest{User: long[1:]}, &GrantRequest{User: long}},
		{"values", &SecretsAnswer{Secrets: emptyValues(MaxSecrets)}, &SecretsAnswer{Secrets: emptyValues(MaxSecrets + 1)}},
		{"value", &SecretsAnswer{Secrets: []SecretValue{{Value: make([]byte, MaxValue)}}},
			&SecretsAnswer{Secrets: []SecretValue{{Value: make([]byte, MaxValue+1)}}}},
		{"keys", &KeysAnswer{Keys: make([]Key, MaxKeys)}, &KeysAnswer{Keys: make([]Key, MaxKeys+1)}},
	}
	for _, tt := range tests {
		data, err := json.Marshal(tt.ok)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeInto(tt.ok, data); err != nil {
			t.Errorf("%s: at the cap: %v", tt.name, err)
		}
		data, err = json.Marshal(tt.over)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeInto(tt.over, data); err == nil {
			t.Errorf("%s: over the cap: no error", tt.name)
		}
	}
	// All the values of one answer together.
	many := SecretsAnswer{}
	for range MaxValues/MaxValue + 1 {
		many.Secrets = append(many.Secrets, SecretValue{Var: "A", Value: make([]byte, MaxValue)})
	}
	if err := many.Check(); err == nil {
		t.Error("values of more than MaxValues bytes together: no error")
	}
}

// emptyValues returns n values that are empty, not nil.
func emptyValues(n int) []SecretValue {
	v := make([]SecretValue, n)
	for i := range v {
		v[i].Value = []byte{}
	}
	return v
}

// TestCapsMatchThePackages: the caps are those of the packages that check
// the data.
func TestCapsMatchThePackages(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"MaxText", MaxText, claim.MaxInput},
		{"MaxData", MaxData, sshauth.MaxDataLen},
		{"MaxBind", MaxBind, sshauth.MaxBindLen},
		{"MaxGrantHosts", MaxGrantHosts, approval.MaxGrantHosts},
		{"MaxAnswer", MaxAnswer, transport.MaxRequestBody},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// worstText returns n bytes of text that JSON writes with 6 bytes each.
func worstText(n int) string { return strings.Repeat("\x01", n) }

// worstCommand returns a command line at the caps: MaxArgs arguments with
// MaxText bytes in all, of the worst characters for JSON.
func worstCommand() []string {
	argv := make([]string, MaxArgs)
	for i := range argv {
		argv[i] = worstText(MaxText / MaxArgs)
	}
	return argv
}

// TestLargestRequestsFit: the largest valid request of each kind fits in
// the body that the broker reads, and decodes. The other fields of a
// request, such as names, keys and the data to sign, fit in 64 KiB.
func TestLargestRequestsFit(t *testing.T) {
	name := worstText(MaxName)
	refs := make([]SecretRef, MaxSecrets)
	for i := range refs {
		refs[i] = SecretRef{Var: name, Name: name}
	}
	commands := make([][]string, MaxCommands)
	for i := range commands {
		commands[i] = worstCommand()
	}
	hosts := make([]string, MaxGrantHosts)
	for i := range hosts {
		hosts[i] = name
	}
	sign := &SignRequest{
		PublicKey: make([]byte, MaxKey), Data: make([]byte, MaxData), Flags: 1<<32 - 1,
		Binds: [][]byte{make([]byte, MaxBind), make([]byte, MaxBind)}, Commands: commands, Reason: worstText(MaxText),
	}
	for _, r := range []any{
		&SecretsRequest{Secrets: refs, Command: worstCommand(), Dir: worstText(MaxText), Reason: worstText(MaxText)},
		sign,
		&GrantRequest{Key: name, User: name, Hosts: hosts, Seconds: -1 << 63, Reason: worstText(MaxText)},
		&PreapproveRequest{Secrets: refNames(refs), Key: name, User: name, Hosts: hosts, From: worstText(MaxTime),
			Until: worstText(MaxTime), Uses: -1 << 63, Reason: worstText(MaxText)},
	} {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > transport.MaxRequestBody {
			t.Errorf("%T: %d bytes, more than %d", r, len(data), transport.MaxRequestBody)
		}
		if _, err := decodeInto(r, data); err != nil {
			t.Errorf("%T: the largest request does not decode: %v", r, err)
		}
	}
	// The other fields: everything but the claimed text.
	others := []any{
		&SecretsRequest{Secrets: refs},
		&SignRequest{PublicKey: sign.PublicKey, Data: sign.Data, Flags: sign.Flags, Binds: sign.Binds},
		&GrantRequest{Key: name, User: name, Hosts: hosts, Seconds: -1 << 63},
		&PreapproveRequest{Secrets: refNames(refs), Key: name, User: name, Hosts: hosts, From: worstText(MaxTime),
			Until: worstText(MaxTime), Uses: -1 << 63},
	}
	for _, r := range others {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 64<<10 {
			t.Errorf("%T: the fields that are not claimed text take %d bytes, more than 64 KiB", r, len(data))
		}
	}
}

// TestLargestAnswerFits: the largest valid answer fits in MaxAnswer.
func TestLargestAnswerFits(t *testing.T) {
	var a SecretsAnswer
	for left := MaxValues; left > 0; left -= MaxValue {
		a.Secrets = append(a.Secrets, SecretValue{Var: worstText(MaxName), Value: make([]byte, min(left, MaxValue))})
	}
	for len(a.Secrets) < MaxSecrets {
		a.Secrets = append(a.Secrets, SecretValue{Var: worstText(MaxName), Value: []byte{}})
	}
	keys := KeysAnswer{Keys: make([]Key, MaxKeys)}
	for i := range keys.Keys {
		keys.Keys[i] = Key{Name: worstText(MaxName), PublicKey: make([]byte, 2200)} // RSA 16384
	}
	for _, v := range []any{&a, &keys} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > MaxAnswer {
			t.Errorf("%T: %d bytes, more than MaxAnswer", v, len(data))
		}
		if _, err := readAnswerOf(v, data); err != nil {
			t.Errorf("%T: %v", v, err)
		}
	}
}

// readAnswerOf calls ReadAnswer for the type of v.
func readAnswerOf(v any, data []byte) (any, error) {
	switch v.(type) {
	case *SecretsAnswer:
		return ReadAnswer[SecretsAnswer](bytes.NewReader(data))
	case *KeysAnswer:
		return ReadAnswer[KeysAnswer](bytes.NewReader(data))
	}
	return nil, fmt.Errorf("no ReadAnswer for %T", v)
}

func TestReadAnswer(t *testing.T) {
	a, err := ReadAnswer[GrantAnswer](strings.NewReader(` {"minutes":15}` + "\n"))
	if err != nil || a.Minutes != 15 {
		t.Errorf("ReadAnswer = %+v, %v", a, err)
	}
	for _, body := range []string{
		`{"minutes":15} {"minutes":16}`,
		`{"minutes":15,"minutes":16}`,
		`{"MINUTES":15}`,
		`{}`,
		``,
		`{"minutes":15}` + strings.Repeat(" ", MaxAnswer),
	} {
		if _, err := ReadAnswer[GrantAnswer](strings.NewReader(body)); err == nil {
			t.Errorf("ReadAnswer(%.40q): no error", body)
		}
	}
}

// TestSecretValueHidesItself prints and logs the answer with the values in
// every way we know.
func TestSecretValueHidesItself(t *testing.T) {
	secret := "made-up-" + strings.Repeat("v", 20)
	v := SecretValue{Var: "GH_TOKEN", Value: []byte(secret)}
	a := SecretsAnswer{Secrets: []SecretValue{v}}
	var texts []string
	for _, x := range []any{v, &v, a, &a, []SecretValue{v}, struct{ A SecretsAnswer }{a}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			texts = append(texts, fmt.Sprintf(verb, x))
		}
	}
	var logs bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
		slog.New(h).Info("answer", "value", v, "answer", a, "pointer", &a)
	}
	texts = append(texts, logs.String())
	hexSecret := fmt.Sprintf("%x", secret)
	for _, text := range texts {
		if strings.Contains(text, secret) || strings.Contains(text, hexSecret) || strings.Contains(text, "GH_TOKEN") {
			t.Errorf("a text shows the value or the variable: %q", text)
		}
	}
	a.Clear()
	if !bytes.Equal(a.Secrets[0].Value, make([]byte, len(secret))) {
		t.Error("Clear did not overwrite the value")
	}
}

func TestValidVar(t *testing.T) {
	for _, ok := range []string{"GH_TOKEN", "_", "A", "A1", "_9", strings.Repeat("A", 64),
		"gh_token", "TF_VAR_db_password", "TF_TOKEN_app_example_com", "a", "_z9", strings.Repeat("z", 64)} {
		if !ValidVar(ok) {
			t.Errorf("ValidVar(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "1A", "1a", "A-B", "A B", "A=B", "Ä", strings.Repeat("A", 65), "A\n"} {
		if ValidVar(bad) {
			t.Errorf("ValidVar(%q) = true", bad)
		}
	}
}

// TestDeniedVar: every name on the deny list is refused, and every name
// that starts with a prefix on it. Names that hold secrets on purpose, and
// names that only look like an entry, pass: a prefix matches only at the
// start and with its "_", and a name only as a whole.
func TestDeniedVar(t *testing.T) {
	names, prefixes := DenyList()
	if len(names) == 0 || len(prefixes) == 0 {
		t.Fatal("the deny list is empty")
	}
	for _, name := range names {
		if prefix, denied := DeniedVar(name); !denied || prefix != "" {
			t.Errorf("DeniedVar(%q) = %q, %v; want \"\", true", name, prefix, denied)
		}
	}
	for _, p := range prefixes {
		for _, name := range []string{p, p + "X", p + "PRELOAD_2", p + strings.Repeat("A", 64-len(p))} {
			if prefix, denied := DeniedVar(name); !denied || prefix != p {
				t.Errorf("DeniedVar(%q) = %q, %v; want %q, true", name, prefix, denied, p)
			}
		}
	}
	// Some names on the list, and the prefix that refuses them, if any.
	// The match ignores case: some programs read a name in lower case too,
	// such as npm (npm_config_*). TF_CLI_ARGS is a name on the list;
	// terraform reads its forms for one command, such as TF_CLI_ARGS_plan,
	// with the command in lower case.
	for _, tt := range []struct{ name, prefix string }{
		{"LD_PRELOAD", "LD_"}, {"LC_ALL", "LC_"}, {"GIT_SSH_COMMAND", "GIT_"},
		{"NPM_CONFIG_SCRIPT_SHELL", "NPM_CONFIG_"}, {"TF_CLI_ARGS", ""}, {"JAVA_OPTS", ""}, {"PATH", ""},
		{"HOMEBREW_EDITOR", "HOMEBREW_"}, {"HOMEBREW_CACHE", "HOMEBREW_"}, {"SDKROOT", ""}, {"sdkroot", ""},
		{"MAKEFLAGS", ""}, {"GOFLAGS", ""}, {"GH_HOST", ""}, {"DOCKER_HOST", ""}, {"SUDO_ASKPASS", ""},
		{"MANPAGER", ""},
		{"ld_preload", "LD_"}, {"npm_config_cache", "NPM_CONFIG_"}, {"Npm_Config_Script_Shell", "NPM_CONFIG_"},
		{"path", ""}, {"Path", ""}, {"git_ssh_command", "GIT_"}, {"java_tool_options", ""},
		{"TF_LOG", ""}, {"tf_log_core", ""}, {"PROMPT4", ""}, {"TF_CLI_ARGS_plan", "TF_CLI_ARGS_"}, {"TF_CLI_ARGS_apply", "TF_CLI_ARGS_"}, {"tf_cli_args", ""},
	} {
		if prefix, denied := DeniedVar(tt.name); !denied || prefix != tt.prefix {
			t.Errorf("DeniedVar(%q) = %q, %v; want %q, true", tt.name, prefix, denied, tt.prefix)
		}
	}
	for _, ok := range []string{
		"GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "AWS_SECRET_ACCESS_KEY", "LDAP_PASSWORD", "NODE_AUTH_TOKEN",
		"NPM_TOKEN", "HOMEBREW_GITHUB_API_TOKEN", "HOMEBREW_DOCKER_REGISTRY_BASIC_AUTH_TOKEN", "HOMEBREW_MY_PASSWORD",
		"homebrew_github_api_token", "PGPASSWORD", "SSH_PRIVATE_KEY", "DB_PASSWORD",
		"DOCKER_PASSWORD", "CARGO_REGISTRY_TOKEN", "EMAIL_PASSWORD", "TF_TOKEN_EXAMPLE_COM", "TF_VAR_DB_PASSWORD",
		"GOPROXY", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
		"LD", "LDX_PRELOAD", "XLD_PRELOAD", "LC", "GIT", "MY_GIT_TOKEN", "DYLD", "GCONV", "RESOLV",
		"PATHS", "HOME_DIR", "TERM_TOKEN", "PS", "PS5", "ENVIRONMENT", "LANGFUSE_SECRET_KEY", "CC_TOKEN",
		"NPM_CONFIG", "MY_NPM_CONFIG_X", "TF_CLI_ARG", "TF_LOG_PROVIDER", "TF_IN_AUTOMATION", "DOCKER_CONFIG_TOKEN",
		"NODE_PATH", "PYTHONPATH", "RUBYLIB", "IFS", "LESSOPEN",
		// Lower case, for Terraform's TF_TOKEN_ and TF_VAR_.
		"TF_TOKEN_example_com", "TF_VAR_db_password", "gh_token", "ldap_password", "paths",
	} {
		if prefix, denied := DeniedVar(ok); denied {
			t.Errorf("DeniedVar(%q) = %q, true; want false", ok, prefix)
		}
	}
}

// TestDenyListIsClean: each entry is a valid name, each prefix ends with
// "_", no entry is there twice, and no name or prefix is covered by
// another prefix. DenyList returns copies, so a caller cannot change the
// list.
func TestDenyListIsClean(t *testing.T) {
	names, prefixes := DenyList()
	seen := make(map[string]bool)
	for _, e := range slices.Concat(names, prefixes) {
		if !ValidVar(e) || seen[e] {
			t.Errorf("the entry %q is not a valid name, or is there twice", e)
		}
		seen[e] = true
	}
	for _, p := range prefixes {
		if !strings.HasSuffix(p, "_") {
			t.Errorf("the prefix %q does not end with _", p)
		}
		for _, q := range prefixes {
			if p != q && strings.HasPrefix(p, q) {
				t.Errorf("the prefix %q covers the prefix %q", q, p)
			}
		}
	}
	for _, name := range names {
		if prefix, _ := DeniedVar(name); prefix != "" {
			t.Errorf("the prefix %q covers the name %q", prefix, name)
		}
	}
	names[0], prefixes[0] = "GH_TOKEN", "NPM_"
	if _, denied := DeniedVar("GH_TOKEN"); denied {
		t.Error("DenyList shares its names with the list")
	}
	if _, denied := DeniedVar("NPM_TOKEN"); denied {
		t.Error("DenyList shares its prefixes with the list")
	}
}

// TestDeniedFileVar: a name on the deny list for files is refused for
// KindFile, in any case, and only for it. The whole deny list is for files
// too. Names of files that hold secrets on purpose pass.
func TestDeniedFileVar(t *testing.T) {
	denied := func(name, kind string) bool {
		_, d := SecretRef{Var: name, Kind: kind}.DeniedVar()
		return d
	}
	names := FileDenyList()
	for _, must := range []string{"INPUTRC", "LESSKEYIN", "MAKEFILES"} {
		if !slices.Contains(names, must) {
			t.Errorf("%s is not on the list", must)
		}
	}
	seen := make(map[string]bool)
	for _, name := range names {
		if !ValidVar(name) || name != strings.ToUpper(name) || seen[name] {
			t.Errorf("the entry %q is not a valid name in upper case, or is there twice", name)
		}
		seen[name] = true
		for _, v := range []string{name, strings.ToLower(name)} {
			if !denied(v, KindFile) || denied(v, "") || denied(v, KindTOTP) {
				t.Errorf("%s: want it refused for a file, and only for a file", v)
			}
		}
	}
	if !denied("PATH", KindFile) || !denied("ld_preload", KindFile) || !denied("PATH", "") {
		t.Error("a name of the deny list passes")
	}
	for _, ok := range []string{"KUBECONFIG", "NETRC", "GOOGLE_APPLICATION_CREDENTIALS", "AWS_SHARED_CREDENTIALS_FILE",
		"PIP_CONFIG_FILE", "PGPASSFILE", "TLS_KEY", "MAKEFILE", "XINPUTRC"} {
		if denied(ok, KindFile) {
			t.Errorf("%s is refused for a file", ok)
		}
	}
	names[0] = "KUBECONFIG"
	if denied("KUBECONFIG", KindFile) {
		t.Error("FileDenyList shares its names with the list")
	}
}

// TestDenyListAsInDesign: the table of DESIGN.md section 5 lists exactly
// the names and the prefixes of the deny list, in its first column. A
// prefix is written as LD_*. The second column says which names are refused
// only for a file.
func TestDenyListAsInDesign(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "DESIGN.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "\n### Variable names that the broker refuses\n")
	if !ok {
		t.Fatal("DESIGN.md section 5 has no list of the variable names that the broker refuses")
	}
	section, _, _ = strings.Cut(section, "\n#")
	var inDoc, forFiles []string
	for line := range strings.Lines(section) {
		cell, ok := strings.CutPrefix(line, "| ")
		if !ok {
			continue
		}
		cell, reason, _ := strings.Cut(cell, " |")
		list := &inDoc
		if strings.HasPrefix(reason, " Only for `--secret-file`: ") {
			list = &forFiles
		}
		for i, part := range strings.Split(cell, "`") {
			if i%2 == 1 {
				*list = append(*list, part)
			}
		}
	}
	names, prefixes := DenyList()
	for _, p := range prefixes {
		names = append(names, p+"*")
	}
	slices.Sort(names)
	slices.Sort(inDoc)
	if !slices.Equal(inDoc, names) {
		t.Errorf("DESIGN.md lists %q;\nthe deny list has %q", inDoc, names)
	}
	files := FileDenyList()
	slices.Sort(files)
	slices.Sort(forFiles)
	if !slices.Equal(forFiles, files) {
		t.Errorf("DESIGN.md lists for files %q;\nthe deny list has %q", forFiles, files)
	}
}

func TestShortCode(t *testing.T) {
	h := func(values ...string) textproto.MIMEHeader {
		return textproto.MIMEHeader{textproto.CanonicalMIMEHeaderKey(ShortCodeHeader): values}
	}
	if code, ok := ShortCode(http.StatusProcessing, h("7qd2")); !ok || code != "7qd2" {
		t.Errorf("ShortCode = %q, %v", code, ok)
	}
	for _, tt := range []struct {
		status int
		h      textproto.MIMEHeader
	}{
		{http.StatusEarlyHints, h("7qd2")},
		{http.StatusProcessing, h()},
		{http.StatusProcessing, h("7qd2", "k3f9")},
		{http.StatusProcessing, h("7QD2")},
		{http.StatusProcessing, h("7qd")},
		{http.StatusProcessing, h("7qd1")}, // 1 is not in the alphabet
		{http.StatusProcessing, h("7qd2\n")},
	} {
		if code, ok := ShortCode(tt.status, tt.h); ok {
			t.Errorf("ShortCode(%d, %v) = %q", tt.status, tt.h, code)
		}
	}
}

// TestVersion: the version header counts only as one header with a valid
// version. Anything else is no version, so it is never passed on.
func TestVersion(t *testing.T) {
	h := func(values ...string) http.Header {
		return http.Header{http.CanonicalHeaderKey(VersionHeader): values}
	}
	for _, v := range []string{"0.1.0", "dev", "1a2b3c4", "v1.2.0-rc.1"} {
		if got := Version(h(v)); got != v {
			t.Errorf("Version(%q) = %q", v, got)
		}
	}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://broker.example/v1/keys", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("nodkey-version", "0.1.0") // any case of the name
	if got := Version(r.Header); got != "0.1.0" {
		t.Errorf("Version of a request = %q", got)
	}
	for _, hh := range []http.Header{
		{}, h(), h(""), h("0.1.0", "0.2.0"), h("0.1.0", "0.1.0"), h("0.1.0, 0.2.0"), h("0.1.0 "),
		h("<b>0.1.0</b>"), h("0.1.0\r\nX-Note: 1"), h(strings.Repeat("1", 65)),
		{"Nodkey_version": {"0.1.0"}},
	} {
		if got := Version(hh); got != "" {
			t.Errorf("Version(%q) = %q, want none", hh, got)
		}
	}
}

// TestSecretsAnswerEncode: Encode writes the same bytes as json.Marshal,
// into a buffer of exactly that size, and ReadAnswer takes them. It
// refuses a variable name that is not valid, as such a name could need
// escaping, and an answer over the caps.
func TestSecretsAnswerEncode(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	for _, a := range []SecretsAnswer{
		{Secrets: []SecretValue{}},
		{Secrets: []SecretValue{{Var: "GH_TOKEN", Value: []byte("made-up value")}}},
		{Secrets: []SecretValue{{Var: "A", Value: all}, {Var: "_", Value: []byte{}}, {Var: "B_9", Value: []byte("x")}}},
	} {
		got, err := a.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		want, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("Encode = %s, want %s", got, want)
		}
		if cap(got) != len(got) {
			t.Errorf("the buffer has room for %d bytes, the answer %d", cap(got), len(got))
		}
		back, err := ReadAnswer[SecretsAnswer](bytes.NewReader(got))
		if err != nil {
			t.Fatalf("ReadAnswer: %v", err)
		}
		if !reflect.DeepEqual(*back, a) {
			t.Errorf("the answer decodes to %#v", back)
		}
	}
	for _, bad := range []SecretsAnswer{
		{Secrets: []SecretValue{{Var: "gh-token", Value: []byte("v")}}},
		{Secrets: []SecretValue{{Var: "A<B", Value: []byte("v")}}},
		{Secrets: []SecretValue{{Var: `A"`, Value: []byte("v")}}},
		{Secrets: []SecretValue{{Var: "", Value: []byte("v")}}},
		{Secrets: []SecretValue{{Var: "A", Value: make([]byte, MaxValue+1)}}},
		{Secrets: emptyValues(MaxSecrets + 1)},
	} {
		if b, err := bad.Encode(); err == nil {
			t.Errorf("Encode(%.60s): no error", b)
		}
	}
}

// refNames returns the secret names of refs.
func refNames(refs []SecretRef) []string {
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = r.Name
	}
	return names
}

// TestPreapproveCaps: the lists and the texts of a preapprove request are
// capped, and the decoding is strict.
func TestPreapproveCaps(t *testing.T) {
	long := strings.Repeat("a", MaxName+1)
	for _, tt := range []struct {
		name string
		r    *PreapproveRequest
	}{
		{"secrets", &PreapproveRequest{Secrets: make([]string, MaxSecrets+1)}},
		{"hosts", &PreapproveRequest{Hosts: make([]string, MaxGrantHosts+1)}},
		{"secret name", &PreapproveRequest{Secrets: []string{strings.Repeat("a", MaxSecretName+1)}}},
		{"host name", &PreapproveRequest{Hosts: []string{long}}},
		{"key", &PreapproveRequest{Key: long}},
		{"from", &PreapproveRequest{From: strings.Repeat("1", MaxTime+1)}},
		{"until", &PreapproveRequest{Until: strings.Repeat("1", MaxTime+1)}},
	} {
		if tt.r.Check() == nil {
			t.Errorf("%s: a request over the cap passes Check", tt.name)
		}
		data, err := json.Marshal(tt.r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeInto(&PreapproveRequest{}, data); err == nil {
			t.Errorf("%s: a request over the cap is decoded", tt.name)
		}
	}
	for _, bad := range []string{
		`{"secrets":[],"key":"","user":"","hosts":[],"from":"","until":"","uses":1}`,
		`{"secrets":null,"key":"","user":"","hosts":[],"from":"","until":"","uses":1,"reason":""}`,
		`{"secrets":[],"key":"","user":"","hosts":[],"from":"","until":"","uses":1.5,"reason":""}`,
		`{"secrets":[],"key":"","user":"","hosts":[],"from":"","until":"","uses":1,"reason":"","x":1}`,
		`{"Secrets":[],"key":"","user":"","hosts":[],"from":"","until":"","uses":1,"reason":""}`,
	} {
		if _, err := decodeInto(&PreapproveRequest{}, []byte(bad)); err == nil {
			t.Errorf("%s: the request was decoded", bad)
		}
	}
}

// TestParseTime: the forms of a time, the local time zone, and the texts
// that are refused.
func TestParseTime(t *testing.T) {
	plus2 := time.FixedZone("x", 2*3600)
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip("no time zone data:", err)
	}
	for _, tt := range []struct {
		in   string
		loc  *time.Location
		want time.Time
	}{
		{"2026-10-28T03:00:00Z", plus2, time.Date(2026, 10, 28, 3, 0, 0, 0, time.UTC)},
		{"2026-10-28T03:00Z", plus2, time.Date(2026, 10, 28, 3, 0, 0, 0, time.UTC)},
		{"2026-10-28T03:00:00+02:00", time.UTC, time.Date(2026, 10, 28, 1, 0, 0, 0, time.UTC)},
		{"2026-10-28T03:00", plus2, time.Date(2026, 10, 28, 1, 0, 0, 0, time.UTC)},
		{"2026-10-28T03:00:30", plus2, time.Date(2026, 10, 28, 1, 0, 30, 0, time.UTC)},
	} {
		got, err := ParseTime(tt.in, tt.loc)
		if err != nil || !got.Equal(tt.want) {
			t.Errorf("ParseTime(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{
		"", "tomorrow", "2026-10-28", "2026-10-28 03:00", "2026-10-28T03:00:00.5Z", "2026-10-28T03:00:00.5",
		"2026-13-28T03:00", "2026-10-28T25:00", "2026-10-28T03:00:00+0200", " 2026-10-28T03:00",
		"2026-10-28T03:00 ", strings.Repeat("1", MaxTime+1),
		"2026-03-29T02:30:00", // skipped by summer time in Berlin
		"2026-10-25T02:30:00", // shown twice in Berlin
	} {
		if got, err := ParseTime(in, berlin); err == nil {
			t.Errorf("ParseTime(%q) = %v; want it refused", in, got)
		}
	}
}

// TestPreapproveWindows: the windows of a standing grant are optional,
// capped, and checked strictly; an old request has no field for them.
func TestPreapproveWindows(t *testing.T) {
	good := Window{Kind: "daily", Days: []string{}, From: "03:00", To: "05:00"}
	base := func(ws ...Window) *PreapproveRequest {
		return &PreapproveRequest{Secrets: []string{"s"}, Hosts: []string{}, From: "a", Until: "b", Uses: 1, Windows: ws}
	}
	data, err := json.Marshal(base())
	if err != nil || strings.Contains(string(data), "windows") {
		t.Errorf("a request without windows is %s, %v; want no windows field", data, err)
	}
	if err := base(slices.Repeat([]Window{good}, MaxWindows)...).Check(); err != nil {
		t.Errorf("%d windows: %v", MaxWindows, err)
	}
	for _, tt := range []struct {
		name string
		w    []Window
	}{
		{"too many", slices.Repeat([]Window{good}, MaxWindows+1)},
		{"kind", []Window{{Kind: "monthly", From: "03:00", To: "05:00"}}},
		{"empty kind", []Window{{From: "03:00", To: "05:00"}}},
		{"long kind", []Window{{Kind: strings.Repeat("a", MaxName+1), From: "03:00", To: "05:00"}}},
		{"daily with days", []Window{{Kind: "daily", Days: []string{"mon"}, From: "03:00", To: "05:00"}}},
		{"weekly without days", []Window{{Kind: "weekly", From: "03:00", To: "05:00"}}},
		{"weekly day twice", []Window{{Kind: "weekly", Days: []string{"mon", "mon"}, From: "03:00", To: "05:00"}}},
		{"weekly bad day", []Window{{Kind: "weekly", Days: []string{"Mon"}, From: "03:00", To: "05:00"}}},
		{"weekly 8 days", []Window{{Kind: "weekly", Days: slices.Repeat([]string{"mon"}, 8), From: "03:00", To: "05:00"}}},
		{"to before from", []Window{{Kind: "daily", From: "05:00", To: "03:00"}}},
		{"empty span", []Window{{Kind: "daily", From: "03:00", To: "03:00"}}},
		{"hour 24", []Window{{Kind: "daily", From: "03:00", To: "24:00"}}},
		{"minute 60", []Window{{Kind: "daily", From: "03:60", To: "04:00"}}},
		{"no zero pad", []Window{{Kind: "daily", From: "3:00", To: "05:00"}}},
		{"seconds", []Window{{Kind: "daily", From: "03:00:00", To: "05:00"}}},
		{"letters", []Window{{Kind: "daily", From: "ab:cd", To: "05:00"}}},
		{"long time", []Window{{Kind: "daily", From: strings.Repeat("1", MaxTime+1), To: "05:00"}}},
	} {
		r := base(tt.w...)
		if r.Check() == nil {
			t.Errorf("%s: Check passes", tt.name)
		}
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeInto(&PreapproveRequest{}, data); err == nil {
			t.Errorf("%s: the request is decoded", tt.name)
		}
	}
	pre := `{"secrets":[],"key":"","user":"","hosts":[],"from":"","until":"","uses":1,"reason":""`
	win := `{"kind":"daily","days":[],"from":"03:00","to":"05:00"}`
	if _, err := decodeInto(&PreapproveRequest{}, []byte(pre+`,"windows":[`+win+`]}`)); err != nil {
		t.Errorf("a valid request: %v", err)
	}
	if _, err := decodeInto(&PreapproveRequest{}, []byte(pre+`}`)); err != nil {
		t.Errorf("a request without windows: %v", err)
	}
	for _, bad := range []string{
		pre + `,"windows":[]}`,
		pre + `,"windows":null}`,
		pre + `,"windows":[null]}`,
		pre + `,"windows":{}}`,
		pre + `,"windows":[` + win + `],"windows":[` + win + `]}`,
		pre + `,"windows":[{"kind":"daily","days":[],"from":"03:00","to":"05:00","x":1}]}`,
		pre + `,"windows":[{"kind":"daily","days":[],"from":"03:00"}]}`,
		pre + `,"windows":[{"kind":"daily","days":null,"from":"03:00","to":"05:00"}]}`,
		pre + `,"windows":[{"Kind":"daily","days":[],"from":"03:00","to":"05:00"}]}`,
		pre + `,"windows":[{"kind":"weekly","days":["mon",null],"from":"03:00","to":"05:00"}]}`,
	} {
		if _, err := decodeInto(&PreapproveRequest{}, []byte(bad)); err == nil {
			t.Errorf("%s: the request was decoded", bad)
		}
	}
}

// TestPreapproveAnswerToken: grant_token is optional, a string, capped,
// and nothing else is allowed.
func TestPreapproveAnswerToken(t *testing.T) {
	pre := `{"id":"AAAAAAAAAAAAAAAAAAAAAA","from":"a","until":"b"`
	for _, ok := range []string{pre + `}`, pre + `,"grant_token":"x"}`} {
		if _, err := decodeInto(&PreapproveAnswer{}, []byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		pre + `,"grant_token":null}`,
		pre + `,"grant_token":1}`,
		pre + `,"grant_token":"` + strings.Repeat("a", MaxGrantToken+1) + `"}`,
		pre + `,"grant_token":"x","grant_token":"y"}`,
		pre + `,"token":"x"}`,
		`{"id":"AAAAAAAAAAAAAAAAAAAAAA","from":"a","grant_token":"x"}`,
	} {
		if _, err := decodeInto(&PreapproveAnswer{}, []byte(bad)); err == nil {
			t.Errorf("%s: the answer was decoded", bad)
		}
	}
}

func TestGrantTokenHeader(t *testing.T) {
	if GrantTokenHeader != "Nodkey-Grant-Token" { //nolint:gosec // G101: a header name, not a credential.
		t.Errorf("GrantTokenHeader = %q", GrantTokenHeader)
	}
}

// TestPreapproveAnswerHidesToken: no way of printing or logging the answer
// shows the token.
func TestPreapproveAnswerHidesToken(t *testing.T) {
	tok := strings.Repeat("q", 12) + "-made-up"
	a := PreapproveAnswer{ID: "AAAAAAAAAAAAAAAAAAAAAA", From: "a", Until: "b", GrantToken: tok}
	var buf strings.Builder
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "answer", a)
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "answer", &a)
	for _, out := range []string{
		fmt.Sprintf("%v %+v %#v %s %q %x %d", a, a, a, a, a, a, a), fmt.Sprintf("%v %+v %#v", &a, &a, &a), buf.String(),
	} {
		if strings.Contains(out, tok) {
			t.Error("an output holds the token")
		}
	}
}

// TestKeyWindow: the client takes only one plain number of seconds from
// one minute to eight hours as a window.
func TestKeyWindow(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		values []string
		want   time.Duration
	}{
		{[]string{"1800"}, 30 * time.Minute},
		{[]string{"60"}, time.Minute},
		{[]string{"28800"}, 8 * time.Hour},
		{nil, 0},
		{[]string{""}, 0},
		{[]string{"59"}, 0},
		{[]string{"28801"}, 0},
		{[]string{"0060"}, 0},
		{[]string{"+60"}, 0},
		{[]string{"-60"}, 0},
		{[]string{"60s"}, 0},
		{[]string{" 60"}, 0},
		{[]string{"1e3"}, 0},
		{[]string{"99999999999999999999"}, 0},
		{[]string{"60", "60"}, 0},
	} {
		h := http.Header{}
		for _, v := range tt.values {
			h.Add(WindowHeader, v)
		}
		got, ok := KeyWindow(h)
		if got != tt.want || ok != (tt.want != 0) {
			t.Errorf("KeyWindow(%q) = %v, %v; want %v", tt.values, got, ok, tt.want)
		}
	}
}

// TestDeniedWhy: the client takes only exactly one header with one of the
// two values. The value that comes back is always one of the constants.
func TestDeniedWhy(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		values []string
		want   string
	}{
		{[]string{"approver"}, DeniedByApprover},
		{[]string{"expired"}, DeniedExpired},
		{nil, ""},
		{[]string{""}, ""},
		{[]string{"Approver"}, ""},
		{[]string{"EXPIRED"}, ""},
		{[]string{" expired"}, ""},
		{[]string{"expired "}, ""},
		{[]string{"expired\n"}, ""},
		{[]string{"approver, expired"}, ""},
		{[]string{"approver", "approver"}, ""},
		{[]string{"expired", "approver"}, ""},
		{[]string{"expired", ""}, ""},
		{[]string{"not_allowed"}, ""},
		{[]string{"limit"}, ""},
		{[]string{"denied:approver"}, ""},
	} {
		h := http.Header{}
		for _, v := range tt.values {
			h.Add(DeniedHeader, v)
		}
		if got := DeniedWhy(h); got != tt.want {
			t.Errorf("DeniedWhy(%q) = %q, want %q", tt.values, got, tt.want)
		}
	}
}

// TestSecretRefKind: "kind" is optional. "totp" and "file" are the kinds; any
// other value, a null, a number and two kinds are refused. A SecretRef
// with no kind is written with no "kind" field, as before.
func TestSecretRefKind(t *testing.T) {
	var r SecretRef
	if err := json.Unmarshal([]byte(`{"var":"A","name":"a","kind":"totp"}`), &r); err != nil || r.Kind != KindTOTP {
		t.Errorf("kind totp: %+v, %v", r, err)
	}
	if err := json.Unmarshal([]byte(`{"var":"A","name":"a","kind":"file"}`), &r); err != nil || r.Kind != KindFile {
		t.Errorf("kind file: %+v, %v", r, err)
	}
	for _, bad := range []string{
		`{"var":"A","name":"a","kind":"TOTP"}`,
		`{"var":"A","name":"a","kind":"File"}`,
		`{"var":"A","name":"a","kind":""}`,
		`{"var":"A","name":"a","kind":"password"}`,
		`{"var":"A","name":"a","kind":null}`,
		`{"var":"A","name":"a","kind":1}`,
		`{"var":"A","name":"a","kind":"totp","kind":"totp"}`,
	} {
		var r SecretRef
		if err := json.Unmarshal([]byte(bad), &r); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	b, err := json.Marshal(SecretRef{Var: "A", Name: "a"})
	if err != nil || string(b) != `{"var":"A","name":"a"}` {
		t.Errorf("a plain secret is written as %s, %v", b, err)
	}
}

// TestSignAnswerGrantToken: the token of a standing grant in a sign answer
// is optional, capped, and never printed (DESIGN.md section 8, "An SSH
// key").
func TestSignAnswerGrantToken(t *testing.T) {
	plain, err := json.Marshal(SignAnswer{Format: "ssh-ed25519", Blob: []byte{1}})
	if err != nil || strings.Contains(string(plain), "grant_token") {
		t.Fatalf("an answer without a token is %s, %v", plain, err)
	}
	const tok = "nkg_secretvalue"
	a := SignAnswer{Format: "ssh-ed25519", Blob: []byte{1}, GrantToken: tok}
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(f, a); strings.Contains(got, "secretvalue") || strings.Contains(got, "736563726574") {
			t.Errorf("%s prints the token: %s", f, got)
		}
	}
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var back SignAnswer
	if err := json.Unmarshal(data, &back); err != nil || string(back.GrantToken) != tok {
		t.Fatalf("the token did not come back: %v", err)
	}
	long := `{"format":"ssh-ed25519","blob":"AQ==","grant_token":"` + strings.Repeat("a", MaxGrantToken+1) + `"}`
	if err := json.Unmarshal([]byte(long), &back); err == nil {
		t.Error("a token over MaxGrantToken was read")
	}
}
