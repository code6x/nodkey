package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/config"
)

// The tests of the sops and the command store, with fake programs.

// toolTypes are the stores of this file, with an id and the arguments and
// the variables that their program must get for it.
var toolTypes = []struct {
	typ  config.StoreType
	id   string
	args func(f *testFake) []string
	env  func(f *testFake, token string) []string
	item func(f *testFake, sc *fakeScenario, value string)
}{
	{config.StoreSOPS, "db/password",
		func(f *testFake) []string { return []string{"decrypt", "--output-type", "json", f.cfg.File} },
		func(f *testFake, _ string) []string {
			return []string{"HOME=" + f.home, "SOPS_AGE_KEY_FILE=" + f.cfg.AgeKeyFile}
		},
		func(f *testFake, sc *fakeScenario, value string) {
			b, _ := json.Marshal(map[string]any{"db": map[string]any{"password": value, "port": 5432}})
			sc.Items = map[string]string{f.cfg.File: string(b) + "\n"}
		}},
	{config.StoreCommand, "infra/db",
		func(*testFake) []string { return []string{"show", "--raw", "infra/db"} },
		func(f *testFake, token string) []string { return []string{"HOME=" + f.home, "TOOL_TOKEN=" + token} },
		func(_ *testFake, sc *fakeScenario, value string) {
			sc.Items = map[string]string{"infra/db": value + "\n"}
		}},
}

// TestToolFetch: the program runs by its path with only its arguments and
// its variables, as bws does, and the value comes back.
func TestToolFetch(t *testing.T) {
	t.Parallel()
	for _, tt := range toolTypes {
		t.Run(string(tt.typ), func(t *testing.T) {
			t.Parallel()
			value := madeUp("value")
			sc := fakeScenario{Token: madeUp("token")}
			f := newTestFake(t, tt.typ, sc, testDeps())
			tt.item(f, &sc, value)
			f.setScenario(sc)
			if err := f.store.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			v, err := f.store.Fetch(t.Context(), tt.id)
			if err != nil {
				t.Fatal(err)
			}
			checkValue(t, v, value)
			v.Clear()
			calls := f.calls()
			if len(calls) != 1 {
				t.Fatalf("%d runs, want 1", len(calls))
			}
			c := calls[0]
			if !slices.Equal(c.Args, tt.args(f)) {
				t.Errorf("arguments %q, want %q", c.Args, tt.args(f))
			}
			want := tt.env(f, sc.Token)
			slices.Sort(c.Env)
			slices.Sort(want)
			if !slices.Equal(c.Env, want) {
				t.Errorf("variables %q, want %q", envNames(c.Env), envNames(want))
			}
			if c.Dir != f.home || c.Stdin != "/dev/null" || !c.Leader {
				t.Errorf("directory %q, stdin %q, own process group %t", c.Dir, c.Stdin, c.Leader)
			}
		})
	}
}

// TestToolFailures: every failure of the program denies. No error holds
// the value, the token or anything that the program wrote.
func TestToolFailures(t *testing.T) {
	t.Parallel()
	for _, tt := range toolTypes {
		value, token := madeUp("value"), madeUp("token")
		for name, tc := range map[string]struct {
			step fakeStep
			want error
		}{
			"exit code": {fakeStep{Stdout: value, Stderr: token + value, Exit: 3}, ErrFailed},
			"flood":     {fakeStep{Stdout: value, Flood: "stdout"}, ErrTooMuchOutput},
			"stderr":    {fakeStep{Stdout: value, Flood: "stderr"}, ErrTooMuchOutput},
			"hang":      {fakeStep{Stdout: value, Hang: true}, ErrTimeout},
			"leave":     {fakeStep{Stdout: value, Leave: true}, ErrLeftRunning},
			"nothing":   {fakeStep{}, map[config.StoreType]error{config.StoreSOPS: ErrBadAnswer, config.StoreCommand: ErrNoValue}[tt.typ]},
		} {
			t.Run(string(tt.typ)+" "+name, func(t *testing.T) {
				t.Parallel()
				d := testDeps()
				d.waitDelay = 300 * time.Millisecond
				if name == "hang" {
					d.timeout = 3 * time.Second
				}
				f := newTestFake(t, tt.typ, fakeScenario{Token: token, Steps: map[string]fakeStep{"run": tc.step}}, d)
				v, err := f.store.Fetch(t.Context(), tt.id)
				checkErr(t, err, tc.want)
				if v.Bytes() != nil {
					t.Error("Fetch returned a value with its error")
				}
				for _, text := range []string{fmt.Sprintf("%v %+v %#v", err, err, err), fmt.Sprintf("%v %+v %#v", f.store, f.store, f.store)} {
					noCanary(t, "a text", text, value)
					noCanary(t, "a text", text, token)
				}
				if name == "hang" || name == "leave" {
					waitGone(t, f.pids())
				}
			})
		}
	}
}

// TestToolClosedAndCancelled: after Close, and when the request ended, no
// program runs.
func TestToolClosedAndCancelled(t *testing.T) {
	t.Parallel()
	for _, tt := range toolTypes {
		f := newTestFake(t, tt.typ, fakeScenario{Token: madeUp("token")}, testDeps())
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := f.store.Fetch(ctx, tt.id)
		checkErr(t, err, context.Canceled)
		for _, id := range []string{"", "-x", "--help", "a b", "a\n", "a\x00", "$(id)", strings.Repeat("a/", 200)} {
			if tt.typ == config.StoreSOPS && strings.HasPrefix(id, "-") {
				continue // a key of the file, never an argument of sops
			}
			if _, err := f.store.Fetch(t.Context(), id); err == nil {
				t.Errorf("%s: took the id %q", tt.typ, id)
			}
		}
		f.store.Close()
		_, err = f.store.Fetch(t.Context(), tt.id)
		checkErr(t, err, ErrClosed)
		checkErr(t, f.store.Start(t.Context()), ErrClosed)
		if n := len(f.calls()); n != 0 {
			t.Errorf("%s: the program ran %d times, want 0", tt.typ, n)
		}
	}
}

// TestCommandValue: the value is stdout without one line break at the end.
func TestCommandValue(t *testing.T) {
	t.Parallel()
	for out, want := range map[string]string{
		"a": "a", "a\n": "a", "a\r\n": "a", "a\n\n": "a\n", "a\nb\n": "a\nb", " a ": " a ", "\r": "\r",
	} {
		if got := string(trimLine([]byte(out))); got != want {
			t.Errorf("trimLine(%q) = %q, want %q", out, got, want)
		}
	}
	for out, want := range map[string]error{"": ErrNoValue, "\n": ErrNoValue, "\r\n": ErrNoValue, "a\x00b": ErrBadValue} {
		f := newTestFake(t, config.StoreCommand, fakeScenario{Token: "t", Items: map[string]string{"x": out}}, testDeps())
		_, err := f.store.Fetch(t.Context(), "x")
		checkErr(t, err, want)
	}
}

// TestCommandToken: a store with no token gives its program only HOME. A
// bad token file, or half of the pair, makes no store.
func TestCommandToken(t *testing.T) {
	t.Parallel()
	sc := fakeScenario{Token: madeUp("token"), Items: map[string]string{"x": "v"}}
	f := setupFake(t, config.StoreCommand, sc)
	good := f.cfg
	f.cfg.TokenFile, f.cfg.TokenEnv = "", ""
	s, err := newStore(f.cfg, f.dir, testDeps())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Fetch(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	if env := f.calls()[0].Env; !slices.Equal(env, []string{"HOME=" + f.home}) {
		t.Errorf("variables %q, want only HOME", envNames(env))
	}
	for name, edit := range map[string]func(*config.Store){
		"no variable": func(c *config.Store) { c.TokenEnv = "" },
		"no file":     func(c *config.Store) { c.TokenFile = "" },
		"PATH":        func(c *config.Store) { c.TokenEnv = "PATH" },
		"LD_PRELOAD":  func(c *config.Store) { c.TokenEnv = "LD_PRELOAD" },
		"no id":       func(c *config.Store) { c.Args = []string{"show"} },
		"two ids":     func(c *config.Store) { c.Args = []string{config.IDArg, config.IDArg} },
		"relative":    func(c *config.Store) { c.Program = "tool" },
	} {
		cfg := good
		edit(&cfg)
		if _, err := newStore(cfg, f.dir, testDeps()); err == nil {
			t.Errorf("%s: newStore made a store", name)
		}
	}
	writeFile(t, good.TokenFile, sc.Token+" "+sc.Token)
	_, err = newStore(good, f.dir, testDeps())
	if err == nil {
		t.Fatal("newStore took a token file with two words")
	}
	noCanary(t, "the error", err.Error(), sc.Token)
}

// TestSOPSFiles: the encrypted file and the key file are checked at the
// start and before each run.
func TestSOPSFiles(t *testing.T) {
	t.Parallel()
	for _, which := range []string{"file", "age_key_file"} {
		f := newTestFake(t, config.StoreSOPS, fakeScenario{Token: "k"}, testDeps())
		path := map[string]string{"file": f.cfg.File, "age_key_file": f.cfg.AgeKeyFile}[which]
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Fetch(t.Context(), "a"); err == nil || !strings.Contains(err.Error(), ": "+which+": ") {
			t.Errorf("Fetch with no %s: %v", which, err)
		}
		if _, err := newStore(f.cfg, f.dir, testDeps()); err == nil || !strings.Contains(err.Error(), ": "+which+": ") {
			t.Errorf("newStore with no %s: %v", which, err)
		}
		if n := len(f.calls()); n != 0 {
			t.Errorf("sops ran %d times, want 0", n)
		}
	}
}

func TestParseSOPS(t *testing.T) {
	t.Parallel()
	const file = `{"db":{"password":"p\"1","port":5432,"on":true,"nul":null,"empty":"","zero":"a\u0000"},` +
		`"list":["a"],"tls.crt":"line1\nline2\n","top":"t","bin":"\ufffd\u0001","bin2":"a�","db2":{"db":{"password":"other"}}}` + "\n"
	for path, want := range map[string]string{
		"db/password": `p"1`, "tls.crt": "line1\nline2\n", "top": "t", "db2/db/password": "other",
	} {
		v, err := parseSOPS([]byte(file), strings.Split(path, "/"))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		checkValue(t, v, want)
	}
	for path, want := range map[string]error{
		"db": ErrNotText, "db/port": ErrNotText, "db/on": ErrNotText, "db/nul": ErrNotText, "list": ErrNotText,
		"db/empty": ErrNoValue, "db/zero": ErrBadValue,
		"bin": ErrNotUTF8, "bin2": ErrNotUTF8,
		"password": ErrNoKey, "db/Password": ErrNoKey, "db/password/x": ErrNoKey, "top/x": ErrNoKey, "list/0": ErrNoKey, "none": ErrNoKey,
	} {
		v, err := parseSOPS([]byte(file), strings.Split(path, "/"))
		checkErr(t, err, want)
		if v.Bytes() != nil {
			t.Errorf("%s: a value with an error", path)
		}
	}
	for _, bad := range []string{"", "t", `{"top":"t"`, `{"top":"t"}{"top":"u"}`, `{"top":"t","top":"u"}`,
		`{"db":{"password":"a","password":"b"}}`, `[{"top":"t"}]`} {
		for _, path := range []string{"top", "db/password"} {
			_, err := parseSOPS([]byte(bad), strings.Split(path, "/"))
			checkErr(t, err, ErrBadAnswer)
		}
	}
}
