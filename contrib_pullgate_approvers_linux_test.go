package nodkey

// Tests of the approvers from the config repo (issue #300): the host
// setting approvers_from_repo of the pullgate recipe (docs/setup.md,
// "Approvers from the config repo"). The IDs are made up.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/code6x/nodkey/internal/config"
)

const pgApproversOn = "approvers_from_repo = true  # commits may change the approvers\n"

// The approvers of pgTwoApprovers, and other lists.
const (
	pgAnaBea    = "user_ids = [111, 222]\nnames = [\"Ana\", \"Bea\"]"
	pgAnaBeaEva = "user_ids = [111, 222, 333]\nnames = [\"Ana\", \"Bea\", \"Eva\"]"
	pgOnlyAna   = "user_ids = [111]\nnames = [\"Ana\"]"
)

// withSettings gives the scripts the host settings data; "" means no file.
func (e *pgEnv) withSettings(t *testing.T, data string, mode os.FileMode) {
	t.Helper()
	e.extra = []string{"NKP_SETTINGS=" + e.settings, "NKP_ROOT_UID=" + strconv.Itoa(os.Getuid())}
	if data == "" {
		return
	}
	pgWrite(t, e.settings, data)
	if err := os.Chmod(e.settings, mode); err != nil {
		t.Fatal(err)
	}
}

// TestPullgateApproversOff: only approvers_from_repo = true in a good
// settings file of the host lets a commit change the approvers. The same
// file in the config repo changes nothing.
func TestPullgateApproversOff(t *testing.T) {
	for _, c := range []struct {
		name, settings string
		mode           os.FileMode
	}{
		{"no file", "", 0},
		{"no such key", "credential_signers = []\n", 0o644},
		{"false", "approvers_from_repo = false\n", 0o644},
		{"a string", "approvers_from_repo = \"true\"\n", 0o644},
		{"another word", "approvers_from_repo = trueish\n", 0o644},
		{"a comment", "# approvers_from_repo = true\n", 0o644},
		{"twice", "approvers_from_repo = true\napprovers_from_repo = true\n", 0o644},
		{"with an unknown key", pgApproversOn + "gate = \"open\"\n", 0o644},
		{"a group can write it", pgApproversOn, 0o664},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			e.withSettings(t, c.settings, c.mode)
			for _, step := range []struct{ from, to string }{
				{pgAnaBea, pgAnaBeaEva}, {pgAnaBea, pgOnlyAna}, {pgAnaBea, "user_ids = [111, 222]"},
				{pgAnaBea, "user_ids = [222, 111]\nnames = [\"Bea\", \"Ana\"]"}, {"user_ids = [111, 222]", pgAnaBea},
				{pgAnaBeaEva, "user_ids = [111, 333, 222]\nnames = [\"Ana\", \"Eva\", \"Bea\"]"}, {"user_id = 111", "user_id = 222"},
			} {
				pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, step.from}))
				cfg := e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, step.to})
				pgWrite(t, filepath.Join(e.pgTree(t, "refused", cfg), "settings.toml"), pgApproversOn)
				e.refused(t, cfg, "")
			}
		})
	}
}

// TestPullgateApproversOnRefuses: with the setting on, a commit still may
// not change another part of the gate, also together with a good change of
// the approvers, and may not give a name to another person.
func TestPullgateApproversOnRefuses(t *testing.T) {
	const chat = "notice_chat_id = -100123"
	for _, c := range []struct {
		name  string
		edits [][2]string
	}{
		{"no approver", [][2]string{{pgAnaBea, "user_ids = []\nnames = []"}}},
		{"another name", [][2]string{{`"Bea"`, `"Eva"`}}},
		{"swapped names", [][2]string{{`["Ana", "Bea"]`, `["Bea", "Ana"]`}}},
		{"the name of a person who left", [][2]string{{"222]", "333]"}}},
		{"the same name in other letters", [][2]string{{pgAnaBea, "user_ids = [111, 333]\nnames = [\"Ana\", \"BEA\"]"}}},
		{"a new person and another name", [][2]string{{pgAnaBea, "user_ids = [111, 222, 333]\nnames = [\"Ana\", \"Eva\", \"Bea\"]"}}},
		{"no names any more", [][2]string{{"\nnames = [\"Ana\", \"Bea\"]", ""}}},
		{"an invisible letter in a name", [][2]string{{pgAnaBea, "user_ids = [111, 222, 333]\nnames = [\"Ana\", \"Bea\", \"Ana\u3164\"]"}}},
		{"two spaces in a name", [][2]string{{pgAnaBea, "user_ids = [111, 222, 333]\nnames = [\"Ana\", \"Bea\", \"A  B\"]"}}},
		{"more people than the question can show", [][2]string{{pgAnaBea, "user_ids = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]"}}},
		{"another notice chat", [][2]string{{pgAnaBea, pgAnaBeaEva}, {chat, "notice_chat_id = -100124"}}},
		{"another token", [][2]string{{pgAnaBea, pgAnaBeaEva}, {"/telegram-token", "/bws-token"}}},
		{"another store program", [][2]string{{pgAnaBea, pgAnaBeaEva}, {"/usr/local/bin/bws", "/usr/local/bin/bws2"}}},
		{"another audit log", [][2]string{{pgAnaBea, pgAnaBeaEva}, {"/audit.jsonl", "/audit2.jsonl"}}},
		{"a removed person and another TLS key", [][2]string{{pgAnaBea, pgOnlyAna}, {"/broker-tls-key", "/other-key"}}},
		{"ntfy", [][2]string{{"[telegram]\ntoken_file = \"${CREDENTIALS_DIRECTORY}/telegram-token\"\n" + pgAnaBea + "\n" + chat + "\n",
			pgNtfy("https://ntfy.example.com", "bws-token")[1]}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), e.pgConfig(t, pgTwoApprovers))
			e.withSettings(t, pgApproversOn, 0o644)
			e.refused(t, e.pgConfig(t, append([][2]string{pgTwoApprovers}, c.edits...)...), "")
		})
	}
}

// TestPullgateApproversOn: with the setting on, commits add and remove
// approvers, also the first, and the way back (a rollback) works too. The
// question names each person with the user ID, and says that the broker
// restarts.
func TestPullgateApproversOn(t *testing.T) {
	const restart = "⚠ needs a broker restart: short grants end"
	const all = "; this person can approve every request"
	// Four blocks that only Ana approves, each used by one secret.
	blocks := ""
	for _, name := range []string{"a", "b", "c", "d"} {
		blocks += "[access." + name + "]\nclients = [\"laptop\"]\nask = \"always\"\napprovers = [\"Ana\"]\n\n" +
			"[secret.of-" + name + "]\nstore = \"main\"\nid = \"00000000-0000-4000-8000-0000aaaabbbb\"\naccess = [\"" + name + "\"]\n\n"
	}
	four := [2]string{"[client.laptop]", blocks + "[client.laptop]"}
	one := [2]string{"user_id = 123456789", "user_id = 123456789\nnotice_chat_id = -100123"}
	for _, c := range []struct {
		name  string
		live  [][2]string
		edits [][2]string
		want  []string // whole lines of the question
	}{
		{"one more", [][2]string{pgTwoApprovers}, [][2]string{{pgAnaBea, pgAnaBeaEva}},
			[]string{`⚠ [telegram] user_ids: new approver "Eva" (333)` + all}},
		{"one more, who cannot approve four blocks", [][2]string{pgTwoApprovers, four}, [][2]string{{pgAnaBea, pgAnaBeaEva}},
			[]string{`⚠ [telegram] user_ids: new approver "Eva" (333)` + all + `, but not of access "a", "b", "c" and 1 more`}},
		{"one less", [][2]string{pgTwoApprovers}, [][2]string{{pgAnaBea, pgOnlyAna}},
			[]string{`⚠ [telegram] user_ids: approver "Bea" (222) removed`}},
		{"the first leaves", [][2]string{pgTwoApprovers}, [][2]string{{pgAnaBea, "user_ids = [222]\nnames = [\"Bea\"]"}},
			[]string{`⚠ [telegram] user_ids: approver "Ana" (111) removed`,
				`⚠ [telegram] user_ids: the first approver is now "Bea" (222), not "Ana" (111); only the first can end all grants with one tap`}},
		{"one for another", [][2]string{pgTwoApprovers}, [][2]string{{pgAnaBea, "user_ids = [111, 333]\nnames = [\"Ana\", \"Eva\"]"}},
			[]string{`⚠ [telegram] user_ids: new approver "Eva" (333)` + all, `⚠ [telegram] user_ids: approver "Bea" (222) removed`}},
		{"another order", [][2]string{pgTwoApprovers, {pgAnaBea, pgAnaBeaEva}},
			[][2]string{{pgAnaBeaEva, "user_ids = [111, 333, 222]\nnames = [\"Ana\", \"Eva\", \"Bea\"]"}},
			[]string{"  [telegram] user_ids: the same approvers in another order; the first one stays"}},
		{"the only one", [][2]string{one}, [][2]string{{"user_id = 123456789", "user_id = 987654321"}},
			[]string{"⚠ [telegram] user_id: the approver changed from 123456789 to 987654321" + all}},
		{"from one to two, with names", [][2]string{one},
			[][2]string{{"user_id = 123456789", "user_ids = [123456789, 222]\nnames = [\"Ana\", \"Bea\"]"}},
			[]string{`⚠ [telegram] user_ids: new approver "Bea" (222)` + all, `⚠ [telegram] names: approver 123456789 gets the name "Ana"`}},
		{"the notices went to the person who leaves", [][2]string{pgTwoApprovers, {"notice_chat_id = -100123", "notice_chat_id = 222"}},
			[][2]string{{pgAnaBea, pgOnlyAna}},
			[]string{`⚠ [telegram] notice_chat_id: the notices still go to "Bea" (222), who is no approver now`}},
		{"one more, and a wait time", [][2]string{pgTwoApprovers}, [][2]string{{pgAnaBea, pgAnaBeaEva + "\ntimeout = \"600s\""}},
			[]string{`⚠ [telegram] user_ids: new approver "Eva" (333)` + all, "⚠ [telegram] timeout: changed from 2m to 10m"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			live := e.pgConfig(t, c.live...)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), live)
			e.withSettings(t, pgApproversOn, 0o644)
			cfg := e.pgConfig(t, append(append([][2]string{}, c.live...), c.edits...)...)
			old := e.pgTree(t, "old", live)
			code, out := e.run(t, "summary.sh", e.pgTree(t, "question", cfg), old)
			// The lines for the head of the question come first, then the list.
			head, list, ok := strings.Cut(out, restart+"\n")
			if code != 0 || !ok {
				t.Errorf("summary: exit %d, want %q:\n%s", code, restart, out)
			}
			for _, want := range c.want {
				if !strings.Contains("\n"+list, "\n"+want+"\n") {
					t.Errorf("summary: no line %q in:\n%s", want, out)
				}
				warn := "WARN: " + strings.TrimPrefix(strings.TrimPrefix(want, "⚠ "), "  ")
				if !strings.Contains(want, "timeout") && !strings.Contains("\n"+head, "\n"+warn+"\n") {
					t.Errorf("summary: no line %q before the list in:\n%s", warn, out)
				}
			}
			for i, step := range []string{cfg, live} {
				tree := e.pgTree(t, "step", step)
				e.rollback = i == 1
				for _, script := range []string{"check.sh", "apply.sh", "health.sh"} {
					if code, out := e.run(t, script, tree, old); code != 0 {
						t.Fatalf("step %d: %s: exit %d:\n%s", i+1, script, code, out)
					}
				}
				got, err := os.ReadFile(filepath.Join(e.etc, "broker.toml"))
				if err != nil || string(got) != step {
					t.Fatalf("step %d: the live config is not the new one (%v)", i+1, err)
				}
			}
			if calls := e.calls(t); calls != "restart restart" {
				t.Errorf("calls %q, want a restart for each way", calls)
			}
		})
	}
}

// TestPullgateApproversRestartFails: when the broker does not start with
// the new approvers, the old ones go back.
func TestPullgateApproversRestartFails(t *testing.T) {
	e := newPGEnv(t)
	live := e.pgConfig(t, pgTwoApprovers)
	pgWrite(t, filepath.Join(e.etc, "broker.toml"), live)
	e.withSettings(t, pgApproversOn, 0o644)
	pgWrite(t, filepath.Join(e.fake, "restart-fails"), "1\n")
	before := e.liveSum(t)
	code, out := e.run(t, "apply.sh", e.pgTree(t, "new", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgAnaBeaEva})), e.pgTree(t, "old", live))
	if code == 0 || !strings.Contains(out, "the old config runs again") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if e.liveSum(t) != before || e.calls(t) != "restart restart" {
		t.Errorf("the old approvers did not go back: calls %q", e.calls(t))
	}
}

// TestPullgateApproversLines runs nkp_host_parts with the setting on and a
// fake config-diff: a line that only looks like one of the allowed lines
// is refused.
func TestPullgateApproversLines(t *testing.T) {
	e := newPGEnv(t)
	e.withSettings(t, pgApproversOn, 0o644)
	bin := filepath.Join(e.dir, "linebin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	pgScript(t, filepath.Join(bin, "nodkey"), "[ \"$4\" != old ] || exit 0\nprintf '%s\\n' \"$FAKE_DIFF\"\nexit 1\n")
	lib, err := filepath.Abs(filepath.Join("contrib", "pullgate", "lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const deny, allow = false, true
	for _, c := range []struct {
		line string
		pass bool
	}{
		{`⚠ [telegram] user_ids: new approver "Eva" (333); this person can approve every request`, allow},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of access "a", "b"`, allow},
		{`⚠ [telegram] user_ids: approver "Ева" (333) removed`, allow},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of access "a" and 4 more`, allow},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of access "a" and 0 more`, deny},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of 1 access block`, allow},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of 12 access blocks`, allow},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of some access blocks`, deny},
		{`  [telegram] user_ids: new approver "Eva" (333); this person can approve every request`, deny},
		{`  [telegram] user_ids: approver "Eva" (333) removed`, deny},
		{`⚠ [telegram] user_ids: new approver "Eva" (333)`, deny},
		{`⚠ [telegram] user_ids: new approver 333; this person can approve every request, but not of access "a", "b", "c", "d"`, deny},
		// The lines of nodkey 0.14.0 and older, which say less.
		{`⚠ [telegram] user_ids: approver 333 added; this person can approve every request`, deny},
		{`  [telegram] user_ids: approver 333 removed`, deny},
		{`  [telegram] user_ids: the same approvers in a new order`, deny},
		{`⚠ [telegram] user_id: the approver changed from 111 to 333`, deny},
		{`⚠ [telegram] user_ids: new approver "Eva" (333); this person can approve every request and more`, deny},
		{`⚠ [telegram] user_ids: new approver "Eva"; this person can approve every request`, deny},
		{`⚠ [telegram] user_ids: approver "Eva" (333…`, deny},
		{`⚠ [telegram] user_ids: approver [hidden: too long]`, deny},
		{`⚠ [telegram] user_ids: something new`, deny},
		{`⚠ [telegram] names: approver 111 gets the name "Ana"`, allow},
		{`  [telegram] names: approver 111 gets the name "Ana"`, deny},
		{`⚠ [telegram] names: approver 111 has no name now (was "Ana")`, deny},
		{`⚠ [telegram] names: the name of approver 333 has spaces or letters that do not show`, deny},
		{`  [telegram] names: approver 111 is shown as "Bea", not "Ana"`, deny},
		{`⚠ [telegram] names: "Bea" is now approver 333, not 222`, deny},
		{`⚠ [telegram] names: something new`, deny},
		{`⚠ [telegram] notice_chat_id: the notices go to 1, not 2`, deny},
		{`⚠ [telegram] notice_chat_id: the notices still go to 1`, deny},
		{`⚠ [telegram] token_file: changed from "/a" to "/b"`, deny},
		{`⚠ [ntfy] user_ids: approver 333 removed`, deny},
		{`⚠ the approval channel: changed from [ntfy] to [telegram] (approvers 333)`, deny},
	} {
		// Alone, and after a change of the approvers that is allowed.
		for _, before := range []string{"", "⚠ [telegram] user_ids: approver 444 removed\n"} {
			code, out := runShell(t, `. "$1"; nkp_host_parts a b`, lib, append([]string{"PATH=" + bin + ":/usr/bin:/bin",
				"PULLGATE_OLD_TREE=old", "FAKE_DIFF=" + before + c.line}, e.extra...))
			if (code == 0) != c.pass {
				t.Errorf("%q after %q: exit %d, want pass %t:\n%s", c.line, before, code, c.pass, out)
			}
		}
	}
}

// TestPullgateApproversInALongQuestion: when the list of changes does not
// fit in the question, the changes of the approvers are still shown, for
// its head.
func TestPullgateApproversInALongQuestion(t *testing.T) {
	e := newPGEnv(t)
	live := e.pgConfig(t, pgTwoApprovers)
	pgWrite(t, filepath.Join(e.etc, "broker.toml"), live)
	e.withSettings(t, pgApproversOn, 0o644)
	clients := ""
	for i := range byte(20) {
		clients += fmt.Sprintf("[client.build-%d]\npin = %q\n\n", i, config.Pin{i + 50})
	}
	tree := e.pgTree(t, "long", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgAnaBeaEva}, [2]string{"[client.laptop]", clients + "[client.laptop]"}))
	if code, out := e.run(t, "check.sh", tree, e.pgTree(t, "old", live)); code != 0 {
		t.Fatalf("check: exit %d:\n%s", code, out)
	}
	_, out := e.run(t, "summary.sh", tree, e.pgTree(t, "old", live))
	const want = `WARN: [telegram] user_ids: new approver "Eva" (333); this person can approve every request` + "\n"
	if !strings.HasPrefix(out, want) || !strings.Contains(out, "they do not fit here") {
		t.Errorf("want %q first, and a list that does not fit:\n%s", want, out)
	}
}

// TestPullgateApproversByHand: root removed Bea by hand, and the last
// applied commit still has her. However the next apply ends, its rollback
// must not bring her back.
func TestPullgateApproversByHand(t *testing.T) {
	onlyAna := func(more string) [2]string { return [2]string{pgAnaBea, pgOnlyAna + more} }
	const slow, bad = "\ntimeout = \"60s\"", "\ntimeout = \"1s\""
	for _, c := range []struct {
		name string
		// goodFirst: a commit added Bea before the change by hand.
		goodFirst bool
		// next is what the commit after the change by hand has more; ""
		// for an apply that never ran, such as when its lock timed out.
		next string
		code int // the exit code of its apply
		// late: root makes the change after the apply, not before it.
		late bool
	}{
		{name: "an apply that ends well", next: slow},
		{name: "an apply that stops early", next: bad, code: 1},
		{name: "an apply that never ran"},
		{name: "an apply that never ran, after a good one", goodFirst: true},
		{name: "an apply that stops early, after a good one", goodFirst: true, next: bad, code: 1},
		{name: "a change after the apply", late: true, next: slow},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			e.withSettings(t, pgApproversOn, 0o644)
			cfgPath := filepath.Join(e.etc, "broker.toml")
			applied, byHand := e.pgConfig(t, pgTwoApprovers), e.pgConfig(t, pgTwoApprovers, onlyAna(""))
			old := e.pgTree(t, "applied", applied)
			apply := func(name, cfg, oldTree string, want int) {
				t.Helper()
				if code, out := e.run(t, "apply.sh", e.pgTree(t, name, cfg), oldTree); code != want {
					t.Fatalf("%s: exit %d, want %d:\n%s", name, code, want, out)
				}
			}
			pgWrite(t, cfgPath, applied)
			if c.goodFirst {
				pgWrite(t, cfgPath, byHand)
				apply("before", applied, e.pgTree(t, "first", byHand), 0)
			}
			switch {
			case c.late:
				apply("next", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgAnaBea + c.next}), old, c.code)
				pgWrite(t, cfgPath, byHand)
			case c.next != "":
				pgWrite(t, cfgPath, byHand)
				apply("next", e.pgConfig(t, pgTwoApprovers, onlyAna(c.next)), old, c.code)
			default:
				pgWrite(t, cfgPath, byHand)
			}
			live := e.liveSum(t)
			e.rollback = true
			if code, out := e.run(t, "apply.sh", old, ""); code == 0 || !strings.Contains(out, "may not change the approvers") || e.liveSum(t) != live {
				t.Errorf("the rollback brought back a person whom root removed: exit %d:\n%s", code, out)
			}
		})
	}
}

// TestPullgateApproversNoteCommit: the note of the approvers names its
// commit. A rollback changes the approvers only with the note of the commit
// that it takes back.
func TestPullgateApproversNoteCommit(t *testing.T) {
	const applying = "2222222222222222222222222222222222222222" // the commit of the apply
	for _, c := range []struct {
		name   string
		failed string // PULLGATE_OLD_SHA, the commit that the rollback takes back
		note   func(sum string) string
		ok     bool
	}{
		{name: "the commit of the note", failed: applying, ok: true},
		{name: "another commit", failed: pgCommit},
		{name: "no commit to take back"},
		{name: "a note without a commit", failed: applying, note: func(sum string) string { return sum + "\n" }},
		{name: "a note with an empty commit", failed: applying, note: func(sum string) string { return " " + sum + "\n" }},
		{name: "a note with an empty commit, and no commit to take back", note: func(sum string) string { return " " + sum + "\n" }},
		{name: "a note with only the commit", failed: applying, note: func(string) string { return applying + "\n" }},
		{name: "an empty note", failed: applying, note: func(string) string { return "" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			e.withSettings(t, pgApproversOn, 0o644)
			applied := e.pgConfig(t, pgTwoApprovers)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), applied)
			old := e.pgTree(t, "applied", applied)
			settings := e.extra
			e.extra = append(settings[:len(settings):len(settings)], "PULLGATE_SHA="+applying)
			if code, out := e.run(t, "apply.sh", e.pgTree(t, "next", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgOnlyAna})), old); code != 0 {
				t.Fatalf("exit %d:\n%s", code, out)
			}
			live := e.liveSum(t)
			if data, err := os.ReadFile(filepath.Join(e.etc, "pullgate-approvers-go-back")); err != nil || string(data) != applying+" "+live+"\n" {
				t.Errorf("the note is %q (%v), want the commit and the sum of the live file", data, err)
			}
			if c.note != nil {
				pgWrite(t, filepath.Join(e.etc, "pullgate-approvers-go-back"), c.note(live))
			}
			e.extra = append(settings[:len(settings):len(settings)], "PULLGATE_OLD_SHA="+c.failed)
			e.rollback = true
			code, out := e.run(t, "apply.sh", old, "")
			if (code == 0) != c.ok || (e.liveSum(t) != live) != c.ok {
				t.Errorf("the rollback: exit %d, want it to work: %t:\n%s", code, c.ok, out)
			}
			if !c.ok && !strings.Contains(out, "may not change the approvers") {
				t.Errorf("the refusal does not name the approvers:\n%s", out)
			}
		})
	}
}

// TestPullgateApproversOldQuestion: root changed the approvers by hand
// while a question was open. Its commit, and each other one that does not
// have the change, is refused. After a commit of the change, commits can
// change the approvers again.
func TestPullgateApproversOldQuestion(t *testing.T) {
	const slow = "\ntimeout = \"60s\""
	for _, c := range []struct{ name, byHand string }{
		{"root removed Bea", pgOnlyAna},
		{"root added Eva", pgAnaBeaEva},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			e.withSettings(t, pgApproversOn, 0o644)
			applied, byHand := e.pgConfig(t, pgTwoApprovers), e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, c.byHand})
			old := e.pgTree(t, "applied", applied)
			pgWrite(t, filepath.Join(e.etc, "broker.toml"), byHand)
			live := e.liveSum(t)
			question := e.pgTree(t, "question", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgAnaBea + slow}))
			// Also with no applied commit at all.
			for _, oldTree := range []string{old, ""} {
				for _, script := range []string{"check.sh", "apply.sh"} {
					code, out := e.run(t, script, question, oldTree)
					if code == 0 || !strings.Contains(out, "Commit the approvers of the host first") || e.liveSum(t) != live {
						t.Errorf("%s with the old tree %q: exit %d:\n%s", script, oldTree, code, out)
					}
				}
			}
			for _, cfg := range []string{byHand, applied} {
				tree := e.pgTree(t, "next", cfg)
				for _, script := range []string{"check.sh", "apply.sh", "health.sh"} {
					if code, out := e.run(t, script, tree, old); code != 0 {
						t.Fatalf("%s: exit %d:\n%s", script, code, out)
					}
				}
				old = e.pgTree(t, "next-applied", cfg)
			}
		})
	}
}

// TestPullgateApproversRollbackOldName: a rollback gives a person back
// whose old name a commit could not set: with two spaces.
func TestPullgateApproversRollbackOldName(t *testing.T) {
	e := newPGEnv(t)
	e.withSettings(t, pgApproversOn, 0o644)
	applied := e.pgConfig(t, pgTwoApprovers, [2]string{`"Bea"`, `"Bea  B"`})
	pgWrite(t, filepath.Join(e.etc, "broker.toml"), applied)
	old, before := e.pgTree(t, "applied", applied), e.liveSum(t)
	if code, out := e.run(t, "apply.sh", e.pgTree(t, "next", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgOnlyAna})), old); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	e.rollback = true
	if code, out := e.run(t, "apply.sh", old, ""); code != 0 || e.liveSum(t) != before {
		t.Errorf("the rollback: exit %d:\n%s", code, out)
	}
}

// TestPullgateApproversHelpersFail: a program that fails inside a check of
// the approvers never means yes.
func TestPullgateApproversHelpersFail(t *testing.T) {
	e := newPGEnv(t)
	lib, err := filepath.Abs(filepath.Join("contrib", "pullgate", "lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const removed = "⚠ [telegram] user_ids: approver 444 removed"
	many := strings.TrimSuffix(strings.Repeat(removed+"\n", 11), "\n")
	for i, c := range []struct {
		name, call string
		fake       string // the program that fails, with exit 2
		diff       string
		diffCode   string
		pass       bool
	}{
		{"the same", "nkp_approvers_same a b", "", "  client \"x\": new", "1", true},
		{"not the same", "nkp_approvers_same a b", "", removed, "1", false},
		{"same: the diff fails", "nkp_approvers_same a b", "", "", "2", false},
		{"same: grep fails", "nkp_approvers_same a b", "grep", "  client \"x\": new", "1", false},
		{"10 lines fit", "nkp_approvers_fit a b", "", strings.TrimPrefix(many, removed+"\n"), "1", true},
		{"no lines fit", "nkp_approvers_fit a b", "", "", "0", true},
		{"11 lines do not", "nkp_approvers_fit a b", "", many, "1", false},
		{"fit: the diff fails", "nkp_approvers_fit a b", "", "", "2", false},
		{"fit: sed fails", "nkp_approvers_fit a b", "sed", many, "1", false},
		{"fit: wc fails", "nkp_approvers_fit a b", "wc", many, "1", false},
	} {
		bin := filepath.Join(e.dir, fmt.Sprintf("failbin%d", i))
		if err := os.Mkdir(bin, 0o700); err != nil {
			t.Fatal(err)
		}
		pgScript(t, filepath.Join(bin, "nodkey"), "printf '%s\\n' \"$FAKE_DIFF\"\nexit "+c.diffCode+"\n")
		if c.fake != "" {
			pgScript(t, filepath.Join(bin, c.fake), "exit 2\n")
		}
		code, out := runShell(t, `. "$1"; `+c.call, lib, []string{"PATH=" + bin + ":/usr/bin:/bin", "FAKE_DIFF=" + c.diff})
		if (code == 0) != c.pass {
			t.Errorf("%s: exit %d, want pass %t:\n%s", c.name, code, c.pass, out)
		}
	}
}

// TestPullgateRootFile: a mode that cannot be read is not a good one.
func TestPullgateRootFile(t *testing.T) {
	e := newPGEnv(t)
	e.withSettings(t, pgApproversOn, 0o644)
	bin := filepath.Join(e.dir, "statbin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	lib, err := filepath.Abs(filepath.Join("contrib", "pullgate", "lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mode string // what the fake stat does for %a
		pass bool
	}{{"echo 644", true}, {"exit 1", false}, {"echo", false}, {"echo 6x4", false}, {"echo 664", false}} {
		pgScript(t, filepath.Join(bin, "stat"), "case $2 in %u) echo 0 ;; *) "+c.mode+" ;; esac\n")
		code, out := runShell(t, `. "$1"; nkp_settings_load && [ "$NKP_APPROVERS" = true ]`, lib,
			append([]string{"PATH=" + bin + ":/usr/bin:/bin"}, e.extra...))
		if (code == 0) != c.pass {
			t.Errorf("stat %q: exit %d, want pass %t:\n%s", c.mode, code, c.pass, out)
		}
	}
}

// TestPullgateApproversRetry: an apply that was taken back, by a rollback
// or by apply.sh itself after a failed restart, leaves nothing that a later
// rollback could use. Root then removed Bea with the very file of that
// commit, and its next apply never ran.
func TestPullgateApproversRetry(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		e := newPGEnv(t)
		e.withSettings(t, pgApproversOn, 0o644)
		applied, next := e.pgConfig(t, pgTwoApprovers), e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgOnlyAna})
		cfgPath := filepath.Join(e.etc, "broker.toml")
		pgWrite(t, cfgPath, applied)
		old, tree := e.pgTree(t, "applied", applied), e.pgTree(t, "next", next)
		if !rollback {
			// The restart fails, and apply.sh puts the old files back.
			pgWrite(t, filepath.Join(e.fake, "restart-fails"), "1\n")
		}
		if code, out := e.run(t, "apply.sh", tree, old); (code == 0) != rollback {
			t.Fatalf("the first try: exit %d:\n%s", code, out)
		}
		e.rollback = true
		if rollback {
			if code, out := e.run(t, "apply.sh", old, ""); code != 0 {
				t.Fatalf("its rollback: exit %d:\n%s", code, out)
			}
		}
		if got, err := os.ReadFile(filepath.Join(e.etc, "broker.toml")); err != nil || string(got) != applied {
			t.Fatalf("rollback %t: the applied config is not back (%v)", rollback, err)
		}
		pgWrite(t, cfgPath, next)
		live := e.liveSum(t)
		if code, out := e.run(t, "apply.sh", old, ""); code == 0 || e.liveSum(t) != live {
			t.Errorf("rollback %t: a later rollback brought back a person whom root removed: exit %d:\n%s", rollback, code, out)
		}
	}
}

// TestPullgateApproversSinceApplied: root added Bea by hand, and a commit
// has the same change. Its question says so: root can take the change back
// while the question is open.
func TestPullgateApproversSinceApplied(t *testing.T) {
	e := newPGEnv(t)
	e.withSettings(t, pgApproversOn, 0o644)
	both := e.pgConfig(t, pgTwoApprovers)
	pgWrite(t, filepath.Join(e.etc, "broker.toml"), both)
	old := e.pgTree(t, "applied", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgOnlyAna}))
	const want = `WARN: [telegram] user_ids: new approver "Bea" (222); this person can approve every request` + "\n"
	if code, out := e.run(t, "summary.sh", e.pgTree(t, "next", both), old); code != 0 || !strings.HasPrefix(out, want) {
		t.Errorf("exit %d, want %q first:\n%s", code, want, out)
	}
}

// TestPullgateChangeDuringApply: root changes the live config while an
// apply runs, before its move or during its restart. The change stays.
func TestPullgateChangeDuringApply(t *testing.T) {
	for _, c := range []struct{ name, program, when, want string }{
		{"before the move", "systemctl", "is-active", "changed while this apply ran"},
		{"during a restart that fails", "systemctl", "restart", "changed after this apply installed them"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPGEnv(t)
			e.withSettings(t, pgApproversOn, 0o644)
			applied, byHand := e.pgConfig(t, pgTwoApprovers), e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgOnlyAna})
			cfgPath, handPath := filepath.Join(e.etc, "broker.toml"), filepath.Join(e.dir, "by-hand.toml")
			pgWrite(t, cfgPath, applied)
			pgWrite(t, handPath, byHand)
			// The fake program makes the change, then does its own work.
			fake := filepath.Join(e.bin, c.program)
			if err := os.Rename(fake, fake+".real"); err != nil {
				t.Fatal(err)
			}
			pgScript(t, fake, "case $1 in "+c.when+") cat '"+handPath+"' >'"+cfgPath+"' ;; esac\nexec '"+fake+".real' \"$@\"\n")
			if c.when == "restart" {
				pgWrite(t, filepath.Join(e.fake, "restart-fails"), "1\n")
			}
			next := e.pgTree(t, "next", e.pgConfig(t, pgTwoApprovers, [2]string{pgAnaBea, pgAnaBeaEva}))
			code, out := e.run(t, "apply.sh", next, e.pgTree(t, "applied", applied))
			if code == 0 || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want %q:\n%s", code, c.want, out)
			}
			if got, err := os.ReadFile(filepath.Join(e.etc, "broker.toml")); err != nil || string(got) != byHand {
				t.Errorf("the change by hand is gone (%v):\n%s", err, out)
			}
		})
	}
}
