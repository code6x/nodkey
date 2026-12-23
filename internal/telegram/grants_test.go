package telegram

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
)

func testGrants() []approval.GrantInfo {
	return []approval.GrantInfo{
		{Client: "laptop", Secrets: []string{"backup-token", "db-pass"}, Windows: []string{"daily 03:00-05:00"},
			End: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)},
		{Client: "web-1", Secrets: []string{"deploy-key"}, Windows: []string{"mon,thu 01:00-02:00"},
			LastUse: time.Date(2026, 11, 2, 1, 5, 0, 0, time.UTC), End: time.Date(2027, 1, 5, 1, 0, 0, 0, time.UTC)},
	}
}

// TestGrantsText: the list shows client, secrets, windows, last use (or
// never) and end; an empty list has its own text; a bad name is refused.
func TestGrantsText(t *testing.T) {
	tx, err := grantsText(testGrants(), false)
	if err != nil {
		t.Fatal(err)
	}
	got := tx.plain.String()
	for _, want := range []string{"machine: laptop", "backup-token, db-pass", "daily 03:00-05:00",
		"last use: never", "ends: 2026-12-01 03:00", "last use: 2026-11-02 01:05", "mon,thu 01:00-02:00"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	w, _ := grantsText(testGrants(), true)
	if !strings.Contains(w.plain.String(), "Weekly summary") {
		t.Error("the weekly text has no title")
	}
	e, err := grantsText(nil, true)
	if err != nil || !strings.Contains(e.plain.String(), "No standing grants.") {
		t.Errorf("empty list: %v %q", err, e.plain.String())
	}
	bad := testGrants()
	bad[0].Client = "<b>x"
	if _, err := grantsText(bad, false); err == nil {
		t.Error("a bad client name was accepted")
	}
	bad = testGrants()
	bad[0].Secrets = nil
	if _, err := grantsText(bad, false); err == nil {
		t.Error("a grant without secrets was accepted")
	}
}

// TestGrantsTextCut: a long list is cut with a count.
func TestGrantsTextCut(t *testing.T) {
	var l []approval.GrantInfo
	for range 100 {
		l = append(l, testGrants()[0])
	}
	tx, err := grantsText(l, false)
	if err != nil {
		t.Fatal(err)
	}
	if tx.units() > maxAlertUnits+50 || !strings.Contains(tx.plain.String(), "more") {
		t.Errorf("not cut: %d units", tx.units())
	}
}

func (f *fakeTelegram) message(from, chatID int64, chatType, txt string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addUpdateLocked(map[string]any{"message": map[string]any{
		"message_id": 5, "text": txt,
		"from": map[string]any{"id": from},
		"chat": map[string]any{"id": chatID, "type": chatType},
	}})
}

// bot is an update with a message from another bot, in its private chat.
func (f *fakeTelegram) bot(from int64, txt string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addUpdateLocked(map[string]any{"message": map[string]any{
		"message_id": 5, "text": txt,
		"from": map[string]any{"id": from, "is_bot": true},
		"chat": map[string]any{"id": from, "type": "private"},
	}})
}

// TestGrantsCommand: /grants from the approver in the private chat gets the
// list, and stays private. Strangers, other chats, other text and no source
// get no answer, and the command is limited per minute.
func TestGrantsCommand(t *testing.T) {
	e := newEnv(t)
	core := &stubCore{}
	// No source yet: no answer.
	e.a.SetGrantSource(nil)
	stop := e.run(t, core.answer)
	e.f.message(approverID, approverID, "private", "/grants")
	e.f.tap(goodTap(1, "x"))
	e.f.waitFor("handled", func() bool { return len(e.f.callsOfLocked("answerCallbackQuery")) >= 1 })
	e.a.SetGrantSource(testGrants)

	e.f.message(approverID+1, approverID+1, "private", "/grants") // a stranger
	e.f.message(approverID+1, approverID, "private", "/grants")   // a stranger in the chat
	e.f.message(approverID, noticeChatID, "group", "/grants")     // another chat
	e.f.message(approverID, approverID, "private", "/grants now") // other text
	e.f.message(approverID, approverID, "private", "grants")
	e.f.message(approverID, approverID, "private", "/grants@somebot")
	e.f.waitCalls("sendMessage", 1)
	// A sentinel: updates go in order, so all before it were handled.
	e.f.tap(goodTap(1, "y"))
	e.f.waitFor("sentinel", func() bool { return len(e.f.callsOfLocked("answerCallbackQuery")) >= 2 })
	calls := e.f.callsOf("sendMessage")
	if len(calls) != 1 {
		t.Fatalf("%d answers, want 1", len(calls))
	}
	if calls[0].num("chat_id") != approverID || !strings.Contains(calls[0].str("text"), "laptop") {
		t.Errorf("the answer: %s", calls[0].Raw)
	}
	for _, bad := range []string{"deadbeef", "hash"} {
		if strings.Contains(calls[0].str("text"), bad) {
			t.Error("the answer has " + bad)
		}
	}

	// The limit: more commands than GrantsPerMinute in a minute.
	for range 5 {
		e.f.message(approverID, approverID, "private", "/grants")
	}
	e.f.tap(goodTap(1, "z"))
	e.f.waitFor("sentinel 2", func() bool { return len(e.f.callsOfLocked("answerCallbackQuery")) >= 3 })
	if n := len(e.f.callsOf("sendMessage")); n != GrantsPerMinute {
		t.Errorf("%d answers, want %d", n, GrantsPerMinute)
	}
	_ = stop()
}

// TestIDCommand: /id in a private chat gets the ID of the person who asks,
// also from a stranger, and nothing about the bot or its approvers. A
// group, another chat, a bot and other text get no answer. All people
// together have one limit, which leaves /grants alone.
func TestIDCommand(t *testing.T) {
	const stranger = approverID + 1
	e := newEnv(t)
	core := &stubCore{}
	e.a.SetGrantSource(testGrants)
	stop := e.run(t, core.answer)
	// Updates go in order: after the tap, all before it were handled.
	taps := 0
	handled := func() {
		t.Helper()
		taps++
		e.f.tap(goodTap(1, "x"))
		e.f.waitFor("handled", func() bool { return len(e.f.callsOfLocked("answerCallbackQuery")) >= taps })
	}
	// The answers go out in the background, one at a time.
	idle := func() {
		t.Helper()
		e.f.waitFor("no answer on its way", func() bool { return !e.a.idBusy.Load() })
	}
	e.f.message(stranger, noticeChatID, "group", "/id")
	e.f.message(stranger, approverID, "private", "/id") // a stranger in the chat
	e.f.message(-stranger, -stranger, "private", "/id")
	e.f.message(stranger, stranger, "private", "/id 5")
	e.f.message(stranger, stranger, "private", "/ids")
	e.f.message(stranger, stranger, "private", "id")
	e.f.message(stranger, stranger, "private", "/start")
	e.f.bot(stranger, "/id")
	handled()
	if calls := e.f.callsOf("sendMessage"); len(calls) != 0 {
		t.Fatalf("%d answers, want none: %s", len(calls), calls[0].Raw)
	}

	e.f.message(stranger, stranger, "private", "/id")
	e.f.waitCalls("sendMessage", 1)
	idle()
	e.f.message(approverID, approverID, "private", "/id@somebot")
	e.f.waitCalls("sendMessage", 2)
	idle()
	calls := e.f.callsOf("sendMessage")
	if len(calls) != 2 {
		t.Fatalf("%d answers, want 2", len(calls))
	}
	for i, id := range []int64{stranger, approverID} {
		want := "Your Telegram user ID is " + strconv.FormatInt(id, 10) + ".\nGive it to the owner of this bot in person or on a call."
		if calls[i].num("chat_id") != id || calls[i].str("text") != want {
			t.Errorf("answer %d: %s\nwant to %d: %q", i+1, calls[i].Raw, id, want)
		}
	}

	// More than IDsPerMinute in a minute, from many people.
	for i := range int64(5) {
		e.f.message(stranger+i, stranger+i, "private", "/id")
		handled()
		idle()
	}
	if n := len(e.f.callsOf("sendMessage")); n != IDsPerMinute {
		t.Errorf("%d answers, want %d", n, IDsPerMinute)
	}
	e.f.message(approverID, approverID, "private", "/grants")
	handled()
	if n := len(e.f.callsOf("sendMessage")); n != IDsPerMinute+1 {
		t.Errorf("%d answers after /grants, want %d", n, IDsPerMinute+1)
	}
	_ = stop()
}

// TestIDCommandOneTry: an answer to /id that fails, or that Telegram does
// not take, has no second try and holds up no tap: anyone can send /id.
// While one is on its way, another /id gets no answer. The end of Run
// ends it.
func TestIDCommandOneTry(t *testing.T) {
	t.Parallel()
	for _, slow := range []bool{false, true} {
		e := newEnv(t)
		core := &stubCore{}
		stop := e.run(t, core.answer)
		release := func() {}
		if slow {
			release = e.f.hold("sendMessage")
		} else {
			for range 5 {
				e.f.reply("sendMessage", 502, `{"ok":false,"error_code":502,"description":"Bad Gateway"}`)
			}
		}
		start := time.Now()
		e.f.message(approverID+1, approverID+1, "private", "/id")
		e.f.waitCalls("sendMessage", 1)
		if slow {
			e.f.message(approverID+2, approverID+2, "private", "/id")
		}
		e.f.tap(goodTap(1, "x"))
		e.f.waitFor("the tap after /id", func() bool { return len(e.f.callsOfLocked("answerCallbackQuery")) >= 1 })
		if took := time.Since(start); took > idTimeout-time.Second {
			t.Errorf("slow %t: the tap waited %s", slow, took)
		}
		if n := len(e.f.callsOf("sendMessage")); n != 1 {
			t.Errorf("slow %t: %d tries, want 1", slow, n)
		}
		start = time.Now()
		_ = stop()
		if took := time.Since(start); took > idTimeout-time.Second {
			t.Errorf("slow %t: the end of Run waited %s", slow, took)
		}
		release()
	}
}

// TestSummary: the summary goes to the notice chat; an empty list says so.
func TestSummary(t *testing.T) {
	e := newEnv(t)
	if err := e.a.Summary(context.Background(), testGrants()); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Summary(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	calls := e.f.callsOf("sendMessage")
	if len(calls) != 2 || calls[0].num("chat_id") != noticeChatID ||
		!strings.Contains(calls[1].str("text"), "No standing grants.") {
		t.Errorf("calls: %d", len(calls))
	}
}
