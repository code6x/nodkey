package telegram

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// Tests of the warning before the end of a standing grant and of its
// Renew button (DESIGN.md section 8).

func warningOf() approval.Warning {
	return approval.Warning{RequestID: testID(1), ShortCode: "m4k2", Client: "laptop", Secrets: []string{"backup-token"},
		Windows: []string{"daily 03:00-05:00"}, Uses: 1, GrantID: testID(5),
		End: time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)}
}

func TestRenewData(t *testing.T) {
	kb := renewKeyboard(testID(1))
	if len(kb.InlineKeyboard) != 1 || len(kb.InlineKeyboard[0]) != 1 || kb.InlineKeyboard[0][0].Text != "Renew" {
		t.Fatalf("keyboard %+v", kb)
	}
	action, id, ok := parseData(kb.InlineKeyboard[0][0].CallbackData)
	if !ok || action != audit.AnswerRenew || id != testID(1) {
		t.Errorf("parseData = %q, %q, %v", action, id, ok)
	}
	for _, bad := range []string{"n:", "n:" + testID(1) + "x", "N:" + testID(1)} {
		if _, _, ok := parseData(bad); ok {
			t.Errorf("parseData(%q) was accepted", bad)
		}
	}
}

func TestWarningText(t *testing.T) {
	tx, err := warningText(warningOf())
	if err != nil {
		t.Fatal(err)
	}
	got := tx.plain.String()
	for _, want := range []string{"⏳ Standing grant ends soon · request m4k2", "✅ machine: laptop", "✅ secrets: backup-token",
		"✅ windows: daily 03:00-05:00, 1 use(s) in each", "✅ grant: " + testID(5), "✅ ends: 2026-11-13 12:00:00 UTC", "Renew makes"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning\n%s\nwant %q", got, want)
		}
	}
	for name, change := range map[string]func(*approval.Warning){
		"a bad request ID": func(w *approval.Warning) { w.RequestID = "x" },
		"a bad short code": func(w *approval.Warning) { w.ShortCode = "<b>" },
		"a bad client":     func(w *approval.Warning) { w.Client = "a b" },
		"no secrets":       func(w *approval.Warning) { w.Secrets = nil },
		"a bad secret":     func(w *approval.Warning) { w.Secrets = []string{"<i>"} },
		"no windows":       func(w *approval.Warning) { w.Windows = nil },
		"a bad window":     func(w *approval.Warning) { w.Windows = []string{"<b>daily</b>"} },
		"a bad grant ID":   func(w *approval.Warning) { w.GrantID = "" },
		"no uses":          func(w *approval.Warning) { w.Uses = 0 },
		"no end":           func(w *approval.Warning) { w.End = time.Time{} },
	} {
		w := warningOf()
		change(&w)
		if _, err := warningText(w); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestWarnAndRenewTap: the warning goes to the private chat, with a sound
// and one Renew button. A Renew on it reaches the core; a Renew from
// another user or chat, or on a changed warning, does not.
func TestWarnAndRenewTap(t *testing.T) {
	e := newEnv(t)
	core := &stubCore{}
	e.run(t, core.answer)
	m, err := e.a.Warn(context.Background(), warningOf())
	if err != nil {
		t.Fatal(err)
	}
	calls := e.f.callsOf("sendMessage")
	if len(calls) != 1 {
		t.Fatalf("%d messages", len(calls))
	}
	c := calls[0]
	if c.num("chat_id") != approverID || c.field("disable_notification") == "true" ||
		len(c.buttonData()) != 1 || c.buttonData()[0] != dataRenew+testID(1) {
		t.Errorf("warning %s", c.Raw)
	}
	_, msg, ok := parseMessageID(m)
	if !ok {
		t.Fatalf("message ID %q", m)
	}
	data := dataRenew + testID(1)
	for name, tc := range map[string]struct {
		spec  tapSpec
		cause audit.TapCause
	}{
		"other user": {tapSpec{from: otherUserID, chatID: approverID, chatType: "private", msgID: msg, data: data}, audit.TapOtherUser},
		"other chat": {tapSpec{from: approverID, chatID: noticeChatID, chatType: "supergroup", msgID: msg, data: data}, audit.TapOtherChat},
		"edited":     {func() tapSpec { s := goodTap(msg, data); s.edited = true; return s }(), audit.TapEditedMessage},
	} {
		before := len(e.taps.all())
		e.f.waitHandled(e.f.tap(tc.spec))
		taps := e.taps.all()
		if len(taps) != before+1 || taps[before].Cause != tc.cause {
			t.Errorf("%s: reports %+v, want cause %s", name, taps[before:], tc.cause)
		}
	}
	if n := len(core.all()); n != 0 {
		t.Fatalf("the core got %d answers from refused taps", n)
	}
	cb := e.f.tap(goodTap(msg, data))
	if got := e.f.waitAnswer(cb).str("text"); got != tapCountedRenew {
		t.Errorf("the phone shows %q", got)
	}
	got := core.all()
	want := approval.Answer{RequestID: testID(1), Action: audit.AnswerRenew, Message: m, UserID: approverID}
	if len(got) != 1 || got[0] != want {
		t.Errorf("the core got %+v, want %+v", got, want)
	}
}

// TestWarningTextKey: the warning of a grant of a key shows the key, the
// hosts and the remote user, and refuses a key without them.
func TestWarningTextKey(t *testing.T) {
	w := warningOf()
	w.Secrets, w.Key, w.Hosts, w.RemoteUser = nil, "deploy", []string{"web-1"}, "deploy"
	tx, err := warningText(w)
	if err != nil {
		t.Fatal(err)
	}
	if got := tx.plain.String(); !strings.Contains(got, "✅ key: deploy\n✅ hosts: web-1\n✅ remote user: deploy\n") {
		t.Errorf("the warning is %q", got)
	}
	for _, bad := range []func(*approval.Warning){
		func(w *approval.Warning) { w.Hosts = nil },
		func(w *approval.Warning) { w.RemoteUser = "" },
		func(w *approval.Warning) { w.Secrets = []string{"backup-token"} },
	} {
		x := w
		bad(&x)
		if _, err := warningText(x); err == nil {
			t.Errorf("a bad warning passed: %+v", x)
		}
	}
}

// TestWarningTextSaysHowLong: the first warning says how long its button
// works and when the next one comes; the last one says that it is the last.
func TestWarningTextSaysHowLong(t *testing.T) {
	const first, last = "This button works for up to 2 days.", "This is the last warning before the end."
	for _, isLast := range []bool{false, true} {
		w := warningOf()
		w.Last = isLast
		tx, err := warningText(w)
		if err != nil {
			t.Fatal(err)
		}
		got := tx.plain.String()
		if strings.Contains(got, last) != isLast || strings.Contains(got, first) == isLast {
			t.Errorf("last %t: the warning is %q", isLast, got)
		}
	}
}

// TestReplacedWarning: End takes the Renew button from a warning that a
// newer one replaced. A Renew on it, such as from a phone that still shows
// the button, never reaches the core, also when Telegram no longer shows
// the message.
func TestReplacedWarning(t *testing.T) {
	e := newEnv(t)
	core := &stubCore{}
	e.run(t, core.answer)
	m, err := e.a.Warn(context.Background(), warningOf())
	if err != nil {
		t.Fatal(err)
	}
	p := standingPrompt()
	p.RequestID = testID(1)
	if err := e.a.End(context.Background(), m, p, approval.Ending{Answer: audit.AnswerApproveOnce, At: time.Now(), By: approverID, Replaced: true}); err != nil {
		t.Fatal(err)
	}
	calls := e.f.callsOf("editMessageText")
	if len(calls) != 1 || len(calls[0].buttonData()) != 0 || !strings.Contains(calls[0].str("text"), "the broker sent a newer warning") {
		t.Fatalf("edits %+v", calls)
	}
	_, msg, _ := parseMessageID(m)
	for _, old := range []bool{false, true} {
		tap := goodTap(msg, dataRenew+testID(1))
		tap.old = old
		before := len(e.taps.all())
		if got := e.f.waitAnswer(e.f.tap(tap)).str("text"); got != tapReplaced {
			t.Errorf("too old %t: the phone shows %q", old, got)
		}
		e.f.waitHandled(e.f.tap(tap))
		if taps := e.taps.all(); len(taps) <= before || taps[before].Cause != audit.TapUnknownRequest {
			t.Errorf("too old %t: reports %+v", old, taps[before:])
		}
	}
	if n := len(core.all()); n != 0 {
		t.Errorf("the core got %d answers", n)
	}
}
