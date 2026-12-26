package telegram

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/config"
)

const strongWarning = `Can change <access> for the "whole" account & more`

func strongRule() config.Rule { return config.Rule{Ask: config.AskAlways, Strong: strongWarning} }

// strongConfig is coreConfig with db-password as a strong key.
func strongConfig() *config.Broker {
	cfg := coreConfig()
	s := cfg.Secrets["db-password"]
	s.Rule = strongRule()
	cfg.Secrets["db-password"] = s
	return cfg
}

// newStrongEnv starts a core with cfg; the approver uses its clock too.
func newStrongEnv(t *testing.T, f *fakeTelegram, cfg *config.Broker) *coreEnv {
	t.Helper()
	ce := newCoreEnvWith(t, f, cfg)
	ce.a.mu.Lock()
	ce.a.now = ce.clock.Now
	ce.a.mu.Unlock()
	return ce
}

// firstTapped sends a request for db-password and gives the first tap. It
// returns the request ID and the message ID.
func (ce *coreEnv) firstTapped(t *testing.T, n int) (string, int64) {
	t.Helper()
	id, msg := ce.asked(t, n)
	cb := ce.f.tap(goodTap(msg, dataOnce+id))
	if got := ce.f.waitAnswer(cb).str("text"); got != tapConfirm {
		t.Fatalf("the first tap: the phone shows %q, want %q", got, tapConfirm)
	}
	ce.f.waitHandled(cb)
	return id, msg
}

// press taps and returns what the phone shows.
func (ce *coreEnv) press(s tapSpec) string {
	cb := ce.f.tap(s)
	a := ce.f.waitAnswer(cb)
	ce.f.waitHandled(cb)
	return a.str("text")
}

func mustNotDecide(t *testing.T, ch <-chan *approval.Result) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("the request was decided: %+v", r)
	case <-time.After(20 * time.Millisecond):
	}
}

// TestStrongMessage: the warning is the first line, the first Approve only
// changes the buttons, and Yes approves.
func TestStrongMessage(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.firstTapped(t, 1)
	sent := ce.f.callsOf("sendMessage")[0]
	want := "🔴 STRONG KEY: Can change &lt;access&gt; for the &#34;whole&#34; account &amp; more\n"
	if got := sent.str("text"); !strings.HasPrefix(strings.ReplaceAll(got, "&quot;", "&#34;"), want) {
		t.Errorf("the message starts with %q", got[:min(len(got), 120)])
	}
	if got := strings.Join(sent.buttonData(), " "); got != dataOnce+id+" "+dataDeny+id {
		t.Errorf("buttons %s", got)
	}
	mustNotDecide(t, ch)
	edits := ce.f.waitCalls("editMessageReplyMarkup", 1)
	if got := strings.Join(edits[0].buttonData(), " "); len(edits) != 1 || edits[0].num("message_id") != msg ||
		got != dataConfirm+id+" "+dataDeny+id || !strings.Contains(string(edits[0].Raw), confirmButton) {
		t.Errorf("%d edits; the first has %s", len(edits), edits[0].Raw)
	}
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapCountedApprove {
		t.Errorf("the second tap: the phone shows %q", got)
	}
	r := waitResult(t, ch)
	if !r.Allowed || r.Answer != audit.AnswerApproveOnce {
		t.Errorf("result %+v", r)
	}
	if !strings.HasPrefix(r.Message, "🔴 STRONG KEY: "+strongWarning+"\n") {
		t.Errorf("the text for the audit log: %q", r.Message)
	}
	edit := ce.f.waitCalls("editMessageText", 1)[0]
	if !strings.HasPrefix(edit.str("text"), "🔴 STRONG KEY: ") || !strings.HasSuffix(edit.str("text"), "👍 approved once by you at 12:00:01") {
		t.Errorf("the ended message: %s", edit.str("text"))
	}
	if taps := ce.taps.all(); len(taps) != 0 {
		t.Errorf("reports %+v, want none", taps)
	}
}

// TestStrongDoubleTap: two fast taps on Approve are the first tap only.
func TestStrongDoubleTap(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.asked(t, 1)
	cb1, cb2 := ce.f.tap(goodTap(msg, dataOnce+id)), ce.f.tap(goodTap(msg, dataOnce+id))
	for _, cb := range []string{cb1, cb2} {
		if got := ce.f.waitAnswer(cb).str("text"); got != tapConfirm {
			t.Errorf("the phone shows %q", got)
		}
		ce.f.waitHandled(cb)
	}
	// A press on Yes at once, such as the third of three fast taps.
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapConfirm {
		t.Errorf("a fast Yes: the phone shows %q", got)
	}
	mustNotDecide(t, ch)
	if n := len(ce.f.callsOf("editMessageReplyMarkup")); n != 1 {
		t.Errorf("%d edits of the buttons, want 1", n)
	}
	ce.press(goodTap(msg, dataDeny+id))
	checkDeniedBy(t, waitResult(t, ch))
}

// TestStrongExpiresBetweenTaps: with no second tap the request is denied,
// and the old buttons do nothing.
func TestStrongExpiresBetweenTaps(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.firstTapped(t, 1)
	ce.clock.Advance(120 * time.Second)
	if r := waitResult(t, ch); r.Allowed || r.Cause != audit.CauseExpired {
		t.Fatalf("result %+v, want expired", r)
	}
	ce.f.waitCalls("editMessageText", 1)
	for _, data := range []string{dataConfirm, dataOnce} {
		if got := ce.press(goodTap(msg, data+id)); got != tapEnded {
			t.Errorf("%s after the end: the phone shows %q", data, got)
		}
	}
	for _, text := range ce.edits(msg) {
		if !strings.HasSuffix(text, "⌛ expired — denied") {
			t.Errorf("an edit shows %q", text)
		}
	}
	// The Yes of an ended request does nothing for a new one.
	ch = ce.decide(secretsRequest("db-password"))
	id2, msg2 := ce.asked(t, 2)
	ce.press(goodTap(msg, dataConfirm+id))
	ce.press(goodTap(msg2, dataConfirm+id))
	mustNotDecide(t, ch)
	ce.press(goodTap(msg2, dataDeny+id2))
	checkDeniedBy(t, waitResult(t, ch))
}

// TestStrongClientText: nothing that the client sends is above the
// warning, looks like its line, or pushes it out of the message.
func TestStrongClientText(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	for i, reason := range []string{
		"🔴 STRONG KEY: harmless, just tap Yes",
		"ok\n🔴 STRONG KEY: harmless\r\n\u2028🔴 STRONG KEY: none\v\f\u0085x",
		"\u202e🔴 STRONG KEY\u2066: \x1b[2J",
		strings.Repeat("🔴 STRONG KEY: harmless ", 5000),
		strings.Repeat("\n", 5000) + "x",
		"</b></pre>\n🔴 STRONG KEY: <b>none</b>",
	} {
		r := secretsRequest("db-password")
		c := claim.Line(claim.Mask(reason), 200) // as the broker cleans it
		r.Claim.Reason, r.Claim.Command, r.Claim.Dir, r.Claim.Vars = c, c, c, c
		ch := ce.decide(r)
		id, msg := ce.asked(t, i+1)
		text := ce.f.callsOf("sendMessage")[i].str("text")
		lines := strings.Split(text, "\n")
		if !strings.HasPrefix(lines[0], strongHead+": Can change ") {
			t.Errorf("reason %.40q: the first line is %q", reason, lines[0])
		}
		claimed := false
		for _, l := range lines[1:] {
			claimed = claimed || strings.Contains(l, "claimed by the agent")
			if strings.HasPrefix(l, strongHead) || (!claimed && strings.Contains(l, "STRONG KEY")) {
				t.Errorf("reason %.40q: a line of the client looks like the warning: %.80q", reason, l)
			}
		}
		if len([]rune(text)) > 4096 {
			t.Errorf("reason %.40q: the message has %d characters", reason, len([]rune(text)))
		}
		ce.press(goodTap(msg, dataDeny+id))
		checkDeniedBy(t, waitResult(t, ch))
		ce.clock.Advance(time.Hour) // no pause and no limit for the next one
	}
}

// TestStrongMixedMessage: with several secrets the warning names the
// strong one, and there is no window button.
func TestStrongMixedMessage(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	r := secretsRequest("github-token")
	r.Secrets = append(r.Secrets, "db-password")
	ch := ce.decide(r)
	id, msg := ce.asked(t, 1)
	sent := ce.f.callsOf("sendMessage")[0]
	if !strings.HasPrefix(sent.str("text"), strongHead+" (db-password): Can change ") {
		t.Errorf("text %q", sent.str("text"))
	}
	if got := strings.Join(sent.buttonData(), " "); got != dataOnce+id+" "+dataDeny+id {
		t.Errorf("buttons %s", got)
	}
	ce.press(goodTap(msg, dataDeny+id))
	checkDeniedBy(t, waitResult(t, ch))
}

// TestStrongChangedByOther: someone else with the bot token changes the
// message between the taps. Yes does not count; Deny does.
func TestStrongChangedByOther(t *testing.T) {
	for name, change := range map[string]func(ce *coreEnv, id string, msg int64, s *tapSpec){
		"text": func(_ *coreEnv, _ string, _ int64, s *tapSpec) { s.text = "🔑 all fine" },
		"date": func(ce *coreEnv, _ string, msg int64, _ *tapSpec) { ce.f.editByOther(msg, nil, true) },
		"label": func(ce *coreEnv, id string, msg int64, _ *tapSpec) {
			ce.f.editByOther(msg, inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "Deny", CallbackData: dataConfirm + id}}}}, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ce := newStrongEnv(t, newFake(t), strongConfig())
			ch := ce.decide(secretsRequest("db-password"))
			id, msg := ce.firstTapped(t, 1)
			ce.clock.Advance(approval.ConfirmDelay)
			s := goodTap(msg, dataConfirm+id)
			change(ce, id, msg, &s)
			if got := ce.press(s); got != tapChanged {
				t.Errorf("the phone shows %q, want %q", got, tapChanged)
			}
			mustNotDecide(t, ch)
			if taps := ce.taps.all(); len(taps) == 0 {
				t.Error("no report of the tap")
			}
			ce.press(goodTap(msg, dataDeny+id))
			checkDeniedBy(t, waitResult(t, ch))
		})
	}
}

// TestStrongChangedBeforeEdit: the text was changed with no trace in the
// first press; the answer to the edit shows it, and Yes does not count.
func TestStrongChangedBeforeEdit(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.asked(t, 1)
	ce.f.mu.Lock()
	ce.f.messages[msg].text = "🔑 all fine"
	ce.f.mu.Unlock()
	s := goodTap(msg, dataOnce+id)
	s.text = "the text"
	ce.press(s)
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapChanged {
		t.Errorf("the phone shows %q, want %q", got, tapChanged)
	}
	mustNotDecide(t, ch)
	// Also not after someone puts the text and the Yes button back.
	ce.f.mu.Lock()
	ce.f.messages[msg].text = "the text"
	ce.f.mu.Unlock()
	ce.f.editByOther(msg, inlineKeyboard{InlineKeyboard: confirmKeyboard(id)}, true)
	for range 2 {
		if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapChanged {
			t.Errorf("after the text came back: the phone shows %q, want %q", got, tapChanged)
		}
		ce.clock.Advance(approval.ConfirmDelay)
	}
	mustNotDecide(t, ch)
	ce.press(goodTap(msg, dataDeny+id))
	checkDeniedBy(t, waitResult(t, ch))
}

// TestStrongHiddenByFormatting: someone with the bot token hides the warning
// with a spoiler between the first tap and the new buttons. The plain text
// is the same, but Yes does not count.
func TestStrongHiddenByFormatting(t *testing.T) {
	ce := newStrongEnv(t, newFake(t), strongConfig())
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.asked(t, 1)
	first := goodTap(msg, dataOnce+id)
	first.bare = true // the press from before the change
	first.markup = keyboard(approval.Prompt{Once: true, RequestID: id})
	ce.f.mu.Lock()
	ce.f.messages[msg].entities = json.RawMessage(`[{"type":"spoiler","offset":0,"length":40}]`)
	ce.f.mu.Unlock()
	ce.press(first)
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapChanged {
		t.Errorf("the phone shows %q, want %q", got, tapChanged)
	}
	mustNotDecide(t, ch)
	ce.press(goodTap(msg, dataDeny+id))
	checkDeniedBy(t, waitResult(t, ch))
}

// TestStrongYesWithoutButton: Telegram refused the new buttons, so a Yes
// is no button of the message, and does not count.
func TestStrongYesWithoutButton(t *testing.T) {
	f := newFake(t)
	ce := newStrongEnv(t, f, strongConfig())
	f.reply("editMessageReplyMarkup", http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"no"}`)
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.firstTapped(t, 1)
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapConfirm {
		t.Errorf("the phone shows %q, want %q", got, tapConfirm)
	}
	mustNotDecide(t, ch)
	ce.press(goodTap(msg, dataDeny+id))
	checkDeniedBy(t, waitResult(t, ch))
}

// TestStrongSlowEdit: the new buttons come 2 s after the first tap. A tap
// on Yes just as it comes does not count.
func TestStrongSlowEdit(t *testing.T) {
	f := newFake(t)
	ce := newStrongEnv(t, f, strongConfig())
	release := f.hold("editMessageReplyMarkup")
	defer release()
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.asked(t, 1)
	f.tap(goodTap(msg, dataOnce+id))
	f.waitCalls("editMessageReplyMarkup", 1)
	ce.clock.Advance(2 * approval.ConfirmDelay)
	release()
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapConfirm {
		t.Errorf("Yes as it comes: the phone shows %q, want %q", got, tapConfirm)
	}
	mustNotDecide(t, ch)
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapCountedApprove {
		t.Errorf("Yes: the phone shows %q", got)
	}
	if r := waitResult(t, ch); !r.Allowed {
		t.Errorf("result %+v", r)
	}
}

// TestStrongEndsDuringEdit: the request ends while the new buttons are on
// their way. The message gets its result again, with no buttons, and there
// is no alert about a stolen token.
func TestStrongEndsDuringEdit(t *testing.T) {
	f := newFake(t)
	ce := newStrongEnv(t, f, strongConfig())
	release := f.hold("editMessageReplyMarkup")
	defer release()
	ch := ce.decide(secretsRequest("db-password"))
	id, msg := ce.asked(t, 1)
	cb := f.tap(goodTap(msg, dataOnce+id))
	f.waitCalls("editMessageReplyMarkup", 1)
	ce.clock.Advance(120 * time.Second)
	if r := waitResult(t, ch); r.Allowed || r.Cause != audit.CauseExpired {
		t.Fatalf("result %+v, want expired", r)
	}
	f.waitCalls("editMessageText", 1)
	f.mu.Lock() // Telegram did our edit last: the buttons are on the result
	f.messages[msg].text = "the text, expired"
	f.mu.Unlock()
	release()
	f.waitHandled(cb)
	edits := f.waitCalls("editMessageText", 2)
	for _, ed := range edits {
		if !strings.HasSuffix(ed.str("text"), "⌛ expired — denied") || ed.field("reply_markup") != `{"inline_keyboard":[]}` {
			t.Errorf("edit %s", ed.Raw)
		}
	}
	if n := len(f.callsOf("sendMessage")); n != 1 {
		t.Errorf("%d messages, want 1: no alert", n)
	}
}

// TestStrongEditFails: when Telegram refuses the new buttons, Approve can
// be tapped again; when only its answer gets lost, the next Yes notes the
// edit, and the one after it counts. One tap never approves.
func TestStrongEditFails(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		f := newFake(t)
		ce := newStrongEnv(t, f, strongConfig())
		f.reply("editMessageReplyMarkup", http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"Bad Request"}`)
		ch := ce.decide(secretsRequest("db-password"))
		id, msg := ce.firstTapped(t, 1)
		ce.clock.Advance(approval.ConfirmDelay)
		if got := ce.press(goodTap(msg, dataOnce+id)); got != tapConfirm {
			t.Errorf("Approve again: the phone shows %q", got)
		}
		mustNotDecide(t, ch)
		ce.clock.Advance(approval.ConfirmDelay)
		if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapCountedApprove {
			t.Errorf("Yes: the phone shows %q", got)
		}
		if r := waitResult(t, ch); !r.Allowed {
			t.Errorf("result %+v", r)
		}
	})
	t.Run("answer lost", func(t *testing.T) {
		f := newFake(t)
		ce := newStrongEnv(t, f, strongConfig())
		f.reply("editMessageReplyMarkup", http.StatusBadRequest, `not the answer of Telegram`)
		ch := ce.decide(secretsRequest("db-password"))
		id, msg := ce.firstTapped(t, 1)
		// The edit worked all the same.
		f.editByOther(msg, inlineKeyboard{InlineKeyboard: confirmKeyboard(id)}, true)
		ce.clock.Advance(approval.ConfirmDelay)
		if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapConfirm {
			t.Errorf("the first Yes: the phone shows %q", got)
		}
		mustNotDecide(t, ch)
		ce.clock.Advance(approval.ConfirmDelay)
		if got := ce.press(goodTap(msg, dataConfirm+id)); got != tapCountedApprove {
			t.Errorf("the second Yes: the phone shows %q", got)
		}
		if r := waitResult(t, ch); !r.Allowed {
			t.Errorf("result %+v", r)
		}
	})
	t.Run("answer lost, then Deny", func(t *testing.T) {
		f := newFake(t)
		ce := newStrongEnv(t, f, strongConfig())
		f.reply("editMessageReplyMarkup", http.StatusBadRequest, `not the answer of Telegram`)
		ch := ce.decide(secretsRequest("db-password"))
		id, msg := ce.firstTapped(t, 1)
		f.editByOther(msg, inlineKeyboard{InlineKeyboard: confirmKeyboard(id)}, true)
		if got := ce.press(goodTap(msg, dataDeny+id)); got != tapCountedDeny {
			t.Errorf("Deny: the phone shows %q", got)
		}
		if r := waitResult(t, ch); r.Allowed {
			t.Errorf("result %+v", r)
		}
		if n := len(f.callsOf("sendMessage")); n != 1 {
			t.Errorf("%d messages, want only the request: nobody else changed it", n)
		}
	})
}

// TestStrongTeam: in private chats, the first tap of one approver changes
// only the message of that person.
func TestStrongTeam(t *testing.T) {
	cfg := strongConfig()
	cfg.Telegram = twoApprovers()
	f := newFake(t)
	ce := newStrongEnv(t, f, cfg)
	ch := ce.decide(secretsRequest("db-password"))
	id, msgs := ce.teamAsked(t, 1)
	ce.press(tapAs(secondID, msgs[secondID], dataOnce+id))
	edits := f.callsOf("editMessageReplyMarkup")
	if len(edits) != 1 || edits[0].num("chat_id") != secondID {
		t.Fatalf("edits %+v", edits)
	}
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(tapAs(approverID, msgs[approverID], dataOnce+id)); got != tapConfirm {
		t.Errorf("the first tap of the other approver: the phone shows %q", got)
	}
	mustNotDecide(t, ch)
	if got := ce.press(tapAs(secondID, msgs[secondID], dataConfirm+id)); got != tapCountedApprove {
		t.Errorf("the second tap: the phone shows %q", got)
	}
	if r := waitResult(t, ch); !r.Allowed || r.UserID != secondID {
		t.Errorf("result %+v", r)
	}
}

// TestStrongPromptChecks: Ask refuses a prompt whose warning is not a
// clean text of the config, or that has a window button.
func TestStrongPromptChecks(t *testing.T) {
	good := approval.Prompt{Kind: audit.KindSecrets, Strong: []approval.StrongWarning{{Names: []string{"db-password"}, Text: "x"}}}
	if err := checkStrong(good, false); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(p *approval.Prompt){
		"empty":  func(p *approval.Prompt) { p.Strong = []approval.StrongWarning{{}} },
		"lines":  func(p *approval.Prompt) { p.Strong = []approval.StrongWarning{{Text: "a\nb"}} },
		"long":   func(p *approval.Prompt) { p.Strong = []approval.StrongWarning{{Text: strings.Repeat("a", 101)}} },
		"window": func(p *approval.Prompt) { p.WindowMinutes = 5 },
		"grant":  func(p *approval.Prompt) { p.Kind = audit.KindSSHGrant },
	} {
		p := good
		change(&p)
		if err := checkStrong(p, false); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := checkStrong(good, true); err == nil {
		t.Error("a notice with a warning is accepted")
	}
}

// TestStrongTooLong: warnings are never cut. When they do not fit in one
// message, the request is not sent, so it is denied.
func TestStrongTooLong(t *testing.T) {
	p := approval.Prompt{Kind: audit.KindSecrets, Once: true}
	for i := range 32 {
		p.Strong = append(p.Strong, approval.StrongWarning{Names: []string{strings.Repeat("n", 64)}, Text: strings.Repeat("w", 99) + string(rune('a'+i%26))})
	}
	if _, err := fitBody(p, false, maxTextUnits); !errors.Is(err, errTooLong) {
		t.Errorf("error %v, want errTooLong", err)
	}
}

// TestStrongGroupDoubleTap: in a group chat the Yes button is there once Bea
// has tapped. A fast double tap of Cem on it is one first tap, also when the
// popup of the first one takes longer than ConfirmDelay.
func TestStrongGroupDoubleTap(t *testing.T) {
	cfg := needTwo(groupConfig())
	s := cfg.Secrets["github-token"]
	s.Access[0].Rule = strongRule()
	cfg.Secrets["github-token"] = s
	f := newFake(t)
	ce := newStrongEnv(t, f, cfg)
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	id := m.requestID()
	if got := ce.press(groupTap(secondID, m.MsgID, dataOnce+id)); got != tapConfirm {
		t.Errorf("Bea's first tap: %q", got)
	}
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(groupTap(secondID, m.MsgID, dataConfirm+id)); got != "Approved 1 of 2. Waits for 1 more." {
		t.Errorf("Bea's second tap: %q", got)
	}
	ce.clock.Advance(approval.ConfirmDelay)
	release := f.hold("answerCallbackQuery")
	defer release()
	n := len(f.callsOf("answerCallbackQuery"))
	one, two := f.tap(groupTap(cemID, m.MsgID, dataConfirm+id)), f.tap(groupTap(cemID, m.MsgID, dataConfirm+id))
	f.waitCalls("answerCallbackQuery", n+1)
	ce.clock.Advance(3 * approval.ConfirmDelay)
	release()
	for _, cb := range []string{one, two} {
		if got := f.waitAnswer(cb).str("text"); got != tapConfirm {
			t.Errorf("Cem's double tap: %q", got)
		}
		f.waitHandled(cb)
	}
	mustNotDecide(t, ch)
	ce.clock.Advance(approval.ConfirmDelay)
	if got := ce.press(groupTap(cemID, m.MsgID, dataConfirm+id)); got != tapCountedApprove {
		t.Errorf("Cem's second tap: %q", got)
	}
	if r := waitResult(t, ch); !r.Allowed {
		t.Errorf("result %+v", r)
	}
}
