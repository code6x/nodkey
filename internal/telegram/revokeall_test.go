package telegram

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/claim"
)

// grantsWithButton sends /grants and returns the message ID of the answer
// and the data of its Revoke all button.
func grantsWithButton(t *testing.T, e *testEnv, n int) (int64, string) {
	t.Helper()
	e.f.message(approverID, approverID, "private", "/grants")
	calls := e.f.waitCalls("sendMessage", n)
	c := calls[n-1]
	data := c.buttonData()
	if len(data) != 1 || !strings.HasPrefix(data[0], dataRevokeAll) || !validRequestID(data[0][2:]) {
		t.Fatalf("the buttons of the answer to /grants: %q", data)
	}
	if !strings.Contains(c.field("reply_markup"), "Revoke all") {
		t.Fatalf("no Revoke all text: %s", c.field("reply_markup"))
	}
	return c.MsgID, data[0]
}

// TestRevokeAllButton: the Revoke all button of the answer to /grants ends
// every grant once. A press from another user or chat, on another message,
// with other data, on an older answer, or a second press does not count
// and is reported.
func TestRevokeAllButton(t *testing.T) {
	e := newEnv(t)
	var calls atomic.Int32
	e.a.revokeAll = func() (int, error) { calls.Add(1); return 3, nil }
	e.a.SetGrantSource(testGrants)
	stop := e.run(t, (&stubCore{}).answer)
	defer func() { _ = stop() }()

	oldMsg, oldData := grantsWithButton(t, e, 1)
	msg, data := grantsWithButton(t, e, 2)
	if data == oldData {
		t.Fatal("two answers have the same button data")
	}
	other := newAllKey()
	refused := []struct {
		spec  tapSpec
		cause audit.TapCause
	}{
		{tapSpec{from: approverID + 1, chatID: approverID, chatType: "private", msgID: msg, data: data}, audit.TapOtherUser},
		{tapSpec{from: approverID, chatID: noticeChatID, chatType: "group", msgID: msg, data: data}, audit.TapOtherChat},
		{tapSpec{from: approverID, inline: true, data: data}, audit.TapInlineMessage},
		{goodTap(oldMsg, dataRevokeAll+"short"), audit.TapBadData},
		{goodTap(oldMsg, dataRevokeAll+other), audit.TapUnknownRequest},
		{goodTap(oldMsg, oldData), audit.TapUnknownRequest},
		{goodTap(oldMsg, data), audit.TapWrongMessage},
	}
	for i, r := range refused {
		cb := e.f.tap(r.spec)
		want := tapRefused
		if r.spec.from != approverID {
			want = ""
		}
		if got := e.f.waitAnswer(cb).str("text"); got != want {
			t.Errorf("press %d: answer %q, want %q", i, got, want)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("a refused press ended the grants")
	}
	cb := e.f.tap(goodTap(msg, data))
	if got := e.f.waitAnswer(cb).str("text"); got != "Every grant ended: 3." {
		t.Errorf("answer %q", got)
	}
	cb = e.f.tap(goodTap(msg, data)) // a second press
	if got := e.f.waitAnswer(cb).str("text"); got != tapRefused {
		t.Errorf("second press: answer %q", got)
	}
	e.f.waitHandled(cb)
	if calls.Load() != 1 {
		t.Errorf("RevokeAll ran %d times, want 1", calls.Load())
	}
	taps := e.taps.all()
	if len(taps) != len(refused)+1 {
		t.Fatalf("%d reports, want %d", len(taps), len(refused)+1)
	}
	for i, r := range refused {
		if taps[i].Cause != r.cause {
			t.Errorf("press %d: cause %q, want %q", i, taps[i].Cause, r.cause)
		}
	}
	if c := taps[len(taps)-1].Cause; c != audit.TapUnknownRequest {
		t.Errorf("second press: cause %q", c)
	}
}

// TestRevokeAllButtonFirstApprover: with two approvers, only the first
// gets the button, and a press by the other does not count.
func TestRevokeAllButtonFirstApprover(t *testing.T) {
	e := newEnvWithConfig(t, newFake(t), twoApprovers())
	var calls atomic.Int32
	e.a.revokeAll = func() (int, error) { calls.Add(1); return 1, nil }
	e.a.SetGrantSource(testGrants)
	stop := e.run(t, (&stubCore{}).answer)
	defer func() { _ = stop() }()

	msg, data := grantsWithButton(t, e, 1)
	e.f.message(secondID, secondID, "private", "/grants")
	if b := e.f.waitCalls("sendMessage", 2)[1].buttonData(); len(b) != 0 {
		t.Errorf("the second approver got the buttons %q", b)
	}
	cb := e.f.tap(tapAs(secondID, msg, data))
	if got := e.f.waitAnswer(cb).str("text"); got != tapRefused {
		t.Errorf("the second approver's press: answer %q", got)
	}
	bot := goodTap(msg, data)
	bot.bot = true
	e.f.waitAnswer(e.f.tap(bot))
	if calls.Load() != 0 {
		t.Fatal("a refused press ended the grants")
	}
	cb = e.f.tap(goodTap(msg, data)) // the button of the first still counts
	e.f.waitAnswer(cb)
	e.f.waitHandled(cb)
	if calls.Load() != 1 {
		t.Errorf("RevokeAll ran %d times, want 1", calls.Load())
	}
}

// TestRevokeAllButtonError: when the broker cannot end the grants, the
// phone says so and how to end them on the broker host.
func TestRevokeAllButtonError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("stopped"), tapRevokeAllFailed},
		{fmt.Errorf("2 grants ended, but %w", approval.ErrNotRecorded), tapRevokeAllNotRecorded},
	} {
		e := newEnv(t)
		e.a.revokeAll = func() (int, error) { return 0, tc.err }
		e.a.SetGrantSource(testGrants)
		stop := e.run(t, (&stubCore{}).answer)
		msg, data := grantsWithButton(t, e, 1)
		cb := e.f.tap(goodTap(msg, data))
		if got := e.f.waitAnswer(cb).str("text"); got != tc.want || len([]rune(got)) > 200 {
			t.Errorf("answer %q, want %q, at most 200 characters", got, tc.want)
		}
		_ = stop()
	}
}

// TestNoRevokeAllButton: without Options.RevokeAll the answer has no
// button, and a forged press does not count.
func TestNoRevokeAllButton(t *testing.T) {
	e := newEnv(t)
	e.a.SetGrantSource(testGrants)
	stop := e.run(t, (&stubCore{}).answer)
	defer func() { _ = stop() }()
	e.f.message(approverID, approverID, "private", "/grants")
	c := e.f.waitCalls("sendMessage", 1)[0]
	if c.has("reply_markup") {
		t.Errorf("a button without RevokeAll: %s", c.field("reply_markup"))
	}
	cb := e.f.tap(goodTap(c.MsgID, dataRevokeAll+newAllKey()))
	if got := e.f.waitAnswer(cb).str("text"); got != tapRefused {
		t.Errorf("answer %q", got)
	}
	e.f.waitHandled(cb)
	if taps := e.taps.all(); len(taps) != 1 || taps[0].Cause != audit.TapBadData {
		t.Errorf("reports: %v", taps)
	}
}

// buttonEnv tests what happens to the message of an answer with a button:
// of /resume, or of /grants.
type buttonEnv struct {
	*testEnv
	command string // the command whose answer has the button
	prefix  string // how the data of the button starts
	label   string
	// worked and failed are what the phone shows after a tap that counts.
	worked, failed string
	fail           atomic.Bool  // the tap counts, but the broker cannot do it
	done           atomic.Int32 // how often the broker did it
}

// newButtonEnv returns a buttonEnv for the answer to command, on the fake
// server f. The broker is paused, and stays so.
func newButtonEnv(t *testing.T, f *fakeTelegram, command string) *buttonEnv {
	t.Helper()
	b := &buttonEnv{testEnv: newEnvWithConfig(t, f, twoApprovers()), command: command}
	try := func() bool {
		if b.fail.Load() {
			return false
		}
		b.done.Add(1)
		return true
	}
	switch command {
	case "/resume":
		b.prefix, b.label = dataResume, resumeButton
		b.worked, b.failed = "Resumed.", "Still paused: a <made-up> reason. Send /resume again."
	case "/grants":
		b.prefix, b.label = dataRevokeAll, revokeAllButton
		b.worked, b.failed = "Every grant ended: 3.", tapRevokeAllFailed
	}
	b.a.pause = func(int64) string { return "paused already" }
	b.a.paused = func() (string, bool) { return " since noon", true }
	b.a.resume = func(int64) string {
		if !try() {
			return b.failed
		}
		return b.worked
	}
	b.a.revokeAll = func() (int, error) {
		if !try() {
			return 0, errors.New("made-up")
		}
		return 3, nil
	}
	b.a.SetGrantSource(testGrants)
	return b
}

// eachButton runs test for both buttons.
func eachButton(t *testing.T, test func(t *testing.T, b *buttonEnv)) {
	for _, command := range []string{"/resume", "/grants"} {
		t.Run(command[1:], func(t *testing.T) { test(t, newButtonEnv(t, newFake(t), command)) })
	}
}

// ask sends the command, and returns the message and the button data of
// its answer.
func (b *buttonEnv) ask(t *testing.T) (int64, string) {
	t.Helper()
	n := len(b.f.callsOf("sendMessage")) + 1
	b.f.message(approverID, approverID, "private", b.command)
	c := b.f.waitCalls("sendMessage", n)[n-1]
	data := c.buttonData()
	if len(data) != 1 || !strings.HasPrefix(data[0], b.prefix) {
		t.Fatalf("the answer to %s: %s", b.command, c.Raw)
	}
	settle(b.testEnv)
	return c.MsgID, data[0]
}

// press presses the button data on the message msg, and checks what the
// phone shows.
func (b *buttonEnv) press(t *testing.T, msg int64, data, want string) {
	t.Helper()
	if got := b.f.waitAnswer(b.f.tap(goodTap(msg, data))).str("text"); got != want {
		t.Errorf("a press on %q: %q, want %q", data[:2], got, want)
	}
}

// keyboard is a message with this one button.
func (b *buttonEnv) keyboard(label, data string) any {
	return map[string]any{"inline_keyboard": [][]map[string]string{{{"text": label, "callback_data": data}}}}
}

// idle waits until every update so far was handled, and no edit is on its
// way.
func (b *buttonEnv) idle() {
	settle(b.testEnv)
	b.f.waitFor("no edit on its way", func() bool { return len(b.a.edits) == 0 })
}

// hasButton reports whether the message msg has a button on the phone.
func (b *buttonEnv) hasButton(msg int64) bool {
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	return !emptyMarkup(b.f.messages[msg].markup)
}

// waitNoButton waits until the message msg has no button.
func (b *buttonEnv) waitNoButton(msg int64) {
	b.f.t.Helper()
	b.f.waitFor("the end of the button", func() bool { return emptyMarkup(b.f.messages[msg].markup) })
}

// edits returns the calls that edit a message: its text, or its buttons only.
func (b *buttonEnv) edits() (text, buttons []fakeCall) {
	return b.f.callsOf("editMessageText"), b.f.callsOf("editMessageReplyMarkup")
}

// mustNoAlert checks that no alert went out: neither the log, a message nor
// a report says that someone else changed a message.
func (b *buttonEnv) mustNoAlert(t *testing.T) {
	t.Helper()
	if s := b.logs.String(); strings.Contains(s, "ALERT") {
		t.Errorf("an alert in the log:\n%s", s)
	}
	for _, c := range b.f.callsOf("sendMessage") {
		if strings.Contains(c.str("text"), "⚠️") {
			t.Errorf("an alert: %s", c.Raw)
		}
	}
	if n := b.changedReports(); n != 0 {
		t.Errorf("%d reports of a changed message, want 0", n)
	}
}

// changedReports counts the reports with cause edited_message.
func (b *buttonEnv) changedReports() (n int) {
	for _, r := range b.taps.all() {
		if r.Cause == audit.TapEditedMessage {
			n++
		}
	}
	return n
}

// mustAlert checks that one alert went out, with want in its text, and one
// report with cause edited_message.
func (b *buttonEnv) mustAlert(t *testing.T, want string) {
	t.Helper()
	settle(b.testEnv)
	var alerts []string
	for _, c := range b.f.callsOf("sendMessage") {
		if s := c.str("text"); strings.Contains(s, "⚠️") && c.num("chat_id") == approverID {
			alerts = append(alerts, s)
		}
	}
	if len(alerts) != 1 || !strings.Contains(alerts[0], want) || !strings.Contains(alerts[0], "The bot token may be stolen.") {
		t.Errorf("alerts %q, want one with %q", alerts, want)
	}
	if n := b.changedReports(); n != 1 || !strings.Contains(b.logs.String(), "ALERT: someone else changed") {
		t.Errorf("%d reports of a changed message, want 1, and a line in the log:\n%s", n, b.logs)
	}
}

// lateTaps presses the button data on the message msg, whose button counts
// no more, with the message as it was before the broker's edit, as it is
// now, and with the edit date but still the button. Each is a late tap.
func (b *buttonEnv) lateTaps(t *testing.T, msg int64, data string) {
	t.Helper()
	before, now, between := goodTap(msg, data), goodTap(msg, data), goodTap(msg, data)
	before.bare, before.markup = true, b.keyboard(b.label, data)
	between.edited, between.markup = true, before.markup
	for i, s := range []tapSpec{before, now, between} {
		n := len(b.taps.all())
		id := b.f.tap(s)
		if got := b.f.waitAnswer(id).str("text"); got != tapRefused {
			t.Errorf("late tap %d: %q", i, got)
		}
		b.f.waitHandled(id)
		if r := b.taps.all(); len(r) != n+1 || r[n].Cause != audit.TapUnknownRequest {
			t.Errorf("late tap %d: reports %+v, want one more, unknown_request", i, r)
		}
	}
}

// TestButtonGoesAfterTap: after a tap that counts, the message shows the
// result and has no button, also when the broker could not do it: the key
// is used up, so the button is dead. The edit comes after the answer to
// the tap. It never looks like a change by someone else: not for the
// second tap of a double tap, which holds the message from before the
// edit, and not for a later one. A new command brings a new button.
func TestButtonGoesAfterTap(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			eachButton(t, func(t *testing.T, b *buttonEnv) {
				b.run(t, (&stubCore{}).answer)
				b.fail.Store(fail)
				want, done := b.worked, int32(1)
				if fail {
					want, done = b.failed, 0
				}
				msg, data := b.ask(t)
				answers := len(b.f.callsOf("answerCallbackQuery"))
				release := b.f.hold("answerCallbackQuery")
				first := b.f.tap(goodTap(msg, data))
				b.f.waitCalls("answerCallbackQuery", answers+1)
				second := b.f.tap(goodTap(msg, data))
				time.Sleep(20 * time.Millisecond) // an edit before the answer would come now
				if text, buttons := b.edits(); len(text)+len(buttons) != 0 {
					t.Errorf("%d edits before the answer to the tap", len(text)+len(buttons))
				}
				release()
				if got := b.f.waitAnswer(first).str("text"); got != want {
					t.Errorf("the first tap: %q, want %q", got, want)
				}
				if got := b.f.waitAnswer(second).str("text"); got != tapRefused {
					t.Errorf("the second tap: %q", got)
				}
				b.waitNoButton(msg)
				b.idle()
				b.press(t, msg, data, tapRefused)
				b.idle()
				text, _ := b.edits()
				if len(text) != 1 || text[0].num("message_id") != msg || text[0].num("chat_id") != approverID ||
					text[0].str("text") != claim.HTML(want) || text[0].field("reply_markup") != `{"inline_keyboard":[]}` {
					t.Errorf("the edits of the text: %+v, want one with %q", text, want)
				}
				b.mustNoAlert(t)
				if n := b.done.Load(); n != done {
					t.Errorf("done %d times, want %d", n, done)
				}

				b.fail.Store(false)
				msg, data = b.ask(t)
				b.press(t, msg, data, b.worked)
				if n := b.done.Load(); n != done+1 {
					t.Errorf("after a new %s: done %d times, want %d", b.command, n, done+1)
				}
				b.waitNoButton(msg)
			})
		})
	}
}

// TestButtonEditFails: an edit that fails is only a line in the log. The
// tap counted, and the dead button goes with the next tap on it.
func TestButtonEditFails(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		b.run(t, (&stubCore{}).answer)
		msg, data := b.ask(t)
		b.f.reply("editMessageText", 400, `{"ok":false,"error_code":400,"description":"made-up"}`)
		b.press(t, msg, data, b.worked)
		b.f.waitCalls("editMessageText", 1)
		b.idle()
		if !b.hasButton(msg) || !strings.Contains(b.logs.String(), "cannot update an answer with a button") {
			t.Errorf("want the button there, and a line in the log:\n%s", b.logs)
		}
		b.press(t, msg, data, tapRefused)
		b.waitNoButton(msg)
		b.idle()
		if text, buttons := b.edits(); len(text) != 1 || len(buttons) != 1 || buttons[0].num("message_id") != msg {
			t.Errorf("edits %+v and %+v, want one of each", text, buttons)
		}
		if n := b.done.Load(); n != 1 {
			t.Errorf("done %d times, want 1", n)
		}
		b.mustNoAlert(t)
	})
}

// TestButtonEditSlow: an edit that hangs holds up nothing: not the answer
// to its tap, no other tap or command, and not the end of Run.
func TestButtonEditSlow(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		stop := b.run(t, (&stubCore{}).answer)
		msg, data := b.ask(t)
		defer b.f.hold("editMessageText")()
		start := time.Now()
		b.press(t, msg, data, b.worked)
		b.f.waitCalls("editMessageText", 1)
		msg, data = b.ask(t)
		b.press(t, msg, data, b.worked)
		if err := stop(); !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
		if took := time.Since(start); took > 2*time.Second { // one try of the edit takes 3 s
			t.Errorf("it took %s", took)
		}
	})
}

// TestButtonEditsLimit: at most maxAnswerEdits edits are on their way at
// one time. The taps over it are answered all the same.
func TestButtonEditsLimit(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		b.run(t, (&stubCore{}).answer)
		release := b.f.hold("editMessageReplyMarkup")
		defer release()
		dead := func(msg int64) {
			s := goodTap(msg, b.prefix+newAllKey())
			s.markup = b.keyboard(b.label, s.data)
			if got := b.f.waitAnswer(b.f.tap(s)).str("text"); got != tapRefused {
				t.Errorf("a dead button: %q", got)
			}
		}
		for i := range int64(maxAnswerEdits + 3) {
			dead(9000 + i)
		}
		settle(b.testEnv)
		b.f.waitCalls("editMessageReplyMarkup", maxAnswerEdits)
		if _, buttons := b.edits(); len(buttons) != maxAnswerEdits {
			t.Errorf("%d edits at one time, want %d", len(buttons), maxAnswerEdits)
		}
		release()
		b.idle()
		dead(9100)
		b.f.waitCalls("editMessageReplyMarkup", maxAnswerEdits+1)
	})
}

// TestButtonEditPanics: a panic in an edit does not stop the broker. The
// log has it without its value, the edit gives its place free, and the next
// button works.
func TestButtonEditPanics(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		const secret = "panic value from the edit"
		for i := range int64(maxAnswerEdits + 1) {
			b.a.editAnswer(t.Context(), messageID(approverID, 9000+i), func(context.Context, int64, int64) error { panic(secret) })
			b.a.background.Wait()
		}
		if n := len(b.a.edits); n != 0 {
			t.Errorf("%d edits still have a place", n)
		}
		if n := strings.Count(b.logs.String(), "an edit panicked"); n != maxAnswerEdits+1 {
			t.Errorf("%d panics in the log, want %d", n, maxAnswerEdits+1)
		}
		if strings.Contains(b.logs.String(), secret) {
			t.Error("the panic value is in the log")
		}
		b.run(t, (&stubCore{}).answer)
		msg, data := b.ask(t)
		b.press(t, msg, data, b.worked)
		b.waitNoButton(msg)
	})
}

// TestButtonOfOlderAnswer: a new answer ends the button of the one before,
// and removes it. The text of the older answer stays.
func TestButtonOfOlderAnswer(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		b.run(t, (&stubCore{}).answer)
		older, _ := b.ask(t)
		msg, data := b.ask(t)
		b.waitNoButton(older)
		b.idle()
		if text, buttons := b.edits(); len(text) != 0 || len(buttons) != 1 || buttons[0].num("message_id") != older {
			t.Errorf("edits %+v and %+v, want only the buttons of %d", text, buttons, older)
		}
		if !b.hasButton(msg) {
			t.Error("the newest answer lost its button")
		}
		b.press(t, msg, data, b.worked)
		b.mustNoAlert(t)
	})
}

// TestButtonAfterRestart: Telegram can send a tap again after a restart,
// and an answer from before it can still have its button. The new broker
// refuses the tap without an alert, and removes the button. When the old
// broker edited the message, the tap holds the edit date: no alert either.
func TestButtonAfterRestart(t *testing.T) {
	eachButton(t, func(t *testing.T, old *buttonEnv) {
		stop := old.run(t, (&stubCore{}).answer)
		msg, data := old.ask(t)
		_ = stop()
		b := newButtonEnv(t, old.f, old.command)
		b.run(t, (&stubCore{}).answer)
		b.press(t, msg, data, tapRefused)
		b.waitNoButton(msg)
		b.press(t, msg, data, tapRefused) // with the edit date of the broker
		b.idle()
		if text, buttons := b.edits(); len(text) != 0 || len(buttons) != 1 {
			t.Errorf("edits %+v and %+v, want only one of the buttons", text, buttons)
		}
		if n := b.done.Load(); n != 0 {
			t.Errorf("done %d times, want 0", n)
		}
		b.mustNoAlert(t)
	})
}

// TestButtonStays: a tap that is not from the first approver, on an answer
// as the broker sent it, in the private chat, edits no message, whether
// the button still counts or not. A dead button on a message that someone
// else changed stays too: it shows what they did. So does such a button on
// the message of a request that ended, where only someone else can put it.
func TestButtonStays(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		b.run(t, (&stubCore{}).answer)
		msg, data := b.ask(t)
		const oldMsg = 9000 // from before a restart
		const request = 9001
		b.a.setFinal(messageID(approverID, request), "the result", false)
		oldData := b.prefix + newAllKey()
		oldKeyboard := b.keyboard(b.label, oldData)
		var taps []tapSpec
		for _, s := range []tapSpec{goodTap(msg, data), goodTap(msg, oldData), goodTap(oldMsg, oldData)} {
			if s.msgID == oldMsg {
				s.markup = oldKeyboard
			}
			for _, change := range []func(*tapSpec){
				func(s *tapSpec) { s.from = otherUserID + 5 },
				func(s *tapSpec) { s.from = secondID },
				func(s *tapSpec) { s.from, s.chatID = secondID, secondID },
				func(s *tapSpec) { s.bot = true },
				func(s *tapSpec) { s.forwarded = true },
				func(s *tapSpec) { s.chatID, s.chatType = groupChatID, "supergroup" },
				func(s *tapSpec) { s.inline = true },
				func(s *tapSpec) { s.noMessage = true },
			} {
				tap := s
				change(&tap)
				taps = append(taps, tap)
			}
		}
		taps = append(taps,
			tapSpec{from: approverID, chatID: approverID, chatType: "private", msgID: msg, data: data, game: "a game"},
			goodTap(oldMsg, b.prefix+"short"),
			// The good value on another message: a copy.
			tapSpec{from: approverID, chatID: approverID, chatType: "private", msgID: oldMsg, data: data, markup: b.keyboard(b.label, data)},
			// A dead button on a message that someone else changed.
			tapSpec{from: approverID, chatID: approverID, chatType: "private", msgID: oldMsg, data: oldData, markup: oldKeyboard, edited: true},
			tapSpec{from: approverID, chatID: approverID, chatType: "private", msgID: oldMsg, data: oldData, markup: b.keyboard("Keep it", oldData)},
			goodTap(oldMsg, oldData),
			tapSpec{from: approverID, chatID: approverID, chatType: "private", msgID: oldMsg, data: oldData, old: true},
			tapSpec{from: approverID, chatID: approverID, chatType: "private", msgID: request, data: oldData, markup: oldKeyboard},
		)
		for i, s := range taps {
			want := tapRefused
			if s.bot || s.from != approverID && s.from != secondID {
				want = ""
			}
			if got := b.f.waitAnswer(b.f.tap(s)).str("text"); got != want {
				t.Errorf("tap %d: %q, want %q", i, got, want)
			}
		}
		b.idle()
		if text, buttons := b.edits(); len(text)+len(buttons) != 0 {
			t.Errorf("a refused tap edited a message: %+v %+v", text, buttons)
		}
		if n := b.done.Load(); n != 0 || !b.hasButton(msg) {
			t.Errorf("done %d times, and the button is there: %t", n, b.hasButton(msg))
		}
		b.press(t, msg, data, b.worked)
		b.mustNoAlert(t)
	})
}

// TestRevokeAllOnAChangedMessage: Revoke all only takes rights away, so it
// counts on a message that someone else changed. The result then replaces
// what they wrote, so a report and an alert say that they did.
func TestRevokeAllOnAChangedMessage(t *testing.T) {
	for _, change := range []string{"text", "label"} {
		t.Run(change, func(t *testing.T) {
			b := newButtonEnv(t, newFake(t), "/grants")
			b.run(t, (&stubCore{}).answer)
			msg, data := b.ask(t)
			if change == "text" {
				b.f.editByOther(msg, nil, true)
			} else {
				b.f.editByOther(msg, b.keyboard("Keep them", data), false)
			}
			b.press(t, msg, data, b.worked)
			b.waitNoButton(msg)
			if text, _ := b.edits(); len(text) != 1 || text[0].str("text") != b.worked || b.done.Load() != 1 {
				t.Errorf("done %d times, edits %+v, want the result once", b.done.Load(), text)
			}
			b.press(t, msg, data, tapRefused)
			b.mustAlert(t, "the answer to /grants")
		})
	}
}

// TestButtonWithOtherData: only someone else can put other data into the
// button of the newest answer: another value, the other of the two
// buttons, or a button of a request. A press on it does nothing, and gives
// one answer, one report and an alert. The message stays as it is. The data
// shows it, also on a message that is too old. The press uses up a Resume
// button, but not a Revoke all button: nobody can switch off with it what
// takes rights away.
func TestButtonWithOtherData(t *testing.T) {
	for name, data := range map[string]string{
		"value": "", "Resume": dataResume + newAllKey(), "Revoke all": dataRevokeAll + newAllKey(),
		"short Resume": dataResume + "short", "short Revoke all": dataRevokeAll + "short",
		"Approve": dataOnce + testID(1), "Deny": dataDeny + testID(1), "Revoke": dataRevoke + testID(1),
		"Renew": dataRenew + testID(1), "Yes": dataConfirm + testID(1), "other": "x",
	} {
		t.Run(name, func(t *testing.T) {
			eachButton(t, func(t *testing.T, b *buttonEnv) {
				for _, old := range []bool{false, true} {
					b := newButtonEnv(t, newFake(t), b.command)
					core := &stubCore{err: approval.ErrUnknownRequest}
					b.run(t, core.answer)
					msg, good := b.ask(t)
					forged := goodTap(msg, data)
					if data == "" {
						forged.data = b.prefix + newAllKey()
					}
					b.f.editByOther(msg, b.keyboard(b.label, forged.data), false)
					forged.old = old
					want, after, done := tapChanged+" Send /resume again.", tapRefused, int32(0)
					if b.command == "/grants" {
						want, after, done = tapChanged, b.worked, 1
					}
					if got := b.f.waitAnswer(b.f.tap(forged)).str("text"); got != want {
						t.Errorf("old=%t: the phone shows %q, want %q", old, got, want)
					}
					b.idle()
					if text, buttons := b.edits(); len(text)+len(buttons)+len(core.all()) != 0 || b.done.Load() != 0 {
						t.Errorf("old=%t: done %d times, edits %+v %+v, the core got %+v; want none", old, b.done.Load(), text, buttons, core.all())
					}
					b.mustAlert(t, map[string]string{"/resume": "with the Resume button", "/grants": "the answer to /grants"}[b.command])
					b.press(t, msg, good, after)
					b.idle()
					if text, buttons := b.edits(); len(text) != int(done) || len(buttons) != 0 || b.done.Load() != done {
						t.Errorf("old=%t: the real button: done %d times, edits %+v %+v; want %d", old, b.done.Load(), text, buttons, done)
					}
					b.press(t, msg, good, tapRefused) // used up
					n := len(b.f.callsOf("sendMessage"))
					b.f.message(approverID, approverID, "private", b.command)
					c := b.f.waitCalls("sendMessage", n+1)[n]
					settle(b.testEnv)
					b.press(t, c.MsgID, c.buttonData()[0], b.worked)
				}
			})
		})
	}
}

// TestButtonOfOldAnswer: about two days after an answer, Telegram no longer
// shows it to the bot, so the broker cannot see whether someone else
// changed it. Revoke all still counts. Resume does not, and the phone says
// what to do. Neither is a sign of a change: no alert.
func TestButtonOfOldAnswer(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		b.run(t, (&stubCore{}).answer)
		msg, data := b.ask(t)
		reports := len(b.taps.all())
		s := goodTap(msg, data)
		s.old = true
		want, done, causes := b.worked, int32(1), 0
		if b.command == "/resume" {
			want, done, causes = tapTooOld+" Send /resume again.", 0, 1
		}
		id := b.f.tap(s)
		if got := b.f.waitAnswer(id).str("text"); got != want {
			t.Errorf("the phone shows %q, want %q", got, want)
		}
		b.waitNoButton(msg)
		b.f.waitHandled(id)
		if r := b.taps.all()[reports:]; len(r) != causes || causes == 1 && r[0].Cause != audit.TapNoMessage {
			t.Errorf("reports %+v, want %d with cause no_message", r, causes)
		}
		b.press(t, msg, data, tapRefused) // used up
		if n := b.done.Load(); n != done {
			t.Errorf("done %d times, want %d", n, done)
		}
		b.mustNoAlert(t)
		msg, data = b.ask(t)
		b.press(t, msg, data, b.worked)
	})
}

// TestTapOnOldMessage: a tap on a message that Telegram no longer shows to
// the bot, for each other kind of message. What gives a right does not
// count, what takes one away does, and nothing alerts: a message with no
// buttons and no edit date is no sign of a change. Only a button that the
// broker never put there is one, also when it is of the same kind.
func TestTapOnOldMessage(t *testing.T) {
	const msg = 9001
	id, other := testID(1), testID(2)
	m := messageID(approverID, msg)
	sent := func(kb inlineKeyboard) func(*Approver) {
		return func(a *Approver) {
			a.remember(m, kb.InlineKeyboard, "the text")
			a.join([]approval.MessageID{m})
		}
	}
	waits, warning := sent(keyboard(secretsPrompt())), sent(renewKeyboard(id))
	strong := func(a *Approver) {
		waits(a)
		e := a.sent[m]
		e.before, e.keyboard, e.confirm, e.editDate = e.keyboard, confirmKeyboard(id), true, 2
	}
	// The broker tried to put the Yes button there, but does not know
	// whether it worked.
	tried := func(a *Approver) {
		waits(a)
		a.sent[m].confirmTried = true
	}
	grant := func(a *Approver) { a.hold(m, id) }
	ended := func(a *Approver) { a.setFinal(m, "the result", false) }
	unknown := func(*Approver) {}
	tooOld := tapTooOld + tapAskAgain
	for name, tc := range map[string]struct {
		message func(*Approver)
		data    string
		text    string
		core    bool           // the core gets it
		cause   audit.TapCause // of the report, or "" for none
	}{
		"Approve":                       {waits, dataOnce + id, tooOld, false, audit.TapNoMessage},
		"Approve N min":                 {waits, dataWindow + id, tooOld, false, audit.TapNoMessage},
		"Deny":                          {waits, dataDeny + id, tapCountedDeny, true, ""},
		"Yes on a strong key":           {strong, dataConfirm + id, tooOld, false, audit.TapNoMessage},
		"Deny on a strong key":          {strong, dataDeny + id, tapCountedDeny, true, ""},
		"Renew":                         {warning, dataRenew + id, tapTooOld + tapRenewLater, false, audit.TapNoMessage},
		"Revoke":                        {grant, dataRevoke + id, tapCountedRevoke, true, ""},
		"late Approve on a grant":       {grant, dataOnce + id, tapEnded, false, audit.TapUnknownRequest},
		"late Renew on a grant":         {grant, dataRenew + id, tapEnded, false, audit.TapUnknownRequest},
		"late Approve":                  {ended, dataOnce + id, tapEnded, false, audit.TapUnknownRequest},
		"Approve on an unknown message": {unknown, dataOnce + id, tapEnded, false, audit.TapUnknownRequest},
		"Renew on an unknown message":   {unknown, dataRenew + id, tapEnded, false, audit.TapUnknownRequest},
		"Deny on an unknown message":    {unknown, dataDeny + id, tapCountedDeny, true, ""},
		"Revoke on an unknown message":  {unknown, dataRevoke + id, tapCountedRevoke, true, ""},
		"second Approve, strong key":    {strong, dataOnce + id, tooOld, false, audit.TapNoMessage},
		"Yes, not known to be there":    {tried, dataConfirm + id, tooOld, false, audit.TapNoMessage},
		"other Approve":                 {waits, dataOnce + other, tapChanged, false, audit.TapEditedMessage},
		"other Approve N min":           {waits, dataWindow + other, tapChanged, false, audit.TapEditedMessage},
		"other Deny":                    {waits, dataDeny + other, tapChanged, false, audit.TapEditedMessage},
		"other Deny on a strong key":    {strong, dataDeny + other, tapChanged, false, audit.TapEditedMessage},
		"other Yes on a strong key":     {strong, dataConfirm + other, tapChanged, false, audit.TapEditedMessage},
		"other Yes, not known":          {tried, dataConfirm + other, tapChanged, false, audit.TapEditedMessage},
		"other Renew":                   {warning, dataRenew + other, tapChanged, false, audit.TapEditedMessage},
		"forged Yes":                    {waits, dataConfirm + id, tapChanged, false, audit.TapEditedMessage},
		"forged Renew":                  {waits, dataRenew + id, tapChanged, false, audit.TapEditedMessage},
		"forged Approve on a warning":   {warning, dataOnce + id, tapChanged, false, audit.TapEditedMessage},
		"forged Deny on a warning":      {warning, dataDeny + id, tapChanged, false, audit.TapEditedMessage},
		"forged Revoke":                 {waits, dataRevoke + id, tapChanged, false, audit.TapEditedMessage},
		"forged Resume":                 {waits, dataResume + id, tapChanged, false, audit.TapEditedMessage},
		"forged Revoke all on a grant":  {grant, dataRevokeAll + id, tapChanged, false, audit.TapEditedMessage},
		"forged Approve on a grant":     {grant, dataOnce + other, tapChanged, false, audit.TapEditedMessage},
	} {
		t.Run(name, func(t *testing.T) {
			b := newButtonEnv(t, newFake(t), "/grants")
			tc.message(b.a)
			core := &stubCore{}
			b.run(t, core.answer)
			s := goodTap(msg, tc.data)
			s.old = true
			cb := b.f.tap(s)
			if got := b.f.waitAnswer(cb).str("text"); got != tc.text || len(got) > 200 {
				t.Errorf("the phone shows %q, want %q", got, tc.text)
			}
			b.f.waitHandled(cb)
			if n := len(core.all()); n != 0 != tc.core {
				t.Errorf("the core got %d answers, want one: %t", n, tc.core)
			}
			r := b.taps.all()
			if len(r) > 1 || (len(r) == 1) != (tc.cause != "") || len(r) == 1 && r[0].Cause != tc.cause {
				t.Errorf("reports %+v, want cause %q", r, tc.cause)
			}
			if tc.cause == audit.TapEditedMessage {
				b.mustAlert(t, "changed a message of the broker")
			} else {
				b.mustNoAlert(t)
			}
		})
	}
}

// TestForgedButtonOnRequest: a Resume or Revoke all button on the message
// of a request that waits, or of an open grant, is the work of someone
// else. Every approver who may tap that message gets the alert for it, in
// a private chat and in a request chat, and nobody else does. The message
// stays as it is (see also TestCoreForgedAnswerButton).
func TestForgedButtonOnRequest(t *testing.T) {
	const msg = 9001
	waits := func(a *Approver, m approval.MessageID) {
		a.remember(m, keyboard(secretsPrompt()).InlineKeyboard, "the text")
	}
	grant := func(a *Approver, m approval.MessageID) { a.hold(m, testID(1)) }
	inGroup := func(a *Approver, m approval.MessageID) { a.entryLocked(m).chat = groupChatID }
	for name, tc := range map[string]struct {
		message func(*Approver, approval.MessageID)
		chat    int64 // of the message
		from    int64
		alert   bool
	}{
		"first approver":            {waits, approverID, approverID, true},
		"second approver":           {waits, secondID, secondID, true},
		"grant":                     {grant, approverID, approverID, true},
		"grant, second approver":    {grant, secondID, secondID, true},
		"request chat":              {inGroup, groupChatID, secondID, true},
		"request chat, no approver": {inGroup, groupChatID, otherUserID + 5, false},
		"chat of the other":         {waits, approverID, secondID, false},
		"no approver":               {waits, approverID, otherUserID + 5, false},
	} {
		t.Run(name, func(t *testing.T) {
			eachButton(t, func(t *testing.T, b *buttonEnv) {
				tc.message(b.a, messageID(tc.chat, msg))
				b.run(t, (&stubCore{}).answer)
				s := tapSpec{from: tc.from, chatID: tc.chat, chatType: "private", msgID: msg, data: b.prefix + newAllKey()}
				if tc.chat < 0 {
					s.chatType = "supergroup"
				}
				s.markup = b.keyboard(b.label, s.data)
				got := b.f.waitAnswer(b.f.tap(s)).str("text")
				b.idle()
				if tc.alert {
					if got != tapChanged {
						t.Errorf("the phone shows %q, want %q", got, tapChanged)
					}
					b.mustAlert(t, "changed a message of the broker")
				} else {
					b.mustNoAlert(t)
				}
				if text, buttons := b.edits(); len(text)+len(buttons) != 0 || b.done.Load() != 0 {
					t.Errorf("done %d times, edits %+v %+v, want none", b.done.Load(), text, buttons)
				}
			})
		})
	}
}

// TestLateTapsGiveNoAlert: the broker's own edits and a button that ended
// are no change by someone else. That holds for a tap on the older of two
// answers that came quickly one after the other, for a tap while the edit
// is on its way or after it, and for a tap that comes after a restart.
func TestLateTapsGiveNoAlert(t *testing.T) {
	eachButton(t, func(t *testing.T, b *buttonEnv) {
		stop := b.run(t, (&stubCore{}).answer)
		releaseText, releaseButtons := b.f.hold("editMessageText"), b.f.hold("editMessageReplyMarkup")
		defer releaseText()
		defer releaseButtons()
		b.f.message(approverID, approverID, "private", b.command)
		b.f.message(approverID, approverID, "private", b.command)
		answers := b.f.waitCalls("sendMessage", 2)
		older, newest := answers[0], answers[1]
		b.f.waitCalls("editMessageReplyMarkup", 1)
		b.lateTaps(t, older.MsgID, older.buttonData()[0])
		b.press(t, newest.MsgID, newest.buttonData()[0], b.worked)
		b.f.waitCalls("editMessageText", 1)
		b.lateTaps(t, newest.MsgID, newest.buttonData()[0])
		releaseText()
		releaseButtons()
		b.idle()
		b.lateTaps(t, newest.MsgID, newest.buttonData()[0])
		b.mustNoAlert(t)
		if n := b.done.Load(); n != 1 {
			t.Errorf("done %d times, want 1", n)
		}

		_ = stop()
		after := newButtonEnv(t, b.f, b.command)
		after.run(t, (&stubCore{}).answer)
		msg, data := after.ask(t)
		for _, c := range answers {
			after.lateTaps(t, c.MsgID, c.buttonData()[0])
		}
		after.press(t, msg, data, after.worked)
		after.mustNoAlert(t)
	})
}

// TestGrantsNotSent: when the answer to a second /grants does not go out,
// the button of the first still counts, so it stays.
func TestGrantsNotSent(t *testing.T) {
	b := newButtonEnv(t, newFake(t), "/grants")
	b.run(t, (&stubCore{}).answer)
	msg, data := b.ask(t)
	b.f.reply("sendMessage", 400, `{"ok":false,"error_code":400,"description":"made-up"}`)
	b.f.message(approverID, approverID, "private", "/grants")
	b.f.waitCalls("sendMessage", 2)
	b.idle()
	if !b.hasButton(msg) {
		t.Error("the button is gone")
	}
	b.press(t, msg, data, b.worked)
}
