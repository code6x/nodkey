package telegram

// Tests of /pause and /resume (DESIGN.md section 8, "The pause").

import (
	"strings"
	"sync"
	"testing"

	"github.com/code6x/nodkey/internal/audit"
)

// fakePause is a broker that can be paused.
type fakePause struct {
	mu      sync.Mutex
	on      bool
	paused  []int64 // who paused
	resumed []int64
}

func (p *fakePause) set(a *Approver) {
	a.pause = func(user int64) string {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.paused = append(p.paused, user)
		if p.on {
			return "paused already"
		}
		p.on = true
		return ""
	}
	a.resume = func(user int64) string {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.resumed = append(p.resumed, user)
		p.on = false
		return "Resumed."
	}
	a.paused = func() (string, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if !p.on {
			return "", false
		}
		return " since noon", true
	}
}

func (p *fakePause) counts() (paused, resumed int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.paused), len(p.resumed)
}

// settle waits until every update so far was handled. Updates go in order.
func settle(e *testEnv) { e.f.waitHandled(e.f.tap(goodTap(1, "x"))) }

// resumeAsk sends /resume, and returns the message and the button data of
// its answer, which is the message n.
func resumeAsk(t *testing.T, e *testEnv, n int) (int64, string) {
	t.Helper()
	e.f.message(approverID, approverID, "private", "/resume")
	c := e.f.waitCalls("sendMessage", n)[n-1]
	data := c.buttonData()
	if len(data) != 1 || !strings.HasPrefix(data[0], dataResume) || !validRequestID(data[0][2:]) ||
		!strings.Contains(c.str("text"), "The broker is paused since noon.") {
		t.Fatalf("the answer to /resume: %s", c.Raw)
	}
	settle(e)
	return c.MsgID, data[0]
}

// TestPauseCommand: /pause from the approver in the private chat pauses,
// in every way a person may type it, and as often as they like. Strangers,
// other chats, bots and other text do not.
func TestPauseCommand(t *testing.T) {
	e := newEnv(t)
	var p fakePause
	p.set(e.a)
	e.run(t, (&stubCore{}).answer)
	e.f.message(approverID+1, approverID+1, "private", "/pause")
	e.f.message(approverID+1, approverID, "private", "/pause")
	e.f.message(approverID, noticeChatID, "group", "/pause")
	e.f.bot(approverID, "/pause")
	for _, s := range []string{"pause", "please /pause", "/paused", "/", " ", "/grants"} {
		e.f.message(approverID, approverID, "private", s)
	}
	settle(e)
	if n, _ := p.counts(); n != 0 {
		t.Fatalf("paused %d times, want 0", n)
	}
	good := []string{"/pause", "/PAUSE", " /pause now, please", "/pause@somebot", "/pause\n"}
	for range 4 {
		for _, s := range good {
			e.f.message(approverID, approverID, "private", s)
		}
	}
	settle(e)
	if n, _ := p.counts(); n != 4*len(good) {
		t.Errorf("paused %d times, want %d", n, 4*len(good))
	}
	// The first got no answer here (the broker sends an alert), and the
	// answers have a limit.
	if n := len(e.f.callsOf("sendMessage")); n != PauseRepliesPerMinute {
		t.Errorf("%d answers, want %d", n, PauseRepliesPerMinute)
	}
}

// TestResumeButton: /resume alone does not resume. Only a press of the
// first approver, on the newest answer, with its data, does, once.
func TestResumeButton(t *testing.T) {
	e := newEnv(t)
	var p fakePause
	p.set(e.a)
	e.run(t, (&stubCore{}).answer)
	e.f.message(approverID, approverID, "private", "/resume")
	if got := e.f.waitCalls("sendMessage", 1)[0]; got.str("text") != "The broker is not paused." || got.has("reply_markup") {
		t.Errorf("/resume while not paused: %s", got.Raw)
	}
	e.f.message(approverID, approverID, "private", "/pause")
	settle(e)
	oldMsg, oldData := resumeAsk(t, e, 2)
	msg, data := resumeAsk(t, e, 3)
	e.taps.mu.Lock()
	e.taps.taps = nil
	e.taps.mu.Unlock()
	refused := []struct {
		spec  tapSpec
		cause audit.TapCause
	}{
		{tapSpec{from: approverID + 1, chatID: approverID, chatType: "private", msgID: msg, data: data}, audit.TapOtherUser},
		{tapSpec{from: approverID, chatID: noticeChatID, chatType: "group", msgID: msg, data: data}, audit.TapOtherChat},
		{tapSpec{from: approverID, inline: true, data: data}, audit.TapInlineMessage},
		{goodTap(oldMsg, dataResume+"short"), audit.TapBadData},
		{goodTap(oldMsg, dataResume+newAllKey()), audit.TapUnknownRequest},
		{goodTap(oldMsg, dataRevokeAll+data[2:]), audit.TapUnknownRequest},
		{goodTap(oldMsg, oldData), audit.TapUnknownRequest},
		{goodTap(oldMsg, data), audit.TapWrongMessage},
	}
	e.a.revokeAll = func() (int, error) { t.Error("a Resume value ended the grants"); return 0, nil }
	for i, r := range refused {
		want := tapRefused
		if r.spec.from != approverID {
			want = ""
		}
		if got := e.f.waitAnswer(e.f.tap(r.spec)).str("text"); got != want {
			t.Errorf("press %d: answer %q, want %q", i, got, want)
		}
	}
	settle(e)
	if _, n := p.counts(); n != 0 {
		t.Fatal("a refused press resumed")
	}
	taps := e.taps.all()
	for i, r := range refused {
		if i >= len(taps) || taps[i].Cause != r.cause {
			t.Fatalf("press %d: reports %+v, want cause %s", i, taps, r.cause)
		}
	}

	// A new /pause ends the button.
	e.f.message(approverID, approverID, "private", "/pause")
	if got := e.f.waitAnswer(e.f.tap(goodTap(msg, data))).str("text"); got != tapRefused {
		t.Errorf("a press after a new /pause: %q", got)
	}
	msg, data = resumeAsk(t, e, 5) // 4 is "paused already"
	if got := e.f.waitAnswer(e.f.tap(goodTap(msg, data))).str("text"); got != "Resumed." {
		t.Errorf("the good press: %q", got)
	}
	if got := e.f.waitAnswer(e.f.tap(goodTap(msg, data))).str("text"); got != tapRefused {
		t.Errorf("a second press: %q", got)
	}
	if _, n := p.counts(); n != 1 {
		t.Errorf("resumed %d times, want 1", n)
	}
}

// TestResumeOnAChangedMessage: a press on a message that someone else with
// the bot token changed does not resume, whatever changed, and it uses up
// the button. An alert says so.
func TestResumeOnAChangedMessage(t *testing.T) {
	other := map[string]any{}
	for name, change := range map[string]func(f *fakeTelegram, msg int64, data string){
		"text": func(f *fakeTelegram, msg int64, _ string) { f.editByOther(msg, nil, true) },
		"button": func(f *fakeTelegram, msg int64, data string) {
			other["inline_keyboard"] = [][]map[string]string{{{"text": "Keep it paused", "callback_data": data}}}
			f.editByOther(msg, other, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			p := fakePause{on: true}
			p.set(e.a)
			e.run(t, (&stubCore{}).answer)
			msg, data := resumeAsk(t, e, 1)
			change(e.f, msg, data)
			for i, want := range []string{tapChanged + " Send /resume again.", tapRefused} {
				if got := e.f.waitAnswer(e.f.tap(goodTap(msg, data))).str("text"); got != want {
					t.Errorf("press %d: %q, want %q", i+1, got, want)
				}
			}
			if got := e.f.waitCalls("sendMessage", 2)[1].str("text"); !strings.Contains(got, "changed the message with the Resume button") {
				t.Errorf("the alert: %q", got)
			}
			if _, n := p.counts(); n != 0 {
				t.Error("a press on a changed message resumed")
			}
			// The message stays: it shows what they did.
			settle(e)
			if n := len(e.f.callsOf("editMessageText")) + len(e.f.callsOf("editMessageReplyMarkup")); n != 0 {
				t.Errorf("%d edits of the changed message, want 0", n)
			}
		})
	}
}

// TestResumeAnswerNotSent: when the answer to a second /resume may not
// have reached the phone, the button of the first counts no more, and it
// goes.
func TestResumeAnswerNotSent(t *testing.T) {
	e := newEnv(t)
	p := fakePause{on: true}
	p.set(e.a)
	e.run(t, (&stubCore{}).answer)
	msg, data := resumeAsk(t, e, 1)
	e.f.reply("sendMessage", 400, `{"ok":false,"error_code":400,"description":"made-up"}`)
	e.f.message(approverID, approverID, "private", "/resume")
	if got := e.f.waitAnswer(e.f.tap(goodTap(msg, data))).str("text"); got != tapRefused {
		t.Errorf("a press on the first answer: %q", got)
	}
	if _, n := p.counts(); n != 0 {
		t.Error("an old button resumed")
	}
	e.f.waitFor("the end of the old button", func() bool { return emptyMarkup(e.f.messages[msg].markup) })
}

// TestPauseEndsResumeButton: a /pause of any approver ends the button of
// the answer to /resume, and removes it. The text stays.
func TestPauseEndsResumeButton(t *testing.T) {
	b := newButtonEnv(t, newFake(t), "/resume")
	b.run(t, (&stubCore{}).answer)
	msg, data := b.ask(t)
	b.f.message(secondID, secondID, "private", "/pause")
	b.waitNoButton(msg)
	b.press(t, msg, data, tapRefused)
	b.idle()
	if text, buttons := b.edits(); len(text) != 0 || len(buttons) != 1 || b.done.Load() != 0 {
		t.Errorf("edits %+v and %+v, resumed %d times; want one edit of the buttons only", text, buttons, b.done.Load())
	}
	b.mustNoAlert(t)
}

// TestTeamPause: every approver may pause, and only the first may resume.
func TestTeamPause(t *testing.T) {
	e := newEnvWithConfig(t, newFake(t), twoApprovers())
	var p fakePause
	p.set(e.a)
	e.run(t, (&stubCore{}).answer)
	e.f.message(secondID, secondID, "private", "/pause")
	e.f.message(secondID, secondID, "private", "/resume")
	c := e.f.waitCalls("sendMessage", 1)[0]
	if c.num("chat_id") != secondID || c.has("reply_markup") || !strings.HasPrefix(c.str("text"), "Still paused. Only ") {
		t.Errorf("/resume of the second approver: %s", c.Raw)
	}
	msg, data := resumeAsk(t, e, 2)
	if got := e.f.waitAnswer(e.f.tap(tapAs(secondID, msg, data))).str("text"); got != tapRefused {
		t.Errorf("a press of the second approver: %q", got)
	}
	if n, r := p.counts(); n != 1 || r != 0 || p.paused[0] != secondID {
		t.Errorf("paused by %v, resumed %d times", p.paused, r)
	}
	if got := e.f.waitAnswer(e.f.tap(goodTap(msg, data))).str("text"); got != "Resumed." {
		t.Errorf("the press of the first approver: %q", got)
	}
}

// TestGrantsShowsThePause: the answer to /grants says that the broker is
// paused.
func TestGrantsShowsThePause(t *testing.T) {
	e := newEnv(t)
	p := fakePause{on: true}
	p.set(e.a)
	e.a.SetGrantSource(testGrants)
	e.run(t, (&stubCore{}).answer)
	e.f.message(approverID, approverID, "private", "/grants")
	if got := e.f.waitCalls("sendMessage", 1)[0].str("text"); !strings.Contains(got, "⏸ The broker is paused since noon: it refuses every request.") {
		t.Errorf("/grants: %q", got)
	}
}
