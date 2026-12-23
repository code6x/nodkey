package telegram

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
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
		{goodTap(msg, dataRevokeAll+"short"), audit.TapBadData},
		{goodTap(msg, dataRevokeAll+other), audit.TapUnknownRequest},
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
