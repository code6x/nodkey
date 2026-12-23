package telegram

// Tests of more than one approver ([telegram] user_ids, DESIGN.md section
// 7): each approver gets the request in its own private chat, the first
// valid tap decides, the other messages say who decided, and the checks of
// a tap hold for each approver. They use the real core and a fake
// Telegram server.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// secondID is a made-up Telegram ID of a second approver. otherUserID is
// not an approver.
const secondID int64 = 7000005

// twoApprovers is testTelegramConfig with a second approver, named "Bea".
// The first has no name, so it is shown by its user ID.
func twoApprovers() config.Telegram {
	c := testTelegramConfig()
	c.List = &config.ApproverList{UserIDs: []int64{approverID, secondID}, Names: map[int64]string{secondID: "Bea"}}
	return c
}

// newEnvWithConfig is newEnvFor with the [telegram] section c.
func newEnvWithConfig(t *testing.T, f *fakeTelegram, c config.Telegram) *testEnv {
	t.Helper()
	e := &testEnv{f: f, logs: &syncBuffer{}, sleeps: &sleepLog{}, taps: &tapLog{}}
	logger := slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	read := func(string) ([]byte, error) { return []byte(f.token + "\n"), nil }
	a, err := newApprover(c, Options{Logger: logger, ForeignTap: e.taps.add}, read, f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	a.api.timeout = 3 * time.Second
	a.api.pollTimeout = 5 * time.Second
	a.api.sleep = e.sleeps.sleep
	e.a = a
	return e
}

// newTeamCoreEnv is newCoreEnv with two approvers.
func newTeamCoreEnv(t *testing.T, f *fakeTelegram) *coreEnv {
	t.Helper()
	e := newEnvWithConfig(t, f, twoApprovers())
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	e.a.api.base = srv.URL
	clock := approvaltest.NewClock(noon)
	cfg := coreConfig()
	cfg.Telegram = twoApprovers()
	core, err := approval.New(cfg, e.a, approval.Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ce := &coreEnv{testEnv: e, clock: clock, core: core, runErr: make(chan error, 1), stop: cancel, srv: srv}
	polls := len(f.callsOf("getUpdates"))
	go func() { ce.runErr <- core.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-ce.runErr:
		case <-time.After(waitLimit):
			t.Error("the core's Run did not return")
		}
	})
	f.waitCalls("getUpdates", polls+1)
	return ce
}

// teamAsked waits for the n-th request (counted from 1) to wait for an
// answer, and returns its ID and its message to each approver, by chat.
func (ce *coreEnv) teamAsked(t *testing.T, n int) (string, map[int64]int64) {
	t.Helper()
	ce.waitTimers(t, 1)
	var id string
	msgs := map[int64]int64{}
	for _, c := range ce.f.callsOf("sendMessage") {
		if c.num("chat_id") <= 0 || !validRequestID(c.requestID()) {
			continue
		}
		if c.requestID() != id {
			n--
			id = c.requestID()
			msgs = map[int64]int64{}
		}
		if n == 0 {
			msgs[c.num("chat_id")] = c.MsgID
		}
	}
	if n > 0 {
		t.Fatalf("no request %d", n)
	}
	return id, msgs
}

// tapAs returns a press by user in its own private chat on message msgID.
func tapAs(user, msgID int64, data string) tapSpec {
	return tapSpec{from: user, chatID: user, chatType: "private", msgID: msgID, data: data}
}

// TestTeamRequestReachesEveryApprover: a request goes to the private chat
// of each approver. The second approver's tap decides; its message says
// "by you", and the first approver's message says "by Bea", and both lose
// their buttons. A late tap on the other message is a normal late tap: no
// alert.
func TestTeamRequestReachesEveryApprover(t *testing.T) {
	f := newFake(t)
	ce := newTeamCoreEnv(t, f)
	ch := ce.decide(secretsRequest("github-token"))
	id, msgs := ce.teamAsked(t, 1)
	if len(msgs) != 2 || msgs[approverID] == 0 || msgs[secondID] == 0 {
		t.Fatalf("messages %v, want one in the chat of each approver", msgs)
	}
	cb := f.tap(tapAs(secondID, msgs[secondID], dataWindow+id))
	r := waitResult(t, ch)
	if !r.Allowed || r.Answer != audit.AnswerApproveWindow || r.UserID != secondID {
		t.Fatalf("result %+v, want the second approver's approval", r)
	}
	if got := f.waitAnswer(cb).str("text"); got != tapCountedApprove {
		t.Errorf("the phone shows %q", got)
	}
	f.waitFor("the edits", func() bool { return len(f.callsOfLocked("editMessageText")) == 2 })
	for chat, want := range map[int64]string{
		secondID:   "👍 approved for 15 min by you at 12:00:00",
		approverID: "👍 approved for 15 min by Bea at 12:00:00",
	} {
		for _, c := range f.callsOf("editMessageText") {
			if c.num("chat_id") != chat {
				continue
			}
			if !strings.HasSuffix(c.str("text"), want) || c.field("reply_markup") != `{"inline_keyboard":[]}` {
				t.Errorf("edit in chat %d: %s; want the end %q and no buttons", chat, c.Raw, want)
			}
		}
	}
	// A late tap on the first approver's message, after the decision.
	late := f.tap(tapAs(approverID, msgs[approverID], dataDeny+id))
	if got := f.waitAnswer(late).str("text"); got != tapEnded {
		t.Errorf("a late tap shows %q, want %q", got, tapEnded)
	}
	f.waitHandled(late)
	for _, c := range f.callsOf("sendMessage") {
		if strings.Contains(c.str("text"), "⚠️") {
			t.Errorf("a late tap sent an alert: %s", c.Raw)
		}
	}
	if taps := ce.taps.all(); len(taps) != 1 || taps[0].Cause != audit.TapUnknownRequest || taps[0].UserID != approverID {
		t.Errorf("reports %+v, want one late tap of the first approver", taps)
	}
}

// TestTeamLateTapBeforeEdit: the second tap comes on the other message
// before End edited it. It does not count, it raises no alert, and the
// message gets the result.
func TestTeamLateTapBeforeEdit(t *testing.T) {
	f := newFake(t)
	ce := newTeamCoreEnv(t, f)
	release := f.hold("editMessageText")
	defer release()
	ch := ce.decide(secretsRequest("db-password"))
	id, msgs := ce.teamAsked(t, 1)
	f.tap(tapAs(approverID, msgs[approverID], dataDeny+id))
	r := waitResult(t, ch)
	if r.Allowed || r.Answer != audit.AnswerDeny || r.UserID != approverID {
		t.Fatalf("result %+v, want the first approver's Deny", r)
	}
	f.waitCalls("editMessageText", 2) // held: the messages still have their buttons
	late := f.tap(tapAs(secondID, msgs[secondID], dataOnce+id))
	if got := f.waitAnswer(late).str("text"); got != tapEnded {
		t.Errorf("the late tap shows %q, want %q", got, tapEnded)
	}
	release()
	f.waitHandled(late)
	for _, c := range f.callsOf("sendMessage") {
		if strings.Contains(c.str("text"), "⚠️") {
			t.Errorf("a late tap sent an alert: %s", c.Raw)
		}
	}
	var second []string
	for _, c := range f.callsOf("editMessageText") {
		if c.num("chat_id") == secondID {
			second = append(second, c.str("text"))
		}
	}
	if len(second) == 0 || !strings.HasSuffix(second[len(second)-1], "⛔ denied by 7000001 at 12:00:00") {
		t.Errorf("edits of the second message %q, want the Deny by the first approver's user ID", second)
	}
}

// TestTeamTapChecks: a tap from a user who is not listed, from another
// chat, or on another approver's message does not count. Then a valid tap
// still decides.
func TestTeamTapChecks(t *testing.T) {
	f := newFake(t)
	ce := newTeamCoreEnv(t, f)
	ch := ce.decide(secretsRequest("db-password"))
	id, msgs := ce.teamAsked(t, 1)
	for _, tc := range []struct {
		name string
		s    tapSpec
		want audit.TapCause
	}{
		{"user not listed", tapAs(otherUserID, msgs[approverID], dataOnce+id), audit.TapOtherUser},
		{"approver in another approver's chat",
			tapSpec{from: secondID, chatID: approverID, chatType: "private", msgID: msgs[approverID], data: dataOnce + id},
			audit.TapOtherChat},
		{"approver in a group", tapSpec{from: secondID, chatID: groupChatID, chatType: "supergroup",
			msgID: msgs[secondID], data: dataOnce + id}, audit.TapOtherChat},
		// The first approver's message number, in the second approver's
		// chat: no message of this request.
		{"another approver's message", tapAs(secondID, msgs[approverID], dataOnce+id), audit.TapWrongMessage},
	} {
		before := len(ce.taps.all())
		cb := f.tap(tc.s)
		f.waitAnswer(cb)
		f.waitHandled(cb)
		taps := ce.taps.all()
		if len(taps) != before+1 || taps[before].Cause != tc.want {
			t.Errorf("%s: reports %+v, want cause %s", tc.name, taps[before:], tc.want)
		}
	}
	select {
	case r := <-ch:
		t.Fatalf("a tap that must not count decided: %+v", r)
	default:
	}
	f.tap(tapAs(secondID, msgs[secondID], dataDeny+id))
	if r := waitResult(t, ch); r.Answer != audit.AnswerDeny || r.UserID != secondID {
		t.Errorf("result %+v, want the second approver's Deny", r)
	}
}

// TestTeamFailedSend: when the message cannot go to one approver (403:
// the person did not start the bot), the request goes on with the other,
// and Shown names the approver. When it goes to nobody, Ask fails and the
// core denies.
func TestTeamFailedSend(t *testing.T) {
	f := newFake(t)
	f.chatReplies = map[int64]fakeReply{secondID: {status: http.StatusForbidden,
		body: `{"ok":false,"error_code":403,"description":"Forbidden: bot can't initiate conversation with a user"}`}}
	ce := newTeamCoreEnv(t, f)
	ch := ce.decide(secretsRequest("db-password"))
	id, msgs := ce.teamAsked(t, 1)
	f.tap(tapAs(approverID, msgs[approverID], dataOnce+id))
	r := waitResult(t, ch)
	if !r.Allowed || r.UserID != approverID {
		t.Fatalf("result %+v, want the approval of the first approver", r)
	}
	var failed []int64
	for _, ev := range r.Events() {
		if fe, ok := ev.(audit.Failure); ok {
			if fe.Code != audit.CodeApproverFailed {
				t.Errorf("error entry %+v, want code approver_failed", fe)
			}
			failed = append(failed, fe.UserID)
		}
	}
	if !slices.Equal(failed, []int64{secondID}) {
		t.Errorf("error entries name %v, want the second approver", failed)
	}
	if !strings.Contains(ce.logs.String(), "user_id=7000005") {
		t.Errorf("the log does not name the approver:\n%s", ce.logs.String())
	}

	f.mu.Lock()
	f.chatReplies[approverID] = f.chatReplies[secondID]
	f.mu.Unlock()
	r = waitResult(t, ce.decide(secretsRequest("db-password")))
	if r.Allowed || r.Cause != audit.CauseError || r.ErrorCode != audit.CodeApproverFailed {
		t.Errorf("result %+v, want a deny with code approver_failed", r)
	}
}

// TestTeamAskAndWarnDirect checks the approver without the core: Ask names
// the first message that went out, and Warn sends the warning to each
// approver and returns one message.
func TestTeamAskAndWarnDirect(t *testing.T) {
	f := newFake(t)
	f.chatReplies = map[int64]fakeReply{approverID: {status: http.StatusForbidden,
		body: `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`}}
	e := newEnvWithConfig(t, f, twoApprovers())
	shown, err := e.a.Ask(context.Background(), secretsPrompt())
	if err != nil {
		t.Fatal(err)
	}
	if chat, _, _ := parseMessageID(shown.ID); chat != secondID || !slices.Equal(shown.Failed, []int64{approverID}) {
		t.Errorf("shown %+v, want the second approver's message and the first as failed", shown)
	}
	f.mu.Lock()
	delete(f.chatReplies, approverID)
	f.mu.Unlock()
	before := len(f.callsOf("sendMessage"))
	m, err := e.a.Warn(context.Background(), warningOf())
	if err != nil {
		t.Fatal(err)
	}
	var chats []int64
	for _, c := range f.callsOf("sendMessage")[before:] {
		chats = append(chats, c.num("chat_id"))
	}
	slices.Sort(chats)
	if !slices.Equal(chats, []int64{approverID, secondID}) {
		t.Errorf("the warning went to %v, want both approvers", chats)
	}
	if chat, _, _ := parseMessageID(m); chat != approverID {
		t.Errorf("Warn returned %s, want the first approver's message", m)
	}
}

// TestTeamAlertsAndNotices: an alert goes to every approver; a notice goes
// to the notice chat only, as one message.
func TestTeamAlertsAndNotices(t *testing.T) {
	f := newFake(t)
	e := newEnvWithConfig(t, f, twoApprovers())
	if err := e.a.Alert(context.Background(), "the audit log has a torn line"); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Inform(context.Background(), "a client runs another version"); err != nil {
		t.Fatal(err)
	}
	var alerts, notices []int64
	for _, c := range f.callsOf("sendMessage") {
		if strings.Contains(c.str("text"), "torn line") {
			alerts = append(alerts, c.num("chat_id"))
		} else {
			notices = append(notices, c.num("chat_id"))
		}
	}
	slices.Sort(alerts)
	if !slices.Equal(alerts, []int64{approverID, secondID}) {
		t.Errorf("the alert went to %v, want each approver", alerts)
	}
	if !slices.Equal(notices, []int64{noticeChatID}) {
		t.Errorf("the notice went to %v, want only the notice chat", notices)
	}
	// One approver cannot get it: the other still does, and Alert works.
	f.chatReplies = map[int64]fakeReply{secondID: {status: http.StatusForbidden, body: `{"ok":false,"error_code":403,"description":"Forbidden"}`}}
	if err := e.a.Alert(context.Background(), "again"); err != nil {
		t.Errorf("Alert with one approver reached: %v", err)
	}
	f.chatReplies[approverID] = f.chatReplies[secondID]
	if err := e.a.Alert(context.Background(), "nobody"); err == nil {
		t.Error("Alert that reached nobody did not fail")
	}
}

// TestTeamRefusedTapBudgetPerApprover: the refused taps of one approver
// cannot use up the reports of the other.
func TestTeamRefusedTapBudgetPerApprover(t *testing.T) {
	f := newFake(t)
	e := newEnvWithConfig(t, f, twoApprovers())
	core := &stubCore{}
	e.run(t, core.answer)
	var last string
	for range refusedTapsPerMinute + 3 {
		last = f.tap(tapAs(approverID, 900, "bad data"))
	}
	f.waitHandled(last)
	cb := f.tap(tapAs(secondID, 901, "bad data"))
	f.waitHandled(cb)
	var first, second int
	for _, tap := range e.taps.all() {
		switch tap.UserID {
		case approverID:
			first++
		case secondID:
			second++
		}
	}
	if first != refusedTapsPerMinute || second != 1 {
		t.Errorf("reports: %d of the first approver, %d of the second; want %d and 1", first, second, refusedTapsPerMinute)
	}
}

// TestTeamGrantsCommand: /grants works for each approver and answers in
// the chat of who asked. It gets no answer from a user who is not
// listed, or in a group.
func TestTeamGrantsCommand(t *testing.T) {
	f := newFake(t)
	e := newEnvWithConfig(t, f, twoApprovers())
	e.a.SetGrantSource(func() []approval.GrantInfo { return nil })
	core := &stubCore{}
	e.run(t, core.answer)
	send := func(from, chat int64, chatType string) {
		f.mu.Lock()
		f.addUpdateLocked(map[string]any{"message": map[string]any{
			"message_id": 77, "date": 1, "text": "/grants",
			"from": map[string]any{"id": from, "is_bot": false, "first_name": "Test"},
			"chat": map[string]any{"id": chat, "type": chatType},
		}})
		f.mu.Unlock()
	}
	send(otherUserID, otherUserID, "private")
	send(secondID, groupChatID, "supergroup")
	send(secondID, secondID, "private")
	send(approverID, approverID, "private")
	f.waitCalls("sendMessage", 2)
	time.Sleep(50 * time.Millisecond) // a wrong third answer would come now
	got := f.callsOf("sendMessage")
	if len(got) != 2 || got[0].num("chat_id") != secondID || got[1].num("chat_id") != approverID {
		var chats []int64
		for _, c := range got {
			chats = append(chats, c.num("chat_id"))
		}
		t.Errorf("/grants answered in %v, want the second, then the first approver's chat", chats)
	}
}

// TestTeamRevokeOnOwnMessage: a started scheduled grant shows
// Revoke on every approver's message; the second approver's Revoke on its
// own message ends it, and the others show who revoked.
func TestTeamRevokeOnOwnMessage(t *testing.T) {
	f := newFake(t)
	ce := newTeamCoreEnv(t, f)
	var ended []audit.GrantEnded
	endedCh := make(chan struct{}, 1)
	ce.core.OnGrantEnded(func(ev audit.GrantEnded) { ended = append(ended, ev); endedCh <- struct{}{} })
	ch := ce.decide(&approval.Request{
		Client: "laptop", Kind: audit.KindPreapprove, Secrets: []string{"github-token"}, Uses: 2,
		NotBefore: noon, NotAfter: noon.Add(time.Hour), Claim: approval.Claim{Reason: "job nightly-backup"},
	})
	id, msgs := ce.teamAsked(t, 1)
	f.tap(tapAs(approverID, msgs[approverID], dataOnce+id))
	r := waitResult(t, ch)
	if !r.Allowed {
		t.Fatalf("result %+v, want approved", r)
	}
	r.StartGrants()
	f.waitFor("the Revoke buttons", func() bool {
		n := 0
		for _, c := range f.callsOfLocked("editMessageText") {
			if strings.Contains(c.field("reply_markup"), dataRevoke) {
				n++
			}
		}
		return n == 2
	})
	cb := f.tap(tapAs(secondID, msgs[secondID], dataRevoke+id))
	if got := f.waitAnswer(cb).str("text"); got != tapCountedRevoke {
		t.Errorf("the phone shows %q, want %q", got, tapCountedRevoke)
	}
	select {
	case <-endedCh:
	case <-time.After(waitLimit):
		t.Fatal("the grant did not end")
	}
	if len(ended) != 1 || ended[0].Cause != audit.EndRevoked || ended[0].UserID != secondID {
		t.Errorf("grant_ended %+v, want cause revoked by the second approver", ended)
	}
	f.waitFor("the end of the grant", func() bool {
		n := 0
		for _, c := range f.callsOfLocked("editMessageText") {
			if strings.Contains(c.str("text"), "revoked by") {
				n++
			}
		}
		return n == 2
	})
	for _, c := range f.callsOf("editMessageText") {
		text := c.str("text")
		if !strings.Contains(text, "revoked by") {
			continue
		}
		want := "revoked by Bea"
		if c.num("chat_id") == secondID {
			want = "revoked by you"
		}
		if !strings.Contains(text, want) {
			t.Errorf("end in chat %d: %q, want %q", c.num("chat_id"), text, want)
		}
	}
}

// TestTeamApproverListMustBeValid: New refuses a list of approvers that
// LoadBroker would refuse.
func TestTeamApproverListMustBeValid(t *testing.T) {
	read := func(string) ([]byte, error) { return []byte(newCanaryToken(t) + "\n"), nil }
	for name, ids := range map[string][]int64{
		"twice":         {approverID, approverID},
		"zero":          {approverID, 0},
		"first differs": {secondID, approverID},
		"too many":      {approverID, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},
	} {
		c := testTelegramConfig()
		c.List = &config.ApproverList{UserIDs: ids}
		if _, err := newApprover(c, Options{}, read, "http://192.0.2.1"); err == nil {
			t.Errorf("%s: New took the list %v", name, ids)
		}
	}
	if _, err := newApprover(twoApprovers(), Options{}, read, "http://192.0.2.1"); err != nil {
		t.Errorf("New refused two approvers: %v", err)
	}
}

// TestTeamRenewOnOwnMessage: the Renew of the second approver, on the
// warning in its own chat, reaches the core as an answer on the warning
// that the core knows, from the second approver.
func TestTeamRenewOnOwnMessage(t *testing.T) {
	f := newFake(t)
	e := newEnvWithConfig(t, f, twoApprovers())
	core := &stubCore{}
	e.run(t, core.answer)
	m, err := e.a.Warn(context.Background(), warningOf())
	if err != nil {
		t.Fatal(err)
	}
	var mine int64
	for _, c := range f.callsOf("sendMessage") {
		if c.num("chat_id") == secondID {
			mine = c.MsgID
		}
	}
	cb := f.tap(tapAs(secondID, mine, dataRenew+warningOf().RequestID))
	f.waitAnswer(cb)
	got := core.all()
	if len(got) != 1 || got[0].Message != m || got[0].UserID != secondID || got[0].Action != audit.AnswerRenew {
		t.Errorf("answers %+v, want the second approver's Renew on %s", got, m)
	}
}

// TestTeamEarlyTapWhileSending: a tap on the message of one approver while
// the message to the other is still being sent is too early: it does not
// count, it is not reported, and a tap after that counts.
func TestTeamEarlyTapWhileSending(t *testing.T) {
	f := newFake(t)
	ce := newTeamCoreEnv(t, f)
	// The message to the second approver waits until slow is closed.
	slow := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"chat_id":7000005`) {
				<-slow
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		select {
		case <-slow:
		default:
			close(slow)
		}
	})
	ce.a.api.base = srv.URL
	ch := ce.decide(secretsRequest("db-password"))
	var first fakeCall
	f.waitFor("the first message", func() bool {
		for _, c := range f.callsOfLocked("sendMessage") {
			if c.num("chat_id") == approverID {
				first = c
				return true
			}
		}
		return false
	})
	id := first.requestID()
	// The answer of the first send is in: its message is known.
	deadline := time.Now().Add(waitLimit)
	for {
		if _, known := ce.a.lookup(messageID(approverID, first.MsgID)); known {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first message was not remembered")
		}
		time.Sleep(time.Millisecond)
	}
	cb := f.tap(tapAs(approverID, first.MsgID, dataOnce+id))
	if got := f.waitAnswer(cb).str("text"); got != tapTooEarly {
		t.Errorf("the phone shows %q, want %q", got, tapTooEarly)
	}
	f.waitHandled(cb)
	if taps := ce.taps.all(); len(taps) != 0 {
		t.Errorf("reports %+v, want none", taps)
	}
	close(slow)
	ce.waitTimers(t, 1)
	f.tap(tapAs(approverID, first.MsgID, dataOnce+id))
	if r := waitResult(t, ch); !r.Allowed || r.UserID != approverID {
		t.Errorf("result %+v, want the first approver's approval", r)
	}
}

// TestResultLineFitsWithLongestName: with the longest name that the
// config allows (16 units), the result still fits the room that a message
// keeps for it (bodyLimit).
func TestResultLineFitsWithLongestName(t *testing.T) {
	name := strings.Repeat("Ж", 16)
	at := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	prompts := map[string]approval.Prompt{
		"secrets": secretsPrompt(), "preapprove": preapprovePrompt(), "standing": standingPrompt(),
		"ssh grant": sshGrantPrompt(), "login": webPreapprovePrompt(),
	}
	for pname, p := range prompts {
		p.Uses = 999
		for _, e := range []approval.Ending{
			{Answer: audit.AnswerApproveOnce, At: at},
			{Answer: audit.AnswerApproveWindow, WindowMinutes: 480, At: at},
			{Answer: audit.AnswerDeny, At: at},
			{Answer: audit.AnswerApproveOnce, At: at, Approved: at, GrantEnd: audit.EndRevoked, UsesLeft: 999},
			{Answer: audit.AnswerApproveOnce, At: at, Approved: at, GrantEnd: audit.EndConfig, UsesLeft: 999},
		} {
			if e.GrantEnd != "" && !p.Kind.IsPreapprove() {
				continue // only a scheduled grant ends so
			}
			res := resultLineBy(p, e, name, name)
			if n, room := utf16Len("\n"+res), maxTextUnits-bodyLimit(p); n > room {
				t.Errorf("%s, %+v: result of %d units, room %d: %q", pname, e, n, room, res)
			}
		}
	}
}

// TestTeamUnknownMessageLosesButtons: a tap on a message in an approver's
// own chat that the broker does not know (a send that ran out of time but
// went out) does not count, and the message loses its buttons.
func TestTeamUnknownMessageLosesButtons(t *testing.T) {
	f := newFake(t)
	ce := newTeamCoreEnv(t, f)
	ch := ce.decide(secretsRequest("db-password"))
	id, _ := ce.teamAsked(t, 1)
	cb := f.tap(tapAs(secondID, 9999, dataOnce+id))
	f.waitAnswer(cb)
	f.waitHandled(cb)
	marks := f.callsOf("editMessageReplyMarkup")
	if len(marks) != 1 || marks[0].num("message_id") != 9999 || marks[0].num("chat_id") != secondID {
		t.Errorf("button removals %+v, want one of the unknown message", marks)
	}
	if taps := ce.taps.all(); len(taps) != 1 || taps[0].Cause != audit.TapWrongMessage {
		t.Errorf("reports %+v, want one wrong_message", taps)
	}
	select {
	case r := <-ch:
		t.Fatalf("the tap decided: %+v", r)
	default:
	}
}

// TestUnreached: the approvers to whom Telegram says the bot cannot write
// are in the list, in the order of the config. A limit, an error of
// Telegram and a good answer are not. No message goes out.
func TestUnreached(t *testing.T) {
	forbidden := fakeReply{http.StatusForbidden, `{"ok":false,"error_code":403,"description":"Forbidden: bot can't initiate conversation with a user"}`}
	notFound := fakeReply{http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`}
	limited := fakeReply{http.StatusTooManyRequests, `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`}
	page400 := fakeReply{http.StatusBadRequest, "<html>400</html>"}
	page403 := fakeReply{http.StatusForbidden, "<html>403</html>"}
	down := fakeReply{http.StatusBadGateway, `{"ok":false,"error_code":502,"description":"Bad Gateway"}`}
	for _, c := range []struct {
		name    string
		replies map[int64]fakeReply
		want    []int64
	}{
		{"all reached", nil, nil},
		{"one never sent /start", map[int64]fakeReply{secondID: forbidden}, []int64{secondID}},
		{"nobody", map[int64]fakeReply{approverID: notFound, secondID: forbidden, cemID: forbidden}, []int64{approverID, secondID, cemID}},
		{"no clear answer", map[int64]fakeReply{approverID: limited, secondID: down, cemID: forbidden}, []int64{cemID}},
		{"a page that is not from Telegram", map[int64]fakeReply{approverID: page400, secondID: page403}, nil},
		{"an answer without a code", map[int64]fakeReply{approverID: {http.StatusForbidden, "{}"}, secondID: {http.StatusForbidden, `{"ok":false}`}, cemID: {http.StatusForbidden, "null"}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t)
			e := newEnvWithConfig(t, f, threeNamed())
			f.mu.Lock()
			f.chatReplies = c.replies
			f.mu.Unlock()
			if got := e.a.Unreached(context.Background()); !slices.Equal(got, c.want) {
				t.Errorf("unreached %v, want %v", got, c.want)
			}
			if n, m := len(f.callsOf("sendChatAction")), len(f.callsOf("sendMessage")); n != 3 || m != 0 {
				t.Errorf("%d chat actions and %d messages, want 3 and 0", n, m)
			}
			if strings.Contains(e.logs.String(), f.token) {
				t.Error("the token leaked")
			}
		})
	}
}
