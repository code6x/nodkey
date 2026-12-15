package telegram

// Tests of a group chat for the requests of an [access.*] block
// (request_chat_id, issue #265), with the real core and a fake Telegram
// server. Ana is approverID, Bea secondID and Cem cemID; the team block
// (Bea and Cem) has the request chat groupChat. All IDs are made up.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

const (
	groupChat  int64 = -1002222222222
	otherGroup int64 = -1003333333333
	// strangerID is a member of the group who is no approver, such as one
	// who joined later.
	strangerID int64 = 7000009
)

// groupConfig is blockConfig, and the team block (github-token, Bea and
// Cem) sends its requests to groupChat.
func groupConfig() *config.Broker {
	cfg := blockConfig()
	s := cfg.Secrets["github-token"]
	s.Access[0].RequestChatID = groupChat
	cfg.Secrets["github-token"] = s
	return cfg
}

// newCoreEnvWith starts the core with cfg.
func newCoreEnvWith(t *testing.T, f *fakeTelegram, cfg *config.Broker) *coreEnv {
	t.Helper()
	e := newEnvWithConfig(t, f, cfg.Telegram)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	e.a.api.base = srv.URL
	clock := approvaltest.NewClock(noon)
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

// groupTap is a press by user in the request chat on message msgID.
func groupTap(user, msgID int64, data string) tapSpec {
	return tapSpec{from: user, chatID: groupChat, chatType: "supergroup", msgID: msgID, data: data}
}

// groupMessages returns the request messages that went to groupChat.
func groupMessages(f *fakeTelegram) []fakeCall {
	var out []fakeCall
	for _, c := range f.callsOf("sendMessage") {
		if c.num("chat_id") == groupChat && validRequestID(c.requestID()) {
			out = append(out, c)
		}
	}
	return out
}

// TestGroupOneMessage: a request of the team's secret goes as one message
// to the group, and to no private chat. It names whose taps count. Cem's
// tap decides; the message then says "by Cem", never "you", and loses its
// buttons. Cem's second tap gets "already counted"; Bea's late tap is a
// normal late tap. The decision entry names the chat and Cem.
func TestGroupOneMessage(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	msgs := groupMessages(f)
	if len(msgs) != 1 {
		t.Fatalf("%d messages to the group, want 1", len(msgs))
	}
	for _, c := range f.callsOf("sendMessage") {
		if c.num("chat_id") > 0 {
			t.Errorf("a private message: %s", c.Raw)
		}
	}
	m := msgs[0]
	id := m.requestID()
	if !strings.Contains(m.str("text"), "✅ approvers: Bea or Cem; only their taps count") {
		t.Errorf("the message does not name whose taps count:\n%s", m.str("text"))
	}
	cb := f.tap(groupTap(cemID, m.MsgID, dataOnce+id))
	if got := f.waitAnswer(cb).str("text"); got != tapCountedApprove {
		t.Errorf("Cem's popup %q", got)
	}
	r := waitResult(t, ch)
	if !r.Allowed || r.UserID != cemID || r.ChatID != groupChat {
		t.Fatalf("result %+v, want Cem's approval in the group", r)
	}
	f.waitFor("the edit", func() bool { return len(f.callsOfLocked("editMessageText")) == 1 })
	edit := f.callsOf("editMessageText")[0]
	if edit.num("chat_id") != groupChat || edit.num("message_id") != m.MsgID ||
		!strings.Contains(edit.str("text"), "approved once by Cem") || strings.Contains(edit.str("text"), "you") ||
		!emptyMarkup([]byte(edit.field("reply_markup"))) {
		t.Errorf("the edit %s", edit.Raw)
	}
	again := f.tap(groupTap(cemID, m.MsgID, dataOnce+id))
	if got := f.waitAnswer(again).str("text"); got != tapAlreadyCounted {
		t.Errorf("Cem's second popup %q, want %q", got, tapAlreadyCounted)
	}
	late := f.tap(groupTap(secondID, m.MsgID, dataDeny+id))
	if got := f.waitAnswer(late).str("text"); got != tapEnded {
		t.Errorf("Bea's late popup %q, want %q", got, tapEnded)
	}
	var found bool
	for _, ev := range r.Events() {
		if d, ok := ev.(audit.Decision); ok {
			found = true
			if d.ChatID != groupChat || d.UserID != cemID {
				t.Errorf("decision entry %+v, want chat %d and user %d", d, groupChat, cemID)
			}
		}
	}
	if !found {
		t.Error("no decision entry")
	}
}

// TestGroupTapGate: taps that must not count on the group message. Each is
// ignored, logged as foreign_tap with its user_id and its cause, and the
// request still waits. Then the tap of an approver of the block counts.
func TestGroupTapGate(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	id := m.requestID()

	otherChat := groupTap(secondID, m.MsgID, dataOnce+id)
	otherChat.chatID = otherGroup
	plainGroup := groupTap(secondID, m.MsgID, dataOnce+id)
	plainGroup.chatType = "group"
	private := tapAs(secondID, m.MsgID, dataOnce+id)
	fwd := groupTap(secondID, m.MsgID, dataOnce+id)
	fwd.forwarded = true
	fwdPrivate := tapAs(secondID, 77, dataOnce+id)
	fwdPrivate.forwarded = true
	bot := groupTap(secondID, m.MsgID, dataOnce+id)
	bot.bot = true
	edited := groupTap(secondID, m.MsgID, dataOnce+id)
	edited.edited = true

	cases := []struct {
		name  string
		tap   tapSpec
		cause audit.TapCause
		popup string
	}{
		{"a group member who is no approver", groupTap(strangerID, m.MsgID, dataOnce+id), audit.TapOtherUser, ""},
		{"a member who is no approver, Deny", groupTap(strangerID, m.MsgID, dataDeny+id), audit.TapOtherUser, ""},
		{"another approver of the broker", groupTap(approverID, m.MsgID, dataOnce+id), audit.TapNotApprover, tapRefused},
		{"another approver of the broker, Deny", groupTap(approverID, m.MsgID, dataDeny+id), audit.TapNotApprover, tapRefused},
		{"another chat", otherChat, audit.TapOtherChat, tapRefused},
		{"a group that is not a supergroup", plainGroup, audit.TapOtherChat, tapRefused},
		{"the message number in a private chat", private, audit.TapWrongMessage, tapRefused},
		{"a forwarded message", fwd, audit.TapForwarded, tapRefused},
		{"a forwarded message in a private chat", fwdPrivate, audit.TapForwarded, tapRefused},
		{"a bot", bot, audit.TapBot, ""},
		{"an edited message", edited, audit.TapEditedMessage, tapChanged},
	}
	for _, c := range cases {
		before := len(ce.taps.all())
		cb := f.tap(c.tap)
		if got := f.waitAnswer(cb).str("text"); got != c.popup {
			t.Errorf("%s: popup %q, want %q", c.name, got, c.popup)
		}
		f.waitHandled(cb)
		taps := ce.taps.all()
		if len(taps) != before+1 {
			t.Errorf("%s: %d foreign_tap entries, want 1", c.name, len(taps)-before)
			continue
		}
		got := taps[len(taps)-1]
		if got.Cause != c.cause || got.UserID != c.tap.from || got.ChatID != c.tap.chatID {
			t.Errorf("%s: foreign_tap %+v, want cause %s, user %d, chat %d", c.name, got, c.cause, c.tap.from,
				c.tap.chatID)
		}
	}
	select {
	case r := <-ch:
		t.Fatalf("a tap that must not count decided the request: %+v", r)
	default:
	}
	// Bea is an approver of the block; she may have joined the group last.
	f.tap(groupTap(secondID, m.MsgID, dataDeny+id))
	if r := waitResult(t, ch); r.Allowed || r.Answer != audit.AnswerDeny || r.UserID != secondID ||
		r.ChatID != groupChat {
		t.Fatalf("result %+v, want Bea's Deny in the group", r)
	}
}

// TestGroupFirstTapWins: two approvers tap at about the same time. The
// first decides; the second is a late tap and changes nothing.
func TestGroupFirstTapWins(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	id := m.requestID()
	first := f.tap(groupTap(secondID, m.MsgID, dataWindow+id))
	second := f.tap(groupTap(cemID, m.MsgID, dataDeny+id))
	r := waitResult(t, ch)
	if !r.Allowed || r.UserID != secondID || r.Answer != audit.AnswerApproveWindow {
		t.Fatalf("result %+v, want Bea's approval", r)
	}
	if got := f.waitAnswer(first).str("text"); got != tapCountedApprove {
		t.Errorf("Bea's popup %q", got)
	}
	if got := f.waitAnswer(second).str("text"); got != tapEnded {
		t.Errorf("Cem's popup %q, want %q", got, tapEnded)
	}
}

// TestGroupAndPrivateParts: the same approvers with and without a request
// chat are two parts. Bea and Cem get the private part, and the group the
// other. Each part needs its own tap.
func TestGroupAndPrivateParts(t *testing.T) {
	f := newFake(t)
	cfg := groupConfig()
	s := cfg.Secrets["db-password"]
	s.Access[0].Approvers = []int64{secondID, cemID}
	cfg.Secrets["db-password"] = s
	ce := newCoreEnvWith(t, f, cfg)
	r := secretsRequest("db-password")
	r.Secrets = []string{"db-password", "github-token"}
	ch := ce.decide(r)
	ce.waitTimers(t, 1)
	group := groupMessages(f)
	sent := sentTo(f)
	if len(group) != 1 || len(sent) != 2 || sent[secondID].MsgID == 0 || sent[cemID].MsgID == 0 {
		t.Fatalf("group %d, private %v; want one group message and a private one to Bea and Cem", len(group), sent)
	}
	id := group[0].requestID()
	if !strings.Contains(sent[secondID].str("text"), "✅ part 2: github-token (access team): Bea or Cem, in a group chat") {
		t.Errorf("the private part does not show the group part:\n%s", sent[secondID].str("text"))
	}
	cb := f.tap(groupTap(cemID, group[0].MsgID, dataOnce+id))
	if got := f.waitAnswer(cb).str("text"); got != tapPartApproved {
		t.Errorf("Cem's popup %q, want %q", got, tapPartApproved)
	}
	again := f.tap(groupTap(cemID, group[0].MsgID, dataOnce+id))
	if got := f.waitAnswer(again).str("text"); got != tapAlreadyCounted {
		t.Errorf("Cem's second popup %q, want %q", got, tapAlreadyCounted)
	}
	f.tap(tapAs(secondID, sent[secondID].MsgID, dataOnce+id))
	res := waitResult(t, ch)
	if !res.Allowed {
		t.Fatalf("result %+v, want allowed", res)
	}
	// One decision entry per part: Cem's names the group, Bea's no chat.
	got := map[int64]int64{}
	for _, ev := range res.Events() {
		if d, ok := ev.(audit.Decision); ok {
			got[d.UserID] = d.ChatID
		}
	}
	if len(got) != 2 || got[cemID] != groupChat || got[secondID] != 0 {
		t.Errorf("decision entries by user and chat %v, want Cem in the group and Bea in private", got)
	}
}

// TestGroupReloadChangesChat: a reload that changes the request chat of
// the row denies its waiting request (config_changed) and ends its grant.
func TestGroupReloadChangesChat(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	f.tap(groupTap(cemID, m.MsgID, dataWindow+m.requestID()))
	r := waitResult(t, ch)
	if !r.Allowed {
		t.Fatalf("result %+v, want allowed", r)
	}
	r.StartGrants()

	next := groupConfig()
	s := next.Secrets["github-token"]
	s.Access[0].RequestChatID = otherGroup
	next.Secrets["github-token"] = s
	if n := ce.core.Reload(next, nil); n != 1 {
		t.Errorf("the reload ended %d grants, want 1", n)
	}

	// The grant is gone: a new request asks, in the new group.
	ch2 := ce.decide(secretsRequest("github-token"))
	f.waitFor("the message to the new group", func() bool {
		for _, c := range f.callsOfLocked("sendMessage") {
			if c.num("chat_id") == otherGroup {
				return true
			}
		}
		return false
	})
	ce.waitTimers(t, 1)
	// A reload that moves it back denies the waiting request.
	ce.core.Reload(groupConfig(), nil)
	if r2 := waitResult(t, ch2); r2.Allowed || r2.Cause != audit.CauseConfigChanged {
		t.Errorf("result %+v, want denied with config_changed", r2)
	}
}

// TestGroupRevoke: on the message of a scheduled grant in the group,
// Revoke counts only from an approver of the block. A member who is no
// approver and another approver of the broker change nothing.
func TestGroupRevoke(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	ended := make(chan audit.GrantEnded, 1)
	ce.core.OnGrantEnded(func(ev audit.GrantEnded) { ended <- ev })
	ch := ce.decide(&approval.Request{
		Client: "laptop", Kind: audit.KindPreapprove, Secrets: []string{"github-token"}, Uses: 2,
		NotBefore: noon, NotAfter: noon.Add(time.Hour), Claim: approval.Claim{Reason: "job nightly-backup"},
	})
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	id := m.requestID()
	f.tap(groupTap(secondID, m.MsgID, dataOnce+id))
	r := waitResult(t, ch)
	if !r.Allowed || r.ChatID != groupChat {
		t.Fatalf("result %+v, want approved in the group", r)
	}
	r.StartGrants()
	f.waitFor("the Revoke button", func() bool {
		for _, c := range f.callsOfLocked("editMessageText") {
			if strings.Contains(c.field("reply_markup"), dataRevoke) {
				return true
			}
		}
		return false
	})
	for _, c := range []struct {
		user  int64
		cause audit.TapCause
	}{{strangerID, audit.TapOtherUser}, {approverID, audit.TapNotApprover}} {
		before := len(ce.taps.all())
		cb := f.tap(groupTap(c.user, m.MsgID, dataRevoke+id))
		f.waitAnswer(cb)
		f.waitHandled(cb)
		taps := ce.taps.all()
		if len(taps) != before+1 || taps[len(taps)-1].Cause != c.cause || taps[len(taps)-1].UserID != c.user {
			t.Errorf("Revoke by %d: foreign_tap %+v, want cause %s", c.user, taps[before:], c.cause)
		}
	}
	select {
	case ev := <-ended:
		t.Fatalf("a Revoke that must not count ended the grant: %+v", ev)
	default:
	}
	cb := f.tap(groupTap(cemID, m.MsgID, dataRevoke+id))
	if got := f.waitAnswer(cb).str("text"); got != tapCountedRevoke {
		t.Errorf("Cem's popup %q, want %q", got, tapCountedRevoke)
	}
	select {
	case ev := <-ended:
		if ev.Cause != audit.EndRevoked || ev.UserID != cemID || ev.ChatID != groupChat {
			t.Errorf("grant_ended %+v, want revoked by Cem in the group", ev)
		}
	case <-time.After(waitLimit):
		t.Fatal("the grant did not end")
	}
	f.waitFor("the end of the grant", func() bool {
		for _, c := range f.callsOfLocked("editMessageText") {
			if strings.Contains(c.str("text"), "revoked by Cem") {
				return true
			}
		}
		return false
	})
}

// TestGroupRevokeInParts: a scheduled grant of a request in two parts,
// whose first part is in the group. The Revoke button is on the group
// message only. Ana approved the other part, in private: as an approver
// of the grant's rows, her Revoke on the group message counts, and the
// grant_ended entry names the group. A member who is no approver changes
// nothing, and a late Revoke never says "already counted".
func TestGroupRevokeInParts(t *testing.T) {
	f := newFake(t)
	cfg := groupConfig()
	s := cfg.Secrets["db-password"]
	s.Access[0].Rule.Preapprove = true
	cfg.Secrets["db-password"] = s
	ce := newCoreEnvWith(t, f, cfg)
	ended := make(chan audit.GrantEnded, 1)
	ce.core.OnGrantEnded(func(ev audit.GrantEnded) { ended <- ev })
	ch := ce.decide(&approval.Request{
		Client: "laptop", Kind: audit.KindPreapprove, Secrets: []string{"github-token", "db-password"}, Uses: 2,
		NotBefore: noon, NotAfter: noon.Add(time.Hour), Claim: approval.Claim{Reason: "job nightly-backup"},
	})
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	id := m.requestID()
	ana := sentTo(f)[approverID]
	if ana.MsgID == 0 {
		t.Fatal("Ana got no message for her part")
	}
	f.tap(groupTap(cemID, m.MsgID, dataOnce+id))
	f.tap(tapAs(approverID, ana.MsgID, dataOnce+id))
	r := waitResult(t, ch)
	if !r.Allowed {
		t.Fatalf("result %+v, want approved", r)
	}
	r.StartGrants()
	f.waitFor("the Revoke button", func() bool {
		for _, c := range f.callsOfLocked("editMessageText") {
			if c.num("chat_id") == groupChat && strings.Contains(c.field("reply_markup"), dataRevoke) {
				return true
			}
		}
		return false
	})
	cb := f.tap(groupTap(strangerID, m.MsgID, dataRevoke+id))
	f.waitAnswer(cb)
	f.waitHandled(cb)
	select {
	case ev := <-ended:
		t.Fatalf("a Revoke of a member who is no approver ended the grant: %+v", ev)
	default:
	}
	cb = f.tap(groupTap(approverID, m.MsgID, dataRevoke+id))
	if got := f.waitAnswer(cb).str("text"); got != tapCountedRevoke {
		t.Errorf("Ana's popup %q, want %q", got, tapCountedRevoke)
	}
	select {
	case ev := <-ended:
		if ev.UserID != approverID || ev.ChatID != groupChat {
			t.Errorf("grant_ended %+v, want revoked by Ana in the group", ev)
		}
	case <-time.After(waitLimit):
		t.Fatal("the grant did not end")
	}
	late := f.tap(groupTap(cemID, m.MsgID, dataRevoke+id))
	if got := f.waitAnswer(late).str("text"); got == tapAlreadyCounted {
		t.Errorf("a late Revoke shows %q", got)
	}
}

// TestGroupSecondTapBeforeEnd: the second tap of the person who decided,
// before the message is edited, gets "already counted" too; another
// approver's late tap does not.
func TestGroupSecondTapBeforeEnd(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	release := f.hold("editMessageText")
	released := false
	defer func() {
		if !released {
			release()
		}
	}()
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	id := m.requestID()
	f.tap(groupTap(cemID, m.MsgID, dataOnce+id))
	if r := waitResult(t, ch); !r.Allowed {
		t.Fatalf("result %+v, want allowed", r)
	}
	again := f.tap(groupTap(cemID, m.MsgID, dataOnce+id))
	if got := f.waitAnswer(again).str("text"); got != tapAlreadyCounted {
		t.Errorf("Cem's second popup %q, want %q", got, tapAlreadyCounted)
	}
	release() // the edits of End, and of the late tap, go through now
	released = true
	other := f.tap(groupTap(secondID, m.MsgID, dataOnce+id))
	if got := f.waitAnswer(other).str("text"); got != tapEnded {
		t.Errorf("Bea's popup %q, want %q", got, tapEnded)
	}
}

// TestGroupUnknownMessage: a tap of an approver of the block in the
// request chat, on a message that the broker does not know (such as one
// from before a restart), does not count, and its buttons are removed.
func TestGroupUnknownMessage(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, groupConfig())
	ce.a.SetChats(map[string]int64{"team": groupChat})
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	m := groupMessages(f)[0]
	cb := f.tap(groupTap(cemID, 4242, dataOnce+m.requestID()))
	if got := f.waitAnswer(cb).str("text"); got != tapRefused {
		t.Errorf("popup %q, want %q", got, tapRefused)
	}
	f.waitHandled(cb)
	taps := ce.taps.all()
	if len(taps) != 1 || taps[0].Cause != audit.TapWrongMessage || taps[0].ChatID != groupChat {
		t.Errorf("foreign_tap %+v, want wrong_message in the group", taps)
	}
	select {
	case r := <-ch:
		t.Fatalf("a tap on an unknown message decided the request: %+v", r)
	default:
	}
	// A tap there for a request that no longer waits: only the buttons go.
	old := f.tap(groupTap(cemID, 4243, dataOnce+testID(9)))
	f.waitAnswer(old)
	f.waitFor("the buttons of the old message", func() bool {
		for _, c := range f.callsOfLocked("editMessageReplyMarkup") {
			if c.num("chat_id") == groupChat && c.num("message_id") == 4243 {
				return true
			}
		}
		return false
	})
}

// TestCheckChats: getChat must succeed and return a supergroup with the
// same ID. Each error names the block and the key.
func TestCheckChats(t *testing.T) {
	cases := []struct {
		name   string
		reply  *fakeReply
		chats  map[string]int64
		errHas string
	}{
		{"a supergroup", nil, map[string]int64{"team": groupChat}, ""},
		{"no chats", nil, nil, ""},
		{"a basic group", &fakeReply{http.StatusOK, `{"ok":true,"result":{"id":-1002222222222,"type":"group"}}`},
			map[string]int64{"team": groupChat}, "[access.team] request_chat_id: the chat -1002222222222 is not a supergroup"},
		{"another ID", &fakeReply{http.StatusOK, `{"ok":true,"result":{"id":-1009999999999,"type":"supergroup"}}`},
			map[string]int64{"team": groupChat}, "is not a supergroup"},
		{"not found", &fakeReply{http.StatusBadRequest, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`},
			map[string]int64{"team": groupChat}, "[access.team] request_chat_id: Telegram cannot open the chat -1002222222222"},
		{"not a supergroup ID", nil, map[string]int64{"team": -12345}, "[access.team] request_chat_id: -12345 is not"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t)
			e := newEnvWithConfig(t, f, threeNamed())
			if c.reply != nil {
				f.reply("getChat", c.reply.status, c.reply.body)
			}
			err := e.a.CheckChats(context.Background(), c.chats)
			switch {
			case c.errHas == "" && err != nil:
				t.Fatalf("error %v", err)
			case c.errHas != "" && (err == nil || !strings.Contains(err.Error(), c.errHas)):
				t.Fatalf("error %v, want one with %q", err, c.errHas)
			}
			if e.a.isRequestChat(groupChat) {
				t.Error("CheckChats changed the request chats; only SetChats may")
			}
			e.a.SetChats(c.chats)
			if c.errHas == "" && len(c.chats) > 0 && !e.a.isRequestChat(groupChat) {
				t.Error("the chat is not known after SetChats")
			}
			e.a.SetChats(nil)
			if e.a.isRequestChat(groupChat) {
				t.Error("SetChats did not replace the request chats")
			}
			if strings.Contains(e.logs.String()+errString(err), f.token) {
				t.Error("the token leaked")
			}
		})
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestGroupPromptChecks: Ask refuses a prompt whose request chat is not a
// supergroup ID, or whose names do not match its approvers.
func TestGroupPromptChecks(t *testing.T) {
	f := newFake(t)
	e := newEnvWithConfig(t, f, threeNamed())
	base := approval.Prompt{RequestID: testID(1), ShortCode: "k3f9", Kind: audit.KindSecrets, Client: "laptop",
		Secrets: []string{"github-token"}, Expires: noon.Add(time.Minute), TimeLeft: time.Minute, Once: true,
		Approvers: []int64{secondID}, ApproverNames: []string{"Bea"}, Chat: groupChat}
	if _, err := e.a.Ask(context.Background(), base); err != nil {
		t.Fatalf("a good prompt: %v", err)
	}
	bad := []func(p *approval.Prompt){
		func(p *approval.Prompt) { p.Chat = -12345 },
		func(p *approval.Prompt) { p.Chat = secondID },
		func(p *approval.Prompt) { p.ApproverNames = nil },
		func(p *approval.Prompt) { p.ApproverNames = []string{"Bea\nApprove"} },
		func(p *approval.Prompt) { p.Chat = 0 },
	}
	for i, change := range bad {
		p := base
		change(&p)
		if _, err := e.a.Ask(context.Background(), p); err == nil {
			t.Errorf("bad prompt %d was sent", i)
		}
	}
	// The send must name the chat it went to.
	f.reply("sendMessage", http.StatusOK, `{"ok":true,"result":{"message_id":9,"date":1,"chat":{"id":-1003333333333,"type":"supergroup"}}}`)
	if _, err := e.a.Ask(context.Background(), base); err == nil {
		t.Error("an answer for another chat was taken")
	}
}
