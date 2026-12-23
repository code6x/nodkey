package telegram

// Tests of approvers on an [access.*] block, and of a request in parts
// (issue #263), with the real core and a fake Telegram server. Ana is
// approverID, Bea secondID and Cem cemID; all IDs are made up.

import (
	"context"
	"fmt"
	"html"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

const cemID int64 = 7000006

// threeNamed is the [telegram] section with Ana, Bea and Cem.
func threeNamed() config.Telegram {
	c := testTelegramConfig()
	c.List = &config.ApproverList{UserIDs: []int64{approverID, secondID, cemID},
		Names: map[int64]string{approverID: "Ana", secondID: "Bea", cemID: "Cem"}}
	c.NoticeChatID = -1001111111111
	return c
}

// blockConfig is coreConfig with three approvers: db-password is Ana's
// (block "ana"), github-token is Bea's and Cem's (block "team").
func blockConfig() *config.Broker {
	cfg := coreConfig()
	cfg.Telegram = threeNamed()
	move := func(name, block string, ids ...int64) {
		s := cfg.Secrets[name]
		s.Access = []config.Access{{Name: block, Clients: s.Clients, Rule: s.Rule, Approvers: ids}}
		s.Clients, s.Rule = nil, config.Rule{}
		cfg.Secrets[name] = s
	}
	move("db-password", "ana", approverID)
	move("github-token", "team", secondID, cemID)
	return cfg
}

// newBlockCoreEnv starts the core with blockConfig.
func newBlockCoreEnv(t *testing.T, f *fakeTelegram) *coreEnv {
	t.Helper()
	cfg := blockConfig()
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

// sentTo returns the request messages by chat: their text and number.
func sentTo(f *fakeTelegram) map[int64]fakeCall {
	out := map[int64]fakeCall{}
	for _, c := range f.callsOf("sendMessage") {
		if c.num("chat_id") > 0 && validRequestID(c.requestID()) {
			out[c.num("chat_id")] = c
		}
	}
	return out
}

// TestBlockRequestOnlyToItsApprovers: a request of the team's secret goes
// to Bea and Cem only; Ana gets nothing.
func TestBlockRequestOnlyToItsApprovers(t *testing.T) {
	f := newFake(t)
	ce := newBlockCoreEnv(t, f)
	ch := ce.decide(secretsRequest("github-token"))
	id, msgs := ce.teamAsked(t, 1)
	if len(msgs) != 2 || msgs[secondID] == 0 || msgs[cemID] == 0 {
		t.Fatalf("messages %v, want one to Bea and one to Cem", msgs)
	}
	for _, c := range f.callsOf("sendMessage") {
		if c.num("chat_id") == approverID {
			t.Errorf("Ana got a message: %s", c.Raw)
		}
	}
	if strings.Contains(sentTo(f)[secondID].str("text"), "part") {
		t.Error("a request in one part shows part lines")
	}
	f.tap(tapAs(cemID, msgs[cemID], dataDeny+id))
	if r := waitResult(t, ch); r.Allowed || r.UserID != cemID {
		t.Fatalf("result %+v, want Cem's Deny", r)
	}
}

// TestBlockPartsMessages: a request in two parts. Each message shows the
// whole request and who must approve the other part, and is not edited
// while the request waits. A tap that approves a part says what is left;
// a second Approve on that part says who approved it. At the end every
// message shows the result and who decided each part.
func TestBlockPartsMessages(t *testing.T) {
	f := newFake(t)
	ce := newBlockCoreEnv(t, f)
	r := secretsRequest("db-password")
	r.Secrets = []string{"db-password", "github-token"}
	ch := ce.decide(r)
	ce.waitTimers(t, 1)
	f.waitCalls("sendMessage", 3)
	sent := sentTo(f)
	id := sent[approverID].requestID()
	ana, bea := sent[approverID].str("text"), sent[secondID].str("text")
	for _, want := range []string{"✅ part: 1 of 2", "✅ part 2: github-token (access team): Bea or Cem",
		"✅ secrets: db-password (access ana)"} {
		if !strings.Contains(ana, want) {
			t.Errorf("Ana's message has no %q:\n%s", want, ana)
		}
	}
	for _, want := range []string{"✅ part: 2 of 2", "✅ part 1: db-password (access ana): Ana",
		"✅ secrets: github-token (access team)"} {
		if !strings.Contains(bea, want) {
			t.Errorf("Bea's message has no %q:\n%s", want, bea)
		}
	}
	if strings.Contains(sent[approverID].field("reply_markup"), "Approve 15 min") ||
		!strings.Contains(sent[secondID].field("reply_markup"), "Approve 15 min") {
		t.Error("\"Approve N min\" must be per part: only on the part of github-token")
	}
	cb := f.tap(tapAs(secondID, sent[secondID].MsgID, dataWindow+id))
	if got := f.waitAnswer(cb).str("text"); got != tapPartApproved {
		t.Errorf("Bea's popup %q, want %q", got, tapPartApproved)
	}
	second := f.tap(tapAs(cemID, sent[cemID].MsgID, dataOnce+id))
	if got := f.waitAnswer(second).str("text"); got != "This part is approved already, by Bea." {
		t.Errorf("Cem's popup %q", got)
	}
	f.waitHandled(second)
	if n := len(f.callsOf("editMessageText")); n != 0 {
		t.Fatalf("%d edits while the request waits", n)
	}
	f.tap(tapAs(approverID, sent[approverID].MsgID, dataOnce+id))
	res := waitResult(t, ch)
	if !res.Allowed {
		t.Fatalf("result %+v, want allowed", res)
	}
	f.waitFor("the edits", func() bool { return len(f.callsOfLocked("editMessageText")) == 3 })
	for _, c := range f.callsOf("editMessageText") {
		text := c.str("text")
		chat := c.num("chat_id")
		anaBy, beaBy := "Ana", "Bea"
		if chat == approverID {
			anaBy = "you"
		}
		if chat == secondID {
			beaBy = "you"
		}
		for _, want := range []string{"part 1 (db-password (access ana)): approved once by " + anaBy,
			"part 2 (github-token (access team)): approved for 15 min by " + beaBy} {
			if !strings.Contains(text, want) {
				t.Errorf("the end in chat %d has no %q:\n%s", chat, want, text)
			}
		}
		if c.field("reply_markup") != `{"inline_keyboard":[]}` {
			t.Errorf("the end in chat %d keeps buttons", chat)
		}
	}
	taps := ce.taps.all()
	if len(taps) != 1 || taps[0].UserID != cemID || taps[0].Cause != audit.TapNotAllowed ||
		taps[0].Client != "laptop" || taps[0].Access != "team" || taps[0].Part != 2 {
		t.Errorf("reports %+v, want Cem's late tap", taps)
	}
}

// TestBlockWarnAndSummary: the warning of a standing grant goes only to
// its approvers; /grants and the weekly summary show each approver only
// the grants they may act on.
func TestBlockWarnAndSummary(t *testing.T) {
	f := newFake(t)
	e := newEnvWithConfig(t, f, threeNamed())
	ctx := context.Background()
	w := approval.Warning{RequestID: "AQIDBAUGBwgJCgsMDQ4PEA", ShortCode: "k3f9", Client: "laptop",
		Secrets: []string{"github-token"}, Windows: []string{"daily 03:00-05:00"}, Uses: 1, GrantID: "AQIDBAUGBwgJCgsMDQ4PEQ",
		End: noon.Add(24 * time.Hour), Approvers: []int64{secondID}}
	if _, err := e.a.Warn(ctx, w); err != nil {
		t.Fatal(err)
	}
	if calls := f.callsOf("sendMessage"); len(calls) != 1 || calls[0].num("chat_id") != secondID {
		t.Errorf("the warning went to %d chats; want only Bea's", len(calls))
	}
	w.Approvers = []int64{otherUserID}
	if _, err := e.a.Warn(ctx, w); err == nil {
		t.Error("a warning to someone who is not an approver went out")
	}
	grants := []approval.GrantInfo{
		{Client: "laptop", Secrets: []string{"db-password"}, End: noon, Approvers: []int64{approverID}},
		{Client: "laptop", Secrets: []string{"github-token"}, End: noon, Approvers: []int64{secondID, cemID}},
		{Client: "ci", Secrets: []string{"backup-token"}, End: noon},
	}
	if got := visibleTo(grants, secondID); len(got) != 2 || got[0].Secrets[0] != "github-token" {
		t.Errorf("Bea sees %+v", got)
	}
	before := len(f.callsOf("sendMessage"))
	if err := e.a.Summary(ctx, grants); err != nil {
		t.Fatal(err)
	}
	calls := f.callsOf("sendMessage")[before:]
	if len(calls) != 3 {
		t.Fatalf("%d summaries, want one to each approver", len(calls))
	}
	for _, c := range calls {
		text := c.str("text")
		mine := map[int64]string{approverID: "db-password", secondID: "github-token", cemID: "github-token"}[c.num("chat_id")]
		if !strings.Contains(text, mine) || !strings.Contains(text, "backup-token") {
			t.Errorf("summary in chat %d: %s", c.num("chat_id"), text)
		}
		for _, other := range []string{"db-password", "github-token"} {
			if other != mine && strings.Contains(text, other) {
				t.Errorf("chat %d sees %s", c.num("chat_id"), other)
			}
		}
	}
	// Without approvers on any grant, one summary to the notice chat.
	before = len(f.callsOf("sendMessage"))
	if err := e.a.Summary(ctx, grants[2:]); err != nil {
		t.Fatal(err)
	}
	calls = f.callsOf("sendMessage")[before:]
	if len(calls) != 1 || calls[0].num("chat_id") != threeNamed().NoticeChatID {
		t.Errorf("summary calls %d; want one to the notice chat", len(calls))
	}
}

func TestLargePartsEnd(t *testing.T) {
	for _, tc := range []struct {
		answer audit.Answer
		cause  audit.Cause
		want   string
	}{
		{audit.AnswerApproveOnce, "", "approved once by"},
		{audit.AnswerApproveWindow, "", "approved for 15 min by"},
		{audit.AnswerDeny, "", "denied by"},
		{"", audit.CauseExpired, "expired"},
		{"", audit.CauseCancelled, "cancelled"},
		{"", audit.CauseError, "broker stopped"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			f := newFake(t)
			cfg := threeNamed()
			for id := range cfg.List.Names {
				cfg.List.Names[id] = strings.Repeat("A", 16)
			}
			env := newEnvWithConfig(t, f, cfg)
			p := secretsPrompt()
			p.Claim.Command = strings.Repeat("🚀", 500)
			p.Parts = make([]approval.PartInfo, approval.MaxParts)
			for i := range api.MaxSecrets {
				part := &p.Parts[i%len(p.Parts)]
				part.By, part.Answer, part.WindowMinutes = secondID, tc.answer, 15
				part.Secrets = append(part.Secrets, fmt.Sprintf("%02d%s", i, strings.Repeat("a", config.MaxNameLen-2)))
			}
			for i, part := range p.Parts {
				p.Part = i + 1
				p.RequestID = testID(byte(i + 1))
				p.Secrets = part.Secrets
				shown, err := env.a.Ask(t.Context(), p)
				if err != nil {
					t.Fatal(err)
				}
				end := approval.Ending{Answer: tc.answer, Cause: tc.cause, By: approverID, At: noon, WindowMinutes: 15, Parts: &p.Parts}
				if err := env.a.End(t.Context(), shown.ID, p, end); err != nil {
					t.Fatal(err)
				}
			}
			edits := f.callsOf("editMessageText")
			if len(edits) != approval.MaxParts*len(cfg.List.UserIDs) {
				t.Fatalf("got %d edits", len(edits))
			}
			for _, edit := range edits {
				plain := html.UnescapeString(strings.NewReplacer("<code>", "", "</code>", "").Replace(edit.str("text")))
				if utf16Len(plain) > maxTextUnits || !strings.Contains(plain, "✅ secrets: ") || !strings.Contains(plain, tc.want) || !strings.Contains(plain, "part 5:") || edit.field("reply_markup") != `{"inline_keyboard":[]}` {
					t.Errorf("missing result, buttons remain or too long (%d units)", utf16Len(plain))
				}
			}
		})
	}
}

// Every part needs the most approvals: the names of who approved leave no
// room for the body. The title still says which request it was.
func TestLargePartsEndManyApprovals(t *testing.T) {
	cfg := threeNamed()
	var ids []int64
	var names []string
	cfg.List = &config.ApproverList{Names: map[int64]string{}}
	for i := range config.MaxApprovers {
		id, name := approverID+int64(i), fmt.Sprintf("%02d%s", i, strings.Repeat("A", 14))
		ids, names = append(ids, id), append(names, name)
		cfg.List.Names[id] = name
	}
	cfg.List.UserIDs = ids
	for _, answer := range []audit.Answer{audit.AnswerApproveOnce, audit.AnswerApproveWindow, audit.AnswerDeny} {
		t.Run(string(answer), func(t *testing.T) {
			f := newFake(t)
			env := newEnvWithConfig(t, f, cfg)
			p := secretsPrompt()
			p.Part, p.Need, p.Approvers, p.ApproverNames = 1, len(ids), ids, names
			p.Parts = make([]approval.PartInfo, approval.MaxParts)
			for i := range p.Parts {
				p.Parts[i] = approval.PartInfo{Need: len(ids), Approvers: ids, Names: names, ApprovedBy: ids,
					Answer: answer, WindowMinutes: 15}
			}
			for i := range api.MaxSecrets {
				part := &p.Parts[i%len(p.Parts)]
				part.Secrets = append(part.Secrets, fmt.Sprintf("%02d%s", i, strings.Repeat("a", 50)))
			}
			p.Secrets = p.Parts[0].Secrets
			shown, err := env.a.Ask(t.Context(), p)
			if err != nil {
				t.Fatal(err)
			}
			end := approval.Ending{Answer: answer, By: ids[0], At: noon, WindowMinutes: 15, Need: len(ids), ApprovedBy: &ids, Parts: &p.Parts}
			if err := env.a.End(t.Context(), shown.ID, p, end); err != nil {
				t.Fatal(err)
			}
			edits := f.callsOf("editMessageText")
			if len(edits) != len(ids) {
				t.Fatalf("got %d edits; want %d", len(edits), len(ids))
			}
			for _, edit := range edits {
				plain := edit.str("text")
				if utf16Len(plain) > maxTextUnits || !strings.HasPrefix(plain, title(p, false)+"\nThis request has ended.\n") ||
					!strings.Contains(plain, "part 5:") || edit.field("reply_markup") != `{"inline_keyboard":[]}` {
					t.Errorf("no title or result, buttons remain or too long (%d units):\n%s", utf16Len(plain), plain)
				}
			}
		})
	}
}
