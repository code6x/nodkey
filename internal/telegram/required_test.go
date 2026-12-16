package telegram

// Tests of N of M approvals (required_approvals, issue #266), with the
// real core and a fake Telegram server. Ana is approverID, Bea secondID
// and Cem cemID; all IDs are made up.

import (
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// needTwo makes the team block (github-token, Bea and Cem) need both.
func needTwo(cfg *config.Broker) *config.Broker {
	s := cfg.Secrets["github-token"]
	s.Access[0].RequiredApprovals = 2
	cfg.Secrets["github-token"] = s
	return cfg
}

// TestRequiredPrivateChats: each approver gets the message in a private
// chat, with the number of approvals. A tap that counts gets "1 of 2"; a
// second tap of the same person gets "already counted". No message is
// edited while the request waits. At the end both messages name both
// approvers and lose their buttons.
func TestRequiredPrivateChats(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, needTwo(blockConfig()))
	ch := ce.decide(secretsRequest("github-token"))
	id, msgs := ce.teamAsked(t, 1)
	if len(msgs) != 2 {
		t.Fatalf("messages %v, want Bea's and Cem's", msgs)
	}
	for _, c := range f.callsOf("sendMessage") {
		if c.num("chat_id") == secondID &&
			!strings.Contains(c.str("text"), "✅ needs: 2 approvals, each by another of Bea, Cem; one Deny denies") {
			t.Errorf("the message does not say how many approvals:\n%s", c.str("text"))
		}
	}
	first := f.tap(tapAs(secondID, msgs[secondID], dataWindow+id))
	if got := f.waitAnswer(first).str("text"); got != "Approved 1 of 2. Waits for 1 more." {
		t.Errorf("Bea's popup %q", got)
	}
	again := f.tap(tapAs(secondID, msgs[secondID], dataOnce+id))
	if got := f.waitAnswer(again).str("text"); got != tapAlreadyCounted {
		t.Errorf("Bea's second popup %q, want %q", got, tapAlreadyCounted)
	}
	f.waitHandled(again)
	if n := len(f.callsOf("editMessageText")); n != 0 {
		t.Fatalf("%d edits while the request waits", n)
	}
	last := f.tap(tapAs(cemID, msgs[cemID], dataOnce+id))
	if got := f.waitAnswer(last).str("text"); got != tapCountedApprove {
		t.Errorf("Cem's popup %q", got)
	}
	r := waitResult(t, ch)
	if !r.Allowed || r.Answer != audit.AnswerApproveOnce {
		t.Fatalf("result %+v, want allowed once", r)
	}
	f.waitFor("the edits", func() bool { return len(f.callsOfLocked("editMessageText")) == 2 })
	for _, c := range f.callsOf("editMessageText") {
		want := map[int64]string{secondID: "approved once by you and Cem", cemID: "approved once by Bea and you"}[c.num("chat_id")]
		if !strings.Contains(c.str("text"), want) || !emptyMarkup([]byte(c.field("reply_markup"))) {
			t.Errorf("the end in chat %d: %s", c.num("chat_id"), c.Raw)
		}
	}
	taps := ce.taps.all()
	if len(taps) != 1 || taps[0].UserID != secondID || taps[0].Cause != audit.TapNotAllowed {
		t.Errorf("reports %+v, want Bea's second tap", taps)
	}
}

// TestRequiredWindowsEnd: two "Approve 15 min" taps; the end says until
// when the grants last: the first tap plus 15 min.
func TestRequiredWindowsEnd(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, needTwo(blockConfig()))
	ch := ce.decide(secretsRequest("github-token"))
	id, msgs := ce.teamAsked(t, 1)
	f.waitAnswer(f.tap(tapAs(secondID, msgs[secondID], dataWindow+id)))
	ce.clock.Advance(30 * time.Second)
	f.tap(tapAs(cemID, msgs[cemID], dataWindow+id))
	if r := waitResult(t, ch); !r.Allowed || r.WindowMinutes != 15 {
		t.Fatalf("result %+v", r)
	}
	until := noon.Add(15 * time.Minute).Format(clockFormat)
	f.waitFor("the edits", func() bool { return len(f.callsOfLocked("editMessageText")) == 2 })
	for _, c := range f.callsOf("editMessageText") {
		if !strings.Contains(c.str("text"), "approved for 15 min by ") || !strings.Contains(c.str("text"), ", until "+until) {
			t.Errorf("the end in chat %d: %s", c.num("chat_id"), c.str("text"))
		}
	}
}

// TestRequiredExpire: one tap of two and the deadline: denied; the end
// says who approved, and how many of how many.
func TestRequiredExpire(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, needTwo(blockConfig()))
	ch := ce.decide(secretsRequest("github-token"))
	id, msgs := ce.teamAsked(t, 1)
	f.waitAnswer(f.tap(tapAs(secondID, msgs[secondID], dataOnce+id)))
	ce.clock.Advance(120 * time.Second)
	if r := waitResult(t, ch); r.Allowed || r.Cause != audit.CauseExpired {
		t.Fatalf("result %+v, want expired", r)
	}
	f.waitFor("the edits", func() bool { return len(f.callsOfLocked("editMessageText")) == 2 })
	for _, c := range f.callsOf("editMessageText") {
		who := map[int64]string{secondID: "you", cemID: "Bea"}[c.num("chat_id")]
		if !strings.Contains(c.str("text"), "⌛ expired — denied\napprovals: "+who+", 1 of 2") {
			t.Errorf("the end in chat %d: %s", c.num("chat_id"), c.str("text"))
		}
	}
}

// TestRequiredGroupChat: one message in the group; two approvers tap
// there; the same person twice counts once; the end names both.
func TestRequiredGroupChat(t *testing.T) {
	f := newFake(t)
	ce := newCoreEnvWith(t, f, needTwo(groupConfig()))
	ch := ce.decide(secretsRequest("github-token"))
	ce.waitTimers(t, 1)
	msgs := groupMessages(f)
	if len(msgs) != 1 {
		t.Fatalf("%d messages to the group, want 1", len(msgs))
	}
	m := msgs[0]
	id := m.requestID()
	if !strings.Contains(m.str("text"), "✅ needs: 2 approvals, each by another of Bea, Cem") {
		t.Errorf("the message:\n%s", m.str("text"))
	}
	if got := f.waitAnswer(f.tap(groupTap(cemID, m.MsgID, dataOnce+id))).str("text"); got != "Approved 1 of 2. Waits for 1 more." {
		t.Errorf("Cem's popup %q", got)
	}
	if got := f.waitAnswer(f.tap(groupTap(cemID, m.MsgID, dataWindow+id))).str("text"); got != tapAlreadyCounted {
		t.Errorf("Cem's second popup %q", got)
	}
	stranger := f.tap(groupTap(strangerID, m.MsgID, dataOnce+id))
	f.waitHandled(stranger)
	if n := len(f.callsOf("editMessageText")); n != 0 {
		t.Fatalf("%d edits while the request waits", n)
	}
	f.tap(groupTap(secondID, m.MsgID, dataOnce+id))
	r := waitResult(t, ch)
	if !r.Allowed {
		t.Fatalf("result %+v", r)
	}
	f.waitFor("the edit", func() bool { return len(f.callsOfLocked("editMessageText")) == 1 })
	if text := f.callsOf("editMessageText")[0].str("text"); !strings.Contains(text, "approved once by Cem and Bea") ||
		strings.Contains(text, "you") {
		t.Errorf("the end: %s", text)
	}
}

// TestRequiredTapTexts: the popups of the core's answers of issue #266.
func TestRequiredTapTexts(t *testing.T) {
	names := func(id int64) string { return map[int64]string{1: "Ana", 2: "Bea", 3: "Cem"}[id] }
	for _, tc := range []struct {
		action audit.Answer
		err    error
		want   string
		cause  audit.TapCause
	}{
		{audit.AnswerApproveOnce, &approval.CountedError{Count: 1, Need: 3}, "Approved 1 of 3. Waits for 2 more.", ""},
		{audit.AnswerRenew, &approval.CountedError{Count: 1, Need: 2}, "Renew counted 1 of 2. Waits for 1 more.", ""},
		{audit.AnswerApproveOnce, &approval.PartError{Err: approval.ErrAlreadyCounted}, tapAlreadyCounted, audit.TapNotAllowed},
		{audit.AnswerRenew, approval.ErrAlreadyCounted, tapAlreadyCounted, audit.TapNotAllowed},
		{audit.AnswerApproveOnce, &approval.PartError{Err: &approval.DecidedError{By: 1, All: []int64{1, 2, 3}}},
			"This part is approved already, by Ana, Bea and Cem.", audit.TapNotAllowed},
	} {
		text, cause := tapResult(tc.action, tc.err, names)
		if text != tc.want || cause != tc.cause {
			t.Errorf("%v: %q %q; want %q %q", tc.err, text, cause, tc.want, tc.cause)
		}
	}
}

// TestRequiredPromptCheck: a prompt with a number of approvals that the
// approvers cannot give, or on a notice, is refused.
func TestRequiredPromptCheck(t *testing.T) {
	p := approval.Prompt{RequestID: "AQIDBAUGBwgJCgsMDQ4PEA", ShortCode: "k3f9", Kind: audit.KindSecrets,
		Client: "laptop", Secrets: []string{"github-token"}, Once: true,
		Approvers: []int64{secondID, cemID}, ApproverNames: []string{"Bea", "Cem"}, Need: 2,
		Expires: noon.Add(2 * time.Minute), TimeLeft: 2 * time.Minute}
	if err := checkPrompt(p, false); err != nil {
		t.Fatalf("a valid prompt: %v", err)
	}
	for name, change := range map[string]func(*approval.Prompt){
		"more than the approvers": func(p *approval.Prompt) { p.Need = 3 },
		"below 0":                 func(p *approval.Prompt) { p.Need = -1 },
		"names missing":           func(p *approval.Prompt) { p.ApproverNames = nil },
	} {
		q := p
		change(&q)
		if err := checkPrompt(q, false); err == nil {
			t.Errorf("%s: the prompt is valid", name)
		}
	}
	if err := checkPrompt(p, true); err == nil {
		t.Error("a notice with a number of approvals is valid")
	}
}

// TestRequiredWarningText: the warning of a grant that needs 2 Renew taps
// says so, and that the new grant counts from the first tap.
func TestRequiredWarningText(t *testing.T) {
	w := approval.Warning{RequestID: "AQIDBAUGBwgJCgsMDQ4PEA", ShortCode: "k3f9", Client: "laptop",
		Secrets: []string{"github-token"}, Windows: []string{"daily 03:00-05:00"}, Uses: 1,
		GrantID: "AQIDBAUGBwgJCgsMDQ4PEQ", End: noon.Add(24 * time.Hour), Need: 2}
	text, err := warningText(w)
	if err != nil {
		t.Fatal(err)
	}
	if s := text.plain.String(); !strings.Contains(s, "Renew needs taps by 2 different approvers") ||
		!strings.Contains(s, "from the first Renew tap") {
		t.Errorf("the warning:\n%s", s)
	}
}
