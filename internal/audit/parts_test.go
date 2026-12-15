package audit

// Tests of the fields of issue #263: the part of a decision, and the
// request of a refused press on one part.

import "testing"

func TestForeignTapPartFields(t *testing.T) {
	ok := []ForeignTap{
		{UserID: 1, Cause: TapNotApprover},
		{UserID: 1, Cause: TapNotApprover, Client: "laptop", Access: "team", Part: 2},
		{UserID: 1, Cause: TapNotAllowed, Client: "laptop", Access: "a,b-2"},
	}
	for _, e := range ok {
		if err := e.validate(); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	bad := []ForeignTap{
		{UserID: 1, Access: "team"},
		{UserID: 1, Part: 1},
		{UserID: 1, Client: "laptop", Part: -1},
		{UserID: 1, Client: "laptop", Part: 33},
		{UserID: 1, Client: "bad name"},
		{UserID: 1, Client: "laptop", Access: "a,,b"},
		{UserID: 1, Client: "laptop", Access: "a b"},
		{UserID: 1, Client: "laptop", Access: ","},
	}
	for _, e := range bad {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
}

// TestGrantEndedChatID: a revoke in a group chat names the chat.
func TestGrantEndedChatID(t *testing.T) {
	s := secretsSubject()
	s.Kind, s.GrantID = KindPreapprove, s.RequestID
	ok := GrantEnded{Subject: s, Cause: EndRevoked, UserID: 1, ChatID: -1001234567890}
	if err := ok.validate(); err != nil {
		t.Errorf("%+v: %v", ok, err)
	}
	for _, e := range []GrantEnded{
		{Subject: s, Cause: EndRevoked, UserID: 1, ChatID: 5},
		{Subject: s, Cause: EndRevoked, ChatID: -1001234567890},
		{Subject: s, Cause: EndEnded, ChatID: -1001234567890},
	} {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
}

// TestDecisionChatID: the request chat of a decision (issue #265) is a
// group chat, below 0, and only for Telegram.
func TestDecisionChatID(t *testing.T) {
	ok := Decision{Subject: secretsSubject(), UserID: 1, ChatID: -1001234567890, Answer: AnswerApproveOnce}
	if err := ok.validate(); err != nil {
		t.Errorf("%+v: %v", ok, err)
	}
	for _, e := range []Decision{
		{Subject: secretsSubject(), UserID: 1, ChatID: 5, Answer: AnswerApproveOnce},
		{Subject: secretsSubject(), Channel: "ntfy:ans", ChatID: -1001234567890, Answer: AnswerApproveOnce},
	} {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
}
