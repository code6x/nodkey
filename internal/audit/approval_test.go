package audit

// Tests of the entries of issue #266: an approval entry for each tap that
// counted on a request that needs taps by more than one approver, and the
// approvers of the decision entry. The user IDs are made up.

import (
	"strings"
	"testing"
)

func TestApprovalEntry(t *testing.T) {
	s := secretsSubject()
	st := secretsSubject()
	st.Kind = KindStanding
	ok := []Approval{
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 2},
		{Subject: s, UserID: 2, Answer: AnswerApproveWindow, WindowMinutes: 15, Count: 2, RequiredApprovals: 2,
			ChatID: -1001234567890, Part: 1, Parts: 2},
		{Subject: st, UserID: 1, Answer: AnswerRenew, RenewOf: s.RequestID, Count: 1, RequiredApprovals: 3},
	}
	for _, e := range ok {
		if err := e.validate(); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	_, body, err := encodeEvent(ok[0])
	if err != nil || !strings.Contains(string(body), `"approval":1,"required_approvals":2`) {
		t.Errorf("entry %s, %v", body, err)
	}
	bad := []Approval{
		{Subject: s, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerDeny, Count: 1, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 0, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 3, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 1},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 11},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 2, WindowMinutes: 5},
		{Subject: s, UserID: 1, Answer: AnswerApproveWindow, Count: 1, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 2, ChatID: 5},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 2, Part: 1},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, Count: 1, RequiredApprovals: 2, Part: 3, Parts: 2},
		{Subject: s, UserID: 1, Answer: AnswerRenew, Count: 1, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerRenew, RenewOf: s.RequestID, Count: 1, RequiredApprovals: 2},
		{Subject: s, UserID: 1, Answer: AnswerApproveOnce, RenewOf: s.RequestID, Count: 1, RequiredApprovals: 2},
	}
	for _, e := range bad {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
}

func TestDecisionApprovedBy(t *testing.T) {
	s := secretsSubject()
	ok := []Decision{
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, RequiredApprovals: 2, ApprovedBy: []int64{1, 2}},
		{Subject: s, UserID: 3, Answer: AnswerApproveWindow, WindowMinutes: 15, RequiredApprovals: 3,
			ApprovedBy: []int64{1, 2, 3}},
		{Subject: s, UserID: 1, Answer: AnswerDeny},
	}
	for _, e := range ok {
		if err := e.validate(); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	bad := []Decision{
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, RequiredApprovals: 2},
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, ApprovedBy: []int64{1, 2}},
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, RequiredApprovals: 2, ApprovedBy: []int64{2, 2}},
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, RequiredApprovals: 2, ApprovedBy: []int64{2, 1}},
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, RequiredApprovals: 2, ApprovedBy: []int64{0, 2}},
		{Subject: s, UserID: 2, Answer: AnswerApproveOnce, RequiredApprovals: 1, ApprovedBy: []int64{2}},
		{Subject: s, UserID: 2, Answer: AnswerDeny, RequiredApprovals: 2, ApprovedBy: []int64{1, 2}},
		{Subject: s, Channel: "ntfy:ans", Answer: AnswerApproveOnce, RequiredApprovals: 2, ApprovedBy: []int64{1, 2}},
	}
	for _, e := range bad {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
}
