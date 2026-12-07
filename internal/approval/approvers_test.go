package approval_test

// Tests of more than one approver ([telegram] user_ids, DESIGN.md section
// 7) in the core: any listed approver's answer counts, others do not; the
// Ending names who decided; a message that did not reach one approver
// gets an error entry; a Revoke records who tapped it; limits count
// requests, not messages.

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// The made-up Telegram IDs of a second and a third approver, and of a user
// who is not an approver.
const (
	secondID   int64 = 223456789
	thirdID    int64 = 323456789
	strangerID int64 = 423456789
)

// team makes the broker config have three approvers.
func team(cfg *config.Broker) {
	cfg.Telegram.List = &config.ApproverList{UserIDs: []int64{approverID, secondID, thirdID}}
	cfg.Telegram.NoticeChatID = -100123
}

// TestTeamAnyApproverDecides: the answer of a listed approver counts and
// the decision names that approver; the Ending names who decided, for the
// messages of the others.
func TestTeamAnyApproverDecides(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, team)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = strangerID }); !errors.Is(err, approval.ErrNotApprover) {
			t.Fatalf("an answer from a user who is not listed: %v, want ErrNotApprover", err)
		}
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = 0 }); !errors.Is(err, approval.ErrNotApprover) {
			t.Fatalf("an answer without a user: %v, want ErrNotApprover", err)
		}
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = thirdID }); err != nil {
			t.Fatalf("the third approver's answer: %v", err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if r.UserID != thirdID {
			t.Errorf("decision by %d, want %d", r.UserID, thirdID)
		}
		synctest.Wait()
		ended := e.fake.Ended()
		if len(ended) != 1 || ended[0].Ending.By != thirdID {
			t.Errorf("updates %+v, want one that names the third approver", ended)
		}
		// A second answer, by another approver, comes too late.
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = secondID }); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("a second answer: %v, want ErrUnknownRequest", err)
		}
	})
}

// TestOneApproverEndingNamesNobody: with one approver, the Ending names
// nobody, so the message says "by you" as before.
func TestOneApproverEndingNamesNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, nil)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		e.tap(1, audit.AnswerDeny)
		mustResult(t, ch)
		synctest.Wait()
		if ended := e.fake.Ended(); len(ended) != 1 || ended[0].Ending.By != 0 {
			t.Errorf("updates %+v, want one that names nobody", ended)
		}
	})
}

// TestTeamFailedSendEntry: a message that did not reach one approver gets
// an error entry with that user ID, and the request goes on.
func TestTeamFailedSendEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, team)
		defer e.stop()
		e.fake.FailSendTo([]int64{secondID, thirdID})
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		e.tap(1, audit.AnswerApproveOnce)
		r := mustResult(t, ch)
		checkAllowed(t, r)
		checkEvents(t, r, "request", "error:approver_failed", "error:approver_failed", "decision:approve_once")
		var ids []int64
		for _, ev := range r.Events() {
			if f, ok := ev.(audit.Failure); ok {
				ids = append(ids, f.UserID)
			}
		}
		if len(ids) != 2 || ids[0] != secondID || ids[1] != thirdID {
			t.Errorf("error entries name %v, want the second and the third approver", ids)
		}
	})
}

// TestRevokeRecordsWhoTapped: grant_ended with cause revoked has the user
// ID of who tapped Revoke, with one approver and with more. With more, the
// message names who approved and who revoked.
func TestRevokeRecordsWhoTapped(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*config.Broker)
		by    int64
		shown int64
	}{
		{"one approver", nil, approverID, 0},
		{"three approvers", team, secondID, secondID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				edits := []func(*config.Broker){}
				if tc.edit != nil {
					edits = append(edits, tc.edit)
				}
				e := preEnv(t, edits...)
				defer e.stop()
				var rec endedRecorder
				e.core.OnGrantEnded(rec.add)
				e.grant(preSecrets("laptop", 3, 0, time.Hour, "github-token"), 1)
				if err := e.answer(1, func(a *approval.Answer) {
					a.Action, a.UserID = audit.AnswerRevoke, tc.by
				}); err != nil {
					t.Fatalf("Revoke: %v", err)
				}
				synctest.Wait()
				got := rec.all()
				if len(got) != 1 || got[0].Cause != audit.EndRevoked || got[0].UserID != tc.by {
					t.Fatalf("ended entries %+v, want cause revoked by %d", got, tc.by)
				}
				end := e.lastUpdate(1, 3)
				wantBy := int64(0)
				if tc.shown != 0 {
					wantBy = approverID // the fake taps as the first approver
				}
				if end.EndedBy != tc.shown || end.By != wantBy {
					t.Errorf("last update %+v, want ended by %d, approved by %d", end, tc.shown, wantBy)
				}
			})
		})
	}
}

// TestRevokeFromStrangerRefused: a Revoke from a user who is not listed
// does not count.
func TestRevokeFromStrangerRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t, team)
		defer e.stop()
		e.grant(preSecrets("laptop", 3, 0, time.Hour, "github-token"), 1)
		if err := e.answer(1, func(a *approval.Answer) {
			a.Action, a.UserID = audit.AnswerRevoke, strangerID
		}); !errors.Is(err, approval.ErrNotApprover) {
			t.Errorf("a stranger's Revoke: %v, want ErrNotApprover", err)
		}
	})
}

// TestTeamLimitsCountRequests: with three approvers, the limit of open
// messages counts requests: MaxOpenMessages requests get a message, the
// next waits in the queue.
func TestTeamLimitsCountRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, team)
		defer e.stop()
		for range approval.MaxOpenMessages + 1 {
			e.decide(secretsReq("laptop", "db-password"))
		}
		synctest.Wait()
		if n := len(e.fake.Asked()); n != approval.MaxOpenMessages {
			t.Errorf("%d requests got a message, want %d", n, approval.MaxOpenMessages)
		}
	})
}

// TestNewRefusesBadApprovers: New refuses a list that LoadBroker would
// refuse.
func TestNewRefusesBadApprovers(t *testing.T) {
	for name, ids := range map[string][]int64{
		"twice": {approverID, approverID}, "zero": {approverID, 0}, "negative": {-1},
		"too many": {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},
	} {
		cfg, _ := testConfig(t)
		cfg.Telegram.UserID = ids[0]
		cfg.Telegram.List = &config.ApproverList{UserIDs: ids}
		if _, err := approval.New(cfg, approvaltest.NewApprover(approverID), approval.Options{}); err == nil {
			t.Errorf("%s: New took %v", name, ids)
		}
	}
	cfg, _ := testConfig(t)
	team(cfg)
	if _, err := approval.New(cfg, approvaltest.NewApprover(approverID), approval.Options{}); err != nil {
		t.Errorf("New refused three approvers: %v", err)
	}
}

// TestTeamRenewByAnyApprover: a Renew by another listed approver counts
// and its entry names that approver; a Renew by a user who is not listed
// does not count.
func TestTeamRenewByAnyApprover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, rec, _ := renewEnv(t, team)
		defer e.stop()
		e.pass(23*day + time.Minute)
		w := e.warning()
		stranger := approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew, Message: w.Message,
			UserID: strangerID}
		if err := e.fake.Answer(stranger); !errors.Is(err, approval.ErrNotApprover) {
			t.Fatalf("a stranger's Renew: %v, want ErrNotApprover", err)
		}
		ans := stranger
		ans.UserID = secondID
		if err := e.fake.Answer(ans); err != nil {
			t.Fatalf("the second approver's Renew: %v", err)
		}
		synctest.Wait()
		evs := rec.all()
		if len(evs) != 1 || evs[0].UserID != secondID {
			t.Fatalf("renew entries %+v, want one by the second approver", evs)
		}
		var hold *approval.Ending
		for _, u := range e.fake.Ended() {
			if u.Message == w.Message && u.Ending.Revoke {
				hold = &u.Ending
			}
		}
		if hold == nil || hold.By != secondID {
			t.Errorf("the warning's Revoke update %+v, want one that names the second approver", hold)
		}
	})
}

// TestTeamCoreChecksOwnMessage: with Shown.Each, the core takes an answer
// only on the message of the user who tapped: an answer that names the
// message of another approver, or none of the request, does not count.
func TestTeamCoreChecksOwnMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, team)
		defer e.stop()
		e.fake.SetEach(map[int64]approval.MessageID{approverID: "", secondID: "own-2", thirdID: "own-3"})
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		for name, change := range map[string]func(*approval.Answer){
			"another approver's message": func(a *approval.Answer) { a.UserID, a.Own = secondID, "own-3" },
			"the core's message":         func(a *approval.Answer) { a.UserID = secondID },
			"no message of the request":  func(a *approval.Answer) { a.UserID, a.Own = thirdID, "own-9" },
		} {
			if err := e.answer(1, change); !errors.Is(err, approval.ErrWrongMessage) {
				t.Errorf("%s: %v, want ErrWrongMessage", name, err)
			}
		}
		if err := e.answer(1, func(a *approval.Answer) { a.UserID, a.Own = thirdID, "own-3" }); err != nil {
			t.Fatalf("the third approver on its own message: %v", err)
		}
		if r := mustResult(t, ch); r.UserID != thirdID {
			t.Errorf("decision by %d, want %d", r.UserID, thirdID)
		}
	})
}

// TestTeamRevokeRenewedGrantOnOwnMessage: after a Renew, the second
// approver can revoke the new grant on its own copy of the warning; a
// Renew or Revoke on another approver's copy does not count.
func TestTeamRevokeRenewedGrantOnOwnMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, rec, ended := renewEnv(t, team)
		defer e.stop()
		e.fake.SetEach(map[int64]approval.MessageID{approverID: "", secondID: "copy-2", thirdID: "copy-3"})
		e.pass(23*day + time.Minute)
		w := e.warning()
		ans := approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew, Message: w.Message,
			UserID: secondID, Own: "copy-3"}
		if err := e.fake.Answer(ans); !errors.Is(err, approval.ErrWrongMessage) {
			t.Fatalf("a Renew on another approver's copy: %v, want ErrWrongMessage", err)
		}
		ans.Own = "copy-2"
		if err := e.fake.Answer(ans); err != nil {
			t.Fatalf("the second approver's Renew on its copy: %v", err)
		}
		synctest.Wait()
		evs := rec.all()
		if len(evs) != 1 {
			t.Fatalf("%d renew entries", len(evs))
		}
		rev := approval.Answer{RequestID: evs[0].RequestID, Action: audit.AnswerRevoke, Message: w.Message,
			UserID: thirdID, Own: "copy-2"}
		if err := e.fake.Answer(rev); !errors.Is(err, approval.ErrWrongMessage) {
			t.Fatalf("a Revoke on another approver's copy: %v, want ErrWrongMessage", err)
		}
		rev.UserID = secondID
		if err := e.fake.Answer(rev); err != nil {
			t.Fatalf("the second approver's Revoke on its copy: %v", err)
		}
		synctest.Wait()
		got := ended.all()
		if len(got) == 0 || got[len(got)-1].Cause != audit.EndRevoked || got[len(got)-1].UserID != secondID {
			t.Errorf("ended entries %+v, want the revoke by the second approver", got)
		}
	})
}
