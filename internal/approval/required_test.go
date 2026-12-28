package approval_test

// Tests of required_approvals on an [access.*] block (issue #266): N of
// M approvals. Ana, Bea and Cem and their IDs are made up.

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// need gives the block of the secret name n required approvals.
func need(cfg *config.Broker, name string, n int) {
	s := cfg.Secrets[name]
	s.Access[0].RequiredApprovals = n
	cfg.Secrets[name] = s
}

// twoOfThree: github-token (window 15 min) needs taps by 2 of Ana, Bea
// and Cem; db-password (always) is Ana's alone, with one tap.
func twoOfThree(cfg *config.Broker) {
	split(cfg)
	approvers(cfg, "github-token", ana, bea, cem)
	need(cfg, "github-token", 2)
}

// as answers on the message n (from 1) as user, with action.
func as(e *env, n int, user int64, action audit.Answer) error {
	return e.answer(n, func(a *approval.Answer) { a.UserID, a.Action = user, action })
}

// wantCounted checks that err says the tap counted, count of want.
func wantCounted(t *testing.T, err error, count, want int) {
	t.Helper()
	var c *approval.CountedError
	if !errors.As(err, &c) || c.Count != count || c.Need != want {
		t.Fatalf("tap: %v; want CountedError %d of %d", err, count, want)
	}
}

// TestRequiredApprovalsPass: N taps by different approvers approve; the
// message shows the number, it is not changed while the request waits,
// the same person counts once (also with another button), and the
// entries name each tap and every approver.
func TestRequiredApprovalsPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		p := e.asked(1)[0].Prompt
		if p.Need != 2 || !slices.Equal(p.ApproverNames, []string{"Ana", "Bea", "Cem"}) || p.Part != 0 {
			t.Errorf("prompt need %d names %v part %d; want 2, [Ana Bea Cem], 0", p.Need, p.ApproverNames, p.Part)
		}
		wantCounted(t, as(e, 1, ana, audit.AnswerApproveWindow), 1, 2)
		// The same person again, with the same or another button.
		for _, action := range []audit.Answer{audit.AnswerApproveWindow, audit.AnswerApproveOnce} {
			if err := as(e, 1, ana, action); !errors.Is(err, approval.ErrAlreadyCounted) ||
				!errors.Is(err, approval.ErrNotAllowed) {
				t.Errorf("Ana's second %s: %v; want ErrAlreadyCounted", action, err)
			}
		}
		mustWait(t, ch)
		if n := len(e.fake.Ended()); n != 0 {
			t.Errorf("%d message updates while the request waits; want none", n)
		}
		if err := as(e, 1, bea, audit.AnswerApproveWindow); err != nil {
			t.Fatalf("Bea's tap: %v", err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		checkEvents(t, r, "request", "approval:approve_window", "approval:approve_window", "decision:approve_window")
		for _, ev := range r.Events() {
			if err := audit.CheckEvent(ev); err != nil {
				t.Errorf("%T: %v", ev, err)
			}
		}
		ev := r.Events()
		a1, a2, d := ev[1].(audit.Approval), ev[2].(audit.Approval), ev[3].(audit.Decision)
		if a1.UserID != ana || a1.Count != 1 || a1.RequiredApprovals != 2 || a2.UserID != bea || a2.Count != 2 {
			t.Errorf("approval entries %+v, %+v", a1, a2)
		}
		if d.UserID != bea || !slices.Equal(d.ApprovedBy, []int64{ana, bea}) || d.RequiredApprovals != 2 ||
			d.WindowMinutes != 15 {
			t.Errorf("decision %+v; want by Bea, approved by Ana and Bea, 2, 15 min", d)
		}
		synctest.Wait()
		ended := e.fake.Ended()
		if len(ended) != 1 || ended[0].Ending.ApprovedBy == nil ||
			!slices.Equal(*ended[0].Ending.ApprovedBy, []int64{ana, bea}) || ended[0].Ending.Need != 2 ||
			ended[0].Ending.GrantUntil.IsZero() {
			t.Errorf("the ending does not name who approved: %+v", ended)
		}
		// A late tap by Cem: the request has ended.
		if err := as(e, 1, cem, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("Cem's late tap: %v", err)
		}
	})
}

// TestRequiredApprovalsExpire: fewer than N taps and the deadline deny;
// the tap that counted is in the log and in the ending.
func TestRequiredApprovalsExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, cem, audit.AnswerApproveOnce), 1, 2)
		e.clock.Advance(secretsTimeout - time.Second)
		mustWait(t, ch)
		e.clock.Advance(time.Second)
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseExpired)
		checkEvents(t, r, "request", "approval:approve_once", "denied:expired")
		synctest.Wait()
		ended := e.fake.Ended()
		if len(ended) != 1 || ended[0].Ending.ApprovedBy == nil || !slices.Equal(*ended[0].Ending.ApprovedBy, []int64{cem}) {
			t.Errorf("ending %+v; want it to name Cem", ended)
		}
		// A tap after the deadline does not count.
		if err := as(e, 1, ana, audit.AnswerApproveOnce); err == nil {
			t.Error("a tap after the deadline counted")
		}
	})
}

// TestRequiredApprovalsDeny: one Deny after one approval denies, by
// another approver or by the one who approved.
func TestRequiredApprovalsDeny(t *testing.T) {
	for _, denier := range []int64{bea, ana} {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, twoOfThree)
			defer e.stop()
			ch := e.decide(secretsReq("laptop", "github-token"))
			e.asked(1)
			wantCounted(t, as(e, 1, ana, audit.AnswerApproveWindow), 1, 2)
			if err := as(e, 1, denier, audit.AnswerDeny); err != nil {
				t.Fatalf("Deny by %d: %v", denier, err)
			}
			r := mustResult(t, ch)
			checkDenied(t, r, audit.CauseApprover)
			checkEvents(t, r, "request", "approval:approve_window", "decision:deny", "denied:approver")
			for _, ev := range r.Events() {
				if err := audit.CheckEvent(ev); err != nil {
					t.Errorf("%T: %v", ev, err)
				}
			}
			// No grant came from Ana's tap, and the pause covers it.
			checkDenied(t, e.now(secretsReq("laptop", "github-token")), audit.CauseLimit)
		})
	}
}

// TestRequiredApprovalsOnceWins: "Approve once" and "Approve 15 min"
// give no window.
func TestRequiredApprovalsOnceWins(t *testing.T) {
	for _, first := range []audit.Answer{audit.AnswerApproveOnce, audit.AnswerApproveWindow} {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, twoOfThree)
			defer e.stop()
			second := audit.AnswerApproveOnce
			if first == audit.AnswerApproveOnce {
				second = audit.AnswerApproveWindow
			}
			ch := e.decide(secretsReq("laptop", "github-token"))
			e.asked(1)
			wantCounted(t, as(e, 1, ana, first), 1, 2)
			if err := as(e, 1, bea, second); err != nil {
				t.Fatal(err)
			}
			r := mustResult(t, ch)
			checkAllowed(t, r)
			if r.Answer != audit.AnswerApproveOnce || r.WindowMinutes != 0 {
				t.Errorf("answer %s, %d min; want approve_once", r.Answer, r.WindowMinutes)
			}
			r.StartGrants()
			ch = e.decide(secretsReq("laptop", "github-token"))
			e.asked(2) // no grant: it asks again
			denyAs(t, e, 2, ana)
			mustResult(t, ch)
		})
	}
}

// TestRequiredApprovalsEarliestEnd: two windows end at the earliest end:
// the first tap's time plus its N, not the later tap's.
func TestRequiredApprovalsEarliestEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, ana, audit.AnswerApproveWindow), 1, 2)
		e.clock.Advance(30 * time.Second)
		if err := as(e, 1, cem, audit.AnswerApproveWindow); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		r.StartGrants()
		e.clock.Advance(14*time.Minute + 29*time.Second) // 1 s before Ana's tap + 15 min
		checkAllowed(t, e.now(secretsReq("laptop", "github-token")))
		e.clock.Advance(time.Second)
		ch = e.decide(secretsReq("laptop", "github-token"))
		e.asked(2)
		denyAs(t, e, 2, bea)
		mustResult(t, ch)
	})
}

// TestRequiredApprovalsAtOnce: taps of two or three approvers at the same
// time. Exactly one tap makes the request approved; no person counts
// twice, and the decision lists two different approvers.
func TestRequiredApprovalsAtOnce(t *testing.T) {
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, twoOfThree)
			defer e.stop()
			ch := e.decide(secretsReq("laptop", "github-token"))
			e.asked(1)
			users := []int64{ana, bea, cem, ana}
			errs := make([]error, len(users))
			var wg sync.WaitGroup
			for i, u := range users {
				wg.Go(func() { errs[i] = as(e, 1, u, audit.AnswerApproveOnce) })
			}
			wg.Wait()
			decided, counted := 0, 0
			for _, err := range errs {
				var c *approval.CountedError
				switch {
				case err == nil:
					decided++
				case errors.As(err, &c):
					counted++
				}
			}
			if decided != 1 || counted != 1 {
				t.Errorf("%d taps decided and %d counted; want 1 and 1: %v", decided, counted, errs)
			}
			r := mustResult(t, ch)
			checkAllowed(t, r)
			d := r.Events()[3].(audit.Decision)
			if len(d.ApprovedBy) != 2 || d.ApprovedBy[0] == d.ApprovedBy[1] {
				t.Errorf("approved by %v; want two different approvers", d.ApprovedBy)
			}
		})
	}
	// A Deny and the last Approve at the same time: never both count.
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, twoOfThree)
			defer e.stop()
			ch := e.decide(secretsReq("laptop", "github-token"))
			e.asked(1)
			wantCounted(t, as(e, 1, ana, audit.AnswerApproveOnce), 1, 2)
			var deny, approve error
			var wg sync.WaitGroup
			wg.Go(func() { deny = as(e, 1, cem, audit.AnswerDeny) })
			wg.Go(func() { approve = as(e, 1, bea, audit.AnswerApproveOnce) })
			wg.Wait()
			r := mustResult(t, ch)
			switch {
			case deny == nil && approve == nil:
				t.Error("both the Deny and the last Approve counted")
			case deny == nil:
				checkDenied(t, r, audit.CauseApprover)
			case approve == nil:
				checkAllowed(t, r)
			default:
				t.Errorf("neither counted: %v, %v", deny, approve)
			}
		})
	}
}

// TestRequiredApprovalsNotReached: a message that reached fewer than N
// approvers denies the request at once; one that reached N waits.
func TestRequiredApprovalsNotReached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		e.fake.FailSendTo([]int64{bea, cem})
		r := e.now(secretsReq("laptop", "github-token"))
		checkDenied(t, r, audit.CauseError)
		checkEvents(t, r, "request", "error:approver_failed", "error:approver_failed", "error:approver_failed", "denied:error")
		if open, _ := e.core.Counts("laptop"); open != 0 {
			t.Errorf("open %d after a denied request", open)
		}
		e.fake.FailSendTo([]int64{cem})
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(2)
		mustWait(t, ch)
		wantCounted(t, as(e, 2, ana, audit.AnswerApproveOnce), 1, 2)
		if err := as(e, 2, bea, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		checkAllowed(t, mustResult(t, ch))
	})
}

// TestRequiredApprovalsParts: two blocks with the same approvers and a
// different N are two parts; the request passes when each part has its
// own approvals, and the entries name the part.
func TestRequiredApprovalsParts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			split(cfg)
			need(cfg, "github-token", 2) // Bea and Cem, both
			// npm-token: Bea and Cem too, one tap
		})
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token", "npm-token"))
		e.asked(2)
		one, two := partAsked(t, e, 1), partAsked(t, e, 2)
		if one.Prompt.Need != 2 || two.Prompt.Need != 0 || one.Prompt.Parts[0].Need != 2 {
			t.Fatalf("need %d and %d; want 2 and 0", one.Prompt.Need, two.Prompt.Need)
		}
		wantCounted(t, on(t, e, 1, bea, audit.AnswerApproveOnce), 1, 2)
		if err := on(t, e, 2, cem, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatalf("part 2: %v", err)
		}
		if err := on(t, e, 1, bea, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrAlreadyCounted) {
			t.Fatalf("Bea again on part 1: %v", err)
		}
		if err := on(t, e, 1, cem, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		checkEvents(t, r, "request", "approval:approve_once", "approval:approve_once", "decision:approve_once",
			"decision:approve_once")
		for _, ev := range r.Events() {
			if err := audit.CheckEvent(ev); err != nil {
				t.Errorf("%T: %v", ev, err)
			}
		}
		ev := r.Events()
		if a := ev[1].(audit.Approval); a.Part != 1 || a.Parts != 2 || !slices.Equal(a.Secrets, []string{"github-token"}) {
			t.Errorf("approval entry %+v", a)
		}
		if d := ev[3].(audit.Decision); d.Part != 1 || !slices.Equal(d.ApprovedBy, []int64{bea, cem}) {
			t.Errorf("decision of part 1 %+v", d)
		}
		synctest.Wait()
		for _, x := range e.fake.Ended() {
			if x.Ending.Parts == nil || !slices.Equal((*x.Ending.Parts)[0].ApprovedBy, []int64{bea, cem}) {
				t.Errorf("ending of part %d: %+v", x.Prompt.Part, x.Ending)
			}
		}
	})
}

// TestRequiredApprovalsGroupChat: in a group chat, one message, and N
// taps by different approvers there.
func TestRequiredApprovalsGroupChat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			twoOfThree(cfg)
			s := cfg.Secrets["github-token"]
			s.Access[0].RequestChatID = -1001234567890
			cfg.Secrets["github-token"] = s
		})
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		p := e.asked(1)[0].Prompt
		if p.Chat != -1001234567890 || p.Need != 2 {
			t.Fatalf("chat %d need %d", p.Chat, p.Need)
		}
		wantCounted(t, as(e, 1, cem, audit.AnswerApproveOnce), 1, 2)
		if err := as(e, 1, cem, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrAlreadyCounted) {
			t.Errorf("Cem twice: %v", err)
		}
		if err := as(e, 1, ana, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if a := r.Events()[1].(audit.Approval); a.ChatID != -1001234567890 {
			t.Errorf("approval entry chat %d", a.ChatID)
		}
	})
}

// TestRequiredApprovalsReload: a reload that changes N, up or down,
// denies the waiting request and ends the grants of the row; one that
// keeps N leaves them.
func TestRequiredApprovalsReload(t *testing.T) {
	for _, n := range []int{1, 3} {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, twoOfThree)
			defer e.stop()
			// A grant of github-token from two taps.
			ch := e.decide(secretsReq("laptop", "github-token"))
			e.asked(1)
			wantCounted(t, as(e, 1, ana, audit.AnswerApproveWindow), 1, 2)
			if err := as(e, 1, bea, audit.AnswerApproveWindow); err != nil {
				t.Fatal(err)
			}
			mustResult(t, ch).StartGrants()
			checkAllowed(t, e.now(secretsReq("laptop", "github-token")))
			// A request that waits, with one tap.
			ch = e.decide(secretsReq("laptop", "db-password", "github-token"))
			e.asked(3)
			wantCounted(t, on(t, e, 2, ana, audit.AnswerApproveWindow), 1, 2)
			same, _ := testConfig(t)
			twoOfThree(same)
			if ended := e.core.Reload(same, nil); ended != 0 {
				t.Errorf("a reload with the same N ended %d grants", ended)
			}
			mustWait(t, ch)
			next, _ := testConfig(t)
			twoOfThree(next)
			need(next, "github-token", n)
			if ended := e.core.Reload(next, nil); ended != 1 {
				t.Errorf("a reload to N = %d ended %d grants; want 1", n, ended)
			}
			checkDenied(t, mustResult(t, ch), audit.CauseConfigChanged)
			if err := on(t, e, 2, bea, audit.AnswerApproveWindow); !errors.Is(err, approval.ErrUnknownRequest) {
				t.Errorf("a tap after the reload: %v", err)
			}
			ch = e.decide(secretsReq("laptop", "github-token"))
			asked := e.asked(4)
			if got := max(asked[3].Prompt.Need, 1); got != n {
				t.Errorf("need after the reload %d; want %d", got, n)
			}
			denyAs(t, e, 4, cem)
			mustResult(t, ch)
		})
	}
}

// TestRequiredApprovalsNeverHours: a "never" block asks outside its
// hours, and that ask needs N taps.
func TestRequiredApprovalsNeverHours(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			split(cfg)
			hours := parseHours(t, "03:00-03:20") // the clock is at noon
			setSecretRule(cfg, "backup-token", config.Rule{Ask: config.AskNever, Notify: true, Hours: &hours})
			approvers(cfg, "backup-token", ana, bea)
			need(cfg, "backup-token", 2)
		})
		defer e.stop()
		ch := e.decide(secretsReq("ci", "backup-token"))
		if p := e.asked(1)[0].Prompt; p.Need != 2 || !p.Once {
			t.Fatalf("prompt need %d once %v", p.Need, p.Once)
		}
		wantCounted(t, as(e, 1, bea, audit.AnswerApproveOnce), 1, 2)
		mustWait(t, ch)
		if err := as(e, 1, ana, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		checkAllowed(t, mustResult(t, ch))
	})
}

// TestRequiredApprovalsPreapprove: a scheduled grant needs N taps.
func TestRequiredApprovalsPreapprove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t, func(cfg *config.Broker) {
			twoOfThree(cfg)
			s := cfg.Secrets["github-token"]
			s.Access[0].Rule.Preapprove = true
			cfg.Secrets["github-token"] = s
		})
		defer e.stop()
		ch := e.decide(preSecrets("laptop", 2, time.Hour, 2*time.Hour, "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, cem, audit.AnswerApproveOnce), 1, 2)
		mustWait(t, ch)
		if err := as(e, 1, bea, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if r.GrantID == "" {
			t.Error("no scheduled grant")
		}
		checkEvents(t, r, "request", "approval:approve_once", "approval:approve_once", "decision:approve_once")
		// One Revoke, by any approver of the row, ends it.
		r.StartGrants()
		synctest.Wait()
		var hold *approval.Ending
		for _, u := range e.fake.Ended() {
			if u.Ending.Revoke {
				hold = &u.Ending
			}
		}
		if hold == nil || hold.ApprovedBy == nil || !slices.Equal(*hold.ApprovedBy, []int64{cem, bea}) {
			t.Errorf("the message with the Revoke button %+v; want it to name Cem and Bea", hold)
		}
		if err := as(e, 1, ana, audit.AnswerRevoke); err != nil {
			t.Fatalf("Ana's Revoke: %v", err)
		}
	})
}

// approvalRec records the approval entries of Renew taps.
type approvalRec struct {
	mu  sync.Mutex
	evs []audit.Approval
}

func (r *approvalRec) add(ev audit.Approval) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
	return nil
}

// TestRequiredApprovalsStandingAndRenew: a standing grant needs N taps,
// and so does its Renew; each Renew tap that counts has its entry, the
// same person counts once, and one Revoke ends the grant.
func TestRequiredApprovalsStandingAndRenew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := standEnv(t, func(cfg *config.Broker) {
			split(cfg)
			approvers(cfg, "github-token", ana, bea, cem)
			need(cfg, "github-token", 2)
		})
		defer e.stop()
		rec, apr := &renewRec{}, &approvalRec{}
		e.core.OnRenewed(rec.add)
		e.core.OnApproval(apr.add)
		ch := e.decide(standReq("laptop", newToken(t), "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, ana, audit.AnswerApproveOnce), 1, 2)
		if err := as(e, 1, cem, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		r.StartGrants()
		synctest.Wait()
		e.pass(23*day + time.Minute)
		w := e.warning()
		if w.Warning.Need != 2 {
			t.Errorf("the warning's need %d, want 2", w.Warning.Need)
		}
		renew := func(user int64) error {
			return e.fake.Answer(approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew,
				Message: w.Message, UserID: user})
		}
		firstTap := e.clock.Wall()
		wantCounted(t, renew(bea), 1, 2)
		if err := renew(bea); !errors.Is(err, approval.ErrAlreadyCounted) {
			t.Errorf("Bea's second Renew: %v", err)
		}
		e.pass(day)            // a later tap never makes the renewal longer
		e.clock.JumpWall(-day) // nor a wall clock that is set back
		if len(rec.all()) != 0 {
			t.Fatal("one Renew tap renewed the grant")
		}
		if err := renew(ana); err != nil {
			t.Fatalf("Ana's Renew: %v", err)
		}
		synctest.Wait()
		evs := rec.all()
		if len(evs) != 1 || !slices.Equal(evs[0].ApprovedBy, []int64{bea, ana}) || evs[0].RequiredApprovals != 2 {
			t.Fatalf("renew entries %+v", evs)
		}
		// The wall clock was set back by a day after the first tap, so the
		// end on the wall shows one day earlier; on the monotonic clock the
		// renewal ends 30 days after the first tap.
		if want := firstTap.Add(29 * day).UTC().Truncate(time.Second).Format(time.RFC3339); evs[0].NotAfter != want {
			t.Errorf("the renewal ends %s; want %s", evs[0].NotAfter, want)
		}
		apr.mu.Lock()
		if len(apr.evs) != 2 || apr.evs[0].UserID != bea || apr.evs[1].UserID != ana || apr.evs[1].Count != 2 {
			t.Errorf("approval entries of the Renew taps %+v", apr.evs)
		}
		apr.mu.Unlock()
		// One Revoke, by Cem alone, ends the new grant.
		rev := approval.Answer{RequestID: evs[0].RequestID, Action: audit.AnswerRevoke, Message: w.Message, UserID: cem}
		if err := e.fake.Answer(rev); err != nil {
			t.Fatalf("Cem's Revoke: %v", err)
		}
	})
}

// blockingApprovals is an OnApproval function that can fail, or wait on
// a channel while a test taps again.
type blockingApprovals struct {
	approvalRec
	fail    error
	started chan struct{}
	release chan struct{}
}

func (b *blockingApprovals) add(ev audit.Approval) error {
	if b.started != nil {
		b.started <- struct{}{}
		<-b.release
	}
	if b.fail != nil {
		return b.fail
	}
	return b.approvalRec.add(ev)
}

// renewEnvN starts a core with a standing grant of github-token that
// needs 2 of Ana, Bea and Cem, past its warning. It returns a function
// that taps Renew as a user, and the decision recorder.
func renewEnvN(t *testing.T, apr func(audit.Approval) error) (*env, func(int64) error, *renewRec, approvaltestWarned) {
	t.Helper()
	e := standEnv(t, func(cfg *config.Broker) {
		split(cfg)
		approvers(cfg, "github-token", ana, bea, cem)
		need(cfg, "github-token", 2)
	})
	rec := &renewRec{}
	e.core.OnRenewed(rec.add)
	if apr != nil {
		e.core.OnApproval(apr)
	}
	ch := e.decide(standReq("laptop", newToken(t), "github-token"))
	e.asked(1)
	wantCounted(t, as(e, 1, ana, audit.AnswerApproveOnce), 1, 2)
	if err := as(e, 1, cem, audit.AnswerApproveOnce); err != nil {
		t.Fatal(err)
	}
	r := mustResult(t, ch)
	r.StartGrants()
	synctest.Wait()
	e.pass(23*day + time.Minute)
	w := e.warning()
	return e, func(user int64) error {
		return e.fake.Answer(approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew,
			Message: w.Message, UserID: user})
	}, rec, approvaltestWarned{requestID: r.RequestID, message: e.fake.Asked()[0].Message}
}

// approvaltestWarned names the request of a grant and its message, for
// a Revoke.
type approvaltestWarned struct {
	requestID string
	message   approval.MessageID
}

// TestRequiredRenewRefused: a Renew tap counts only when its approval
// entry is on disk; a tap while an entry is written must come again; a
// Revoke while it is written ends the grant, and the tap does not count;
// a renewal whose decision entry fails leaves the last tap out, so it
// can come again.
func TestRequiredRenewRefused(t *testing.T) {
	t.Run("no OnApproval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e, renew, rec, _ := renewEnvN(t, nil)
			defer e.stop()
			if err := renew(bea); !errors.Is(err, approval.ErrNotAllowed) {
				t.Errorf("a Renew without OnApproval: %v", err)
			}
			if len(rec.all()) != 0 {
				t.Error("renewed")
			}
		})
	})
	t.Run("the entry fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := &blockingApprovals{fail: errors.New("disk full")}
			e, renew, _, _ := renewEnvN(t, b.add)
			defer e.stop()
			if err := renew(bea); !errors.Is(err, approval.ErrNotAllowed) {
				t.Errorf("a Renew whose entry failed: %v", err)
			}
			b.fail = nil
			wantCounted(t, renew(bea), 1, 2) // it did not count before
		})
	})
	t.Run("a tap and a Revoke while the entry is written", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := &blockingApprovals{started: make(chan struct{}), release: make(chan struct{})}
			e, renew, rec, w := renewEnvN(t, b.add)
			defer e.stop()
			first := make(chan error, 1)
			go func() { first <- renew(bea) }()
			<-b.started
			if err := renew(ana); !errors.Is(err, approval.ErrTooEarly) {
				t.Errorf("a Renew while an entry is written: %v, want ErrTooEarly", err)
			}
			if err := renew(strangerID); !errors.Is(err, approval.ErrNotApprover) {
				t.Errorf("a stranger's Renew while an entry is written: %v", err)
			}
			rev := approval.Answer{RequestID: w.requestID, Action: audit.AnswerRevoke, Message: w.message, UserID: cem}
			if err := e.fake.Answer(rev); err != nil {
				t.Errorf("Cem's Revoke: %v", err)
			}
			close(b.release)
			if err := <-first; !errors.Is(err, approval.ErrUnknownRequest) {
				t.Errorf("the Renew of a revoked grant: %v, want ErrUnknownRequest", err)
			}
			if len(rec.all()) != 0 {
				t.Error("a revoked grant was renewed")
			}
		})
	})
	t.Run("the decision entry fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			apr := &approvalRec{}
			e, renew, rec, _ := renewEnvN(t, apr.add)
			defer e.stop()
			wantCounted(t, renew(bea), 1, 2)
			rec.mu.Lock()
			rec.fail = errors.New("disk full")
			rec.mu.Unlock()
			if err := renew(ana); !errors.Is(err, approval.ErrNotAllowed) {
				t.Fatalf("a Renew whose decision entry failed: %v", err)
			}
			rec.mu.Lock()
			rec.fail = nil
			rec.mu.Unlock()
			if err := renew(ana); err != nil {
				t.Fatalf("Ana's Renew again: %v", err)
			}
			if evs := rec.all(); len(evs) != 1 || !slices.Equal(evs[0].ApprovedBy, []int64{bea, ana}) {
				t.Errorf("renew entries %+v", evs)
			}
		})
	})
}

// TestRequiredApprovalsTapTime: the time that starts at the tap (the one
// minute of a login pre-approval) starts at the first approval.
func TestRequiredApprovalsTapTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, ana, audit.AnswerApproveOnce), 1, 2)
		e.clock.Advance(40 * time.Second)
		if err := as(e, 1, bea, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		if got := mustResult(t, ch).SinceTap(); got != 40*time.Second {
			t.Errorf("SinceTap %v; want 40s, from Ana's tap", got)
		}
	})
}

// TestRequiredApprovalsStaleEntries: a Deny of another request for the
// secret after the first approval denies the request at its last
// approval (cause limit), and every entry passes the audit check.
func TestRequiredApprovalsStaleEntries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, ana, audit.AnswerApproveWindow), 1, 2)
		other := e.decide(secretsReq("laptop", "github-token"))
		e.asked(2)
		denyAs(t, e, 2, bea)
		mustResult(t, other)
		if err := as(e, 1, cem, audit.AnswerApproveWindow); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseLimit)
		synctest.Wait()
		for _, x := range e.fake.Ended() {
			if x.Message == e.fake.Asked()[0].Message && (x.Ending.Answer != "" || x.Ending.Cause != audit.CauseLimit) {
				t.Errorf("the message of a denied request shows %+v", x.Ending)
			}
		}
		checkEvents(t, r, "request", "approval:approve_window", "approval:approve_window", "decision:approve_window",
			"denied:limit")
		for _, ev := range r.Events() {
			if err := audit.CheckEvent(ev); err != nil {
				t.Errorf("%T: %v", ev, err)
			}
		}
	})
}

// TestRequiredApprovalsClockSetBack: a wall clock that is set back between
// two taps cannot make the grant longer: the end is the earlier one on
// each clock.
func TestRequiredApprovalsClockSetBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, twoOfThree)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		wantCounted(t, as(e, 1, ana, audit.AnswerApproveWindow), 1, 2) // 12:00
		e.clock.JumpWall(-10 * time.Minute)
		if err := as(e, 1, cem, audit.AnswerApproveWindow); err != nil { // 11:50 on the wall
			t.Fatal(err)
		}
		mustResult(t, ch).StartGrants()
		e.clock.JumpWall(16 * time.Minute) // 12:06 on the wall: past Cem's end at 12:05
		ch = e.decide(secretsReq("laptop", "github-token"))
		e.asked(2)
		denyAs(t, e, 2, bea)
		mustResult(t, ch)
	})
}

// TestRequiredRenewOverTwoWarnings: Renew taps on the first and on the
// last warning count together, each only on the newest warning of its time.
func TestRequiredRenewOverTwoWarnings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apr := &approvalRec{}
		e, renew, rec, _ := renewEnvN(t, apr.add)
		defer e.stop()
		wantCounted(t, renew(bea), 1, 2)
		e.pass(5 * day)
		all := e.fake.Warnings()
		if len(all) != 2 {
			t.Fatalf("%d warnings, want 2", len(all))
		}
		if err := renew(ana); !errors.Is(err, approval.ErrWrongMessage) {
			t.Errorf("Ana's Renew on the first warning: %v, want ErrWrongMessage", err)
		}
		last := func(user int64) error {
			return e.fake.Answer(approval.Answer{RequestID: all[1].Warning.RequestID, Action: audit.AnswerRenew,
				Message: all[1].Message, UserID: user})
		}
		if err := last(bea); !errors.Is(err, approval.ErrAlreadyCounted) {
			t.Errorf("Bea's second Renew, on the last warning: %v", err)
		}
		if err := last(ana); err != nil {
			t.Fatalf("Ana's Renew on the last warning: %v", err)
		}
		if evs := rec.all(); len(evs) != 1 || !slices.Equal(evs[0].ApprovedBy, []int64{bea, ana}) {
			t.Errorf("renew entries %+v", evs)
		}
	})
}

// TestRevokedRenewalIsNotMadeAgain: a renewal that is revoked before its
// handover is over. The old grant gets no other warning, and the Renew taps
// that made the renewal count for nothing else.
func TestRevokedRenewalIsNotMadeAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		apr := &approvalRec{}
		e, renew, rec, _ := renewEnvN(t, apr.add)
		defer e.stop()
		wantCounted(t, renew(bea), 1, 2)
		if err := renew(ana); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		rev := approval.Answer{RequestID: rec.all()[0].RequestID, Action: audit.AnswerRevoke, Message: e.warning().Message, UserID: cem}
		if err := e.fake.Answer(rev); err != nil {
			t.Fatalf("Cem's Revoke of the renewal: %v", err)
		}
		e.pass(5 * day)
		if n := len(e.fake.Warnings()); n != 1 {
			t.Errorf("%d warnings, want no other one after the revoked renewal", n)
		}
		if err := renew(cem); err == nil || len(rec.all()) != 1 {
			t.Errorf("Cem's Renew after the revoked renewal: %v, %d renewals", err, len(rec.all()))
		}
	})
}

// TestLastWarningWhileTheLastTapIsWritten: the last warning goes out while
// the approval entry of the last Renew tap is being written. The entry of
// the renewal and its Revoke button stay on the message that was tapped,
// and the new warning loses its button.
func TestLastWarningWhileTheLastTapIsWritten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var e *env
		n := 0
		apr := func(audit.Approval) error {
			if n++; n == 2 {
				e.pass(5 * day)
				// On the phone, but not known to be the newest yet.
				w := e.fake.Warnings()[1]
				if err := e.fake.Answer(approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew,
					Message: w.Message, UserID: cem}); !errors.Is(err, approval.ErrTooEarly) {
					t.Errorf("a Renew on the new warning meanwhile: %v, want ErrTooEarly", err)
				}
			}
			return nil
		}
		started, renew, rec, _ := renewEnvN(t, apr)
		e = started
		defer e.stop()
		first := e.warning()
		wantCounted(t, renew(bea), 1, 2)
		if err := renew(ana); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		all := e.fake.Warnings()
		if len(all) != 2 {
			t.Fatalf("%d warnings, want 2", len(all))
		}
		if evs := rec.all(); len(evs) != 1 || evs[0].MessageID != string(first.Message) {
			t.Errorf("renew entries %+v, want one on the tapped message", evs)
		}
		if got := e.endingOf(first.Message); !got.Revoke {
			t.Errorf("the tapped warning got %+v, want Revoke", got)
		}
		if got := e.endingOf(all[1].Message); got.GrantEnd != audit.EndRenewed {
			t.Errorf("the new warning got %+v, want renewed", got)
		}
	})
}
