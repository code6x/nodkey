package approval_test

// Tests of the warning before the end of a standing grant and of Renew
// (DESIGN.md section 8). The fake clock starts at noon on 2026-10-14; the
// window is 03:00-05:00 each day, the grant lasts 30 days, and warn_days
// is 7, so the first warning comes at noon on 2026-11-06, and the last one
// at noon on 2026-11-11, 2 days before the end.

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/grantkey"
)

const day = 24 * time.Hour

// renewRec records the decision entries of Renew taps.
type renewRec struct {
	mu   sync.Mutex
	evs  []audit.Decision
	fail error
}

func (r *renewRec) add(ev audit.Decision) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.evs = append(r.evs, ev)
	return nil
}

func (r *renewRec) all() []audit.Decision {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Decision(nil), r.evs...)
}

// renewEnv starts a core with one standing grant of laptop. It returns the
// token and the result of the grant.
func renewEnv(t *testing.T, edit ...func(*config.Broker)) (*env, grantkey.Token, *approval.Result, *renewRec, *endedRecorder) {
	t.Helper()
	e := standEnv(t, edit...)
	rec, ended := &renewRec{}, &endedRecorder{}
	e.core.OnRenewed(rec.add)
	e.core.OnGrantEnded(ended.add)
	tok := newToken(t)
	res := e.grant(standReq("laptop", tok, "github-token"), 1)
	return e, tok, res, rec, ended
}

// warning waits for the one warning and returns it.
func (e *env) warning() approvaltest.Warned {
	e.t.Helper()
	w := e.fake.Warnings()
	if len(w) != 1 {
		e.t.Fatalf("%d warnings, want 1", len(w))
	}
	return w[0]
}

// renewTap presses Renew on the warning w, as the approver.
func (e *env) renewTap(w approvaltest.Warned) error {
	return e.fake.Answer(approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew,
		Message: w.Message, UserID: approverID})
}

// use uses a standing grant of laptop with tok and returns the result.
func (e *env) use(tok grantkey.Token) *approval.Result {
	h := grantkey.Hash(tok)
	return e.core.UseStanding(approval.StandingRequest{Client: "laptop", Secrets: []string{"github-token"}, Token: &h})
}

func alarmOf(res *approval.Result) audit.AlarmCause {
	for _, ev := range res.Events() {
		if a, ok := ev.(audit.GrantAlarm); ok {
			return a.Cause
		}
	}
	return ""
}

// TestWarningsBeforeTheEnd: one warning comes warn_days before the end and
// one 2 days before it, and no more.
func TestWarningsBeforeTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, res, _, _ := renewEnv(t)
		defer e.stop()
		e.pass(23*day - time.Minute)
		if n := len(e.fake.Warnings()); n != 0 {
			t.Fatalf("%d warnings before warn_days", n)
		}
		e.pass(2 * time.Minute)
		w := e.warning().Warning
		if w.RequestID != res.RequestID || w.GrantID != res.GrantID || w.Client != "laptop" || w.Uses != 2 ||
			len(w.Secrets) != 1 || w.Secrets[0] != "github-token" || len(w.Windows) != 1 ||
			w.Windows[0] != "daily 03:00-05:00" || !w.End.Equal(noon.Add(30*day)) || w.ShortCode == "" {
			t.Errorf("warning %+v", w)
		}
		if w.Last {
			t.Error("the first warning says that it is the last")
		}
		e.pass(5*day - 5*time.Minute) // 2 days and 4 minutes before the end
		if n := len(e.fake.Warnings()); n != 1 {
			t.Fatalf("%d warnings before the last 2 days, want 1", n)
		}
		e.pass(5 * time.Minute)
		all := e.fake.Warnings()
		if len(all) != 2 || !all[1].Warning.Last || all[1].Warning.GrantID != res.GrantID || all[1].Message == all[0].Message {
			t.Fatalf("warnings %+v, want a last one of the same grant", all)
		}
		e.pass(47 * time.Hour)
		if n := len(e.fake.Warnings()); n != 2 {
			t.Errorf("%d warnings, want 2", n)
		}
	})
}

func TestWarningSendFailsNotRepeated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, _, _ := renewEnv(t)
		defer e.stop()
		e.fake.FailWarn(errors.New("telegram is down"))
		e.pass(23*day + time.Minute)
		e.fake.FailWarn(nil)
		e.pass(day)
		if n := len(e.fake.Warnings()); n != 0 {
			t.Errorf("%d warnings: a warning gets one try", n)
		}
	})
}

func TestNoWarningForAShortGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := standEnv(t)
		defer e.stop()
		r := standReq("laptop", newToken(t), "github-token")
		r.NotAfter = noon.Add(7 * day) // not longer than warn_days
		e.grant(r, 1)
		e.pass(8 * day)
		if n := len(e.fake.Warnings()); n != 0 {
			t.Errorf("%d warnings for a grant of 7 days", n)
		}
	})
}

func TestNoWarningAfterTheGrantEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, res, _, _ := renewEnv(t)
		defer e.stop()
		e.pass(day)
		if _, ok := e.core.CancelGrant("laptop", res.GrantID); !ok {
			t.Fatal("cannot cancel the grant")
		}
		e.pass(30 * day)
		if n := len(e.fake.Warnings()); n != 0 {
			t.Errorf("%d warnings for an ended grant", n)
		}
	})
}

// TestCancelEndsTheWaitingRenewal: a cancel of the old grant also gives the
// end entry of its renewal, so a restart does not report it.
func TestCancelEndsTheWaitingRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, old, rec, ended := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		ev, ok := e.core.CancelGrant("laptop", old.GrantID)
		if !ok || ev.GrantID != old.GrantID || ev.Cause != audit.EndCancelled {
			t.Fatalf("CancelGrant = %+v, %v", ev, ok)
		}
		synctest.Wait()
		evs := ended.all()
		if len(evs) != 1 || evs[0].GrantID != rec.all()[0].GrantID || evs[0].Cause != audit.EndCancelled {
			t.Errorf("end entries %+v, want the one of the renewal", evs)
		}
	})
}

// TestRenewHandsOverOnTheNextUse: Renew writes its entry and makes a new
// grant with no token. The next use of the old token gets a token of the
// new grant, and the old grant ends with cause renewed. The old token used
// again is an old_token alarm, which ends the new grant.
func TestRenewHandsOverOnTheNextUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, ended := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute) // noon on 2026-11-06
		w := e.warning()
		at := e.clock.Wall()
		if err := e.renewTap(w); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		evs := rec.all()
		if len(evs) != 1 {
			t.Fatalf("%d renew entries", len(evs))
		}
		d := evs[0]
		end := at.Add(30 * day).Truncate(time.Second)
		if d.Answer != audit.AnswerRenew || d.RenewOf != old.GrantID || d.GrantID == "" || d.GrantID == old.GrantID ||
			d.RequestID == old.RequestID || d.Kind != audit.KindStanding || d.UserID != approverID ||
			d.NotAfter != end.UTC().Format(time.RFC3339) || len(d.Secrets) != 1 || d.Uses != 2 || len(d.Windows) != 1 ||
			d.MessageID != string(w.Message) || d.TokenHash != "" {
			t.Errorf("renew entry %+v", d)
		}
		// The warning now carries the Revoke button of the new grant.
		var hold *approvaltest.Ended
		for _, u := range e.fake.Ended() {
			if u.Message == w.Message {
				hold = &u
			}
		}
		if hold == nil || !hold.Ending.Revoke || hold.Prompt.RequestID != d.RequestID || !hold.Prompt.Until.Equal(end) {
			t.Errorf("the warning message was not given the new grant: %+v", hold)
		}
		if err := e.renewTap(w); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("a second Renew: %v, want ErrUnknownRequest", err)
		}
		if n := len(ended.all()); n != 0 {
			t.Fatalf("%d ended entries before the handover", n)
		}

		e.pass(15*time.Hour + 30*time.Minute) // 03:30 on 2026-11-07
		res := e.use(tok)
		checkAllowed(t, res)
		next, ok := res.NewToken()
		if !ok {
			t.Fatal("no new token")
		}
		var used audit.GrantUsed
		for _, ev := range res.Events() {
			if u, ok := ev.(audit.GrantUsed); ok {
				used = u
			}
		}
		if used.GrantID != d.GrantID || used.Via != audit.ViaStanding {
			t.Errorf("the use names %+v, want the new grant", used)
		}
		synctest.Wait()
		got := ended.all()
		if len(got) != 1 || got[0].Cause != audit.EndRenewed || got[0].GrantID != old.GrantID {
			t.Fatalf("ended entries %+v; want the old grant, renewed", got)
		}
		if h, _, _, _ := e.core.StandingGrants("laptop"); len(h) != 1 || h[0] != grantkey.Hash(next) {
			t.Error("the new grant must hold the new token")
		}
		// The second use in the same window still counts toward the window.
		next = e.useGrant(next)
		if r := e.use(next); r.Allowed || alarmOf(r) != audit.AlarmOverUses {
			t.Errorf("a third use in the window: allowed %v, alarm %q", r.Allowed, alarmOf(r))
		}
	})
}

func TestOldTokenAfterRenewalIsAnAlarm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, _, rec, ended := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatal(err)
		}
		e.pass(15*time.Hour + 30*time.Minute)
		_ = e.useGrant(tok)
		res := e.use(tok)
		if res.Allowed || alarmOf(res) != audit.AlarmOldToken {
			t.Fatalf("the old token again: allowed %v, alarm %q", res.Allowed, alarmOf(res))
		}
		var alarmEnd []audit.GrantEnded
		for _, ev := range res.Events() {
			if g, ok := ev.(audit.GrantEnded); ok {
				alarmEnd = append(alarmEnd, g)
			}
		}
		if len(alarmEnd) != 1 || alarmEnd[0].Cause != audit.EndAlarm || alarmEnd[0].GrantID != rec.all()[0].GrantID {
			t.Errorf("the alarm ended %+v; want the new grant", alarmEnd)
		}
		if h, _, _, _ := e.core.StandingGrants("laptop"); len(h) != 0 {
			t.Error("a grant is left after the alarm")
		}
		_ = ended
	})
}

// TestRenewHandsOverAtTheOldEnd: with no use before the old grant's end,
// the old token passes to the new grant at that end.
func TestRenewHandsOverAtTheOldEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, ended := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatal(err)
		}
		e.pass(7 * day) // past the old end
		got := ended.all()
		if len(got) != 1 || got[0].Cause != audit.EndRenewed || got[0].GrantID != old.GrantID {
			t.Fatalf("ended entries %+v", got)
		}
		e.pass(15*time.Hour + 30*time.Minute) // 03:30
		res := e.use(tok)
		checkAllowed(t, res)
		var used audit.GrantUsed
		for _, ev := range res.Events() {
			if u, ok := ev.(audit.GrantUsed); ok {
				used = u
			}
		}
		if used.GrantID != rec.all()[0].GrantID {
			t.Errorf("the use names grant %q, want the new grant", used.GrantID)
		}
	})
}

// TestRevokeOfARenewedGrantEndsTheRenewal: the renewal has no token of its
// own, so it ends with its grant.
func TestRevokeOfARenewedGrantEndsTheRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, _, _, ended := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatal(err)
		}
		e.tap(1, audit.AnswerRevoke)
		synctest.Wait()
		got := ended.all()
		if len(got) != 2 || got[0].Cause != audit.EndRevoked || got[1].Cause != audit.EndRevoked {
			t.Fatalf("ended entries %+v; want both revoked", got)
		}
		e.pass(15*time.Hour + 30*time.Minute)
		if res := e.use(tok); res.Allowed {
			t.Error("the token works after Revoke")
		}
	})
}

func TestRenewRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, old, rec, _ := renewEnv(t)
		defer e.stop()
		// No warning yet: no Renew.
		ans := approval.Answer{RequestID: old.RequestID, Action: audit.AnswerRenew, Message: e.fake.Asked()[0].Message, UserID: approverID}
		if err := e.fake.Answer(ans); !errors.Is(err, approval.ErrWrongMessage) {
			t.Errorf("Renew before the warning: %v", err)
		}
		e.pass(23*day + time.Minute)
		w := e.warning()
		tests := []struct {
			name string
			ans  approval.Answer
			want error
		}{
			{"another user", approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew, Message: w.Message, UserID: approverID + 1}, approval.ErrNotApprover},
			{"no user", approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew, Message: w.Message}, approval.ErrNotApprover},
			{"another message", approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew, Message: e.fake.Asked()[0].Message, UserID: approverID}, approval.ErrWrongMessage},
			{"another chat", approval.Answer{RequestID: w.Warning.RequestID, Action: audit.AnswerRenew, Message: "other:" + w.Message, UserID: approverID}, approval.ErrWrongMessage},
			{"an unknown request", approval.Answer{RequestID: w.Warning.GrantID, Action: audit.AnswerRenew, Message: w.Message, UserID: approverID}, approval.ErrUnknownRequest},
		}
		for _, tt := range tests {
			if err := e.fake.Answer(tt.ans); !errors.Is(err, tt.want) {
				t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
			}
		}
		// The entry cannot be written: no new grant.
		rec.mu.Lock()
		rec.fail = errors.New("disk full")
		rec.mu.Unlock()
		if err := e.renewTap(w); !errors.Is(err, approval.ErrNotAllowed) {
			t.Errorf("Renew without its entry: %v", err)
		}
		if n := len(e.core.ListStanding()); n != 1 {
			t.Errorf("%d grants listed", n)
		}
		if h, _, _, _ := e.core.StandingGrants("laptop"); len(h) != 1 {
			t.Errorf("%d grants after a failed Renew, want 1", len(h))
		}
		if n := len(rec.all()); n != 0 {
			t.Errorf("%d entries", n)
		}
		// An ended grant cannot be renewed.
		if _, ok := e.core.CancelGrant("laptop", old.GrantID); !ok {
			t.Fatal("cannot cancel")
		}
		rec.mu.Lock()
		rec.fail = nil
		rec.mu.Unlock()
		synctest.Wait()
		var last approval.Ending
		for _, u := range e.fake.Ended() {
			if u.Message == w.Message {
				last = u.Ending
			}
		}
		if last.GrantEnd != audit.EndCancelled || last.Revoke {
			t.Errorf("the warning was not updated at the end of its grant: %+v", last)
		}
		if err := e.renewTap(w); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("Renew of an ended grant: %v", err)
		}
		if n := len(rec.all()); n != 0 {
			t.Errorf("%d entries", n)
		}
	})
}

func TestRenewKeepsToMaxDaysAndMaxGrants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, rec, _ := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		w := e.warning()
		e.cfg.Standing.MaxGrants = 0 // as if the client had too many
		if err := e.renewTap(w); !errors.Is(err, approval.ErrNotAllowed) {
			t.Errorf("Renew over max_grants: %v", err)
		}
		e.cfg.Standing.MaxGrants = 1
		e.cfg.Standing.MaxDays = 10
		at := e.clock.Wall()
		if err := e.renewTap(w); err != nil {
			t.Fatal(err)
		}
		evs := rec.all()
		if len(evs) != 1 || evs[0].NotAfter != at.Add(10*day).Truncate(time.Second).UTC().Format(time.RFC3339) {
			t.Errorf("renew entries %+v; want an end after max_days", evs)
		}
		// The renewal takes the place of its grant: a client at max_grants
		// stays there.
		if n := len(e.core.ListStanding()); n != 1 {
			t.Errorf("%d grants listed, want 1", n)
		}
	})
}

// TestRenewalWaitingPastItsWarningDoesNotSpin: a renewal that still waits
// for its handover when its own warning time comes must not wake the
// timer again and again. With a loop, synctest.Wait in pass never returns.
func TestRenewalWaitingPastItsWarningDoesNotSpin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, _, _ := renewEnv(t, func(c *config.Broker) { c.Standing.WarnDays = 20 })
		defer e.stop()
		e.pass(10*day + time.Hour) // the warning of the 30-day grant came
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		e.pass(11 * day) // past the warning time of the renewal, before the old end
		if n := len(e.fake.Warnings()); n != 1 {
			t.Errorf("%d warnings, want 1", n)
		}
	})
}

// endingOf returns the last update of the message m.
func (e *env) endingOf(m approval.MessageID) approval.Ending {
	var last approval.Ending
	for _, u := range e.fake.Ended() {
		if u.Message == m {
			last = u.Ending
		}
	}
	return last
}

// TestOnlyTheNewestRenewCounts: the warning 2 days before the end takes the
// place of the first one. A Renew on the first one does nothing, and its
// message loses the button; a Renew on the newest one makes the new grant.
func TestOnlyTheNewestRenewCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, _ := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		first := e.warning()
		e.pass(5 * day)
		all := e.fake.Warnings()
		if len(all) != 2 {
			t.Fatalf("%d warnings, want 2", len(all))
		}
		if got := e.endingOf(first.Message); !got.Replaced || got.Revoke || got.GrantEnd != "" {
			t.Errorf("the first warning got %+v, want replaced", got)
		}
		if err := e.renewTap(first); !errors.Is(err, approval.ErrWrongMessage) {
			t.Errorf("Renew on the first warning: %v, want ErrWrongMessage", err)
		}
		if n := len(rec.all()); n != 0 {
			t.Fatalf("%d entries after a Renew on the first warning", n)
		}
		e.pass(47 * time.Hour) // one hour before the end
		if err := e.renewTap(all[1]); err != nil {
			t.Fatalf("Renew on the newest warning: %v", err)
		}
		if err := e.renewTap(first); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("Renew on the first warning after the renewal: %v", err)
		}
		synctest.Wait()
		if evs := rec.all(); len(evs) != 1 || evs[0].RenewOf != old.GrantID || evs[0].MessageID != string(all[1].Message) {
			t.Errorf("renew entries %+v", evs)
		}
		if got := e.endingOf(all[1].Message); !got.Revoke {
			t.Errorf("the newest warning got %+v, want a Revoke button", got)
		}
		e.pass(16*time.Hour + 30*time.Minute) // 03:31 on 2026-11-14, past the old end
		checkAllowed(t, e.use(tok))
	})
}

// TestNoLastWarningAfterRenew: a grant that is renewed gets no more
// warnings, and its renewal gets its own ones later.
func TestNoLastWarningAfterRenew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, _, _ := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatal(err)
		}
		e.pass(6 * day)
		if n := len(e.fake.Warnings()); n != 1 {
			t.Errorf("%d warnings of a renewed grant, want 1", n)
		}
		e.pass(17 * day) // the first warning of the renewal: 23 days after the tap
		if n := len(e.fake.Warnings()); n != 2 {
			t.Errorf("%d warnings, want the first one of the renewal too", n)
		}
	})
}

// TestLastWarningIsTheOnlyOne: with a short warn_days, the first warning
// is the last too.
func TestLastWarningIsTheOnlyOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, _, _ := renewEnv(t, func(c *config.Broker) { c.Standing.WarnDays = 2 })
		defer e.stop()
		e.pass(28*day + time.Minute)
		if w := e.warning().Warning; !w.Last {
			t.Error("the only warning does not say that it is the last")
		}
		e.pass(day)
		if n := len(e.fake.Warnings()); n != 1 {
			t.Errorf("%d warnings, want 1", n)
		}
	})
}

// TestFailedLastWarningKeepsTheFirst: when the last warning cannot be
// sent, the button of the first one still counts for the core.
func TestFailedLastWarningKeepsTheFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, rec, _ := renewEnv(t, func(c *config.Broker) { c.Standing.WarnDays = 3 })
		defer e.stop()
		e.pass(27*day + time.Minute)
		w := e.warning()
		e.fake.FailWarn(errors.New("telegram is down"))
		e.pass(day)
		if got := e.endingOf(w.Message); got.Replaced {
			t.Error("the first warning lost its button, and no other came")
		}
		if err := e.renewTap(w); err != nil || len(rec.all()) != 1 {
			t.Errorf("Renew: %v, %d entries", err, len(rec.all()))
		}
	})
}

// TestPauseEndsBothWarnings: after a pause no Renew counts, on any of the
// two warnings, and the newest one loses its button.
func TestPauseEndsBothWarnings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _, rec, _ := renewEnv(t)
		defer e.stop()
		e.pass(23*day + time.Minute)
		e.pass(5 * day)
		all := e.fake.Warnings()
		if len(all) != 2 {
			t.Fatalf("%d warnings, want 2", len(all))
		}
		e.core.Pause(approverID)
		synctest.Wait()
		for i, w := range all {
			if err := e.renewTap(w); !errors.Is(err, approval.ErrUnknownRequest) {
				t.Errorf("Renew on warning %d after a pause: %v", i+1, err)
			}
		}
		if got := e.endingOf(all[1].Message); got.GrantEnd != audit.EndRevoked {
			t.Errorf("the newest warning got %+v, want revoked", got)
		}
		e.core.Resume()
		if err := e.renewTap(all[1]); !errors.Is(err, approval.ErrUnknownRequest) || len(rec.all()) != 0 {
			t.Errorf("Renew after Resume: %v, %d entries", err, len(rec.all()))
		}
	})
}

// TestRenewWhileTheNextWarningIsWritten: the last warning goes out while
// the entry of a Renew on the first one is being written. The Renew counts,
// and the new warning loses its button. When the entry cannot be written,
// the new warning takes the place of the first one.
func TestRenewWhileTheNextWarningIsWritten(t *testing.T) {
	for name, fail := range map[string]error{"written": nil, "not written": errors.New("disk full")} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, _, _, _, _ := renewEnv(t)
				defer e.stop()
				e.pass(23*day + time.Minute)
				first := e.warning()
				e.core.OnRenewed(func(audit.Decision) error {
					e.pass(5 * day)
					return fail
				})
				err := e.renewTap(first)
				synctest.Wait()
				all := e.fake.Warnings()
				if len(all) != 2 {
					t.Fatalf("%d warnings, want 2", len(all))
				}
				if fail == nil {
					if err != nil {
						t.Fatalf("Renew: %v", err)
					}
					if got := e.endingOf(all[1].Message); got.GrantEnd != audit.EndRenewed {
						t.Errorf("the new warning got %+v, want renewed", got)
					}
					if got := e.endingOf(first.Message); !got.Revoke {
						t.Errorf("the tapped warning got %+v, want Revoke", got)
					}
					if err := e.renewTap(all[1]); !errors.Is(err, approval.ErrUnknownRequest) {
						t.Errorf("Renew on the new warning: %v", err)
					}
					return
				}
				if !errors.Is(err, approval.ErrNotAllowed) || !e.endingOf(first.Message).Replaced {
					t.Fatalf("Renew without its entry: %v", err)
				}
				e.core.OnRenewed(func(audit.Decision) error { return nil })
				if err := e.renewTap(first); !errors.Is(err, approval.ErrWrongMessage) {
					t.Errorf("Renew on the first warning: %v", err)
				}
				if err := e.renewTap(all[1]); err != nil {
					t.Errorf("Renew on the new warning: %v", err)
				}
			})
		})
	}
}
