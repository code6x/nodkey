package approval_test

// Tests of Restore (DESIGN.md section 8, "Grants after a restart").

import (
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/grantkey"
)

// recordLog collects the entries of a broker, in order, as the records
// that audit.ReadRecords returns.
type recordLog struct {
	clock interface{ Wall() time.Time }
	recs  []audit.Record
}

func (l *recordLog) add(evs ...audit.Event) uint64 {
	for _, ev := range evs {
		l.recs = append(l.recs, audit.Record{Seq: uint64(len(l.recs) + 1), Time: l.clock.Wall().UTC(), Event: ev})
	}
	return uint64(len(l.recs))
}

// seqOf returns the seq of the first record of the event name.
func (l *recordLog) seqOf(t *testing.T, match func(audit.Event) bool) uint64 {
	t.Helper()
	for _, r := range l.recs {
		if match(r.Event) {
			return r.Seq
		}
	}
	t.Fatal("no such record")
	return 0
}

func isDecision(ev audit.Event) bool { _, ok := ev.(audit.Decision); return ok }

func isStarted(ev audit.Event) bool { _, ok := ev.(audit.GrantStarted); return ok }

// addGrant adds the entries of res, whose grant started, as the broker
// writes them, and returns the seq of the last one.
func (l *recordLog) addGrant(res *approval.Result) uint64 {
	return l.add(append(res.Events(), audit.GrantStarted{Subject: res.Subject})...)
}

// restoreEnv runs a broker that makes a scheduled grant for 3 uses of
// github-token, from noon to two hours later, and uses it once. A second
// use has its grant_used but no secret_sent, such as after a failed store.
// It returns the log and the grant ID.
func restoreEnv(t *testing.T) (*recordLog, string) {
	t.Helper()
	e := preEnv(t)
	defer e.stop()
	log := &recordLog{clock: e.clock}
	res := e.grant(preSecrets("laptop", 3, 0, 2*time.Hour, "github-token"), 1)
	log.addGrant(res)
	u := e.uses(secretsReq("laptop", "github-token"), res.GrantID)
	log.add(u.Events()...)
	log.add(audit.SecretSent{Subject: u.Subject})
	u = e.uses(secretsReq("laptop", "github-token"), res.GrantID)
	log.add(u.Events()...)
	log.add(audit.BrokerStopped{})
	return log, res.GrantID
}

// TestRestoreScheduled: after a restart the grant has the same end and
// the same uses left. A use without its secret_sent counts, as in the
// running broker: no use comes back, also when the log is cut there.
func TestRestoreScheduled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, id := restoreEnv(t)
		e := preEnv(t)
		defer e.stop()
		e.clock.Advance(time.Hour)
		open, dropped, err := e.core.Restore(log.recs, log.seqOf(t, isStarted))
		if err != nil || len(open) != 1 || len(dropped) != 0 || open[0].UsesLeft != 1 || open[0].Subject.GrantID != id {
			t.Fatalf("Restore = %+v, %+v, %v; want one grant with 1 use left", open, dropped, err)
		}
		e.uses(secretsReq("laptop", "github-token"), id)
		ch := e.decide(secretsReq("laptop", "github-token"))
		mustWait(t, ch) // no use is left: the person is asked
		if _, _, err := e.core.Restore(log.recs, log.seqOf(t, isStarted)); err == nil {
			t.Error("a second Restore: no error")
		}
	})
}

// TestRestoreScheduledEnd: the grant ends at its end, as before.
func TestRestoreScheduledEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, _ := restoreEnv(t)
		e := preEnv(t)
		defer e.stop()
		e.clock.Advance(2*time.Hour - time.Second)
		if open, _, _ := e.core.Restore(log.recs, log.seqOf(t, isStarted)); len(open) != 1 {
			t.Fatalf("Restore opened %d grants, want 1", len(open))
		}
		e.clock.Advance(time.Second)
		ch := e.decide(secretsReq("laptop", "github-token"))
		mustWait(t, ch) // the end has come: the person is asked
	})
}

// TestRestoreScheduledDrops: the grants that Restore does not open, and
// why.
func TestRestoreScheduledDrops(t *testing.T) {
	for _, tc := range []struct {
		name    string
		advance time.Duration
		edit    func(*config.Broker)
		change  func(*recordLog, string) uint64 // returns the head; 0 means the decision
		reason  approval.DropReason             // "" means neither open nor dropped
	}{
		{name: "end passed", advance: 2 * time.Hour, reason: approval.DropEnded},
		{name: "client gone", edit: func(c *config.Broker) { delete(c.Clients, "laptop") }, reason: approval.DropClient},
		{name: "secret gone", edit: func(c *config.Broker) { delete(c.Secrets, "github-token") }, reason: approval.DropConfig},
		{name: "rule no longer allows it", edit: func(c *config.Broker) {
			s := c.Secrets["github-token"]
			s.Rule.Preapprove = false
			c.Secrets["github-token"] = s
		}, reason: approval.DropConfig},
		{name: "ended", change: func(l *recordLog, id string) uint64 {
			l.add(audit.GrantEnded{Subject: audit.Subject{RequestID: l.recs[0].Event.(audit.Request).RequestID, GrantID: id,
				Client: "laptop", Kind: audit.KindPreapprove}, Cause: audit.EndRevoked})
			return 0
		}},
		{name: "the tap made no grant", change: func(l *recordLog, _ string) uint64 {
			for _, r := range l.recs {
				if d, ok := r.Event.(audit.Decision); ok {
					l.add(audit.Denied{Subject: d.Subject, Cause: audit.CauseLimit})
					break
				}
			}
			return 0
		}},
		{name: "after the head", reason: approval.DropHead, change: func(*recordLog, string) uint64 { return 1 }},
		{name: "before a grants_reset", change: func(l *recordLog, _ string) uint64 {
			l.add(audit.GrantsReset{Cause: audit.ResetChain})
			return 0
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log, id := restoreEnv(t)
				head := log.seqOf(t, isStarted)
				if tc.change != nil {
					if h := tc.change(log, id); h != 0 {
						head = h
					}
				}
				e := preEnv(t, func(c *config.Broker) {
					if tc.edit != nil {
						tc.edit(c)
					}
				})
				defer e.stop()
				e.clock.Advance(tc.advance)
				open, dropped, err := e.core.Restore(log.recs, head)
				if err != nil || len(open) != 0 {
					t.Fatalf("Restore = %+v, %v; want no open grant", open, err)
				}
				switch {
				case tc.reason == "" && len(dropped) != 0:
					t.Errorf("dropped %+v, want none", dropped)
				case tc.reason != "" && (len(dropped) != 1 || dropped[0].Reason != tc.reason || dropped[0].Subject.GrantID != id):
					t.Errorf("dropped %+v, want the grant with reason %s", dropped, tc.reason)
				}
				ch := e.decide(secretsReq("laptop", "github-token"))
				if tc.name == "client gone" || tc.name == "secret gone" {
					checkDenied(t, mustResult(t, ch), audit.CauseNotAllowed)
					return
				}
				mustWait(t, ch) // no grant: the person is asked
			})
		})
	}
}

// isStandingUse matches a grant_used entry of a standing grant.
func isStandingUse(ev audit.Event) bool {
	u, ok := ev.(audit.GrantUsed)
	return ok && u.Via == audit.ViaStanding
}

// standingLog runs a broker that makes a standing grant (2 uses in the
// window 03:00-05:00) and uses it once at 03:30, with its secret_sent. A
// second use has its grant_used but no secret_sent. It returns the log,
// the grant ID, the first token and the token after the first use.
func standingLog(t *testing.T) (log *recordLog, id string, first, next grantkey.Token) {
	t.Helper()
	e := standEnv(t)
	defer e.stop()
	log = &recordLog{clock: e.clock}
	first = newToken(t)
	res := e.grant(standReq("laptop", first, "github-token"), 1)
	log.addGrant(res)
	e.pass(15*time.Hour + 30*time.Minute) // 03:30
	u := e.use(first)
	checkAllowed(t, u)
	next, _ = u.NewToken()
	log.add(u.Events()...)
	log.add(audit.SecretSent{Subject: u.Subject})
	u = e.use(next)
	checkAllowed(t, u)
	log.add(u.Events()...)
	log.add(audit.BrokerStopped{})
	return log, res.GrantID, first, next
}

// TestRestoreStanding: after a restart a standing grant has the same
// token, the same uses left in the window and the same end. A use without
// its secret_sent does not count and does not move the token.
func TestRestoreStanding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, id, _, next := standingLog(t)
		e := standEnv(t)
		defer e.stop()
		e.pass(15*time.Hour + 45*time.Minute)  // 03:45
		heads := log.recs[len(log.recs)-2].Seq // the second grant_used
		open, dropped, err := e.core.Restore(log.recs, heads)
		if err != nil || len(open) != 1 || len(dropped) != 0 || open[0].Subject.GrantID != id {
			t.Fatalf("Restore = %+v, %+v, %v; want the standing grant", open, dropped, err)
		}
		if h, old, _, _ := e.core.StandingGrants("laptop"); len(h) != 1 || h[0] != grantkey.Hash(next) || old[0] != 1 {
			t.Fatalf("the grant holds %d hashes; want the token after the first use, and one old hash", len(h))
		}
		l := e.core.ListStanding()
		if len(l) != 1 {
			t.Fatalf("%d grants in the list, want 1", len(l))
		}
		checkShown(t, "the end in the list", l[0].End, noon.Add(30*day))
		checkShown(t, "the last use in the list", l[0].LastUse, noon.Add(15*time.Hour+30*time.Minute))
		last := e.useGrant(next) // the second use of the window
		if r := e.use(last); r.Allowed || alarmOf(r) != audit.AlarmOverUses {
			t.Errorf("a third use in the window: allowed %v, alarm %q", r.Allowed, alarmOf(r))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		log, _, first, _ := standingLog(t)
		e := standEnv(t)
		defer e.stop()
		e.pass(15*time.Hour + 45*time.Minute)
		if open, _, _ := e.core.Restore(log.recs, log.recs[len(log.recs)-2].Seq); len(open) != 1 {
			t.Fatal("no grant")
		}
		if r := e.use(first); r.Allowed || alarmOf(r) != audit.AlarmOldToken {
			t.Errorf("the old token: allowed %v, alarm %q; want an old_token alarm", r.Allowed, alarmOf(r))
		}
	})
}

// TestRestoreStandingDrops: a standing use after the head, an end that
// passed, and a config without [standing] open no grant.
func TestRestoreStandingDrops(t *testing.T) {
	for _, tc := range []struct {
		name    string
		advance time.Duration
		edit    func(*config.Broker)
		head    func(*recordLog) uint64
		reason  approval.DropReason
	}{
		{name: "use after the head", head: func(l *recordLog) uint64 {
			return l.seqOf(t, isStandingUse) // the first use; the second is after it
		}, reason: approval.DropHead},
		{name: "end passed", advance: 31 * 24 * time.Hour, reason: approval.DropEnded},
		{name: "standing off", edit: func(c *config.Broker) { c.Standing.Enabled = false }, reason: approval.DropConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log, id, _, next := standingLog(t)
				head := log.recs[len(log.recs)-2].Seq
				if tc.head != nil {
					head = tc.head(log)
				}
				e := standEnv(t, func(c *config.Broker) {
					if tc.edit != nil {
						tc.edit(c)
					}
				})
				defer e.stop()
				e.pass(15*time.Hour + 45*time.Minute + tc.advance)
				open, dropped, err := e.core.Restore(log.recs, head)
				if err != nil || len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != tc.reason || dropped[0].Subject.GrantID != id {
					t.Fatalf("Restore = %+v, %+v, %v; want the grant dropped with %s", open, dropped, err, tc.reason)
				}
				if r := e.use(next); r.Allowed {
					t.Error("the token works after a drop")
				}
			})
		})
	}
}

// TestRestoreRenewal: a renewal that waits for the next use is open again,
// and the next use of the old token hands the grant over.
func TestRestoreRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, _ := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		head := log.add(renew)
		e.stop()

		e2 := standEnv(t)
		defer e2.stop()
		e2.pass(23*day + time.Hour)
		open, dropped, err := e2.core.Restore(log.recs, head)
		if err != nil || len(open) != 2 || len(dropped) != 0 {
			t.Fatalf("Restore = %+v, %+v, %v; want the grant and its renewal", open, dropped, err)
		}
		e2.pass(15 * time.Hour) // 04:00 the next day
		res := e2.use(tok)
		checkAllowed(t, res)
		if res.UsedGrantID() != renew.GrantID {
			t.Errorf("the use took grant %q, want the renewal %q", res.UsedGrantID(), renew.GrantID)
		}
	})
}

// TestRenewedPromptNamesTheSecrets: the message of a renewed grant names
// every secret as the message of the request did, with its block or
// project rule, also for a request in parts and when the broker restarted
// before the Renew.
func TestRenewedPromptNamesTheSecrets(t *testing.T) {
	rule := config.Rule{Ask: config.AskAlways, Standing: true}
	block := func(name string, ids ...int64) config.Access {
		return config.Access{Name: name, Clients: []string{"laptop"}, Rule: rule, Approvers: ids}
	}
	const id = "11111111-2222-4333-8444-55555555abcd"
	for _, tc := range []struct {
		name     string
		edit     func(*config.Broker)
		secrets  []string
		projects map[string]approval.ProjectSecret
		messages int
		want     []string
	}{
		{"block", func(cfg *config.Broker) {
			cfg.Secrets["crm"] = config.Secret{Name: "crm", Store: "main", Access: []config.Access{block("night")}}
		}, []string{"crm"}, nil, 1, []string{"crm (access night)"}},
		{"parts", func(cfg *config.Broker) {
			team(cfg)
			cfg.Secrets["crm"] = config.Secret{Name: "crm", Store: "main", Access: []config.Access{block("night", ana)}}
			cfg.Secrets["erp"] = config.Secret{Name: "erp", Store: "main", Access: []config.Access{block("day", ana, bea)}}
		}, []string{"crm", "erp"}, nil, 2, []string{"crm (access night)", "erp (access day)"}},
		{"project", func(cfg *config.Broker) {
			cfg.Projects = map[string]config.Project{"ci": {Name: "ci", Store: "main", Clients: []string{"laptop"}, Rule: rule}}
		}, []string{"ci/DEPLOY"}, map[string]approval.ProjectSecret{"ci/DEPLOY": {Section: "ci", Key: "DEPLOY", ID: id}},
			1, []string{"ci/DEPLOY (project rule, ID …5555abcd)"}},
	} {
		check := func(t *testing.T, e *env) {
			t.Helper()
			e.core.OnRenewed(func(audit.Decision) error { return nil })
			w := e.warning()
			if err := e.renewTap(w); err != nil {
				t.Fatalf("Renew: %v", err)
			}
			synctest.Wait()
			for _, u := range e.fake.Ended() {
				if u.Message == w.Message {
					if got := u.Prompt.Secrets; !slices.Equal(got, tc.want) {
						t.Errorf("the renewed message names %q, want %q", got, tc.want)
					}
					return
				}
			}
			t.Error("the warning did not become the message of the new grant")
		}
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := standEnv(t, tc.edit)
				log := &recordLog{clock: e.clock}
				req := standReq("laptop", newToken(t), tc.secrets...)
				req.Projects = tc.projects
				ch := e.decide(req)
				e.asked(tc.messages)
				for n := 1; n < tc.messages; n++ {
					if err := e.answer(n, nil); !errors.Is(err, approval.ErrPartApproved) {
						t.Fatalf("part %d: %v", n, err)
					}
				}
				if err := e.answer(tc.messages, nil); err != nil {
					t.Fatal(err)
				}
				res := mustResult(t, ch)
				checkAllowed(t, res)
				res.StartGrants()
				head := log.addGrant(res)
				e.pass(23*day + time.Minute)
				check(t, e)
				e.stop()

				e2 := standEnv(t, tc.edit)
				defer e2.stop()
				e2.pass(22 * day)
				if open, dropped, err := e2.core.Restore(log.recs, head); err != nil || len(open) != 1 {
					t.Fatalf("Restore = %+v, %+v, %v; want the grant", open, dropped, err)
				}
				e2.pass(day + time.Minute)
				check(t, e2)
			})
		})
	}
}

// TestRestoreInLocalZone runs the restore tests with a clock that is not
// in UTC. The log holds UTC times, and the windows are in the clock's
// zone: a use must count in its own window after a restart.
func TestRestoreInLocalZone(t *testing.T) {
	inLocalZone(t)
	t.Run("standing", TestRestoreStanding)
	t.Run("revoke button", TestRestoreRevokeButton)
	t.Run("missed window", TestRestoreMissedWindow)
	t.Run("missed window after a crash", TestRestoreMissedWindowAfterACrash)
}

func TestRestoreRenewalAcrossTwoStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, _ := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		head := log.add(renew)
		e.stop()

		first := standEnv(t)
		first.pass(31*day + time.Hour)
		open, dropped, err := first.core.Restore(log.recs, head)
		first.stop()
		if err != nil || len(open) != 1 || open[0].Subject.GrantID != renew.GrantID ||
			len(dropped) != 1 || dropped[0].Subject.GrantID != renew.RenewOf || dropped[0].Reason != approval.DropRenewed {
			t.Fatal("first start did not hand the old grant to its renewal")
		}
		droppedOld := dropped[0].Subject
		log.clock = first.clock
		head = log.add(audit.GrantEnded{Subject: dropped[0].Subject, Cause: audit.EndRenewed})
		second := standEnv(t)
		defer second.stop()
		second.pass(31*day + 2*time.Hour)
		open, dropped, err = second.core.Restore(log.recs, head)
		if err != nil || len(open) != 1 || open[0].Subject.GrantID != renew.GrantID || len(dropped) != 0 {
			t.Fatal("second start lost the renewal")
		}
		second.pass(14 * time.Hour)
		checkAllowed(t, second.use(tok))

		// An end without a handover must leave a visible refusal.
		log.recs = log.recs[:len(log.recs)-1]
		head = log.add(audit.GrantEnded{Subject: droppedOld, Cause: audit.EndEnded})
		denied := standEnv(t)
		defer denied.stop()
		denied.pass(31*day + 2*time.Hour)
		open, dropped, err = denied.core.Restore(log.recs, head)
		if err != nil || len(open) != 0 || len(dropped) != 1 || dropped[0].Subject.GrantID != renew.GrantID || dropped[0].Reason != approval.DropParent {
			t.Fatal("missing refusal for a renewal without a handover")
		}
	})
}

// TestRestoreRenewalAfterItsGrantEnded: the old grant ended while the renew
// decision was written, and the broker stopped before the end entry of the
// renewal. The start drops the renewal in the open, once; an end entry of
// its own ends it with no report.
func TestRestoreRenewalAfterItsGrantEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, _ := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		oldSubject := renew.Subject
		oldSubject.GrantID, oldSubject.RequestID = renew.RenewOf, old.RequestID
		log.add(audit.GrantEnded{Subject: oldSubject, Cause: audit.EndRevoked})
		head := log.add(renew)
		e.stop()

		for _, ended := range []bool{false, true} {
			if ended {
				head = log.add(audit.GrantEnded{Subject: renew.Subject, Cause: audit.EndStopped})
			}
			e2 := standEnv(t)
			e2.pass(24 * day)
			open, dropped, err := e2.core.Restore(log.recs, head)
			if err != nil || len(open) != 0 {
				t.Fatalf("ended %v: Restore = %+v, %v; want no open grant", ended, open, err)
			}
			if ended && len(dropped) != 0 {
				t.Errorf("an ended renewal is reported again: %+v", dropped)
			}
			if !ended && (len(dropped) != 1 || dropped[0].Subject.GrantID != renew.GrantID || dropped[0].Reason != approval.DropParent) {
				t.Errorf("dropped %+v, want the renewal", dropped)
			}
			e2.pass(14 * time.Hour)
			if e2.use(tok).Allowed {
				t.Errorf("ended %v: the token of the old grant is allowed", ended)
			}
			e2.stop()
		}
	})
}

// TestRestoreRenewedAfterRevoke: an entry with cause renewed after the
// Revoke of the old grant does not give the token to the renewal.
func TestRestoreRenewedAfterRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, _ := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		log.add(renew)
		oldSubject := renew.Subject
		oldSubject.GrantID, oldSubject.RequestID = renew.RenewOf, old.RequestID
		head := log.add(audit.GrantEnded{Subject: oldSubject, Cause: audit.EndRevoked})
		log.add(audit.GrantEnded{Subject: oldSubject, Cause: audit.EndRenewed})
		e.stop()

		e2 := standEnv(t)
		defer e2.stop()
		e2.pass(24 * day)
		open, dropped, err := e2.core.Restore(log.recs, head)
		if err != nil || len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != approval.DropParent {
			t.Fatalf("Restore = %+v, %+v, %v; want the renewal dropped", open, dropped, err)
		}
		e2.pass(14 * time.Hour)
		if e2.use(tok).Allowed {
			t.Error("the token of a revoked grant is allowed")
		}
	})
}

// TestRestoreRenewalHandedOver: a renewal that took the token at the end
// of the grant it renews (grant_ended cause renewed) is open again after a
// restart, with the same token.
func TestRestoreRenewalHandedOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, tok, old, rec, endRec := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		head := log.add(renew)
		e.pass(8 * day) // past the end of the old grant
		synctest.Wait()
		ended := false
		for _, ev := range endRec.all() {
			if ev.Cause == audit.EndRenewed {
				ended = true
			}
			log.add(ev)
		}
		if !ended {
			t.Fatal("no grant_ended entry with cause renewed")
		}
		e.stop()

		e2 := standEnv(t)
		defer e2.stop()
		e2.pass(31*day + time.Hour)
		open, dropped, err := e2.core.Restore(log.recs, head)
		if err != nil || len(open) != 1 || len(dropped) != 0 || open[0].Subject.GrantID != renew.GrantID {
			t.Fatalf("Restore = %+v, %+v, %v; want the renewal", open, dropped, err)
		}
		// A log without the grant_started entry of the old grant, such as
		// of an older version: the renewal does not open either.
		log.recs = slices.DeleteFunc(log.recs, func(r audit.Record) bool { return isStarted(r.Event) })
		e3 := standEnv(t)
		defer e3.stop()
		e3.pass(31*day + time.Hour)
		open, dropped, err = e3.core.Restore(log.recs, head)
		if err != nil || len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != approval.DropNotStarted {
			t.Fatalf("Restore = %+v, %+v, %v; want the renewal dropped as not started", open, dropped, err)
		}
		e2.pass(15 * time.Hour)
		res := e2.use(tok)
		checkAllowed(t, res)
	})
}

// TestRestoreUseAcrossHandover: a use of the old grant is on its way when
// the grant ends and hands its token to its renewal. Its secret_sent then
// moves the token of the renewal.
func TestRestoreUseAcrossHandover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, old, rec, _ := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		e.stop()
		renew, next := rec.all()[0], newToken(t)
		log.add(renew)
		hash := grantkey.Hash(next)
		use := audit.Subject{RequestID: "UUUUUUUUUUUUUUUUUUUUUU", GrantID: renew.RenewOf, Client: "laptop",
			Kind: audit.KindSecrets, Secrets: []string{"github-token"}}
		log.add(audit.GrantUsed{Subject: use, Via: audit.ViaStanding, NewTokenHash: hex.EncodeToString(hash[:])})
		head := log.add(audit.GrantEnded{Subject: audit.Subject{GrantID: renew.RenewOf}, Cause: audit.EndRenewed})
		log.add(audit.SecretSent{Subject: use})

		e2 := standEnv(t)
		defer e2.stop()
		e2.pass(31 * day)
		if open, _, err := e2.core.Restore(log.recs, head); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %v; want the renewal", open, err)
		}
		if h, _, _, _ := e2.core.StandingGrants("laptop"); len(h) != 1 || h[0] != hash {
			t.Error("the renewal does not hold the token of the last use")
		}
	})
}

// TestRestoreNotStarted: the broker stopped after the approving decision
// was on disk and before the grant_started entry, so the client never
// learned of the grant, or a Deny came between and its denied entry is
// missing. No start opens it, also when the entry comes after the head.
func TestRestoreNotStarted(t *testing.T) {
	for _, standing := range []bool{false, true} {
		for _, late := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				mk, r := preEnv, preSecrets("laptop", 3, 0, 2*time.Hour, "github-token")
				if standing {
					mk, r = standEnv, standReq("laptop", newToken(t), "github-token")
				}
				e := mk(t)
				log := &recordLog{clock: e.clock}
				res := e.grant(r, 1)
				head := log.add(res.Events()...)
				if late {
					log.add(audit.GrantStarted{Subject: res.Subject})
				}
				e.stop()
				e = mk(t)
				defer e.stop()
				open, dropped, err := e.core.Restore(log.recs, head)
				if err != nil || len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != approval.DropNotStarted {
					t.Errorf("standing %v, late %v: Restore = %+v, %+v, %v; want the grant dropped as not started",
						standing, late, open, dropped, err)
				}
			})
		}
	}
}

// TestRestoreRevokeButton: the Revoke button of the message from before the
// restart ends the grant, and the message then says so. A message ID that
// the approver cannot have sent, or one of another chat, gives the grant
// no message: the tap is refused.
func TestRestoreRevokeButton(t *testing.T) {
	for _, tc := range []struct {
		name     string
		standing bool
		edit     func(*audit.Decision)
		want     error
	}{
		{name: "scheduled"},
		{name: "standing", standing: true},
		{name: "not of this approver", edit: func(d *audit.Decision) { d.MessageID = "other-1" }, want: approval.ErrWrongMessage},
		{name: "no message ID", edit: func(d *audit.Decision) { d.MessageID = "" }, want: approval.ErrWrongMessage},
		{name: "another chat", edit: func(d *audit.Decision) { d.ChatID = -1001234567890 }, want: approval.ErrWrongMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mk, r := preEnv, preSecrets("laptop", 3, 0, 2*time.Hour, "github-token")
				if tc.standing {
					mk, r = standEnv, standReq("laptop", newToken(t), "github-token")
				}
				e := mk(t)
				log := &recordLog{clock: e.clock}
				res := e.grant(r, 1)
				head := log.addGrant(res)
				message := e.fake.Asked()[0].Message
				e.stop()
				for i, rec := range log.recs {
					if d, ok := rec.Event.(audit.Decision); ok && tc.edit != nil {
						tc.edit(&d)
						log.recs[i].Event = d
					}
				}
				e = mk(t)
				defer e.stop()
				var ends endedRecorder
				e.core.OnGrantEnded(ends.add)
				if open, dropped, err := e.core.Restore(log.recs, head); err != nil || len(open) != 1 {
					t.Fatalf("Restore = %+v, %+v, %v; want the grant", open, dropped, err)
				}
				tap := approval.Answer{RequestID: res.RequestID, Message: message, UserID: approverID, Action: audit.AnswerRevoke}
				if err := e.fake.Answer(tap); !errors.Is(err, tc.want) {
					t.Fatalf("Revoke: %v, want %v", err, tc.want)
				}
				synctest.Wait()
				got, updates := ends.all(), e.fake.Ended()
				if tc.want != nil {
					if len(got) != 0 || len(updates) != 0 {
						t.Errorf("a refused Revoke ended %+v, and updated %d messages", got, len(updates))
					}
					return
				}
				if len(got) != 1 || got[0].Cause != audit.EndRevoked || got[0].GrantID != res.GrantID {
					t.Errorf("ended %+v, want the grant with cause revoked", got)
				}
				if len(updates) != 1 || updates[0].Message != message || updates[0].Ending.GrantEnd != audit.EndRevoked {
					t.Fatalf("updates %+v, want the message of the grant with its end", updates)
				}
				// The message shows only the time of day, so the zone counts too.
				if end := updates[0].Ending; !end.Approved.Equal(noon) || end.Approved.Format(time.TimeOnly) != noon.Format(time.TimeOnly) {
					t.Errorf("approved at %v, want %v, in the zone of the broker", end.Approved, noon)
				}
			})
		})
	}
}

// TestRestoreMaxGrantsKeepsNoMessage: a grant that is dropped because the
// client has max_grants open ones now does not keep its message: a tap on
// its old button must remove the button.
func TestRestoreMaxGrantsKeepsNoMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t)
		log := &recordLog{clock: e.clock}
		var head uint64
		for i := range 2 {
			head = log.addGrant(e.grant(preSecrets("laptop", 1, 0, 2*time.Hour, "npm-token"), i+1))
		}
		first := e.fake.Asked()[0].Message
		e.stop()
		e = preEnv(t, func(c *config.Broker) { c.Preapprove.MaxGrants = 1 })
		defer e.stop()
		open, dropped, err := e.core.Restore(log.recs, head)
		if err != nil || len(open) != 1 || len(dropped) != 1 {
			t.Fatalf("Restore = %+v, %+v, %v; want one of the two grants", open, dropped, err)
		}
		if kept := e.fake.Kept(); len(kept) != 1 || kept[0] != first {
			t.Errorf("kept the messages %q, want only %q", kept, first)
		}
	})
}

// TestRestoreRevokeButtonOfARenewal: the warning, and so the message of the
// renewed grant, is in a private chat, also when requests for the block go
// to a group chat. Its Revoke button works after a restart.
func TestRestoreRevokeButtonOfARenewal(t *testing.T) {
	group := func(cfg *config.Broker) {
		s := cfg.Secrets["github-token"]
		s.Access = []config.Access{{Name: "night", Clients: []string{"laptop"}, Rule: s.Rule, RequestChatID: -1001234567890}}
		s.Clients, s.Rule = nil, config.Rule{}
		cfg.Secrets["github-token"] = s
	}
	synctest.Test(t, func(t *testing.T) {
		e, _, old, rec, _ := renewEnv(t, group)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		w := e.warning()
		if err := e.renewTap(w); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		head := log.add(renew)
		e.stop()

		e = standEnv(t, group)
		defer e.stop()
		var ends endedRecorder
		e.core.OnGrantEnded(ends.add)
		e.pass(31*day + time.Hour) // the old grant ended: the renewal took over
		if open, dropped, err := e.core.Restore(log.recs, head); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %+v, %v; want the renewal", open, dropped, err)
		}
		tap := approval.Answer{RequestID: renew.RequestID, Message: w.Message, UserID: approverID, Action: audit.AnswerRevoke}
		if err := e.fake.Answer(tap); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if got := ends.all(); len(got) != 1 || got[0].GrantID != renew.GrantID || got[0].Cause != audit.EndRevoked {
			t.Errorf("ended %+v, want the renewal with cause revoked", got)
		}
	})
}
