package approval_test

// Tests of Core.RevokeAll, the emergency stop of nodkey revoke --all and
// of the "Revoke all" button (DESIGN.md section 8).

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// TestRevokeAllEndsEveryGrant: a window grant, a scheduled grant and a
// standing grant all end. The scheduled and the standing grant get one
// grant_ended entry each with cause revoked, and their messages lose the
// Revoke button. Each later request needs a tap again.
func TestRevokeAllEndsEveryGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t, func(cfg *config.Broker) {
			cfg.Standing = config.DefaultStanding()
			cfg.Standing.MaxUses = 3
			s := cfg.Secrets["npm-token"]
			s.Rule.Standing = true
			cfg.Secrets["npm-token"] = s
		})
		defer e.stop()
		var rec endedRecorder
		e.core.OnGrantEnded(rec.add)
		e.approveWindow(secretsReq("laptop", "npm-token"), 1)
		pre := e.grant(preSecrets("laptop", 3, 0, time.Hour, "db-password"), 2)
		tok := newToken(t)
		std := e.grant(standReq("laptop", tok, "npm-token"), 3)

		if n := e.core.RevokeAll(); n != 3 {
			t.Fatalf("RevokeAll ended %d grants, want 3", n)
		}
		synctest.Wait()
		got := rec.all()
		if len(got) != 2 {
			t.Fatalf("ended entries %+v, want 2", got)
		}
		ids := map[string]bool{}
		for _, ev := range got {
			if ev.Cause != audit.EndRevoked {
				t.Errorf("entry %+v, want cause revoked", ev)
			}
			ids[ev.GrantID] = true
		}
		if !ids[pre.GrantID] || !ids[std.GrantID] {
			t.Errorf("ended entries %+v, want the grants %s and %s", got, pre.GrantID, std.GrantID)
		}
		for _, n := range []int{2, 3} {
			ups := e.updates(n)
			if end := ups[len(ups)-1].Ending; end.Revoke || end.GrantEnd != audit.EndRevoked {
				t.Errorf("last update of message %d %+v; want the end by revoke, no button", n, end)
			}
		}
		if hashes, _, _, _ := e.core.StandingGrants("laptop"); len(hashes) != 0 {
			t.Errorf("standing grants after RevokeAll: %d, want 0", len(hashes))
		}
		e.needsTap(secretsReq("laptop", "npm-token"), 4)
		e.needsMessage(secretsReq("laptop", "db-password"), 5)
		// A second RevokeAll finds nothing.
		if n := e.core.RevokeAll(); n != 0 {
			t.Errorf("a second RevokeAll ended %d grants, want 0", n)
		}
	})
}

// TestRevokeAllWithNoGrant: with no grant it ends nothing and writes no
// entry; a request is still asked for as before.
func TestRevokeAllWithNoGrant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t)
		defer e.stop()
		var rec endedRecorder
		e.core.OnGrantEnded(rec.add)
		if n := e.core.RevokeAll(); n != 0 {
			t.Fatalf("RevokeAll ended %d grants, want 0", n)
		}
		synctest.Wait()
		if got := rec.all(); len(got) != 0 {
			t.Fatalf("ended entries %+v, want none", got)
		}
		e.needsTap(secretsReq("laptop", "github-token"), 1)
	})
}

// TestRevokeAllStopsEarlierApprovals: an approval from before RevokeAll,
// whose decision entry is still being written, starts no grant after it. A
// later approval does.
func TestRevokeAllStopsEarlierApprovals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t)
		defer e.stop()
		ch := e.decide(preSecrets("laptop", 3, 0, time.Hour, "db-password"))
		mustWait(t, ch)
		e.tap(1, audit.AnswerApproveOnce)
		pre := mustResult(t, ch)
		ch = e.decide(secretsReq("laptop", "npm-token"))
		mustWait(t, ch)
		e.tap(2, audit.AnswerApproveWindow)
		win := mustResult(t, ch)

		if n := e.core.RevokeAll(); n != 0 {
			t.Fatalf("RevokeAll ended %d grants, want 0", n)
		}
		pre.StartGrants()
		win.StartGrants()
		if !pre.Allowed || pre.GrantStarted() {
			t.Errorf("allowed %v, started %v; want an approval that starts no grant", pre.Allowed, pre.GrantStarted())
		}
		e.needsMessage(secretsReq("laptop", "db-password"), 3)
		e.needsTap(secretsReq("laptop", "npm-token"), 4)
		if later := e.grant(preSecrets("laptop", 3, 0, time.Hour, "github-token"), 5); !later.GrantStarted() {
			t.Error("an approval after RevokeAll started no grant")
		}
	})
}

// TestRevokeAllBetweenApprovals: one of the approvals that a grant needs is
// from before RevokeAll, the last one from after it. No grant starts from
// the earlier one: neither for a request that needs two taps, nor for the
// part of a request in parts that was approved before.
func TestRevokeAllBetweenApprovals(t *testing.T) {
	standing := func(cfg *config.Broker) {
		for _, name := range []string{"github-token", "db-password"} {
			s := cfg.Secrets[name]
			s.Access[0].Rule.Preapprove = true
			cfg.Secrets[name] = s
		}
	}
	t.Run("two taps", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := preEnv(t, twoOfThree, standing)
			defer e.stop()
			ch := e.decide(preSecrets("laptop", 2, 0, 2*time.Hour, "github-token"))
			e.asked(1)
			wantCounted(t, as(e, 1, cem, audit.AnswerApproveOnce), 1, 2)
			e.core.RevokeAll()
			if err := as(e, 1, bea, audit.AnswerApproveOnce); err != nil {
				t.Fatal(err)
			}
			r := mustResult(t, ch)
			r.StartGrants()
			if !r.Allowed || r.GrantStarted() {
				t.Errorf("allowed %v, started %v; want no grant", r.Allowed, r.GrantStarted())
			}
		})
	})
	for _, pre := range []bool{true, false} {
		t.Run(fmt.Sprintf("parts, scheduled %v", pre), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := preEnv(t, split, standing, func(cfg *config.Broker) {
					s := cfg.Secrets["db-password"]
					s.Access[0].Rule.Ask, s.Access[0].Rule.Window = config.AskWindow, 10*time.Minute
					cfg.Secrets["db-password"] = s
				})
				defer e.stop()
				req, tap := secretsReq("laptop", "db-password", "github-token"), audit.AnswerApproveWindow
				if pre {
					req, tap = preSecrets("laptop", 2, 0, 2*time.Hour, "db-password", "github-token"), audit.AnswerApproveOnce
				}
				ch := e.decide(req)
				e.asked(2)
				if err := on(t, e, 1, ana, tap); !errors.Is(err, approval.ErrPartApproved) {
					t.Fatal(err)
				}
				e.core.RevokeAll()
				if err := on(t, e, 2, bea, tap); err != nil {
					t.Fatal(err)
				}
				r := mustResult(t, ch)
				r.StartGrants()
				if pre {
					if r.GrantStarted() {
						t.Error("the scheduled grant started from a part approved before RevokeAll")
					}
					return
				}
				checkAllowed(t, e.now(secretsReq("laptop", "github-token"))) // approved after it
				ch = e.decide(secretsReq("laptop", "db-password"))
				e.asked(3) // approved before it: the person is asked
				denyAs(t, e, 3, ana)
				mustResult(t, ch)
			})
		})
	}
}
