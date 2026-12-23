package approval_test

// Tests of Restore with [access.*] blocks: a grant of a request in parts,
// and approvers that changed while the broker was stopped. Ana, Bea and
// Cem are as in parts_test.go.

import (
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

// lastDecision returns the seq of the last decision in l.
func (l *recordLog) lastDecision() uint64 {
	var seq uint64
	for _, r := range l.recs {
		if isDecision(r.Event) {
			seq = r.Seq
		}
	}
	return seq
}

// partsLog makes the grant of r, a request in two parts that Ana and Bea
// approve, and returns the log and the grant ID.
func partsLog(t *testing.T, e *env, r *approval.Request) (*recordLog, string) {
	t.Helper()
	defer e.stop()
	log := &recordLog{clock: e.clock}
	ch := e.decide(r)
	e.asked(2)
	if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
		t.Fatal(err)
	}
	if err := on(t, e, 2, bea, audit.AnswerApproveOnce); err != nil {
		t.Fatal(err)
	}
	res := mustResult(t, ch)
	checkAllowed(t, res)
	log.addGrant(res)
	return log, res.GrantID
}

// TestRestoreParts: a scheduled grant of a request in parts covers the
// secrets of every part after a restart. Without the decision of one
// part, or with it after the head, nothing opens.
func TestRestoreParts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(l *recordLog) uint64 // returns the head
		open  int
		drops int
	}{
		{"all parts", func(l *recordLog) uint64 { return l.lastDecision() + 1 }, 1, 0}, // its grant_started
		{"last part after the head", func(l *recordLog) uint64 { return l.lastDecision() - 1 }, 0, 1},
		{"last part missing", func(l *recordLog) uint64 {
			n := l.lastDecision()
			l.recs = slices.Delete(l.recs, int(n)-1, int(n)) //nolint:gosec // G115: a small number
			return n                                         // the grant_started entry
		}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				names := []string{"db-password", "github-token"}
				log, id := partsLog(t, preEnv(t, split), preSecrets("laptop", 2, 0, 2*time.Hour, names...))
				head := tc.edit(log)
				e := preEnv(t, split)
				defer e.stop()
				open, dropped, err := e.core.Restore(log.recs, head)
				if err != nil || len(open) != tc.open || len(dropped) != tc.drops {
					t.Fatalf("Restore = %+v, %+v, %v; want %d open, %d dropped", open, dropped, err, tc.open, tc.drops)
				}
				if tc.open == 1 {
					if !slices.Equal(open[0].Subject.Secrets, names) {
						t.Errorf("the grant covers %q, want %q", open[0].Subject.Secrets, names)
					}
					e.uses(secretsReq("laptop", names...), id)
					return
				}
				ch := e.decide(secretsReq("laptop", "db-password"))
				mustWait(t, ch) // no grant: the person is asked
			})
		})
	}
}

// TestRestorePartsStanding: a standing grant of a request in parts is open
// again, with the same token.
func TestRestorePartsStanding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tok := newToken(t)
		edit := func(cfg *config.Broker) {
			split(cfg)
			s := cfg.Secrets["db-password"]
			s.Access[0].Rule.Standing = true
			cfg.Secrets["db-password"] = s
		}
		log, id := partsLog(t, standEnv(t, edit), standReq("laptop", tok, "db-password", "github-token"))
		e := standEnv(t, edit)
		defer e.stop()
		open, dropped, err := e.core.Restore(log.recs, log.seqOf(t, isStarted))
		if err != nil || len(open) != 1 || len(dropped) != 0 || open[0].Subject.GrantID != id {
			t.Fatalf("Restore = %+v, %+v, %v; want the standing grant", open, dropped, err)
		}
		if h, _, _, _ := e.core.StandingGrants("laptop"); len(h) != 1 || h[0] != grantkey.Hash(tok) {
			t.Error("the grant does not hold the hash of its token")
		}
	})
}

// TestRestoreApprovalsOfNow: the approvals in the log must be enough for
// the approvers of now. The grant needed taps by Ana and Bea.
func TestRestoreApprovalsOfNow(t *testing.T) {
	base := func(cfg *config.Broker) {
		twoOfThree(cfg)
		s := cfg.Secrets["github-token"]
		s.Access[0].Rule.Preapprove = true
		cfg.Secrets["github-token"] = s
	}
	for _, tc := range []struct {
		name string
		edit func(*config.Broker)
		open bool
	}{
		{"no change", func(*config.Broker) {}, true},
		{"an approver who did not tap left", func(c *config.Broker) { approvers(c, "github-token", ana, bea) }, true},
		{"fewer approvals needed", func(c *config.Broker) { need(c, "github-token", 1) }, true},
		{"more approvals needed", func(c *config.Broker) { need(c, "github-token", 3) }, false},
		{"an approver who tapped left the block", func(c *config.Broker) { approvers(c, "github-token", ana, cem) }, false},
		{"an approver who tapped left the broker", func(c *config.Broker) {
			approvers(c, "github-token")
			c.Telegram.List.UserIDs = []int64{ana, cem}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := preEnv(t, base)
				log := &recordLog{clock: old.clock}
				ch := old.decide(preSecrets("laptop", 2, 0, 2*time.Hour, "github-token"))
				old.asked(1)
				wantCounted(t, as(old, 1, ana, audit.AnswerApproveOnce), 1, 2)
				if err := as(old, 1, bea, audit.AnswerApproveOnce); err != nil {
					t.Fatal(err)
				}
				log.addGrant(mustResult(t, ch))
				old.stop()

				e := preEnv(t, base, tc.edit)
				defer e.stop()
				open, dropped, err := e.core.Restore(log.recs, log.seqOf(t, isStarted))
				if err != nil {
					t.Fatal(err)
				}
				if tc.open && (len(open) != 1 || len(dropped) != 0) {
					t.Errorf("Restore = %+v, %+v; want the grant open", open, dropped)
				}
				if !tc.open && (len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != approval.DropConfig) {
					t.Errorf("Restore = %+v, %+v; want the grant dropped with config", open, dropped)
				}
			})
		})
	}
}

// TestRestoreChannelOfNow: a grant that was approved on ntfy opens again
// on the same ntfy answer topic only, and one approved on Telegram not on ntfy.
func TestRestoreChannelOfNow(t *testing.T) {
	telegram := func(*config.Broker) {}
	for _, tc := range []struct {
		name     string
		was, now func(*config.Broker)
		user     int64
		open     bool
	}{
		{"ntfy to ntfy", useNtfy, useNtfy, 0, true},
		{"ntfy to another topic", useNtfy, func(c *config.Broker) { useNtfy(c); c.Ntfy.AnswerTopic = "new-topic" }, 0, false},
		{"Telegram to ntfy", telegram, useNtfy, approverID, false},
		{"ntfy to Telegram", useNtfy, telegram, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := preEnv(t, tc.was)
				log := &recordLog{clock: old.clock}
				ch := old.decide(preSecrets("laptop", 2, 0, 2*time.Hour, "github-token"))
				old.asked(1)
				if err := as(old, 1, tc.user, audit.AnswerApproveOnce); err != nil {
					t.Fatal(err)
				}
				log.addGrant(mustResult(t, ch))
				old.stop()

				e := preEnv(t, tc.now)
				defer e.stop()
				open, dropped, err := e.core.Restore(log.recs, log.seqOf(t, isStarted))
				if err != nil || (len(open) == 1) != tc.open || (len(dropped) == 0) != tc.open {
					t.Errorf("Restore = %+v, %+v, %v; want open %v", open, dropped, err, tc.open)
				}
			})
		})
	}
}
