package approval_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// TestListStanding: a live standing grant is listed with its windows,
// "never" before a use, the time of the use after it, and the end. A grant
// that ended is not listed.
func TestListStanding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := standEnv(t)
		defer e.stop()
		if l := e.core.ListStanding(); len(l) != 0 {
			t.Fatalf("%d grants before any was made", len(l))
		}
		tok := newToken(t)
		e.grant(standReq("laptop", tok, "github-token", "npm-token"), 1)
		l := e.core.ListStanding()
		if len(l) != 1 {
			t.Fatalf("%d grants, want 1", len(l))
		}
		g := l[0]
		if g.Client != "laptop" || len(g.Secrets) != 2 || len(g.Windows) != 1 || g.Windows[0] != "daily 03:00-05:00" ||
			!g.LastUse.IsZero() || !g.End.Equal(noon.Add(30*24*time.Hour)) {
			t.Errorf("the entry is %+v", g)
		}
		e.pass(15*time.Hour + time.Minute) // 03:01 on 2026-10-15
		e.useGrant(tok)
		l = e.core.ListStanding()
		if len(l) != 1 || !l[0].LastUse.Equal(noon.Add(15*time.Hour+time.Minute)) {
			t.Errorf("after a use: %+v", l)
		}
		e.pass(31 * 24 * time.Hour)
		if l := e.core.ListStanding(); len(l) != 0 {
			t.Errorf("an ended grant is listed: %+v", l)
		}
	})
}

// TestGrantEndInTheZoneOfTheBroker: a client sends the times of a grant
// with an offset of its own. The list and the message of the ended grant
// show the end in the zone of the broker's clock.
func TestGrantEndInTheZoneOfTheBroker(t *testing.T) {
	inLocalZone(t)
	for _, zone := range []*time.Location{time.UTC, time.FixedZone("UTC-5", -5*60*60)} {
		for _, tc := range []struct {
			name string
			env  func(*testing.T) *env
			req  func(*testing.T) *approval.Request
		}{
			{"standing", func(t *testing.T) *env { return standEnv(t) },
				func(t *testing.T) *approval.Request { return standReq("laptop", newToken(t), "github-token") }},
			{"scheduled", func(t *testing.T) *env { return preEnv(t) },
				func(*testing.T) *approval.Request { return preSecrets("laptop", 1, 0, 2*time.Hour, "github-token") }},
		} {
			t.Run(tc.name+" "+zone.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					e := tc.env(t)
					defer e.stop()
					r := tc.req(t)
					end := r.NotAfter // in the zone of the broker
					r.NotBefore, r.NotAfter = r.NotBefore.In(zone), r.NotAfter.In(zone)
					e.grant(r, 1)
					if r.Kind == audit.KindStanding {
						l := e.core.ListStanding()
						if len(l) != 1 {
							t.Fatalf("%d grants in the list, want 1", len(l))
						}
						checkShown(t, "the end in the list", l[0].End, end)
					}
					e.pass(end.Sub(noon))
					got := e.endingOf(e.fake.Asked()[0].Message)
					if got.GrantEnd != audit.EndEnded {
						t.Fatalf("the message shows %+v, want the end of the grant", got)
					}
					checkShown(t, "the end in the message", got.At, end)
				})
			})
		}
	}
}
