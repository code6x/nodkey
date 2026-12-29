package approval_test

// Tests of the windows and ends that passed while the broker was stopped
// (DESIGN.md section 8, "Windows missed while stopped").

import (
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/grantkey"
)

// alarmLog collects the grant_alarm entries of e.
func alarmLog(e *env) func() []audit.GrantAlarm {
	var mu sync.Mutex
	var got []audit.GrantAlarm
	e.core.OnGrantAlarm(func(ev audit.GrantAlarm) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ev)
	})
	return func() []audit.GrantAlarm {
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		return append([]audit.GrantAlarm(nil), got...)
	}
}

// TestRestoreMissedWindow: a window of a standing grant that ended while
// the broker was stopped, with no use, raises the missed-window alarm
// after Restore. The window that was used before the stop, and one that
// has not ended, raise nothing.
func TestRestoreMissedWindow(t *testing.T) {
	// The broker stopped at 03:30 on 2026-10-15, in a window it used, and
	// starts at 05:01 on 2026-10-16: the window of 2026-10-16 was missed.
	synctest.Test(t, func(t *testing.T) {
		log, id, _, _ := standingLog(t)
		e := standEnv(t)
		defer e.stop()
		entries := alarmLog(e)
		e.pass(41*time.Hour + time.Minute)
		if open, _, err := e.core.Restore(log.recs, log.recs[len(log.recs)-2].Seq); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %v; want the standing grant", open, err)
		}
		got := entries()
		if len(got) != 1 || got[0].Cause != audit.AlarmMissedWindow || got[0].GrantID != id {
			t.Fatalf("alarm entries %+v; want one missed_window of the grant", got)
		}
		al := e.fake.Alarms()
		if len(al) != 1 || al[0].Cause != audit.AlarmMissedWindow || al[0].GrantID != id || al[0].ShortCode == "" ||
			al[0].Client != "laptop" || len(al[0].Secrets) != 1 || al[0].Secrets[0] != "github-token" {
			t.Fatalf("alarms %+v; want one missed-window alarm with a short code", al)
		}
	})
	// The broker starts at 03:45 in the window it used: the end of that
	// window raises nothing; the next window, with no use, does.
	synctest.Test(t, func(t *testing.T) {
		log, _, _, _ := standingLog(t)
		e := standEnv(t)
		defer e.stop()
		entries := alarmLog(e)
		e.pass(15*time.Hour + 45*time.Minute)
		if open, _, _ := e.core.Restore(log.recs, log.recs[len(log.recs)-2].Seq); len(open) != 1 {
			t.Fatal("no grant")
		}
		e.pass(time.Hour + 16*time.Minute) // 05:01
		if got := entries(); len(got) != 0 {
			t.Fatalf("alarm entries %+v after the used window; want none", got)
		}
		e.pass(24 * time.Hour)
		if got := entries(); len(got) != 1 || got[0].Cause != audit.AlarmMissedWindow {
			t.Fatalf("alarm entries %+v after a window with no use; want one", got)
		}
	})
	// A window that ended before the last entry was the old broker's to
	// scan: it raises nothing again.
	synctest.Test(t, func(t *testing.T) {
		log, _, _, _ := standingLog(t)
		last := log.recs[len(log.recs)-1]
		last.Time = noon.Add(42 * time.Hour) // stopped at 06:00 on 2026-10-16
		log.recs[len(log.recs)-1] = last
		e := standEnv(t)
		defer e.stop()
		entries := alarmLog(e)
		e.pass(43 * time.Hour)
		if open, _, _ := e.core.Restore(log.recs, log.recs[len(log.recs)-2].Seq); len(open) != 1 {
			t.Fatal("no grant")
		}
		if got := entries(); len(got) != 0 {
			t.Fatalf("alarm entries %+v for a window before the stop; want none", got)
		}
	})
}

// TestRestoreNotUsed: a scheduled grant whose end passed while the broker
// was stopped, with uses left, gets the "not used" notice after Restore.
// One whose end has not passed, or that ended before the stop, gets none.
func TestRestoreNotUsed(t *testing.T) {
	notUsed := func(e *env) []approval.Prompt {
		synctest.Wait()
		var out []approval.Prompt
		for _, n := range e.fake.Notices() {
			if n.GrantID != "" {
				out = append(out, n)
			}
		}
		return out
	}
	synctest.Test(t, func(t *testing.T) {
		log, id := restoreEnv(t)
		e := preEnv(t)
		defer e.stop()
		e.clock.Advance(3 * time.Hour)
		open, dropped, err := e.core.Restore(log.recs, log.seqOf(t, isStarted))
		if err != nil || len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != approval.DropEnded {
			t.Fatalf("Restore = %+v, %+v, %v; want the grant dropped as ended", open, dropped, err)
		}
		got := notUsed(e)
		if len(got) != 1 {
			t.Fatalf("%d not used notices, want 1", len(got))
		}
		n := got[0]
		if n.GrantID != id || n.UsesLeft != 1 || n.Uses != 3 || n.Client != "laptop" || n.Kind != audit.KindPreapprove ||
			n.ShortCode == "" || n.Once || !n.Expires.IsZero() || len(n.Secrets) != 1 || n.Secrets[0] != "github-token" ||
			!n.From.Equal(noon) || !n.Until.Equal(noon.Add(2*time.Hour)) || n.Claim != (approval.Claim{}) {
			t.Errorf("notice %+v", n)
		}
		if u := e.fake.Ended(); len(u) != 0 {
			t.Errorf("%d message updates; want none, the message is not known", len(u))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		log, _ := restoreEnv(t)
		e := preEnv(t)
		defer e.stop()
		e.clock.Advance(time.Hour)
		if open, _, _ := e.core.Restore(log.recs, log.seqOf(t, isStarted)); len(open) != 1 {
			t.Fatal("no grant")
		}
		if got := notUsed(e); len(got) != 0 {
			t.Errorf("%d not used notices before the end, want 0", len(got))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		log, id := restoreEnv(t)
		log.add(audit.GrantEnded{Subject: audit.Subject{RequestID: log.recs[0].Event.(audit.Request).RequestID, GrantID: id,
			Client: "laptop", Kind: audit.KindPreapprove}, Cause: audit.EndRevoked})
		e := preEnv(t)
		defer e.stop()
		e.clock.Advance(3 * time.Hour)
		if open, dropped, _ := e.core.Restore(log.recs, log.seqOf(t, isStarted)); len(open)+len(dropped) != 0 {
			t.Fatalf("Restore = %+v, %+v; want nothing", open, dropped)
		}
		if got := notUsed(e); len(got) != 0 {
			t.Errorf("%d not used notices for a revoked grant, want 0", len(got))
		}
	})
}

// TestRestoreNotUsedLater: a scheduled grant that is open again after a
// restart, and then ends with uses left, gives the "not used" notice, as
// one that was never restarted does.
func TestRestoreNotUsedLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, id := restoreEnv(t)
		e := preEnv(t)
		defer e.stop()
		if open, _, err := e.core.Restore(log.recs, log.seqOf(t, isStarted)); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %v; want the grant", open, err)
		}
		e.clock.Advance(2*time.Hour + time.Second)
		synctest.Wait()
		n := e.fake.Notices()
		if len(n) != 1 || n[0].GrantID != id || n[0].UsesLeft != 1 || n[0].Client != "laptop" ||
			len(n[0].Secrets) != 1 || n[0].Claim.Reason != "" {
			t.Errorf("notices %+v; want one for the grant, with 1 use left", n)
		}
	})
}

// TestRestoreWarningEnd: the warning of a rebuilt standing grant is
// updated at its end with what the grant was, not an empty prompt.
func TestRestoreWarningEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, _, _, _ := standingLog(t)
		e := standEnv(t)
		defer e.stop()
		e.pass(15*time.Hour + 45*time.Minute)
		if open, _, err := e.core.Restore(log.recs, log.recs[len(log.recs)-2].Seq); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %v; want the grant", open, err)
		}
		e.pass(23 * day)
		w := e.warning()
		e.core.RevokeAll()
		synctest.Wait()
		for _, u := range e.fake.Ended() {
			if u.Message == w.Message && u.Prompt.Client == "laptop" && u.Prompt.Kind == audit.KindStanding && len(u.Prompt.Windows) == 1 {
				return
			}
		}
		t.Errorf("no update of the warning that names the grant: %+v", e.fake.Ended())
	})
}

// TestRestoreWarnsAgain: a standing grant that is open again inside its
// last warning days gets a warning, with a Renew button that works.
func TestRestoreWarnsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, _, _, _ := standingLog(t)
		e := standEnv(t)
		defer e.stop()
		rec := &renewRec{}
		e.core.OnRenewed(rec.add)
		e.pass(25 * day)
		if open, _, err := e.core.Restore(log.recs, log.recs[len(log.recs)-2].Seq); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %v; want the grant", open, err)
		}
		synctest.Wait()
		if err := e.renewTap(e.warning()); err != nil {
			t.Errorf("Renew after a restart: %v", err)
		}
	})
}

// TestRestoreMissedWindowAfterACrash: after a torn line, the last entry is
// the log_recovered entry with the time of the new start. The scan for
// missed windows still starts at the last entry before it.
func TestRestoreMissedWindowAfterACrash(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, id, _, _ := standingLog(t)
		head := log.recs[len(log.recs)-2].Seq
		e := standEnv(t)
		defer e.stop()
		entries := alarmLog(e)
		e.pass(41*time.Hour + time.Minute) // 05:01 on 2026-10-16
		rec, err := audit.DecodeEvent("log_recovered", []byte(`{"torn_length":3,"torn_sha256":"`+strings.Repeat("ab", 32)+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		log.clock = e.clock
		log.add(rec)
		if open, _, err := e.core.Restore(log.recs, head); err != nil || len(open) != 1 {
			t.Fatalf("Restore = %+v, %v; want the standing grant", open, err)
		}
		if got := entries(); len(got) != 1 || got[0].Cause != audit.AlarmMissedWindow || got[0].GrantID != id {
			t.Fatalf("alarm entries %+v; want one missed_window of the grant", got)
		}
	})
}

// TestMissedWindowOfALaterStart: the scan for missed windows begins at the
// start of a grant that starts after its approval, or after the stop of the
// broker. The start comes in UTC, from the client or from the log, but the
// window 03:00-05:00 is in the zone of the broker (UTC+3). In UTC it would
// be 06:00-08:00 on the broker's clock: that raises nothing.
func TestMissedWindowOfALaterStart(t *testing.T) {
	inLocalZone(t)
	for _, restart := range []bool{false, true} {
		// open makes a grant that starts at start, and moves the clock to
		// now, both counted from noon on 2026-10-14. With restart, the
		// broker stops at noon and is started again at now.
		open := func(t *testing.T, start, now time.Duration) (*env, grantkey.Token, func() []audit.GrantAlarm) {
			t.Helper()
			e := standEnv(t)
			entries, tok, log := alarmLog(e), newToken(t), &recordLog{clock: e.clock}
			r := standReq("laptop", tok, "github-token")
			r.NotBefore, r.NotAfter = noon.Add(start).UTC(), r.NotAfter.UTC()
			head := log.addGrant(e.grant(r, 1))
			if !restart {
				e.pass(now)
				return e, tok, entries
			}
			log.add(audit.BrokerStopped{})
			e.stop()
			e = standEnv(t)
			entries = alarmLog(e)
			e.pass(now)
			if open, dropped, err := e.core.Restore(log.recs, head); err != nil || len(open) != 1 {
				t.Fatalf("Restore = %+v, %+v, %v; want the grant", open, dropped, err)
			}
			return e, tok, entries
		}
		name := "new grant"
		if restart {
			name = "after a restart"
		}
		t.Run(name+", window missed", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// It starts at 10:00 on 2026-10-16. Now it is 09:00. The next
				// scan is at the end of the first window, at 05:00 on
				// 2026-10-17: a scan between the two would move its begin to
				// the zone of the clock.
				e, _, entries := open(t, 46*time.Hour, 45*time.Hour)
				defer e.stop()
				if got := entries(); len(got) != 0 {
					t.Fatalf("alarm entries %+v before the start; want none", got)
				}
				e.pass(20 * time.Hour)
				if got := entries(); len(got) != 1 || got[0].Cause != audit.AlarmMissedWindow {
					t.Fatalf("alarm entries %+v at the end of the first window; want one missed_window", got)
				}
				e.pass(4 * time.Hour) // 09:00
				if got := entries(); len(got) != 1 {
					t.Errorf("%d alarm entries after 08:00, want still 1", len(got))
				}
			})
		})
		t.Run(name+", window used", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// It starts at 05:30 on 2026-10-16, after the window of that
				// day. Now it is 09:00.
				e, tok, entries := open(t, 41*time.Hour+30*time.Minute, 45*time.Hour)
				defer e.stop()
				if got := entries(); len(got) != 0 {
					t.Fatalf("alarm entries %+v before the first window; want none", got)
				}
				e.pass(18*time.Hour + 30*time.Minute) // 03:30 on 2026-10-17
				e.useGrant(tok)
				e.pass(5*time.Hour + 30*time.Minute) // 09:00
				if got := entries(); len(got) != 0 {
					t.Errorf("alarm entries %+v after a used window; want none", got)
				}
			})
		})
	}
}
