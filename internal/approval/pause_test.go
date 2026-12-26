package approval_test

// Tests of Core.Pause, the kill switch on the phone (DESIGN.md section 8,
// "The pause").

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/grantkey"
)

// TestPauseDeniesWaitingRequests: the requests that wait for a tap and
// those in the queue are all denied at once with cause paused, and no
// queued one gets a message. A tap on an old message does nothing, also
// after Resume.
func TestPauseDeniesWaitingRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, nil)
		defer e.stop()
		chs := e.fill(approval.MaxOpenMessages + 2)
		e.asked(approval.MaxOpenMessages)
		if r, g := e.core.Pause(approverID); r != len(chs) || g != 0 {
			t.Errorf("Pause = %d requests, %d grants; want %d, 0", r, g, len(chs))
		}
		for _, ch := range chs {
			checkDenied(t, mustResult(t, ch), audit.CausePaused)
		}
		synctest.Wait()
		e.asked(approval.MaxOpenMessages)
		for n := 1; n <= approval.MaxOpenMessages; n++ {
			if end := e.lastUpdate(n, 1); end.Cause != audit.CausePaused {
				t.Errorf("the update of message %d: %+v, want cause paused", n, end)
			}
			if err := e.answer(n, func(*approval.Answer) {}); err == nil {
				t.Errorf("a tap on message %d after the pause counted", n)
			}
		}
		e.core.Resume()
		if err := e.answer(1, func(*approval.Answer) {}); err == nil {
			t.Error("a tap on an old message counted after Resume")
		}
		// The places are free again.
		e.clock.Advance(time.Minute)
		ch := e.decide(secretsReq("laptop", "db-password"))
		mustWait(t, ch)
		e.asked(approval.MaxOpenMessages + 1)
		e.tap(approval.MaxOpenMessages+1, audit.AnswerApproveOnce)
		checkAllowed(t, mustResult(t, ch))
	})
}

// TestPauseEndsGrantsAndRules: while paused, no grant and no "never ask"
// rule allows anything, and no message goes out. After Resume the rule
// works again, and the grants do not.
func TestPauseEndsGrantsAndRules(t *testing.T) {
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
		checkAllowed(t, e.now(secretsReq("ci", "backup-token"))) // a "never ask" rule

		if r, g := e.core.Pause(approverID); r != 0 || g != 3 {
			t.Errorf("Pause = %d requests, %d grants; want 0, 3", r, g)
		}
		synctest.Wait()
		ids := map[string]bool{}
		for _, ev := range rec.all() {
			if ev.Cause != audit.EndRevoked {
				t.Errorf("entry %+v, want cause revoked", ev)
			}
			ids[ev.GrantID] = true
		}
		if len(ids) != 2 || !ids[pre.GrantID] || !ids[std.GrantID] {
			t.Errorf("ended grants %v, want %s and %s", ids, pre.GrantID, std.GrantID)
		}
		e.refuses(secretsReq("laptop", "npm-token"), audit.CausePaused)
		e.refuses(secretsReq("laptop", "db-password"), audit.CausePaused)
		e.refuses(secretsReq("ci", "backup-token"), audit.CausePaused)
		hash := grantkey.Hash(tok)
		checkDenied(t, e.core.UseStanding(approval.StandingRequest{Client: "laptop", Secrets: []string{"npm-token"}, Token: &hash}),
			audit.CausePaused)
		e.refuses(preSecrets("laptop", 1, 0, time.Hour, "db-password"), audit.CausePaused)

		e.core.Resume()
		checkAllowed(t, e.now(secretsReq("ci", "backup-token")))
		e.needsMessage(secretsReq("laptop", "npm-token"), 4)
		e.needsMessage(secretsReq("laptop", "db-password"), 5)
	})
}

// TestPauseStopsEarlierApprovals: an approval from before the pause starts
// no grant, neither while paused nor after Resume.
func TestPauseStopsEarlierApprovals(t *testing.T) {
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

		e.core.Pause(approverID)
		pre.StartGrants()
		e.core.Resume()
		win.StartGrants()
		if pre.GrantStarted() || win.GrantStarted() {
			t.Error("an approval from before the pause started a grant")
		}
		e.needsMessage(secretsReq("laptop", "npm-token"), 3)
	})
}

// TestPauseStopsSending: a pause while Ask still tries to send the message
// ends the request at once, with cause paused.
func TestPauseStopsSending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, _ := testConfig(t)
		a := blockingAsk{approvaltest.NewApprover(approverID)}
		core, err := approval.New(cfg, a, approval.Options{Clock: approvaltest.NewClock(noon)})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		ran := make(chan error, 1)
		go func() { ran <- core.Run(ctx) }()
		defer func() { cancel(); <-ran }()
		ch := make(chan *approval.Result, 1)
		go func() { ch <- core.Decide(context.Background(), secretsReq("laptop", "db-password")) }()
		synctest.Wait()
		if n, _ := core.Pause(approverID); n != 1 {
			t.Errorf("Pause denied %d requests, want 1", n)
		}
		synctest.Wait()
		select {
		case r := <-ch:
			checkDenied(t, r, audit.CausePaused)
		default:
			t.Fatal("the request still waits for Ask")
		}
	})
}

// TestPauseStopsSendingMerged: the same for a message of merged SSH logins.
// The pause counts and denies each of them.
func TestPauseStopsSendingMerged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, hosts := testConfig(t)
		mergeOn(cfg)
		clock, a := approvaltest.NewClock(noon), blockingAsk{approvaltest.NewApprover(approverID)}
		core, err := approval.New(cfg, a, approval.Options{Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		e := &env{t: t, core: core, clock: clock, fake: a.Approver, hosts: hosts}
		ctx, cancel := context.WithCancel(context.Background())
		ran := make(chan error, 1)
		go func() { ran <- core.Run(ctx) }()
		defer func() { cancel(); <-ran }()
		one, two := e.decide(login(hosts.web1, "")), e.decide(login(hosts.web2, ""))
		synctest.Wait()
		clock.Advance(approval.MergeWait)
		mustWait(t, one)
		if n, _ := core.Pause(approverID); n != 2 {
			t.Errorf("Pause denied %d requests, want 2", n)
		}
		checkDenied(t, mustResult(t, one), audit.CausePaused)
		checkDenied(t, mustResult(t, two), audit.CausePaused)
	})
}
