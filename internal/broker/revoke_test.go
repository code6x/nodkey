package broker

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// TestPreapproveRevoke: a Revoke tap ends the grant and writes one
// grant_ended entry with cause revoked. A later tap writes nothing.
func TestPreapproveRevoke(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn})
	c := e.httpClient("laptop")
	g := e.preapprove(c, preReq(2, "github-token"), 1)
	before := len(e.audit.all())
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.tap(id, audit.AnswerRevoke)
	events := e.audit.waitFor(t, before+1)[before:]
	mustEvents(t, events, "grant_ended:revoked")
	end := events[0].(audit.GrantEnded)
	if end.GrantID != g.ID || end.UsesLeft != 2 || end.RequestID != id {
		t.Errorf("entry %+v", end)
	}
	if err := e.approver.Tap(id, audit.AnswerRevoke); err == nil {
		t.Error("a second Revoke counted")
	}
	if got := len(e.audit.all()); got != before+1 {
		t.Errorf("%d entries, want %d", got, before+1)
	}
}

// TestRevokeAll: RevokeAll ends a scheduled grant with a grant_ended
// entry (cause revoked) and sends one alert that says who asked.
func TestRevokeAll(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn})
	c := e.httpClient("laptop")
	g := e.preapprove(c, preReq(2, "github-token"), 1)
	before := len(e.audit.all())
	n, err := e.svc.RevokeAll("a test")
	if err != nil || n != 1 {
		t.Fatalf("RevokeAll = %d, %v; want 1, nil", n, err)
	}
	// Both entries are written before RevokeAll returns.
	events := e.audit.all()[before:]
	mustEvents(t, events, "grant_ended:revoked grants_reset")
	if r := events[1].(audit.GrantsReset); r.Cause != audit.ResetRevoked {
		t.Errorf("entry %+v; want cause %q", r, audit.ResetRevoked)
	}
	if end := events[0].(audit.GrantEnded); end.GrantID != g.ID || end.UsesLeft != 2 {
		t.Errorf("entry %+v", end)
	}
	waitLog(t, e.alerts, "Every grant ended (a test): 1 grant(s)")
	if n, err := e.svc.RevokeAll("a test"); err != nil || n != 0 {
		t.Errorf("a second RevokeAll = %d, %v; want 0, nil", n, err)
	}
}

// TestRevokeAllBeforeRun: before Run the service has no core; RevokeAll
// ends nothing, says how to fix it, and writes no entry.
func TestRevokeAllBeforeRun(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn, noRun: true})
	before := len(e.audit.all())
	n, err := e.svc.RevokeAll("a test")
	if err == nil || n != 0 || !strings.Contains(err.Error(), "nodkey revoke --all again") {
		t.Fatalf("RevokeAll = %d, %v; want 0 and an error with the fix", n, err)
	}
	if got := len(e.audit.all()); got != before {
		t.Errorf("%d entries, want %d", got, before)
	}
}

// TestRevokeAllNotRecorded: when the audit log cannot be written, RevokeAll
// ends the grants but says that it failed, and so does the one alert about
// it: a restart may open them again.
func TestRevokeAllNotRecorded(t *testing.T) {
	for _, only := range []string{"", "grants_reset"} {
		e := newEnv(t, envOptions{config: preapproveOn})
		c := e.httpClient("laptop")
		e.preapprove(c, preReq(2, "github-token"), 1)
		e.audit.setFail(func(ev audit.Event) error {
			if _, ok := ev.(audit.GrantsReset); only != "" && !ok {
				return nil
			}
			return fmt.Errorf("%w (made-up: no space left on the disk)", audit.ErrBroken)
		})
		n, err := e.svc.RevokeAll("a test")
		if n != 1 || !errors.Is(err, approval.ErrNotRecorded) || !strings.Contains(err.Error(), "run nodkey revoke --all again") {
			t.Errorf("RevokeAll = %d, %v; want 1, ErrNotRecorded and the fix", n, err)
		}
		waitLog(t, e.alerts, "But the audit log could not record it")
		if got := e.alerts.String(); strings.Contains(got, "Each later request") {
			t.Errorf("alerts %q say that the revoke worked", got)
		}
	}
}

// TestRevokeAllWaitsForAnEarlierEnd: the core took the entry of an earlier
// Revoke, and is still writing it. RevokeAll returns only after it is
// written, and so does the tap.
func TestRevokeAllWaitsForAnEarlierEnd(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn})
	c := e.httpClient("laptop")
	e.preapprove(c, preReq(2, "github-token"), 1)
	id := e.waitAsked(1)[0].Prompt.RequestID
	before := len(e.audit.all())
	gate := make(chan struct{})
	e.audit.mu.Lock()
	e.audit.gate = gate
	e.audit.gateFor = func(ev audit.Event) bool { _, ok := ev.(audit.GrantEnded); return ok }
	e.audit.mu.Unlock()
	tapped := make(chan error, 1)
	go func() { tapped <- e.approver.Tap(id, audit.AnswerRevoke) }()
	e.audit.waitGated(t)
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.RevokeAll("a test")
		done <- err
	}()
	select {
	case err := <-done:
		t.Errorf("RevokeAll returned (%v) before the entry was written", err)
		done <- err
	case err := <-tapped:
		t.Errorf("the tap returned (%v) before the entry was written", err)
		tapped <- err
	case <-time.After(100 * time.Millisecond):
	}
	close(gate)
	if err := errors.Join(<-done, <-tapped); err != nil {
		t.Fatal(err)
	}
	mustEvents(t, e.audit.all()[before:], "grant_ended:revoked grants_reset")
}

// TestRevokeAllStopsAnSSHGrant: every grant is ended between the tap on an
// SSH grant and its start. No grant starts, and the client is told so.
func TestRevokeAllStopsAnSSHGrant(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.svc.startHook = func(string) {
		if _, err := e.svc.RevokeAll("a test"); err != nil {
			t.Error(err)
		}
	}
	c := e.httpClient("laptop")
	p := e.start(c, api.PathSSHGrant, api.GrantRequest{
		Key: "deploy", User: "deploy", Hosts: []string{"web-1"}, Seconds: 15 * 60, Reason: "r",
	})
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.tap(id, audit.AnswerApproveWindow)
	mustStatus(t, p.wait(t), http.StatusTooManyRequests)
	mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_window denied:limit")
	login := e.start(c, api.PathSign, e.signRequest(t, "deploy", "web-1", "deploy"))
	e.waitAsked(2) // no grant: the person is asked
	login.cancel()
	login.wait(t)
}

// TestDenyWritesEndsBeforeTheMessage: while the entry of the grant that a
// Deny ended is being written, no message says "Denied", and the tap has no
// answer. A crash then leaves nothing on the phone that is not true.
func TestDenyWritesEndsBeforeTheMessage(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn})
	c := e.httpClient("laptop")
	e.preapprove(c, preReq(2, "github-token"), 1)
	if _, err := e.approver.WaitEnded(2, waitLimit); err != nil { // approved, then the Revoke button
		t.Fatal(err)
	}
	p := e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(2)[1].Prompt.RequestID
	gate := make(chan struct{})
	e.audit.mu.Lock()
	e.audit.gate = gate
	e.audit.gateFor = func(ev audit.Event) bool { _, ok := ev.(audit.GrantEnded); return ok }
	e.audit.mu.Unlock()
	tapped := make(chan error, 1)
	go func() { tapped <- e.approver.Tap(id, audit.AnswerDeny) }()
	e.audit.waitGated(t)
	select {
	case err := <-tapped:
		t.Errorf("the tap returned (%v) before the entry was written", err)
		tapped <- err
	case <-time.After(100 * time.Millisecond):
	}
	if n := len(e.approver.Ended()); n != 2 {
		t.Errorf("%d message updates before the entry was written, want the 2 of the grant", n)
	}
	close(gate)
	if err := <-tapped; err != nil {
		t.Fatal(err)
	}
	mustStatus(t, p.wait(t), http.StatusForbidden)
}
