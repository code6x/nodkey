package approval_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/grantkey"
)

const warning = "Can change access for the whole account"

// strongDB marks db-password as strong.
func strongDB(cfg *config.Broker) {
	setSecretRule(cfg, "db-password", config.Rule{Ask: config.AskAlways, Strong: warning})
}

// strongTeam is strongDB with three approvers, and n of them must approve.
func strongTeam(n int) func(*config.Broker) {
	return func(cfg *config.Broker) {
		strongDB(cfg)
		split(cfg)
		approvers(cfg, "db-password", ana, bea, cem)
		need(cfg, "db-password", n)
	}
}

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

// TestStrongTwoTaps: the first tap releases nothing, and the second one,
// on the other button, does. Both are in the audit log.
func TestStrongTwoTaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongDB)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		p := e.asked(1)[0].Prompt
		if len(p.Strong) != 1 || p.Strong[0].Text != warning || p.Strong[0].Names != nil || p.WindowMinutes != 0 {
			t.Errorf("warnings %+v, window %d", p.Strong, p.WindowMinutes)
		}
		wantErr(t, "the first tap", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		mustWait(t, ch)
		// A double tap: the second one hits the place where Yes is now.
		e.clock.Advance(approval.ConfirmDelay - time.Millisecond)
		wantErr(t, "a fast second tap", as(e, 1, ana, approval.AnswerConfirm), approval.ErrConfirm)
		mustWait(t, ch)
		e.clock.Advance(5 * time.Second)
		// Approve again is no second tap: the person did not see Yes.
		wantErr(t, "Approve again", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		wantErr(t, "a window", as(e, 1, ana, audit.AnswerApproveWindow), approval.ErrNotAllowed)
		mustWait(t, ch)
		if err := as(e, 1, ana, approval.AnswerConfirm); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		checkEvents(t, r, "request", "audit.FirstTap", "decision:approve_once")
		f := r.Events()[1].(audit.FirstTap)
		if f.UserID != ana || f.TappedAt != noon.UTC().Format(time.RFC3339) || !slices.Equal(f.Strong, []string{"db-password"}) {
			t.Errorf("first tap %+v", f)
		}
		if d := r.Events()[2].(audit.Decision); d.UserID != ana || !slices.Equal(d.Strong, []string{"db-password"}) {
			t.Errorf("decision %+v", d)
		}
		// The next request starts from the beginning.
		ch = e.decide(secretsReq("laptop", "db-password"))
		e.asked(2)
		wantErr(t, "Yes with no first tap", as(e, 2, ana, approval.AnswerConfirm), approval.ErrConfirm)
		denyAs(t, e, 2, ana)
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
	})
}

// TestStrongTimeoutBetweenTaps: the timeout of the request covers both
// taps, and a tap after it does nothing.
func TestStrongTimeoutBetweenTaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongDB)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		e.clock.Advance(secretsTimeout - 2*time.Second)
		wantErr(t, "the first tap", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		mustWait(t, ch)
		e.clock.Advance(2 * time.Second)
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseExpired)
		checkEvents(t, r, "request", "audit.FirstTap", "denied:expired")
		wantErr(t, "an old Yes", as(e, 1, ana, approval.AnswerConfirm), approval.ErrUnknownRequest)
		wantErr(t, "an old Approve", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrUnknownRequest)
	})
}

// TestStrongDenyBetweenTaps: Deny works after the first tap.
func TestStrongDenyBetweenTaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongDB)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		wantErr(t, "the first tap", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		denyAs(t, e, 1, ana)
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseApprover)
		checkEvents(t, r, "request", "audit.FirstTap", "decision:deny", "denied:approver")
	})
}

// TestStrongMixedRequest: one strong secret makes the whole request
// strong: the warning names it, no window is offered and no grant starts.
func TestStrongMixedRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongDB)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token", "db-password"))
		p := e.asked(1)[0].Prompt
		if len(p.Strong) != 1 || !slices.Equal(p.Strong[0].Names, []string{"db-password"}) || p.WindowMinutes != 0 {
			t.Errorf("warnings %+v, window %d", p.Strong, p.WindowMinutes)
		}
		wantErr(t, "the first tap", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		e.clock.Advance(approval.ConfirmDelay)
		if err := as(e, 1, ana, approval.AnswerConfirm); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if d := r.Events()[2].(audit.Decision); !slices.Equal(d.Strong, []string{"db-password"}) {
			t.Errorf("strong %v", d.Strong)
		}
	})
}

// TestStrongParts: with parts for two sets of approvers, each part needs
// two taps, also the one with no strong secret, and no part has a window.
func TestStrongParts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) { strongDB(cfg); split(cfg) })
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token", "db-password"))
		e.asked(2)
		for i, who := range []int64{bea, ana} {
			if p := partAsked(t, e, i+1).Prompt; len(p.Strong) != 1 || p.WindowMinutes != 0 {
				t.Errorf("part %d: warnings %+v, window %d", i+1, p.Strong, p.WindowMinutes)
			}
			wantErr(t, "a window", on(t, e, i+1, who, audit.AnswerApproveWindow), approval.ErrNotAllowed)
			wantErr(t, "the first tap", on(t, e, i+1, who, audit.AnswerApproveOnce), approval.ErrConfirm)
		}
		mustWait(t, ch)
		e.clock.Advance(approval.ConfirmDelay)
		if err := on(t, e, 1, bea, approval.AnswerConfirm); err != nil && !strings.Contains(err.Error(), "part") {
			t.Fatal(err)
		}
		mustWait(t, ch)
		if err := on(t, e, 2, ana, approval.AnswerConfirm); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		n := 0
		for _, ev := range r.Events() {
			if f, ok := ev.(audit.FirstTap); ok {
				n++
				if f.Part != n || f.Parts != 2 {
					t.Errorf("first tap %+v, want part %d of 2", f, n)
				}
			}
		}
		if n != 2 {
			t.Errorf("%d first taps, want 2", n)
		}
	})
}

// TestStrongEachApproverTwice: with required_approvals = 2, each approver
// taps twice. The second tap of one is never the second tap of another.
func TestStrongEachApproverTwice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongTeam(2))
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		wantErr(t, "Ana's first", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		e.clock.Advance(2 * approval.ConfirmDelay)
		// Bea sees Ana's Yes button in a group chat: it is Bea's first tap.
		wantErr(t, "Bea's first, on Yes", as(e, 1, bea, approval.AnswerConfirm), approval.ErrConfirm)
		wantCounted(t, as(e, 1, ana, approval.AnswerConfirm), 1, 2)
		mustWait(t, ch)
		wantErr(t, "Ana again", as(e, 1, ana, approval.AnswerConfirm), approval.ErrAlreadyCounted)
		e.clock.Advance(approval.ConfirmDelay)
		if err := as(e, 1, bea, approval.AnswerConfirm); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		checkEvents(t, r, "request", "audit.FirstTap", "audit.FirstTap", "approval:approve_once", "approval:approve_once", "decision:approve_once")
	})
}

// TestStrongNothingAhead: no pre-approval, no SSH grant and no standing
// grant for a strong key, also when the config would allow them.
func TestStrongNothingAhead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			setKeyRule(cfg, "web", config.Rule{Ask: config.AskAlways, Strong: warning})
			cfg.Preapprove, cfg.Standing = config.DefaultPreapprove(), config.DefaultStanding()
			setSecretRule(cfg, "db-password", config.Rule{Ask: config.AskAlways, Strong: warning, Preapprove: true, Standing: true})
		})
		defer e.stop()
		pre := &approval.Request{Client: "laptop", Kind: audit.KindPreapprove, Secrets: []string{"db-password"}, Uses: 1,
			NotBefore: noon.Add(time.Hour), NotAfter: noon.Add(2 * time.Hour), Claim: approval.Claim{Reason: "x"}}
		for name, r := range map[string]*approval.Request{
			"ssh-grant":  grantReq("laptop", "web", "deploy", 10*time.Minute, "web-1"),
			"preapprove": pre,
			"standing":   standReq("laptop", newToken(t), "db-password"),
		} {
			if res := e.now(r); res.Allowed || res.Cause == "" {
				t.Errorf("%s: allowed %v, cause %q; want denied", name, res.Allowed, res.Cause)
			}
		}
		e.asked(0)
	})
}

// TestStrongConfirmOnly: Yes is no answer on a request with no strong key.
func TestStrongConfirmOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongDB)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		wantErr(t, "Yes", as(e, 1, ana, approval.AnswerConfirm), approval.ErrNotAllowed)
		mustWait(t, ch)
		e.tap(1, audit.AnswerApproveOnce) // one tap, as before
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if d := r.Events()[1].(audit.Decision); d.Strong != nil {
			t.Errorf("strong %v", d.Strong)
		}
	})
}

// TestStrongReload: a request that waits is denied when a reload marks its
// secret as strong, or changes the text that the phone shows.
func TestStrongReload(t *testing.T) {
	for name, c := range map[string]struct {
		before, after string
		denied        bool
	}{
		"same": {warning, warning, false}, "added": {"", warning, true},
		"changed": {warning, "Another text", true}, "removed": {warning, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rule := func(s string) config.Rule { return config.Rule{Ask: config.AskAlways, Strong: s} }
				e := newEnv(t, func(cfg *config.Broker) { setSecretRule(cfg, "db-password", rule(c.before)) })
				defer e.stop()
				ch := e.decide(secretsReq("laptop", "db-password"))
				e.asked(1)
				next, _ := testConfig(t)
				setSecretRule(next, "db-password", rule(c.after))
				e.core.Reload(next, nil)
				if !c.denied {
					mustWait(t, ch)
					denyAs(t, e, 1, ana)
					mustResult(t, ch)
					return
				}
				checkDenied(t, mustResult(t, ch), audit.CauseConfigChanged)
			})
		})
	}
}

const ciID = "00000001-0000-4000-8000-000000000000" // the ID of github-token

// strongProject makes the secrets of [project.ci] strong. github-token is
// one of them, with an entry of its own.
func strongProject(text string) func(*config.Broker) {
	return func(cfg *config.Broker) {
		cfg.Projects = map[string]config.Project{"ci": {Name: "ci", Store: "main", Project: scopeProjectID,
			Clients: []string{"laptop"}, Rule: config.Rule{Ask: config.AskAlways, Strong: text}}}
	}
}

func ciReq() *approval.Request {
	r := secretsReq("laptop", "ci/TOK")
	r.Projects = map[string]approval.ProjectSecret{"ci/TOK": {Section: "ci", Key: "TOK", ID: ciID}}
	return r
}

// TestStrongProjectName: the warning names a project secret as the line
// "secrets:" does, with the end of its ID, also when the client asks for it
// by its ID. The audit log keeps the name that the client asked for.
func TestStrongProjectName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongProject(warning))
		defer e.stop()
		r := secretsReq("laptop", "ci/"+ciID, "db-password")
		r.Projects = map[string]approval.ProjectSecret{"ci/" + ciID: {Section: "ci", Key: ciID, Shown: "TOK", ID: ciID}}
		ch := e.decide(r)
		p := e.asked(1)[0].Prompt
		if len(p.Strong) != 1 || len(p.Strong[0].Names) != 1 || p.Strong[0].Names[0] != p.Secrets[0] ||
			!strings.HasPrefix(p.Secrets[0], "ci/TOK (") || !strings.HasSuffix(p.Secrets[0], ciID[len(ciID)-8:]+")") {
			t.Errorf("warnings %+v, secrets %q", p.Strong, p.Secrets)
		}
		denyAs(t, e, 1, ana)
		res := mustResult(t, ch)
		checkDenied(t, res, audit.CauseApprover)
		if q := res.Events()[0].(audit.Request); !slices.Equal(q.Strong, []string{"ci/" + ciID}) {
			t.Errorf("strong %q", q.Strong)
		}
	})
}

// TestStrongProjectGrants: a grant of the [secret.*] entry of a secret in
// a strong project gives nothing to a request through the project: it is
// asked, with two taps, and a token is refused.
func TestStrongProjectGrants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t, strongProject(warning))
		defer e.stop()
		e.grant(&approval.Request{Client: "laptop", Kind: audit.KindPreapprove, Secrets: []string{"github-token"}, Uses: 2,
			NotBefore: noon, NotAfter: noon.Add(time.Hour), Claim: approval.Claim{Reason: "x"}}, 1)
		ch := e.decide(ciReq())
		if p := e.asked(2)[1].Prompt; len(p.Strong) != 1 {
			t.Errorf("warnings %+v", p.Strong)
		}
		wantErr(t, "the first tap", as(e, 2, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		denyAs(t, e, 2, ana)
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
	})
	synctest.Test(t, func(t *testing.T) {
		e := standEnv(t, strongProject(warning))
		defer e.stop()
		tok := newToken(t)
		r := standReq("laptop", tok, "github-token")
		r.Windows = []approval.WindowSpec{{From: 11 * time.Hour, To: 13 * time.Hour}}
		e.grant(r, 1)
		h, rq := grantkey.Hash(tok), ciReq()
		use := approval.StandingRequest{Client: "laptop", Secrets: rq.Secrets, Projects: rq.Projects, Token: &h}
		checkDenied(t, e.core.UseStanding(use), audit.CauseNotAllowed)
		use.Secrets, use.Projects = []string{"github-token"}, nil // by its own name, the grant is good
		res := e.core.UseStanding(use)
		checkAllowed(t, res)
		// The old token is spent: a use of it gives its alarm, also for a
		// strong key.
		use.Secrets, use.Projects = rq.Secrets, rq.Projects
		if r := e.core.UseStanding(use); r.Allowed || alarmOf(r) != audit.AlarmOldToken {
			t.Errorf("a spent token: %+v, want an alarm", r)
		}
	})
}

// TestStrongProjectReload: a waiting request through the project, for a
// secret with an entry, is denied when the project becomes strong, and
// stays when a reload changes nothing.
func TestStrongProjectReload(t *testing.T) {
	for name, c := range map[string]struct {
		before, after string
		denied        bool
	}{"same": {warning, warning, false}, "added": {"", warning, true}, "removed": {warning, "", true}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, strongProject(c.before))
				defer e.stop()
				ch := e.decide(ciReq())
				e.asked(1)
				next, _ := testConfig(t)
				strongProject(c.after)(next)
				e.core.Reload(next, nil)
				if c.denied {
					checkDenied(t, mustResult(t, ch), audit.CauseConfigChanged)
					return
				}
				mustWait(t, ch)
				denyAs(t, e, 1, ana)
				mustResult(t, ch)
			})
		})
	}
}

// TestStrongPauseBetweenTaps: a /pause after the first tap denies the
// request, and the second tap gives nothing, also after Resume.
func TestStrongPauseBetweenTaps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, strongDB)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password"))
		e.asked(1)
		wantErr(t, "the first tap", as(e, 1, ana, audit.AnswerApproveOnce), approval.ErrConfirm)
		e.clock.Advance(5 * time.Second)
		if r, _ := e.core.Pause(ana); r != 1 {
			t.Errorf("Pause denied %d requests, want 1", r)
		}
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CausePaused)
		checkEvents(t, r, "request", "audit.FirstTap", "denied:paused")
		e.core.Resume()
		if err := as(e, 1, ana, approval.AnswerConfirm); err == nil {
			t.Error("a second tap after the pause counted")
		}
	})
}
