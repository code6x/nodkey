package approval_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// TestPairChecks: a pairing is for a new name and a new key only, has no
// other field, always asks, and leaves no grant.
func TestPairChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, nil)
		defer e.stop()
		known := e.cfg.Clients["laptop"]
		good := func() *approval.Request {
			return &approval.Request{Client: "new-1", Kind: audit.KindPair, ClientPin: config.Pin{7}, NotAfter: e.clock.Wall().Add(4 * time.Minute)}
		}
		for name, edit := range map[string]func(*approval.Request){
			"a name of the config": func(r *approval.Request) { r.Client = known.Name },
			"a pin of the config":  func(r *approval.Request) { r.ClientPin = known.Pin },
			"no pin":               func(r *approval.Request) { r.ClientPin = config.Pin{} },
			"a bad name":           func(r *approval.Request) { r.Client = "a b" },
			"no end":               func(r *approval.Request) { r.NotAfter = time.Time{} },
			"a secret":             func(r *approval.Request) { r.Secrets = []string{"github-token"} },
			"a claim":              func(r *approval.Request) { r.Claim.Reason = "please" },
			"uses":                 func(r *approval.Request) { r.Uses = 2 },
		} {
			r := good()
			edit(r)
			if res := e.now(r); res.Allowed || res.Cause != audit.CauseNotAllowed {
				t.Errorf("%s: allowed %v, cause %q", name, res.Allowed, res.Cause)
			}
		}
		// Another kind never skips the check of the client.
		if res := e.now(secretsReq("new-1", "github-token")); res.Allowed {
			t.Error("a request for a secret of an unknown client is allowed")
		}
		ch := e.decide(good())
		p := e.asked(1)[0].Prompt
		if !p.Once || p.WindowMinutes != 0 || p.ClientPin != (config.Pin{7}).String() || p.Client != "new-1" {
			t.Errorf("the prompt: %+v", p)
		}
		if err := e.answer(1, func(a *approval.Answer) { a.Action = audit.AnswerApproveWindow }); err == nil {
			t.Error("an answer for a window counts")
		}
		mustWait(t, ch)
		e.tap(1, audit.AnswerDeny)
		if res := mustResult(t, ch); res.Allowed || res.Subject.ClientPin != p.ClientPin {
			t.Errorf("after a Deny: allowed %v, subject %+v", res.Allowed, res.Subject)
		}
		// An approval is for one request: the next one asks again.
		for n := 2; n <= 3; n++ {
			ch = e.decide(good())
			e.asked(n)
			mustWait(t, ch)
			e.tap(n, audit.AnswerApproveOnce)
			if res := mustResult(t, ch); !res.Allowed || res.Answer != audit.AnswerApproveOnce {
				t.Errorf("after an Approve: allowed %v, cause %q", res.Allowed, res.Cause)
			}
		}
		// It ends with the pairing.
		ch = e.decide(good())
		e.asked(4)
		e.clock.Advance(4*time.Minute + time.Second)
		if res := mustResult(t, ch); res.Allowed {
			t.Error("allowed after the end of the pairing")
		}
	})
}
