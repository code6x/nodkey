package broker

import (
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/approval"
	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/config"
)

// The header api.DeniedHeader of a 403 (DESIGN.md section 10, #402): only a
// request that waited for a person gets it (the client got the short code),
// and only for a Deny and for a timeout. Every other answer has none.

// mustDeniedWhy checks that res is a 403 that came after the short code,
// with the one value want in the header.
func mustDeniedWhy(t testing.TB, res *result, want string) {
	t.Helper()
	mustStatus(t, res, http.StatusForbidden)
	if got := res.header.Values(api.DeniedHeader); !slices.Equal(got, []string{want}) {
		t.Errorf("the header %s: %q, want only %q", api.DeniedHeader, got, want)
	}
	if res.code == "" {
		t.Error("the answer says how the request ended, but no short code came")
	}
	if want := `{"error":"Forbidden"}`; strings.TrimSpace(string(res.body)) != want {
		t.Errorf("body %s, want %s", res.body, want)
	}
}

// mustNoWhy checks that res has the status and no such header.
func mustNoWhy(t testing.TB, res *result, status int) {
	t.Helper()
	mustStatus(t, res, status)
	if got, ok := res.header[http.CanonicalHeaderKey(api.DeniedHeader)]; ok {
		t.Errorf("a %d answer has the header %s: %q; want none", status, api.DeniedHeader, got)
	}
}

// twoApprovers gives github-token a block of two approvers, need of whom
// must approve.
func twoApprovers(need int) func(*config.Broker) {
	return func(cfg *config.Broker) {
		both := []int64{approverID, approverID + 1}
		cfg.Telegram.List = &config.ApproverList{UserIDs: both}
		s := cfg.Secrets["github-token"]
		s.Access = []config.Access{{Name: "team", Clients: []string{"laptop"}, Rule: s.Rule,
			Approvers: both, RequiredApprovals: need}}
		s.Clients, s.Rule = nil, config.Rule{}
		cfg.Secrets["github-token"] = s
	}
}

// TestDeniedHeader: each kind of request that waits for a person says
// which of the two it was: a Deny or a timeout.
func TestDeniedHeader(t *testing.T) {
	sshGrant := api.GrantRequest{Key: "deploy", User: "deploy", Hosts: []string{"web-1"}, Seconds: 600, Reason: "r"}
	tests := []struct {
		name   string
		config func(*config.Broker)
		login  bool // an environment with [logins.*]
		path   string
		body   func(*env) any
	}{
		{name: "secrets", path: api.PathSecrets, body: func(*env) any { return secretsRequest("GH_TOKEN", "github-token") }},
		{name: "SSH login", path: api.PathSign, body: func(e *env) any { return e.signRequest(t, "deploy", "web-1", "deploy") }},
		{name: "SSH grant", path: api.PathSSHGrant, body: func(*env) any { return sshGrant }},
		{name: "scheduled grant", config: preapproveOn, path: api.PathPreapprove,
			body: func(*env) any { return preReq(1, "github-token") }},
		{name: "standing grant", config: standingOn, path: api.PathPreapprove,
			body: func(*env) any { return standReq("github-token") }},
		{name: "website login", login: true, path: api.PathLogin,
			body: func(*env) any { return api.LoginRequest{URL: pageShop, Item: itemShop} }},
		{name: "login pre-approval", login: true, path: api.PathPreapprove,
			body: func(*env) any { return api.PreapproveRequest{Login: itemShop, URL: pageShop, Uses: 1, Reason: "r"} }},
	}
	for _, tt := range tests {
		for _, why := range []string{api.DeniedByApprover, api.DeniedExpired} {
			t.Run(tt.name+"/"+why, func(t *testing.T) {
				var e *env
				if tt.login {
					e = newLoginEnv(t, nil).env
				} else {
					e = newEnv(t, envOptions{config: tt.config})
				}
				p := e.start(e.httpClient("laptop"), tt.path, tt.body(e))
				id := e.waitAsked(1)[0].Prompt.RequestID
				if why == api.DeniedByApprover {
					e.tap(id, audit.AnswerDeny)
				} else {
					e.clock.Advance(e.cfg.Telegram.Timeout)
				}
				mustDeniedWhy(t, p.wait(t), why)
			})
		}
	}
}

// TestDeniedHeaderMerged: each login of a merged message gets the header,
// because the message showed each one.
func TestDeniedHeaderMerged(t *testing.T) {
	for _, why := range []string{api.DeniedByApprover, api.DeniedExpired} {
		t.Run(why, func(t *testing.T) {
			e := newEnv(t, envOptions{config: func(cfg *config.Broker) { cfg.Telegram.MergeSSHLogins = true }})
			c := e.httpClient("laptop")
			var runs []*pendingResult
			for _, host := range []string{"web-1", "web-2"} {
				runs = append(runs, e.start(c, api.PathSign, e.signRequest(t, "deploy", host, "deploy")))
			}
			for _, p := range runs {
				p.waitCode(t)
			}
			e.clock.Advance(approval.MergeWait)
			p := e.waitAsked(1)[0].Prompt
			if len(p.Merged) != 2 {
				t.Fatalf("prompt %+v, want 2 logins in one message", p)
			}
			if why == api.DeniedByApprover {
				e.tap(p.RequestID, audit.AnswerDeny)
			} else {
				e.clock.Advance(e.cfg.Telegram.SSHTimeout)
			}
			for _, r := range runs {
				mustDeniedWhy(t, r.wait(t), why)
			}
		})
	}
}

// TestDeniedHeaderSomeApproved: one of two needed approvals came, then the
// time was over. The client learns "expired" only, and not that one person
// approved.
func TestDeniedHeaderSomeApproved(t *testing.T) {
	e := newEnv(t, envOptions{config: twoApprovers(2)})
	p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(1)[0].Prompt.RequestID
	var counted *approval.CountedError
	if err := e.approver.Tap(id, audit.AnswerApproveOnce); !errors.As(err, &counted) {
		t.Fatalf("the first tap: %v, want a CountedError", err)
	}
	e.clock.Advance(e.cfg.Telegram.Timeout)
	mustDeniedWhy(t, p.wait(t), api.DeniedExpired)
}

// on102 runs hook when an informational answer has gone out, still in the
// goroutine of the request: before the core goes on with it.
type on102 struct {
	http.ResponseWriter
	hook func()
}

func (w on102) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if status == http.StatusProcessing {
		w.hook()
	}
}

func (w on102) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// TestDeniedHeaderExpiredBeforeTheMessage: the client got the short code,
// but the time was over before the message of its request went out. Nobody
// saw it, and it was not approved in time: expired, not a plain deny.
func TestDeniedHeaderExpiredBeforeTheMessage(t *testing.T) {
	// hooked starts a broker that runs the hook of the test for the 102 of
	// each request.
	hooked := func(t *testing.T, cfg func(*config.Broker)) (*env, *atomic.Pointer[func()]) {
		hook := new(atomic.Pointer[func()])
		return newEnv(t, envOptions{config: cfg, wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(on102{w, func() {
					if f := hook.Load(); f != nil {
						(*f)()
					}
				}}, r)
			})
		}}), hook
	}
	t.Run("a place at once", func(t *testing.T) {
		e, hook := hooked(t, nil)
		late := func() { e.clock.Advance(e.cfg.Telegram.Timeout) }
		hook.Store(&late)
		p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
		mustDeniedWhy(t, p.wait(t), api.DeniedExpired)
		if n := len(e.approver.Asked()); n != 0 {
			t.Errorf("%d messages, want 0", n)
		}
		events := e.audit.all()
		mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:expired")
	})
	t.Run("after the queue", func(t *testing.T) {
		e, hook := hooked(t, nil)
		c := e.httpClient("laptop")
		var shown []*pendingResult
		for range approval.MaxOpenMessages {
			p := e.start(c, api.PathSecrets, secretsRequest("DB", "db-password"))
			p.waitCode(t)
			shown = append(shown, p)
		}
		e.waitAsked(approval.MaxOpenMessages)
		// The next request is in the queue. Another client process hangs
		// up, so it gets a place; then its time is over.
		leave := func() {
			shown[0].cancel()
			if _, err := e.approver.WaitEnded(1, waitLimit); err != nil {
				t.Errorf("the request did not end: %v", err)
			}
			e.clock.Advance(e.cfg.Telegram.Timeout)
		}
		hook.Store(&leave)
		queued := e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
		mustDeniedWhy(t, queued.wait(t), api.DeniedExpired)
		if n := len(e.approver.Asked()); n != approval.MaxOpenMessages {
			t.Errorf("%d messages, want %d", n, approval.MaxOpenMessages)
		}
		shown[0].wait(t)
		for _, p := range shown[1:] {
			mustDeniedWhy(t, p.wait(t), api.DeniedExpired)
		}
	})
	t.Run("merged logins", func(t *testing.T) {
		e, _ := hooked(t, func(cfg *config.Broker) { cfg.Telegram.MergeSSHLogins = true })
		c := e.httpClient("laptop")
		var runs []*pendingResult
		for _, host := range []string{"web-1", "web-2"} {
			runs = append(runs, e.start(c, api.PathSign, e.signRequest(t, "deploy", host, "deploy")))
		}
		for _, p := range runs {
			p.waitCode(t)
		}
		// The time is over while they wait for more logins.
		e.clock.Advance(e.cfg.Telegram.SSHTimeout)
		for _, r := range runs {
			mustDeniedWhy(t, r.wait(t), api.DeniedExpired)
		}
		if n := len(e.approver.Asked()); n != 0 {
			t.Errorf("%d messages, want 0", n)
		}
	})
}

// TestDeniedHeaderNotForChecks: a request that a check or a rule refuses
// has no header, so the answer for a name that does not exist, for one of
// another client, and for one that a rule refuses is the same.
func TestDeniedHeaderNotForChecks(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn})
	c := e.httpClient("laptop")
	grant := func(key, host string, seconds int64) api.GrantRequest {
		return api.GrantRequest{Key: key, User: "deploy", Hosts: []string{host}, Seconds: seconds, Reason: "r"}
	}
	unknownKey := e.signRequest(t, "deploy", "web-1", "deploy")
	unknownKey.PublicKey = newHostKey(t).PublicKey().Marshal()
	badVar := secretsRequest("PATH", "github-token")
	tests := []struct {
		name string
		path string
		body any
	}{
		{"an unknown secret", api.PathSecrets, secretsRequest("X", "no-such-secret")},
		{"a secret of another client", api.PathSecrets, secretsRequest("X", "backup-token")},
		{"a refused variable name", api.PathSecrets, badVar},
		{"an unknown SSH key", api.PathSign, unknownKey},
		{"an SSH key of another client", api.PathSign, e.signRequest(t, "backup", "web-1", "deploy")},
		{"a host outside the hosts of the key", api.PathSign, e.signRequest(t, "admin", "web-2", "deploy")},
		{"a grant for an unknown key", api.PathSSHGrant, grant("nope", "web-1", 600)},
		{"a grant for a key of another client", api.PathSSHGrant, grant("backup", "web-1", 600)},
		{"a grant that is too long", api.PathSSHGrant, grant("deploy", "web-1", 16*60)},
		{"a pre-approval of an unknown secret", api.PathPreapprove, preReq(1, "no-such-secret")},
		{"a pre-approval of a secret of another client", api.PathPreapprove, preReq(1, "backup-token")},
		{"a pre-approval that the rule refuses", api.PathPreapprove, preReq(1, "db-password")},
		{"a cancel of an unknown grant", api.PathPreapproveCancel, api.PreapproveCancelRequest{ID: "AAAAAAAAAAAAAAAAAAAAAA"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := e.post(t.Context(), c, tt.path, tt.body)
			mustNoWhy(t, res, http.StatusForbidden)
			if res.code != "" {
				t.Error("a request that a check refuses got a short code")
			}
		})
	}
	if n := len(e.approver.Asked()); n != 0 {
		t.Errorf("%d messages, want 0", n)
	}
}

// TestDeniedHeaderNotForLogins: the refusals of the website logins, and a
// login that would need a tap, have no header.
func TestDeniedHeaderNotForLogins(t *testing.T) {
	l := newLoginEnv(t, nil)
	unknown := "bbbbbbbb-0000-0000-0000-0000000000ff"
	mustNoWhy(t, l.post(t.Context(), l.laptp, api.PathLogin, l.loginReq(unknown, pageShop)), http.StatusForbidden)
	mustNoWhy(t, l.post(t.Context(), l.laptp, api.PathLogin, l.loginReq(itemShop, "https://evil.test/")), http.StatusForbidden)
	mustNoWhy(t, l.totp(itemShop, pageShop), http.StatusForbidden)
	mustNoWhy(t, l.listReq("http://example.com/"), http.StatusForbidden)
	mustNoWhy(t, l.postHeader(api.PathLogin, l.loginReq(itemShop, pageShop), api.NoTapHeader, "yes"), http.StatusForbidden)
	mustNoWhy(t, l.postHeader(api.PathLogin, l.loginReq(itemShop, pageShop), api.NoTapHeader, api.NoTapValue),
		http.StatusPreconditionRequired)
	if n := len(l.approver.Asked()); n != 0 {
		t.Errorf("%d messages, want 0", n)
	}
}

// TestDeniedHeaderNotForLimits: the pause after a Deny is a limit, and so is
// a request that is still in the queue when too little time is left for its
// message: 429, also when the client has a short code.
func TestDeniedHeaderNotForLimits(t *testing.T) {
	t.Run("the pause after a Deny", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		c := e.httpClient("laptop")
		e.approver.Auto(audit.AnswerDeny)
		mustDeniedWhy(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token")), api.DeniedByApprover)
		mustNoWhy(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token")), http.StatusTooManyRequests)
	})
	t.Run("the queue", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		c := e.httpClient("laptop")
		var shown []*pendingResult
		for range approval.MaxOpenMessages {
			p := e.start(c, api.PathSecrets, secretsRequest("DB", "db-password"))
			p.waitCode(t)
			shown = append(shown, p)
		}
		e.waitAsked(approval.MaxOpenMessages)
		queued := e.start(c, api.PathSecrets, secretsRequest("DB", "db-password"))
		queued.waitCode(t)
		// Too little time is left for a message of the queued request.
		e.clock.Advance(e.cfg.Telegram.Timeout - approval.MinTimeLeft + time.Second)
		mustNoWhy(t, queued.wait(t), http.StatusTooManyRequests)
		if n := len(e.approver.Asked()); n != approval.MaxOpenMessages {
			t.Errorf("%d messages, want %d", n, approval.MaxOpenMessages)
		}
		e.clock.Advance(approval.MinTimeLeft)
		for _, p := range shown {
			mustDeniedWhy(t, p.wait(t), api.DeniedExpired)
		}
	})
}

// TestDeniedHeaderNotForReloads: a reload that stops a request that a
// person saw, while it waits or after the tap, is not a Deny.
func TestDeniedHeaderNotForReloads(t *testing.T) {
	reload := func(t *testing.T, e *env, change func(*config.Secret)) {
		t.Helper()
		next := *e.svc.view().cfg
		next.Secrets = maps.Clone(next.Secrets)
		s := next.Secrets["github-token"]
		s.Access = slices.Clone(s.Access)
		change(&s)
		next.Secrets["github-token"] = s
		if _, err := e.svc.Reload(&next, e.svc.view().keys, strings.Repeat("a", 64)); err != nil {
			t.Error(err)
		}
	}
	t.Run("while it waits", func(t *testing.T) {
		e := newEnv(t, envOptions{config: twoApprovers(1)})
		p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
		id := e.waitAsked(1)[0].Prompt.RequestID
		reload(t, e, func(s *config.Secret) { s.Access[0].Approvers = []int64{approverID + 1} })
		res := p.wait(t)
		mustNoWhy(t, res, http.StatusForbidden)
		if res.code == "" {
			t.Error("no short code came")
		}
		mustEvents(t, requestEvents(e.audit.all(), id), "request denied:config_changed")
	})
	t.Run("after the tap", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.main.set(func(f *fakeStore) {
			f.during = func() { reload(t, e, func(s *config.Secret) { s.Clients = []string{"ci"} }) }
		})
		e.approver.Auto(audit.AnswerApproveOnce)
		mustNoWhy(t, e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token")),
			http.StatusForbidden)
	})
}

// TestDeniedHeaderNotForFailures: a pause, a failure and a stop have their
// own status, and no header, also when the client has a short code.
func TestDeniedHeaderNotForFailures(t *testing.T) {
	req := secretsRequest("GH_TOKEN", "github-token")
	t.Run("the pause of the broker", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		p := e.start(e.httpClient("laptop"), api.PathSecrets, req)
		e.waitAsked(1)
		e.svc.Pause(approverID)
		mustNoWhy(t, p.wait(t), http.StatusLocked)
		mustNoWhy(t, e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, req), http.StatusLocked)
	})
	t.Run("the message cannot be sent", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.approver.FailAsk(errors.New("made-up"))
		mustNoWhy(t, e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, req), http.StatusServiceUnavailable)
	})
	t.Run("the broker stops", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		p := e.start(e.httpClient("laptop"), api.PathSecrets, req)
		e.waitAsked(1)
		e.svc.Close()
		mustNoWhy(t, p.wait(t), http.StatusServiceUnavailable)
	})
	t.Run("the audit log fails after the Deny", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.audit.setFail(func(ev audit.Event) error {
			if _, ok := ev.(audit.Denied); ok {
				return errors.New("made-up")
			}
			return nil
		})
		e.approver.Auto(audit.AnswerDeny)
		mustNoWhy(t, e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, req), http.StatusServiceUnavailable)
	})
}

// TestDeniedHeaderNotForGrants: a use of a standing grant asks nobody, so
// its refusal has no header; nor has an answer that hands out a value.
func TestDeniedHeaderNotForGrants(t *testing.T) {
	tests := []struct {
		name   string
		client string
		later  time.Duration // the time that passes before the use
		more   []string      // more names than the grant has
		status int
	}{
		{name: "a good use", client: "laptop", status: http.StatusOK},
		{name: "the token of another client", client: "ci", status: http.StatusForbidden},
		{name: "a name outside the grant", client: "laptop", more: []string{"npm-token"}, status: http.StatusForbidden},
		{name: "outside the window", client: "laptop", later: 2 * time.Hour, status: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, token, _ := useEnv(t)
			e.clock.Advance(tt.later)
			res, _ := e.useToken(tt.client, token, tt.more...)
			mustNoWhy(t, res, tt.status)
			if n := len(e.approver.Asked()); n != 1 {
				t.Errorf("%d messages, want 1 (the grant)", n)
			}
		})
	}
}

// TestDeniedWhy: only a Deny and a timeout of a request with a short code
// give a value. A Deny needs a message too; the time can be over before the
// message. No other cause gives a value.
func TestDeniedWhy(t *testing.T) {
	const msg = "the message"
	tests := []struct {
		cause    audit.Cause
		prompted bool
		message  string
		want     string
	}{
		{audit.CauseApprover, true, msg, api.DeniedByApprover},
		{audit.CauseExpired, true, msg, api.DeniedExpired},
		{audit.CauseApprover, false, msg, ""},
		{audit.CauseExpired, false, msg, ""},
		{audit.CauseApprover, true, "", ""},
		{audit.CauseExpired, true, "", api.DeniedExpired},
		{audit.CauseExpired, false, "", ""},
		{audit.CauseLimit, true, "", ""},
		{audit.CauseCancelled, true, msg, ""},
		{audit.CauseNotAllowed, true, msg, ""},
		{audit.CauseLimit, true, msg, ""},
		{audit.CauseError, true, msg, ""},
		{audit.CauseConfigChanged, true, msg, ""},
		{audit.CauseNoTap, true, msg, ""},
		{audit.CausePaused, true, msg, ""},
		{audit.Cause("another"), true, msg, ""},
		{"", true, msg, ""},
	}
	for _, tt := range tests {
		rq := &request{prompted: tt.prompted}
		if got := rq.deniedWhy(&approval.Result{Cause: tt.cause, Message: tt.message}); got != tt.want {
			t.Errorf("cause %q, short code %v, message %v: %q, want %q", tt.cause, tt.prompted, tt.message != "", got, tt.want)
		}
	}
}

// TestDeniedHeaderOnlyOn403: a request that has its reason, but whose
// answer has another status, sends no header: also when the broker stops
// just after the request was settled, which turns the 403 into a 503.
func TestDeniedHeaderOnlyOn403(t *testing.T) {
	e := newEnv(t, envOptions{})
	send := func(status int) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		rq := &request{s: e.svc, w: w, client: "laptop", why: api.DeniedByApprover}
		rq.answer(status)
		return w
	}
	mustBe := func(status, want int, values ...string) {
		t.Helper()
		w := send(status)
		if got := w.Header().Values(api.DeniedHeader); w.Code != want || !slices.Equal(got, values) {
			t.Errorf("status %d: %d with %q, want %d with %q", status, w.Code, got, want, values)
		}
	}
	mustBe(http.StatusForbidden, http.StatusForbidden, api.DeniedByApprover)
	for _, status := range []int{http.StatusTooManyRequests, http.StatusLocked, http.StatusPreconditionRequired,
		http.StatusServiceUnavailable} {
		mustBe(status, status)
	}
	e.svc.Close()
	mustBe(http.StatusForbidden, http.StatusServiceUnavailable)
}
