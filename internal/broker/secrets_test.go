package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/store"
)

// TestSecretsApproveOnce: a request waits for the person, the client gets
// the short code while it waits, the person taps "Approve once", and the
// client gets the value. The audit log has request, decision and
// secret_sent, in this order. The value is cleared after the answer.
func TestSecretsApproveOnce(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	p := e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	asked := e.waitAsked(1)
	prompt := asked[0].Prompt
	if prompt.Client != "laptop" || len(prompt.Secrets) != 1 || prompt.Secrets[0] != "github-token" {
		t.Errorf("the message shows %+v", prompt)
	}
	want := approval.Claim{Vars: "GH_TOKEN", Command: "gh release create v1.2.0", Dir: "/home/dev/src/app",
		Reason: "publish the release the user asked for"}
	if prompt.Claim != want {
		t.Errorf("the claimed part is %+v, want %+v", prompt.Claim, want)
	}
	if e.main.fetched() != 0 {
		t.Error("the broker fetched the value before the approval")
	}
	e.tap(prompt.RequestID, audit.AnswerApproveOnce)
	res := p.wait(t)
	if got := secretsOf(t, res); got["GH_TOKEN"] != e.values["github-token"] || len(got) != 1 {
		t.Error("the answer does not hold the value of github-token as GH_TOKEN")
	}
	want64 := base64.StdEncoding.EncodeToString([]byte(e.values["github-token"]))
	if string(res.body) != `{"secrets":[{"var":"GH_TOKEN","value":"`+want64+`"}]}` {
		t.Error("the answer is not the JSON of DESIGN.md section 10")
	}
	if res.code != prompt.ShortCode {
		t.Errorf("the client got the short code %q, the message has %q", res.code, prompt.ShortCode)
	}
	events := requestEvents(e.audit.all(), prompt.RequestID)
	mustEvents(t, events, "request decision:approve_once secret_sent")
	req, ok := events[0].(audit.Request)
	if !ok || req.Message != asked[0].Text || req.Client != "laptop" || req.Kind != audit.KindSecrets ||
		req.Command != want.Command || req.Reason != want.Reason {
		t.Errorf("the request entry is %+v", events[0])
	}
	if d, ok := events[1].(audit.Decision); !ok || d.UserID != approverID {
		t.Errorf("the decision entry is %+v", events[1])
	}
	if e.main.fetched() != 1 {
		t.Errorf("the store ran %d times, want 1", e.main.fetched())
	}
	e.main.checkCleared(t)
	// "Approve once" makes no grant: the next request asks again.
	p = e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	e.waitAsked(2)
	e.tap(e.approver.Asked()[1].Prompt.RequestID, audit.AnswerDeny)
	mustStatus(t, p.wait(t), http.StatusForbidden)
}

// TestSecretsTwoVariablesOneSecret: one secret for two variables is
// fetched once, and both variables get it.
func TestSecretsTwoVariablesOneSecret(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.approver.Auto(audit.AnswerApproveOnce)
	req := secretsRequest("GH_TOKEN", "github-token")
	req.Secrets = append(req.Secrets, api.SecretRef{Var: "GITHUB_TOKEN", Name: "github-token"},
		api.SecretRef{Var: "DB_PASSWORD", Name: "db-password"})
	got := secretsOf(t, e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, req))
	if got["GH_TOKEN"] != e.values["github-token"] || got["GITHUB_TOKEN"] != e.values["github-token"] ||
		got["DB_PASSWORD"] != e.values["db-password"] {
		t.Error("the answer does not hold the values")
	}
	if e.main.fetched() != 1 || e.vault.fetched() != 1 {
		t.Errorf("fetches: main %d, vault %d; want 1 each", e.main.fetched(), e.vault.fetched())
	}
	asked := e.approver.Asked()
	if len(asked) != 1 || asked[0].Prompt.Claim.Vars != "GH_TOKEN, GITHUB_TOKEN, DB_PASSWORD" ||
		strings.Join(asked[0].Prompt.Secrets, ",") != "github-token,db-password" {
		t.Errorf("one message for the request, with every name; got %+v", asked)
	}
	e.main.checkCleared(t)
	e.vault.checkCleared(t)
}

// TestSecretsDeny: the person taps Deny. The client gets 403, nothing is
// fetched, and new requests for the secret are denied for a minute
// without a message (the pause after a Deny), with 429.
func TestSecretsDeny(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	p := e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.tap(id, audit.AnswerDeny)
	mustStatus(t, p.wait(t), http.StatusForbidden)
	mustEvents(t, requestEvents(e.audit.all(), id), "request decision:deny denied:approver")
	if e.main.fetched() != 0 {
		t.Error("the broker fetched a value after a Deny")
	}
	res := e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	mustStatus(t, res, http.StatusTooManyRequests)
	if res.code != "" || len(e.approver.Asked()) != 1 {
		t.Error("a request in the pause after a Deny waited for the person")
	}
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:limit")
}

// TestSecretsExpire: the person does not answer in time.
func TestSecretsExpire(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.clock.Advance(e.cfg.Telegram.Timeout)
	mustStatus(t, p.wait(t), http.StatusForbidden)
	mustEvents(t, requestEvents(e.audit.all(), id), "request denied:expired")
	ended, err := e.approver.WaitEnded(1, waitLimit)
	if err != nil || ended[0].Ending.Cause != audit.CauseExpired {
		t.Errorf("the message was not updated as expired: %+v, %v", ended, err)
	}
	if e.main.fetched() != 0 {
		t.Error("the broker fetched a value after the request expired")
	}
}

// TestSecretsCancel: the client hangs up while it waits. The request is
// cancelled, and a late tap changes nothing.
func TestSecretsCancel(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(1)[0].Prompt.RequestID
	p.cancel()
	// The broker answers a cancelled request with 403 at once. The client
	// may still read that answer while its connection closes, so either a
	// dropped connection or 403 is right; never a value.
	if res := p.wait(t); res.err == nil && res.status != http.StatusForbidden {
		t.Errorf("the request got the answer %d after the client hung up", res.status)
	}
	ended, err := e.approver.WaitEnded(1, waitLimit)
	if err != nil || ended[0].Ending.Cause != audit.CauseCancelled {
		t.Fatalf("the request did not end as cancelled: %+v, %v", ended, err)
	}
	mustEvents(t, requestEvents(e.audit.waitFor(t, 2), id), "request denied:cancelled")
	if err := e.approver.Tap(id, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrUnknownRequest) {
		t.Errorf("a tap after the cancel: %v, want ErrUnknownRequest", err)
	}
	if e.main.fetched() != 0 {
		t.Error("the broker fetched a value for a cancelled request")
	}
}

// TestSecretsCancelAfterApproval: a request whose client hung up after
// the approval is not fetched.
func TestSecretsCancelAfterApproval(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.main.set(func(f *fakeStore) { f.block = true }) // the fetch waits for the end of the request
	p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.tap(id, audit.AnswerApproveOnce)
	select {
	case <-e.main.started:
	case <-time.After(waitLimit):
		t.Fatal("no fetch")
	}
	p.cancel()
	p.wait(t)
	mustEvents(t, requestEvents(e.audit.waitFor(t, 3), id), "request decision:approve_once denied:cancelled")
}

// TestSecretsGrant: "Approve N min" makes a grant. The next request of the
// same client for the same secret gets the value without a message, as
// grant_used. A grant covers only that client and secret.
func TestSecretsGrant(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	p := e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	asked := e.waitAsked(1)
	if asked[0].Prompt.WindowMinutes != 15 {
		t.Fatalf("the message has no Approve 15 min: %+v", asked[0].Prompt)
	}
	id := asked[0].Prompt.RequestID
	e.tap(id, audit.AnswerApproveWindow)
	secretsOf(t, p.wait(t))
	mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_window secret_sent")

	res := e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	if got := secretsOf(t, res); got["GH_TOKEN"] != e.values["github-token"] {
		t.Error("the grant did not hand out the value")
	}
	if res.code != "" || len(e.approver.Asked()) != 1 {
		t.Error("a request covered by a grant waited for the person")
	}
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request grant_used:grant secret_sent")
	// Another secret still asks.
	p = e.start(c, api.PathSecrets, secretsRequest("NPM_TOKEN", "npm-token"))
	e.waitAsked(2)
	p.cancel()
	p.wait(t)
	// The grant ends after its window.
	e.clock.Advance(15 * time.Minute)
	p = e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	e.waitAsked(3)
	p.cancel()
	p.wait(t)
}

// TestSecretsNeverAsk: a "never ask" rule hands out the value without a
// tap, with a notice; another client cannot use it.
func TestSecretsNeverAsk(t *testing.T) {
	e := newEnv(t, envOptions{})
	res := e.post(t.Context(), e.httpClient("ci"), api.PathSecrets, secretsRequest("BACKUP_TOKEN", "backup-token"))
	if got := secretsOf(t, res); got["BACKUP_TOKEN"] != e.values["backup-token"] {
		t.Error("the never-ask rule did not hand out the value")
	}
	if len(e.approver.Asked()) != 0 || len(e.approver.Notices()) != 1 {
		t.Errorf("messages %d, notices %d; want 0 and 1", len(e.approver.Asked()), len(e.approver.Notices()))
	}
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request grant_used:never_rule secret_sent")
	// The rule is for ci only.
	res = e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("BACKUP_TOKEN", "backup-token"))
	mustStatus(t, res, http.StatusForbidden)
	events = e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:not_allowed")
	// A notice that cannot be sent denies the use.
	e.approver.FailNotify(errors.New("telegram is down"))
	res = e.post(t.Context(), e.httpClient("ci"), api.PathSecrets, secretsRequest("BACKUP_TOKEN", "backup-token"))
	mustStatus(t, res, http.StatusServiceUnavailable)
	events = e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request error:approver_failed denied:error")
	if e.main.fetched() != 1 {
		t.Errorf("the store ran %d times, want 1", e.main.fetched())
	}
}

// TestSecretsLimits: at most 5 messages wait for one client and 10
// requests wait in its queue; the next request is denied at once, with
// 429. Queued requests get the short code too.
func TestSecretsLimits(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	var waiting []*pendingResult
	codes := make(map[string]bool)
	for range approval.MaxOpenMessages + approval.MaxQueued {
		p := e.start(c, api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
		waiting = append(waiting, p)
		// The request waits: it has a message, or a place in the queue.
		codes[p.waitCode(t)] = true
	}
	if len(codes) != len(waiting) {
		t.Errorf("%d different short codes for %d waiting requests", len(codes), len(waiting))
	}
	res := e.post(t.Context(), c, api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
	mustStatus(t, res, http.StatusTooManyRequests)
	if res.code != "" {
		t.Error("a request over the limit got a short code")
	}
	if n := len(e.waitAsked(approval.MaxOpenMessages)); n != approval.MaxOpenMessages {
		t.Errorf("%d messages, want %d", n, approval.MaxOpenMessages)
	}
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:limit")
	for _, p := range waiting {
		p.cancel()
	}
	for _, p := range waiting {
		p.wait(t)
	}
}

// TestRequestsPerClient: a client with too many requests in progress gets
// 429 at once; another client does not.
func TestRequestsPerClient(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.svc.setMaxPerClient(2)
	c := e.httpClient("laptop")
	p1 := e.start(c, api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
	p2 := e.start(c, api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
	e.waitAsked(2)
	res := e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	mustStatus(t, res, http.StatusTooManyRequests)
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:limit")
	if len(e.approver.Asked()) != 2 {
		t.Error("a request over the cap was shown")
	}
	// The keys of the other client.
	res = e.post(t.Context(), e.httpClient("ci"), api.PathSecrets, secretsRequest("BACKUP_TOKEN", "backup-token"))
	mustStatus(t, res, http.StatusOK)
	p1.cancel()
	p2.cancel()
	p1.wait(t)
	p2.wait(t)
	e.svc.waitIdle(t, "laptop") // the broker sees the hang-ups after the client
	// The places are free again.
	e.approver.Auto(audit.AnswerApproveOnce)
	secretsOf(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token")))
}

// TestSecretsBrokerChecks: the broker checks the variables and the names
// itself, and denies without a message. The audit log never holds a name
// that failed a check.
func TestSecretsBrokerChecks(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	unknown := "github-" + strings.ToLower(canary())
	tests := []struct {
		name   string
		refs   []api.SecretRef
		passed []string
	}{
		{"no secrets", []api.SecretRef{}, nil},
		{"an unknown secret", []api.SecretRef{{Var: "A", Name: unknown}}, nil},
		{"a secret of another client", []api.SecretRef{{Var: "A", Name: "backup-token"}}, nil},
		{"a known and an unknown secret", []api.SecretRef{{Var: "A", Name: "github-token"}, {Var: "B", Name: unknown}},
			[]string{"github-token"}},
		{"a variable with a dash", []api.SecretRef{{Var: "gh-token", Name: "github-token"}}, []string{"github-token"}},
		{"a variable with =", []api.SecretRef{{Var: "A=B", Name: "github-token"}}, []string{"github-token"}},
		{"a variable with a line break", []api.SecretRef{{Var: "A\nB", Name: "github-token"}}, []string{"github-token"}},
		{"a variable that starts with a digit", []api.SecretRef{{Var: "1A", Name: "github-token"}}, []string{"github-token"}},
		// Over the cap of api.MaxName: refused when the body is read (400).
		{"a variable of 65 characters", []api.SecretRef{{Var: strings.Repeat("A", 65), Name: "github-token"}}, nil},
		{"one variable twice", []api.SecretRef{{Var: "A", Name: "github-token"}, {Var: "A", Name: "npm-token"}},
			[]string{"github-token", "npm-token"}},
	}
	for _, tt := range tests {
		req := secretsRequest("A", "github-token")
		req.Secrets = tt.refs
		before := len(e.audit.all())
		res := e.post(t.Context(), c, api.PathSecrets, req)
		if res.err != nil || res.status == http.StatusOK || res.code != "" {
			t.Errorf("%s: status %d, %v; want a deny without a wait", tt.name, res.status, res.err)
			continue
		}
		got := e.audit.waitFor(t, before+2)[before:]
		mustEvents(t, got, "request denied:not_allowed")
		if s := subjectOf(got[0]); strings.Join(s.Secrets, ",") != strings.Join(tt.passed, ",") {
			t.Errorf("%s: the audit log names %q, want %q", tt.name, s.Secrets, tt.passed)
		}
	}
	if len(e.approver.Asked()) != 0 || e.main.fetched() != 0 {
		t.Error("a request that failed a check was shown or fetched")
	}
	if all := encodeEvents(t, e.audit.all()) + e.logs.String(); strings.Contains(strings.ToLower(all), strings.ToLower(canary())) {
		t.Error("the name of an unknown secret is in the audit log or the log")
	}
}

// TestSecretsDeniedVars: the broker refuses every variable on the deny
// list, and every variable that starts with a prefix on it (DESIGN.md
// section 5), before any message, grant or rule: 403 at once, without a
// short code, a message, a notice or a fetch. The audit log records each
// request as not_allowed, with only the secret names that passed, and
// never the variable.
func TestSecretsDeniedVars(t *testing.T) {
	e := newEnv(t, envOptions{})
	laptop, ci := e.httpClient("laptop"), e.httpClient("ci")
	// "Approve 15 min" makes a grant for github-token; backup-token has a
	// "never ask" rule for ci. Neither may cover a variable on the list.
	p := e.start(laptop, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	e.tap(e.waitAsked(1)[0].Prompt.RequestID, audit.AnswerApproveWindow)
	secretsOf(t, p.wait(t))
	fetched, entries := e.main.fetched(), len(e.audit.all())
	// A made-up end for names that start with a prefix. It must never
	// reach the audit log or the log.
	tail := canary()
	names, prefixes := api.DenyList()
	for _, prefix := range prefixes {
		names = append(names, prefix, prefix+tail)
	}
	// The list matches without case: programs such as npm read the names
	// in lower case too.
	names = append(names, "ld_preload", "npm_config_cache", "path", "Git_Dir", "TF_CLI_ARGS_plan")
	for _, name := range names {
		for _, c := range []struct {
			client *http.Client
			secret string
		}{{laptop, "github-token"}, {ci, "backup-token"}} {
			before := len(e.audit.all())
			res := e.post(t.Context(), c.client, api.PathSecrets, secretsRequest(name, c.secret))
			if res.err != nil || res.status != http.StatusForbidden || res.code != "" {
				t.Errorf("%s=%s: status %d, %v, short code %q; want 403 at once", name, c.secret, res.status,
					res.err, res.code)
				continue
			}
			got := e.audit.waitFor(t, before+2)[before:]
			mustEvents(t, got, "request denied:not_allowed")
			if s := subjectOf(got[0]); !slices.Equal(s.Secrets, []string{c.secret}) || s.Kind != audit.KindSecrets {
				t.Errorf("%s=%s: the audit log has %+v", name, c.secret, s)
			}
		}
	}
	// One variable on the list denies the whole request.
	req := secretsRequest("GH_TOKEN", "github-token")
	req.Secrets = append(req.Secrets, api.SecretRef{Var: "LD_PRELOAD", Name: "npm-token"})
	mustStatus(t, e.post(t.Context(), laptop, api.PathSecrets, req), http.StatusForbidden)
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:not_allowed")
	// Two entries for each request: two clients for each name, and the
	// last request.
	if n, want := len(events)-entries, 2*(2*len(names)+1); n != want {
		t.Errorf("%d new audit entries, want %d", n, want)
	}
	if len(e.approver.Asked()) != 1 || len(e.approver.Notices()) != 0 || e.main.fetched() != fetched {
		t.Errorf("messages %d, notices %d, fetches %d; want only the message and the fetch before",
			len(e.approver.Asked()), len(e.approver.Notices()), e.main.fetched()-fetched)
	}
	if all := encodeEvents(t, events) + e.logs.String(); strings.Contains(all, tail) {
		t.Error("a variable that the client chose is in the audit log or the log")
	}
}

// TestSecretsDeniedVarLog: the log says why the broker refused a request
// with a variable on the deny list, with a fixed text and the entry of the
// list: the name, or the prefix with "*", never the client's name.
func TestSecretsDeniedVarLog(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	tail := canary()
	for _, name := range []string{"PATH", "GIT_" + tail} {
		mustStatus(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest(name, "github-token")),
			http.StatusForbidden)
	}
	logs := e.logs.String()
	for _, entry := range []string{"PATH", "GIT_*"} {
		if !strings.Contains(logs, "a variable is on the deny list") || !strings.Contains(logs, "deny_list="+entry) {
			t.Errorf("the log does not say that %s is on the deny list:\n%s", entry, logs)
		}
	}
	if strings.Contains(logs, tail) {
		t.Error("the log holds a variable that the client chose")
	}
	// Other refusals do not name the deny list.
	before := strings.Count(e.logs.String(), "deny list")
	mustStatus(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest("gh-token", "github-token")),
		http.StatusForbidden)
	if strings.Count(e.logs.String(), "deny list") != before {
		t.Error("the log blames the deny list for a variable name that is not valid")
	}
}

// TestSecretsDeniedFileVars: the broker refuses the names of the deny list
// for files, in any case, when the request says that the value goes into a
// file: 403, without a message or a fetch, and the log names the entry. A
// plain value in the same variable goes on as before.
func TestSecretsDeniedFileVars(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.approver.Auto(audit.AnswerApproveOnce)
	c := e.httpClient("laptop")
	names := append(api.FileDenyList(), "inputrc", "Makefiles")
	plain := api.SecretsRequest{Command: []string{"make"}, Dir: "/"}
	for i, name := range names {
		plain.Secrets = append(plain.Secrets, api.SecretRef{Var: name, Name: "github-token"})
		req := secretsRequest(name, "github-token")
		req.Secrets[0].Kind = api.KindFile
		// The answer is not printed: it would hold the value.
		if res := e.post(t.Context(), c, api.PathSecrets, req); res.err != nil || res.status != http.StatusForbidden {
			t.Fatalf("%s: status %d, %v; want 403", name, res.status, res.err)
		}
		mustEvents(t, e.audit.waitFor(t, 2*(i+1))[2*i:], "request denied:not_allowed")
	}
	if len(e.approver.Asked()) != 0 || e.main.fetched() != 0 {
		t.Error("a refused request was shown or fetched")
	}
	if logs := e.logs.String(); !strings.Contains(logs, "deny_list="+names[0]) {
		t.Errorf("the log does not say that %s is on the deny list:\n%s", names[0], logs)
	}
	got := secretsOf(t, e.post(t.Context(), c, api.PathSecrets, plain))
	for _, name := range names {
		if got[name] != e.values["github-token"] {
			t.Errorf("%s did not get its plain value", name)
		}
	}
}

// TestSecretsVarsNotOnDenyList: names that hold secrets on purpose, and
// names that only look like an entry of the deny list, still get their
// values.
func TestSecretsVarsNotOnDenyList(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.approver.Auto(audit.AnswerApproveOnce)
	vars := []string{"GH_TOKEN", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "LDAP_PASSWORD", "NODE_AUTH_TOKEN",
		"NPM_TOKEN", "HOMEBREW_GITHUB_API_TOKEN", "SSH_PRIVATE_KEY", "DOCKER_PASSWORD", "CARGO_REGISTRY_TOKEN",
		"TF_TOKEN_EXAMPLE_COM", "TF_VAR_DB_PASSWORD", "GOPROXY", "HTTPS_PROXY", "LC", "GIT", "PATHS", "PS5"}
	req := secretsRequest("GH_TOKEN", "github-token")
	req.Secrets = nil
	for _, v := range vars {
		req.Secrets = append(req.Secrets, api.SecretRef{Var: v, Name: "github-token"})
	}
	got := secretsOf(t, e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, req))
	for _, v := range vars {
		if got[v] != e.values["github-token"] {
			t.Errorf("%s did not get its value", v)
		}
	}
}

// TestBadBodies: a body that is not a valid request is refused with 400
// and recorded as denied, without a message.
func TestBadBodies(t *testing.T) {
	e := newEnv(t, envOptions{})
	c := e.httpClient("laptop")
	tooMany := secretsRequest("A", "github-token")
	for i := range api.MaxSecrets {
		tooMany.Secrets = append(tooMany.Secrets, api.SecretRef{Var: "V" + strings.Repeat("A", i), Name: "github-token"})
	}
	many, err := json.Marshal(tooMany)
	if err != nil {
		t.Fatal(err)
	}
	bodies := []string{
		`{}`,
		`{"secrets":[],"command":[],"dir":""}`,
		`{"secrets":[],"command":[],"dir":"","reason":null}`,
		`{"secrets":[{"var":"A","name":"github-token"}],"command":[null],"dir":"","reason":""}`,
		`{"secrets":[],"command":[],"dir":"","reason":"","local_user":"dev"}`,
		`{"secrets":[],"command":[],"dir":"","reason":"","reason":""}`,
		`{"SECRETS":[],"command":[],"dir":"","reason":""}`,
		`[]`,
		string(many),
	}
	for _, body := range bodies {
		res := e.postRaw(t.Context(), c, api.PathSecrets, []byte(body))
		mustStatus(t, res, http.StatusBadRequest)
	}
	// Each body is recorded as denied. ReadJSON answers first, so the
	// entries may come after the answer.
	events := e.audit.waitFor(t, 2*len(bodies))
	mustEvents(t, events, strings.Repeat("request denied:not_allowed ", len(bodies)-1)+"request denied:not_allowed")
	if len(e.approver.Asked()) != 0 {
		t.Error("a bad body was shown")
	}
}

// TestValueTooLong: a value over api.MaxValue is not handed out.
func TestValueTooLong(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.main.set(func(f *fakeStore) { f.items[idGitHub] = strings.Repeat("v", api.MaxValue+1) })
	e.approver.Auto(audit.AnswerApproveOnce)
	res := e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	mustStatus(t, res, http.StatusServiceUnavailable)
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)),
		"request decision:approve_once error:store_failed denied:error")
	e.main.checkCleared(t)
}

// TestStoreFailure: a store error denies the whole request. The log gets
// the store's fixed text; the client gets only the status.
func TestStoreFailure(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.vault.set(func(f *fakeStore) { f.err = errors.New(`store "vault": bw sync: the program failed (exit code 1)`) })
	e.approver.Auto(audit.AnswerApproveOnce)
	req := secretsRequest("GH_TOKEN", "github-token")
	req.Secrets = append(req.Secrets, api.SecretRef{Var: "DB_PASSWORD", Name: "db-password"})
	res := e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, req)
	mustStatus(t, res, http.StatusServiceUnavailable)
	if bytes.Contains(res.body, []byte("vault")) || bytes.Contains(res.body, []byte(e.values["github-token"])) {
		t.Errorf("the answer says more than the status: %s", res.body)
	}
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)),
		"request decision:approve_once error:store_failed denied:error")
	if !strings.Contains(e.logs.String(), "bw sync: the program failed") {
		t.Errorf("the log does not say which store failed:\n%s", e.logs.String())
	}
	e.main.checkCleared(t) // github-token was fetched first, then cleared
}

// TestStoreRateLimit: a rate limit of a store denies the request, and
// sends one alert an hour for that store.
func TestStoreRateLimit(t *testing.T) {
	e := newEnv(t, envOptions{})
	now := noon
	var mu sync.Mutex
	e.svc.setNow(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	e.vault.set(func(f *fakeStore) {
		f.err = fmt.Errorf(`store "vault": 1password item get: %w`, store.ErrRateLimited)
	})
	e.approver.Auto(audit.AnswerApproveOnce)
	ask := func() {
		t.Helper()
		res := e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
		mustStatus(t, res, http.StatusServiceUnavailable)
	}
	ask()
	waitLog(t, e.alerts, "rate limit")
	ask()
	time.Sleep(50 * time.Millisecond) // a second alert would come now
	if n := strings.Count(e.alerts.String(), "rate limit"); n != 1 {
		t.Fatalf("%d alerts, want 1:\n%s", n, e.alerts.String())
	}
	if !strings.Contains(e.logs.String(), store.ErrRateLimited.Error()) {
		t.Errorf("the log does not say why:\n%s", e.logs.String())
	}
	events := e.audit.all()
	mustEvents(t, requestEvents(events, lastRequestID(t, events)),
		"request decision:approve_once error:store_failed denied:error")
	mu.Lock()
	now = now.Add(rateAlertEvery)
	mu.Unlock()
	ask()
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(e.alerts.String(), "rate limit") != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("no second alert after an hour:\n%s", e.alerts.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(e.alerts.String(), "main") {
		t.Error("an alert names a store without a rate limit")
	}
}

// TestStoreGetsTheField: for a secret with a field (a 1password store),
// the store gets "ITEM_ID/FIELD"; without a field, only the ID.
func TestStoreGetsTheField(t *testing.T) {
	e := newEnv(t, envOptions{config: func(c *config.Broker) {
		s := c.Secrets["db-password"]
		s.Field = "API key"
		c.Secrets["db-password"] = s
	}})
	e.vault.set(func(f *fakeStore) {
		f.items[idDB+"/API key"] = f.items[idDB]
		delete(f.items, idDB)
	})
	e.approver.Auto(audit.AnswerApproveOnce)
	res := e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
	mustStatus(t, res, http.StatusOK)
	if got := secretsOf(t, res); got["DB_PASSWORD"] != e.values["db-password"] {
		t.Error("the value of the field was not handed out")
	}
}

// TestStoreGetsTheToolRef: for a secret of a sops or a command store, the
// store gets the key or the id of the section.
func TestStoreGetsTheToolRef(t *testing.T) {
	for typ, edit := range map[config.StoreType]func(*config.Secret){
		config.StoreSOPS:    func(s *config.Secret) { s.FileKey = "db/password" },
		config.StoreCommand: func(s *config.Secret) { s.CommandID = "db/password" },
	} {
		t.Run(string(typ), func(t *testing.T) {
			e := newEnv(t, envOptions{config: func(c *config.Broker) {
				s := c.Secrets["db-password"]
				s.ID = ""
				edit(&s)
				c.Secrets["db-password"] = s
				st := c.Stores["vault"]
				st.Type = typ
				c.Stores["vault"] = st
			}})
			e.vault.set(func(f *fakeStore) {
				f.items["db/password"] = f.items[idDB]
				delete(f.items, idDB)
			})
			p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
			pr := e.waitAsked(1)[0].Prompt
			if strings.Join(pr.Secrets, ",") != "db-password" {
				t.Errorf("the message names %q, want the section", pr.Secrets)
			}
			e.tap(pr.RequestID, audit.AnswerApproveOnce)
			if got := secretsOf(t, p.wait(t)); got["DB_PASSWORD"] != e.values["db-password"] {
				t.Error("the value was not handed out")
			}
		})
	}
}

// TestStoreGetsTheInfisicalRef: for a secret of an infisical store, the
// store gets the ref of its project, environment, path and name.
func TestStoreGetsTheInfisicalRef(t *testing.T) {
	const project = "66666666-7777-8888-9999-000000000000"
	e := newEnv(t, envOptions{config: func(c *config.Broker) {
		s := c.Secrets["db-password"]
		s.ID, s.Project, s.Environment, s.Path, s.SecretName = "", project, "prod", "/ci", "DB_PASSWORD"
		c.Secrets["db-password"] = s
		st := c.Stores["vault"]
		st.Type = config.StoreInfisical
		c.Stores["vault"] = st
	}})
	ref := store.InfisicalRef(project, "prod", "/ci", "DB_PASSWORD")
	e.vault.set(func(f *fakeStore) {
		f.items[ref] = f.items[idDB]
		delete(f.items, idDB)
	})
	e.approver.Auto(audit.AnswerApproveOnce)
	res := e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
	mustStatus(t, res, http.StatusOK)
	if got := secretsOf(t, res); got["DB_PASSWORD"] != e.values["db-password"] {
		t.Error("the value of the Infisical secret was not handed out")
	}

	// Infisical's rate limit denies, and the alert names Infisical.
	e.vault.set(func(f *fakeStore) {
		f.err = fmt.Errorf(`store "vault": infisical secret get: %w`, store.ErrInfRateLimited)
	})
	res = e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB_PASSWORD", "db-password"))
	mustStatus(t, res, http.StatusServiceUnavailable)
	waitLog(t, e.alerts, "rate limit of Infisical")
	if strings.Contains(e.alerts.String(), "1Password") {
		t.Errorf("the alert names 1Password:\n%s", e.alerts.String())
	}
}
