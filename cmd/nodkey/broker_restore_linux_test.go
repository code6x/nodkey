package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/audit"
)

// restoreNotice is the start of the notice after a start that opened
// grants from before again.
const restoreNotice = "grant(s) from before are open again"

// restart stops the broker with SIGTERM, as systemd does, and starts it
// again on the same files. It returns the journal of the run that ended:
// e.stderr has only the journal of the new run.
func (e *brokerEnv) restart() string {
	e.t.Helper()
	e.signal(syscall.SIGTERM)
	e.mustExit(exitOK)
	journal := e.stderr.text()
	e.start()
	e.stderr.wait(e.t, lineListening)
	return journal
}

// githubSecrets is a /secrets request for github-token.
var githubSecrets = api.SecretsRequest{
	Secrets: []api.SecretRef{{Var: "GH_TOKEN", Name: "github-token"}}, Reason: "job nightly-backup",
}

// mustAskAndDeny sends a /secrets request for github-token that the
// broker must ask for, taps Deny, and checks that it is refused.
func (e *brokerEnv) mustAskAndDeny(c *http.Client) {
	e.t.Helper()
	mustStatus(e.t, e.answerWith(c, api.PathSecrets, githubSecrets, "d:"), http.StatusForbidden)
}

// TestBrokerScheduledGrantSurvivesRestart: a scheduled pre-approval with
// two uses is used once, the broker stops and starts again, and the one
// use left still works with no tap. The use after it is asked for again.
// The approver gets one notice about the grant from before.
func TestBrokerScheduledGrantSurvivesRestart(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{preapprove: true})
	e.stderr.wait(t, lineListening)
	c := e.httpClient()

	grant := api.PreapproveRequest{
		Secrets: []string{"github-token"}, Uses: 2, Reason: "job nightly-backup",
		From:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	mustStatus(t, e.approve(c, api.PathPreapprove, grant), http.StatusOK)
	asked := e.tg.asked()
	mustStatus(t, e.post(c, api.PathSecrets, githubSecrets), http.StatusOK)

	journal := e.restart()
	c = e.httpClient()
	mustStatus(t, e.post(c, api.PathSecrets, githubSecrets), http.StatusOK)
	if e.tg.asked() != asked {
		t.Fatal("the person was asked for a use that the grant covers")
	}
	// The uses left are the same as before the stop: none now.
	e.mustAskAndDeny(c)

	e.signal(syscall.SIGTERM) // the stop waits for the alerts of the start
	e.mustExit(exitOK)
	if n := e.tg.alertCount(restoreNotice); n != 1 {
		t.Errorf("%d notices about the grants from before, want 1", n)
	}
	if strings.Contains(e.tg.bodies()+journal+e.stderr.text(), e.values["github-token"]) {
		t.Error("the secret value is in the calls to Telegram or the journal")
	}
}

// TestBrokerKeyGrantAcrossRestarts: a scheduled grant for an SSH key opens
// again after a restart with the same key file, and not after one with
// another key in the file.
func TestBrokerKeyGrantAcrossRestarts(t *testing.T) {
	t.Parallel()
	e := newBrokerEnv(t, brokerOptions{preapprove: true})
	replaceConfig(t, e, "[key.deploy]\n", "[key.deploy]\npreapprove = true\n")
	e.start()
	e.stderr.wait(t, lineListening)
	grant := api.PreapproveRequest{
		Key: "deploy", User: "git", Hosts: []string{"web-1"}, Uses: 2, Reason: "job nightly-backup",
		From:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	mustStatus(t, e.approve(e.httpClient(), api.PathPreapprove, grant), http.StatusOK)
	asked := e.tg.asked()

	e.restart()
	sign, _ := e.signRequest("web-1", "git")
	mustStatus(t, e.post(e.httpClient(), api.PathSign, sign), http.StatusOK)
	if e.tg.asked() != asked {
		t.Fatal("the person was asked for a use that the grant covers")
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if e.userKey, err = ssh.NewSignerFromSigner(priv); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(e.dir, "creds", "ssh-deploy"), pem.EncodeToMemory(block), 0o600)
	e.restart()
	sign, _ = e.signRequest("web-1", "git")
	mustStatus(t, e.answerWith(e.httpClient(), api.PathSign, sign, "d:"), http.StatusForbidden)
	e.signal(syscall.SIGTERM) // the stop waits for the alerts of the start
	e.mustExit(exitOK)
	if n := e.tg.alertCount("one of its names means something else now"); n != 1 {
		t.Errorf("%d notices that the grant was dropped, want 1", n)
	}
	entries := e.auditEntries()
	if !slices.ContainsFunc(entries, func(m map[string]any) bool {
		return m["event"] == "grant_ended" && m["cause"] == string(audit.EndConfig)
	}) {
		t.Error("the audit log has no end of the grant with cause config_changed")
	}
}

// TestBrokerStandingGrantSurvivesRestart: a standing grant is approved,
// the broker stops and starts again, and the token of the grant still
// works with no tap. The token chain is rebuilt too: that token, used
// again after its use, is old, and raises the alarm.
func TestBrokerStandingGrantSurvivesRestart(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{standing: true})
	e.stderr.wait(t, lineListening)
	c := e.httpClient()

	// Three windows that cover the whole day but the last minute, as in
	// TestBrokerStandingAlarmThroughTelegram.
	if now := time.Now(); now.Hour() == 23 && now.Minute() >= 55 {
		t.Skip("too close to midnight, outside the windows")
	}
	grant := api.PreapproveRequest{
		Secrets: []string{"github-token"}, Uses: 1, Reason: "job nightly-backup",
		From:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		Until: time.Now().AddDate(0, 0, 30).UTC().Format(time.RFC3339),
		Windows: []api.Window{
			{Kind: api.WindowDaily, From: "00:00", To: "08:00"},
			{Kind: api.WindowDaily, From: "08:00", To: "16:00"},
			{Kind: api.WindowDaily, From: "16:00", To: "23:59"},
		},
	}
	a := e.approve(c, api.PathPreapprove, grant)
	mustStatus(t, a, http.StatusOK)
	made, err := api.ReadAnswer[api.PreapproveAnswer](strings.NewReader(string(a.body)))
	if err != nil || made.GrantToken == "" {
		t.Fatalf("no token in the answer: %v", err)
	}
	asked := e.tg.asked()
	use := func(token string) brokerAnswer {
		return e.postWithToken(c, api.PathSecrets, githubSecrets, token)
	}

	journal := e.restart()
	c = e.httpClient()
	first := use(made.GrantToken)
	mustStatus(t, first, http.StatusOK)
	rotated, err := api.ReadAnswer[api.SecretsAnswer](strings.NewReader(string(first.body)))
	if err != nil || rotated.GrantToken == "" || rotated.GrantToken == made.GrantToken {
		t.Fatalf("no new token in the answer after the restart: %v", err)
	}
	if e.tg.asked() != asked {
		t.Fatal("the person was asked for a use that the grant covers")
	}
	if e.tg.alertCount("Standing grant alarm") != 0 {
		t.Fatal("an alarm for a good use after the restart")
	}

	// The token is old now: denied, with the alarm.
	mustStatus(t, use(made.GrantToken), http.StatusForbidden)
	e.tg.waitAlert("Standing grant alarm")

	e.signal(syscall.SIGTERM)
	e.mustExit(exitOK)
	if n := e.tg.alertCount(restoreNotice); n != 1 {
		t.Errorf("%d notices about the grants from before, want 1", n)
	}
	if n := e.tg.alertCount("Standing grant alarm"); n != 1 {
		t.Errorf("%d standing grant alarms, want 1: the one of the old token", n)
	}
	texts := e.tg.bodies() + journal + e.stderr.text()
	for _, tok := range []string{made.GrantToken, rotated.GrantToken} {
		if strings.Contains(texts, tok) {
			t.Error("a grant token is in the calls to Telegram or the journal")
		}
	}
	if got := eventNames(e.auditEntries()); !slices.Contains(got, "grant_alarm:old_token") {
		t.Errorf("no grant_alarm:old_token entry in %q", got)
	}
}

// TestBrokerWindowGrantEndsAtRestart: an "Approve N min" window does not
// survive a restart. The same request is asked for again, and the start
// sends no notice about grants from before.
func TestBrokerWindowGrantEndsAtRestart(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{window: true})
	e.stderr.wait(t, lineListening)
	c := e.httpClient()

	mustStatus(t, e.answerWith(c, api.PathSecrets, githubSecrets, "w:"), http.StatusOK)
	// The window covers the same request before the restart.
	asked := e.tg.asked()
	mustStatus(t, e.post(c, api.PathSecrets, githubSecrets), http.StatusOK)
	if e.tg.asked() != asked {
		t.Fatal("the window did not cover the same request; the test proves nothing")
	}

	e.restart()
	e.mustAskAndDeny(e.httpClient())

	e.signal(syscall.SIGTERM)
	e.mustExit(exitOK)
	if n := e.tg.alertCount(restoreNotice); n != 0 {
		t.Errorf("%d notices about grants from before, want 0", n)
	}
}

// TestBrokerRefusesBadLogAtStart: the log is changed, or cut to before the
// end of the grant's use, while the broker is stopped. The start opens no
// grant, sends one alarm and writes grants_reset.
func TestBrokerRefusesBadLogAtStart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, cause string
		edit        func([]byte) []byte
	}{
		{"changed", "chain", func(b []byte) []byte {
			return bytes.Replace(b, []byte("nightly-backup"), []byte("nightly-backuq"), 1)
		}},
		{"cut", "head", func(b []byte) []byte {
			// As an older copy of the log: without the use and what follows.
			i := bytes.Index(b, []byte(`"event":"grant_used"`))
			return b[:bytes.LastIndexByte(b[:i], '\n')+1]
		}},
		// A write to the log failed in the run before: its last entries may
		// be missing. The rename below is what the broker did then.
		{"broken", "broken", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := startListening(t, brokerOptions{preapprove: true})
			e.stderr.wait(t, lineListening)
			c := e.httpClient()
			mustStatus(t, e.approve(c, api.PathPreapprove, api.PreapproveRequest{
				Secrets: []string{"github-token"}, Uses: 3, Reason: "job nightly-backup",
				From:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
				Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			}), http.StatusOK)
			mustStatus(t, e.post(c, api.PathSecrets, githubSecrets), http.StatusOK)

			e.signal(syscall.SIGTERM)
			e.mustExit(exitOK)
			log, err := os.ReadFile(e.auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit == nil {
				if err := os.Rename(e.auditPath+audit.HeadSuffix, e.auditPath+audit.BrokenSuffix); err != nil {
					t.Fatal(err)
				}
			} else {
				bad := tc.edit(bytes.Clone(log))
				if bytes.Equal(bad, log) {
					t.Fatal("the log did not change")
				}
				if err := os.WriteFile(e.auditPath, bad, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			e.start()
			e.stderr.wait(t, lineListening)
			e.mustAskAndDeny(e.httpClient()) // no grant is open

			e.signal(syscall.SIGTERM) // the stop waits for the alerts of the start
			e.mustExit(exitOK)
			if n := e.tg.alertCount("did not open any grant"); n != 1 {
				t.Errorf("%d alarms, want 1", n)
			}
			resets := 0
			for _, m := range e.auditEntries() {
				if m["event"] == "grants_reset" && m["cause"] == tc.cause {
					resets++
				}
			}
			if resets != 1 {
				t.Errorf("%d grants_reset entries with cause %s, want 1", resets, tc.cause)
			}
		})
	}
}

// TestBrokerRevokeButtonAfterRestart: the Revoke button on the message of
// a grant from before a restart ends the grant.
func TestBrokerRevokeButtonAfterRestart(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{preapprove: true})
	e.stderr.wait(t, lineListening)
	c := e.httpClient()
	mustStatus(t, e.approve(c, api.PathPreapprove, api.PreapproveRequest{
		Secrets: []string{"github-token"}, Uses: 2, Reason: "job nightly-backup",
		From:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}), http.StatusOK)
	msgID, requestID := e.tg.waitAsk(1)

	e.restart()
	// Telegram sends the Approve again, or the person taps twice: the
	// button of the open grant stays.
	calls := strings.Count(e.tg.bodies(), `"inline_keyboard":[]`)
	e.tg.waitTapAnswer(e.tg.tap(msgID, "o:"+requestID))
	if n := strings.Count(e.tg.bodies(), `"inline_keyboard":[]`); n != calls {
		t.Error("a late Approve removed the Revoke button of an open grant")
	}
	if got := e.tg.waitTapAnswer(e.tg.tap(msgID, "r:"+requestID)); got != "Revoked." {
		t.Fatalf("the phone shows %q, want %q", got, "Revoked.")
	}
	e.mustAskAndDeny(e.httpClient())
	e.signal(syscall.SIGTERM)
	e.mustExit(exitOK)
	if got := eventNames(e.auditEntries()); !slices.Contains(got, "grant_ended:revoked") {
		t.Errorf("no grant_ended:revoked entry in %q", got)
	}
}
