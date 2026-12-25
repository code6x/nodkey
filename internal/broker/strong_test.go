package broker

import (
	"bytes"
	"errors"
	"net/http"
	"testing"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// TestStrongLogin: a login that only the vault ties to a strong section
// gets the warning too. The password is read and sent after the second tap
// only, and the log has both.
func TestStrongLogin(t *testing.T) {
	const warning = "Can change access for the whole account"
	l := newLoginEnv(t, func(cfg *config.Broker) {
		s := cfg.Logins["web"]
		s.StrongItems = map[string]string{itemShop: warning}
		cfg.Logins["web"] = s
	})
	p := l.start(l.laptp, api.PathLogin, l.loginReq(itemShop, pageShop))
	pr := l.waitAsked(1)[0].Prompt
	if len(pr.Strong) != 1 || pr.Strong[0].Text != warning || pr.WindowMinutes != 0 {
		t.Errorf("warnings %+v, window %d", pr.Strong, pr.WindowMinutes)
	}
	if err := l.approver.Tap(pr.RequestID, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrConfirm) {
		t.Fatalf("the first tap: %v, want ErrConfirm", err)
	}
	if got := eventNames(l.audit.all()); bytes.Contains([]byte(got), []byte("secret_sent")) {
		t.Errorf("entries after one tap: %s", got)
	}
	l.clock.Advance(approval.ConfirmDelay)
	l.tap(pr.RequestID, approval.AnswerConfirm)
	res := p.wait(t)
	mustStatus(t, res, http.StatusOK)
	if got := eventNames(l.audit.all()); got != "request first_tap decision:approve_once secret_sent" {
		t.Errorf("entries %s", got)
	}
}
