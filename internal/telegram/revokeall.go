package telegram

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"log/slog"
	"strconv"
	"strings"

	"github.com/code6x/nodkey/internal/audit"
)

// The Revoke all button of the answer to /grants (DESIGN.md section 8,
// "Revoke all"). Its data is dataRevokeAll and a random value that only
// the newest answer holds. A tap counts once, from the approver, in the
// private chat, on that message, with that value. It then ends every
// grant through Options.RevokeAll.
const (
	dataRevokeAll   = "a:"
	revokeAllButton = "⛔ Revoke all"
	// tapRevokeAllFailed is shown when the broker could not end the
	// grants. The broker's log and alert say why.
	tapRevokeAllFailed = "Cannot end the grants. Run nodkey revoke --all on the broker host, as root."
)

// newAllKey returns a new random value for the Revoke all button, in the
// form of a request ID.
func newAllKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// isRevokeAll reports whether the button data is of a Revoke all button.
func isRevokeAll(data string) bool {
	return strings.HasPrefix(data, dataRevokeAll)
}

// checkRevokeAll checks a press of a Revoke all button. It returns why the
// press does not count, or "" when it counts. A press that counts ends
// the button: a second press does not count.
func (a *Approver) checkRevokeAll(q *callbackQuery) audit.TapCause {
	if cause := checkFrom(a.userID, q); cause != "" {
		return cause
	}
	key := strings.TrimPrefix(q.Data, dataRevokeAll)
	if !validRequestID(key) || q.GameShortName != "" || a.revokeAll == nil {
		return audit.TapBadData
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.allKey == "" || subtle.ConstantTimeCompare([]byte(key), []byte(a.allKey)) != 1 {
		return audit.TapUnknownRequest
	}
	if a.allMsg != messageID(q.Message.Chat.ID, q.Message.MessageID) {
		return audit.TapWrongMessage
	}
	a.allKey, a.allMsg = "", ""
	return ""
}

// revokeAllTap handles a press of a Revoke all button.
func (a *Approver) revokeAllTap(ctx, tctx context.Context, q *callbackQuery) {
	if cause := a.checkRevokeAll(q); cause != "" {
		text := tapRefused
		if q.From.ID != a.userID {
			text = "" // say nothing to other users
		}
		a.answerTap(tctx, q, text)
		a.report(ctx, q, cause)
		return
	}
	n, err := a.revokeAll()
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelError, "telegram: the Revoke all button could not end the grants",
			slog.String("error", err.Error()))
		a.answerTap(tctx, q, tapRevokeAllFailed)
		return
	}
	a.answerTap(tctx, q, "Every grant ended: "+strconv.Itoa(n)+".")
}
