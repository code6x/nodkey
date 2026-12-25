package telegram

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"strconv"
	"strings"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// The Revoke all button of the answer to /grants (DESIGN.md section 8,
// "Revoke all"). Its data is dataRevokeAll and a random value that only
// the newest answer holds. Only the first approver of [telegram] user_ids
// gets it: another approver may not Revoke the grants of every block. A tap
// counts once, from that approver, in the private chat, on that message,
// with that value. It then ends every
// grant through Options.RevokeAll.
const (
	dataRevokeAll   = "a:"
	revokeAllButton = "⛔ Revoke all"
	// tapRevokeAllFailed is shown when the broker could not end the
	// grants. The broker's log and alert say why.
	tapRevokeAllFailed = "Cannot end the grants. Run nodkey revoke --all on the broker host, as root."
	// tapRevokeAllNotRecorded is shown when the grants ended, but the
	// audit log does not have it (approval.ErrNotRecorded).
	tapRevokeAllNotRecorded = "The grants ended, but the audit log could not record it. A restart may open them again. " +
		"The alert says what to do."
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
	return takeKey(key, q, &a.allKey, &a.allMsg)
}

// takeKey checks a press with the random value key against the value and
// the message of the one button that counts. It returns why the press does
// not count, or "" when it counts; then the button counts no more. a.mu
// must be held.
func takeKey(key string, q *callbackQuery, want *string, msg *approval.MessageID) audit.TapCause {
	if *want == "" || subtle.ConstantTimeCompare([]byte(key), []byte(*want)) != 1 {
		return audit.TapUnknownRequest
	}
	if *msg != messageID(q.Message.Chat.ID, q.Message.MessageID) {
		return audit.TapWrongMessage
	}
	*want, *msg = "", ""
	return ""
}

// checkFrom checks that the press q is from the user userID, who is not a
// bot, on a message in the private chat with that user that was not
// forwarded. It returns why not, or "".
func checkFrom(userID int64, q *callbackQuery) audit.TapCause {
	switch {
	case q.From.IsBot:
		return audit.TapBot
	case q.From.ID != userID:
		return audit.TapOtherUser
	case q.InlineMessageID != "":
		return audit.TapInlineMessage
	case q.Message == nil || q.Message.MessageID <= 0:
		return audit.TapNoMessage
	case forwarded(q.Message):
		return audit.TapForwarded
	case q.Message.Chat.Type != "private" || q.Message.Chat.ID != userID:
		return audit.TapOtherChat
	}
	return ""
}

// revokeAllTap handles a press of a Revoke all button.
func (a *Approver) revokeAllTap(ctx, tctx context.Context, q *callbackQuery) {
	if cause := a.checkRevokeAll(q); cause != "" {
		text := tapRefused
		if !a.isApprover(q.From.ID) || q.From.IsBot {
			text = "" // say nothing to other users
		}
		a.answerTap(tctx, q, text)
		a.report(ctx, q, cause)
		return
	}
	n, err := a.revokeAll()
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelError, "telegram: the Revoke all button failed",
			slog.String("error", err.Error()))
		text := tapRevokeAllFailed
		if errors.Is(err, approval.ErrNotRecorded) {
			text = tapRevokeAllNotRecorded
		}
		a.answerTap(tctx, q, text)
		return
	}
	a.answerTap(tctx, q, "Every grant ended: "+strconv.Itoa(n)+".")
}
