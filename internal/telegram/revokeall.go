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
// with that value. It then ends every grant through Options.RevokeAll.
// After that the message shows the result, and has no button (showResult).
const (
	dataRevokeAll   = "a:"
	revokeAllButton = "⛔ Revoke all"
	// tapRevokeAllFailed is shown when the broker could not end the
	// grants. The broker's log and alert say why.
	tapRevokeAllFailed = "Cannot end the grants. Send /grants again and tap Revoke all, or run nodkey revoke --all " +
		"on the broker host, as root."
	// tapRevokeAllNotRecorded is shown when the grants ended, but the
	// audit log does not have it (approval.ErrNotRecorded).
	tapRevokeAllNotRecorded = "The grants ended, but the audit log could not record it. A restart may open them again. " +
		"The alert says what to do."
	// changedGrantsAlert is the alert when someone else changed the answer
	// with the Revoke all button.
	changedGrantsAlert = "Someone else changed the answer to /grants with the Revoke all button. The bot token may be stolen. " +
		"Make a new token with @BotFather, put it in the token file, and restart the broker. To end every grant, " +
		"run nodkey revoke --all on the broker host, as root."
)

// maxAnswerEdits is the most edits of answers with a button that are on
// their way at one time (editAnswer).
const maxAnswerEdits = 8

// revokeAllKeyboard is the one button of the answer to /grants.
func revokeAllKeyboard(key string) [][]inlineButton {
	return [][]inlineButton{{{Text: revokeAllButton, CallbackData: dataRevokeAll + key}}}
}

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

// changedAnswer handles a press of the first approver on the newest answer
// to /resume or /grants, whose button still counts, when someone else
// changed that answer: the data is not that of its one button, or, for
// /resume, the message is not as the broker sent it. It refuses the press,
// and alerts. It ends a Resume button, but not a Revoke all button: a
// forged press must not switch off what takes rights away, so a Revoke all
// with the right data still counts (revokeAllTap). It reports whether it
// was that.
func (a *Approver) changedAnswer(ctx, tctx context.Context, q *callbackQuery) bool {
	if checkFrom(a.userID, q) != "" {
		return false
	}
	other := func(data string) bool { return subtle.ConstantTimeCompare([]byte(q.Data), []byte(data)) != 1 }
	text, alert := "", ""
	a.mu.Lock()
	switch messageID(q.Message.Chat.ID, q.Message.MessageID) {
	case a.resumeMsg:
		if other(dataResume+a.resumeKey) || !q.Message.tooOld() && !asSent(q, resumeKeyboard(a.resumeKey)) {
			text, alert, a.resumeKey, a.resumeMsg = tapChanged+" Send /resume again.", changedResumeAlert, "", ""
		}
	case a.allMsg:
		if other(dataRevokeAll + a.allKey) {
			text, alert = tapChanged, changedGrantsAlert
		}
	}
	a.mu.Unlock()
	if text == "" {
		return false
	}
	a.answerTap(tctx, q, text)
	a.report(ctx, q, audit.TapEditedMessage)
	a.alertChangedAnswer(ctx, q, alert)
	return true
}

// forgedButton handles a press of a Revoke all or Resume button on the
// message of a request that waits, or of a grant that is open, by an
// approver who may tap that message: only someone else can put it there. It
// is refused as every other change of such a message (changed). It reports
// whether it was that.
func (a *Approver) forgedButton(ctx, tctx context.Context, q *callbackQuery) bool {
	// For check, the data of these two is bad data, and it looks at the data
	// last.
	if _, cause, _ := a.check(q); cause != audit.TapBadData || !isRevokeAll(q.Data) && !isResume(q.Data) {
		return false
	}
	if sent, known := a.lookup(messageID(q.Message.Chat.ID, q.Message.MessageID)); !known || sent.final != "" {
		return false
	}
	a.answerTap(tctx, q, tapChanged)
	a.report(ctx, q, audit.TapEditedMessage)
	a.alertChanged(ctx, q)
	return true
}

// asSent reports whether the message of the press q is as the broker sent
// it, with the one button kb: not edited, and with the same button.
func asSent(q *callbackQuery, kb [][]inlineButton) bool {
	return q.Message.EditDate == 0 && sameKeyboard(kb, q.Message.ReplyMarkup)
}

// showResult shows result, the text of the answer to the tap q that used up
// the button of its message, in the message too, and removes the button.
// The answer to the tap is gone after a moment; the message still says
// what happened, and what to do when it did not work.
func (a *Approver) showResult(ctx context.Context, q *callbackQuery, result string) {
	var t text
	t.write(result)
	m := messageID(q.Message.Chat.ID, q.Message.MessageID)
	a.editAnswer(ctx, m, func(ctx context.Context, chatID, msgID int64) error {
		return a.edit(ctx, chatID, msgID, t.html.String())
	})
}

// dropDeadButton removes the button of the message of the press q, which was
// refused with cause, when it can never count: a button from before a
// restart, or one whose edit failed. A message that is not as the broker
// sent it stays: it shows what someone else did. kb is the button.
func (a *Approver) dropDeadButton(ctx context.Context, q *callbackQuery, cause audit.TapCause, kb [][]inlineButton) {
	if cause == audit.TapUnknownRequest && asSent(q, kb) {
		a.dropButton(ctx, messageID(q.Message.Chat.ID, q.Message.MessageID))
	}
}

// dropButton removes the button of m, an answer whose button no longer
// counts. Its text stays. It does nothing when m is "".
func (a *Approver) dropButton(ctx context.Context, m approval.MessageID) {
	a.editAnswer(ctx, m, func(ctx context.Context, chatID, msgID int64) error {
		return a.api.call(ctx, "editMessageReplyMarkup", editMessageReplyMarkupParams{
			ChatID: chatID, MessageID: msgID, ReplyMarkup: emptyKeyboard(),
		}, nil)
	})
}

// editAnswer edits the message m, an answer to /resume or /grants, in the
// background, so that no tap waits for it. The edit is only for the eye: an
// error is a line in the log. At most maxAnswerEdits are on their way at
// one time; one more is left out, and the next tap on its dead button
// tries again. Call it from the goroutine of Run, after the answer to the
// tap.
//
// Every caller has ended the button of m before. So an edit date on a
// message whose button still counts is always the work of someone else
// (changedAnswer). editAnswer never edits the message of a request that
// this process knows either: only
// someone else can put such a button there. After a restart, those are only
// the messages of the grants that opened again (KeepMessage).
func (a *Approver) editAnswer(ctx context.Context, m approval.MessageID,
	edit func(ctx context.Context, chatID, msgID int64) error) {
	chatID, msgID, ok := parseMessageID(m)
	a.mu.Lock()
	keep := a.sent[m] != nil
	a.mu.Unlock()
	if !ok || keep {
		return
	}
	select {
	case a.edits <- struct{}{}:
	default:
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: too many edits at one time; a dead button stays")
		return
	}
	a.background.Go(func() {
		defer func() { <-a.edits }()
		defer func() {
			if recover() != nil {
				a.log.LogAttrs(ctx, slog.LevelError, "telegram: an edit panicked; the panic value is not logged")
			}
		}()
		ctx, cancel := context.WithTimeout(ctx, tapTimeout)
		defer cancel()
		if err := edit(ctx, chatID, msgID); err != nil && !errors.Is(err, errNotModified) {
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot update an answer with a button; a button that stays does not count",
				slog.String("error", err.Error()))
		}
	})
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

// revokeAllTap handles a press of a Revoke all button. It counts on a
// message that someone else changed too, as it only takes rights away. The
// result then replaces what they wrote, so a report and an alert say it.
func (a *Approver) revokeAllTap(ctx, tctx context.Context, q *callbackQuery) {
	kb := revokeAllKeyboard(strings.TrimPrefix(q.Data, dataRevokeAll))
	if cause := a.checkRevokeAll(q); cause != "" {
		text := tapRefused
		if !a.isApprover(q.From.ID) || q.From.IsBot {
			text = "" // say nothing to other users
		}
		a.answerTap(tctx, q, text)
		a.report(ctx, q, cause)
		a.dropDeadButton(ctx, q, cause, kb)
		return
	}
	n, err := a.revokeAll()
	text := "Every grant ended: " + strconv.Itoa(n) + "."
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelError, "telegram: the Revoke all button failed",
			slog.String("error", err.Error()))
		text = tapRevokeAllFailed
		if errors.Is(err, approval.ErrNotRecorded) {
			text = tapRevokeAllNotRecorded
		}
	}
	a.answerTap(tctx, q, text)
	a.showResult(ctx, q, text)
	if !q.Message.tooOld() && !asSent(q, kb) {
		a.reportAs(ctx, q, audit.TapEditedMessage, "telegram: a Revoke all counted on a message that someone else changed")
		a.alertChangedAnswer(ctx, q, changedGrantsAlert)
	}
}
