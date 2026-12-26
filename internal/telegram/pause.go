package telegram

import (
	"context"
	"log/slog"
	"strings"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// The kill switch (DESIGN.md section 8, "The pause"). /pause from any
// approver pauses the broker at once: it only takes rights away, so it
// needs no second step, and no limit ever drops it. /resume gives rights
// back, so only the first approver of [telegram] user_ids may do it, and in
// two steps: the answer to the command has a button, and only a tap on it
// ends the pause. A command in a message can be a link that one tap sends;
// the button makes sure that the person meant it. The button has the
// checks of the Revoke all button: once, from that approver, in the
// private chat, on that message, with its random value. The broker edits
// the message only after the button ended (editAnswer).
const (
	dataResume   = "u:"
	resumeButton = "▶️ Resume"
	// changedResumeAlert is the alert when someone else changed the
	// message with the Resume button.
	changedResumeAlert = "Someone else changed the message with the Resume button. The broker is still paused. The bot token " +
		"may be stolen. Make a new token with @BotFather, put it in the token file, and restart the broker: it stays paused."
)

// PauseRepliesPerMinute is the most answers to /pause and /resume in one
// minute, to all approvers together. A /pause over it still pauses, and
// its alert still goes out.
const PauseRepliesPerMinute = 10

// isResume reports whether the button data is of a Resume button.
func isResume(data string) bool { return strings.HasPrefix(data, dataResume) }

// firstWord returns the command of the message text s: its first word, in
// lower case, without "@" and the name of the bot. People in a hurry type
// more than the command, so /pause counts with any text after it.
func firstWord(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	cmd, _, _ := strings.Cut(f[0], "@")
	return strings.ToLower(cmd)
}

// pauseCommand handles /pause and /resume of an approver, in the private
// chat with that approver. It reports whether m was one of them.
func (a *Approver) pauseCommand(ctx context.Context, m *message) bool {
	if a.pause == nil || a.resume == nil || a.paused == nil {
		return false
	}
	switch {
	case firstWord(m.Text) == "/pause":
		// A Resume button from before this pause must not end it.
		older := a.endResumeButton()
		if reply := a.pause(m.From.ID); reply != "" {
			a.sendPauseReply(ctx, m.From.ID, reply, "")
		}
		a.dropButton(ctx, older)
	case isCommand(m.Text, "/resume"):
		since, on := a.paused()
		switch {
		case !on:
			a.sendPauseReply(ctx, m.From.ID, "The broker is not paused.", "")
		case m.From.ID != a.userID:
			a.sendPauseReply(ctx, m.From.ID, "Still paused. Only "+a.names.ApproverName(a.userID)+" can end the pause.", "")
		default:
			a.sendPauseReply(ctx, m.From.ID, "⏸ The broker is paused"+since+". Tap Resume to take requests again. "+
				`"Never ask" rules then work again without a tap.`, newAllKey())
		}
	default:
		return false
	}
	return true
}

// endResumeButton ends the button of the newest answer to /resume. It
// returns that answer, or "" when no such button counts.
func (a *Approver) endResumeButton() approval.MessageID {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.resumeMsg
	a.resumeKey, a.resumeMsg = "", ""
	return m
}

// sendPauseReply sends msg to the approver user. With a key, the message
// has a Resume button with it, and only that button counts from then on.
func (a *Approver) sendPauseReply(ctx context.Context, user int64, msg, key string) {
	if !a.take(&a.pauseReplies, PauseRepliesPerMinute) {
		return
	}
	var t text
	t.write(msg)
	params := sendMessageParams{ChatID: user, Text: t.html.String(), ParseMode: "HTML", LinkPreviewOptions: noPreview}
	if key != "" {
		// The button of an earlier answer ends now, also when it is not
		// known whether this answer reaches the phone.
		older := a.endResumeButton()
		defer a.dropButton(ctx, older)
		params.ReplyMarkup = &inlineKeyboard{InlineKeyboard: resumeKeyboard(key)}
	}
	tctx, cancel := context.WithTimeout(ctx, tapTimeout)
	defer cancel()
	var sent message
	if err := a.api.call(tctx, "sendMessage", params, &sent); err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot answer /pause or /resume", slog.Any("error", err))
		return
	}
	if key != "" && sent.MessageID > 0 && sent.Chat.ID == user {
		a.mu.Lock()
		a.resumeKey, a.resumeMsg = key, messageID(sent.Chat.ID, sent.MessageID)
		a.mu.Unlock()
	}
}

// checkResume checks a press of a Resume button, as checkRevokeAll does.
// changedAnswer refused a message that someone else changed before: with
// the bot token, that one could make the button say something else (T60).
// checkResume refuses a message that is too old to see that (tooOld): cause
// no_message. The button is used up then too.
func (a *Approver) checkResume(q *callbackQuery) audit.TapCause {
	if cause := checkFrom(a.userID, q); cause != "" {
		return cause
	}
	key := strings.TrimPrefix(q.Data, dataResume)
	if !validRequestID(key) || q.GameShortName != "" || a.resume == nil {
		return audit.TapBadData
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if cause := takeKey(key, q, &a.resumeKey, &a.resumeMsg); cause != "" {
		return cause
	}
	if q.Message.tooOld() {
		return audit.TapNoMessage
	}
	return ""
}

// alertChangedAnswer is alertChanged for the answer to /resume or /grants,
// with the alert msg.
func (a *Approver) alertChangedAnswer(ctx context.Context, q *callbackQuery, msg string) {
	if !a.takeChangedAlert() {
		return
	}
	a.log.LogAttrs(ctx, slog.LevelError, "telegram: ALERT: someone else changed an answer with a button; "+
		"the bot token may be stolen", slog.Int64("message_id", q.Message.MessageID))
	if err := a.Alert(context.WithoutCancel(ctx), msg); err != nil {
		a.log.LogAttrs(ctx, slog.LevelError, "telegram: cannot send the alert message", slog.String("error", err.Error()))
	}
}

// resumeKeyboard is the one button of the answer to /resume.
func resumeKeyboard(key string) [][]inlineButton {
	return [][]inlineButton{{{Text: resumeButton, CallbackData: dataResume + key}}}
}

// resumeTap handles a press of a Resume button.
func (a *Approver) resumeTap(ctx, tctx context.Context, q *callbackQuery) {
	if cause := a.checkResume(q); cause != "" {
		text := tapRefused
		if !a.isApprover(q.From.ID) || q.From.IsBot {
			text = "" // say nothing to other users
		}
		tooOld := cause == audit.TapNoMessage && q.Message != nil
		if tooOld {
			text = tapTooOld + " Send /resume again."
		}
		a.answerTap(tctx, q, text)
		a.report(ctx, q, cause)
		if tooOld {
			a.dropButton(ctx, messageID(q.Message.Chat.ID, q.Message.MessageID))
		}
		a.dropDeadButton(ctx, q, cause, resumeKeyboard(strings.TrimPrefix(q.Data, dataResume)))
		return
	}
	text := a.resume(q.From.ID)
	a.answerTap(tctx, q, cutUnits(text, 200))
	a.showResult(ctx, q, text)
}
