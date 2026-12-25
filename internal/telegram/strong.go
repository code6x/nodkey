package telegram

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/config"
)

// The second tap of a request for a strong key (DESIGN.md section 8,
// "Strong keys"). The first Approve releases nothing: the core answers
// ErrConfirm, and the message gets other buttons, "Yes, I expect this" and
// "Deny". This is the one time that the broker edits a message whose
// request waits. So a later tap on it must show the edit of the broker, and
// no other: the same text, the same buttons, and the same edit_date
// (changed).
const (
	dataConfirm   = "y:"
	confirmButton = "Yes, I expect this"
	strongHead    = "🔴 STRONG KEY"
	tapConfirm    = `Nothing is approved yet. Read the warning, then tap "` + confirmButton + `".`
)

// confirmKeyboard returns the buttons for the second tap of the request id.
func confirmKeyboard(id string) [][]inlineButton {
	return [][]inlineButton{{{Text: confirmButton, CallbackData: dataConfirm + id}, {Text: "Deny", CallbackData: dataDeny + id}}}
}

// strongLines are the first lines of the message of a request for a strong
// key: one for each warning.
func strongLines(p approval.Prompt) string {
	var b strings.Builder
	for _, w := range p.Strong {
		b.WriteString(strongHead)
		if len(w.Names) > 0 {
			b.WriteString(" (" + strings.Join(w.Names, ", ") + ")")
		}
		b.WriteString(": " + w.Text + "\n")
	}
	return b.String()
}

// checkStrong checks the warnings of a prompt: clean texts of the config,
// and only on a request with the one Approve button.
func checkStrong(p approval.Prompt, notice bool) error {
	bad := errors.New("telegram: the prompt is not valid: the warnings of a strong key")
	if len(p.Strong) == 0 {
		return nil
	}
	if notice || p.WindowMinutes != 0 || p.Kind.IsPreapprove() || p.Kind == audit.KindSSHGrant {
		return bad
	}
	for _, w := range p.Strong {
		if w.Text == "" || utf8.RuneCountInString(w.Text) > config.MaxStrongText ||
			claim.Line(w.Text, config.MaxStrongText+1) != w.Text || !allSecrets(w.Names) {
			return bad
		}
	}
	return nil
}

// askConfirm gives the message of the press q the buttons for the second
// tap. When it cannot, the message keeps its buttons, and the next Approve
// tries again.
func (a *Approver) askConfirm(ctx context.Context, q *callbackQuery, id string) {
	a.editMu.Lock()
	defer a.editMu.Unlock()
	m := messageID(q.Message.Chat.ID, q.Message.MessageID)
	kb := confirmKeyboard(id)
	a.mu.Lock()
	e := a.sent[m]
	if e == nil || e.final != "" || e.held || e.confirm {
		a.mu.Unlock()
		return // it ended, or it has the buttons already
	}
	e.confirmTried = true
	text := e.text
	a.mu.Unlock()

	var got message
	err := a.api.call(ctx, "editMessageReplyMarkup", editMessageReplyMarkupParams{
		ChatID: q.Message.Chat.ID, MessageID: q.Message.MessageID, ReplyMarkup: inlineKeyboard{InlineKeyboard: kb},
	}, &got)
	a.mu.Lock()
	final := e.final
	switch {
	case final != "" || err != nil:
	case text == "" || got.Text != text || !sameKeyboard(kb, got.ReplyMarkup):
		e.spoiled = true
	default:
		e.before, e.keyboard, e.confirm, e.editDate, e.confirmAt = e.keyboard, kb, true, got.EditDate, a.now()
	}
	spoiled := e.spoiled
	a.mu.Unlock()
	if final != "" {
		// The request ended while the edit was on its way, which may have
		// put buttons on the message again: write the result again. The
		// answer may show the text of the result: that is no change by
		// someone else.
		if err := a.edit(ctx, q.Message.Chat.ID, q.Message.MessageID, final); err != nil {
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot update a message", slog.String("error", err.Error()))
		}
		return
	}
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot show the buttons for the second tap; the person may tap Approve again",
			slog.String("error", err.Error()))
		return
	}
	if spoiled {
		a.alertChanged(ctx, q)
	}
}

// tooFast reports whether q is a tap on Yes less than ConfirmDelay after
// that button came. The core counts from the first tap; the edit can take
// longer, and then an impatient second tap would hit Yes just as it comes.
func (a *Approver) tooFast(q *callbackQuery, action audit.Answer) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.sent[messageID(q.Message.Chat.ID, q.Message.MessageID)]
	return action == approval.AnswerConfirm && e != nil && e.confirm && a.now().Sub(e.confirmAt) < approval.ConfirmDelay
}

// otherThanSent reports whether the message of the press q, whose request
// may still wait, is not as the broker left it. sent is its entry.
func otherThanSent(sent sentMessage, q *callbackQuery) bool {
	got := q.Message
	if sent.spoiled {
		return true
	}
	if !sent.confirm {
		return got.EditDate != 0 || !sameKeyboard(sent.keyboard, got.ReplyMarkup)
	}
	if got.EditDate == 0 && sameKeyboard(sent.before, got.ReplyMarkup) {
		return false // a press from before the edit of the broker, such as the second of a double tap
	}
	return got.EditDate != sent.editDate || got.Text != sent.text || !sameKeyboard(sent.keyboard, got.ReplyMarkup)
}

// lostConfirm handles a press on a message whose edit for the second tap
// worked, but the answer of Telegram got lost: the message has the text of
// the broker and the buttons that the broker sent last. It notes the edit,
// and the person must tap again. It reports whether it was that.
func (a *Approver) lostConfirm(q *callbackQuery, id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.sent[messageID(q.Message.Chat.ID, q.Message.MessageID)]
	kb := confirmKeyboard(id)
	if e == nil || !e.confirmTried || e.confirm || e.spoiled || e.final != "" || e.held || e.text == "" || q.Message.Text != e.text ||
		!sentData(e.keyboard, dataOnce+id) || !sameKeyboard(kb, q.Message.ReplyMarkup) {
		return false
	}
	e.before, e.keyboard, e.confirm, e.editDate, e.confirmAt = e.keyboard, kb, true, q.Message.EditDate, a.now()
	return true
}
