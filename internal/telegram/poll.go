package telegram

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

const (
	// pollFirstBackoff and pollMaxBackoff bound the wait before the next
	// getUpdates after an error.
	pollFirstBackoff = time.Second
	pollMaxBackoff   = 30 * time.Second
	// pollQuiet is the time without a new update after which the broker
	// polls with no offset: a day less than the week after which Telegram
	// can restart the update IDs.
	pollQuiet = 6 * 24 * time.Hour
	// tapTimeout bounds the calls to Telegram for one button press: the
	// answer to it, and an update of its message.
	tapTimeout = 10 * time.Second
	// maxTapData is the most bytes of button data in a foreign_tap entry,
	// as Telegram allows.
	maxTapData = 64
)

// conflictAlert is the alert message after a polling conflict.
const conflictAlert = "Telegram reports a conflict: another program reads the updates of this bot, " +
	"or a webhook is set. The bot token may be stolen. The broker no longer takes answers, so it denies " +
	"every request that needs a tap. Make a new token with @BotFather, put it in the token file, and " +
	"restart the broker."

// errPanic: Run stopped because handling an update panicked.
var errPanic = errors.New("telegram: polling stopped after a panic; no answers can come any more")

// The short texts that the phone shows after a button press.
const (
	tapCountedApprove = "Approved."
	tapCountedDeny    = "Denied."
	tapCountedRevoke  = "Revoked."
	tapCountedRenew   = "Renewed."
	tapTooEarly       = "Not ready yet. Tap again in a moment."
	tapEnded          = "This request has ended."
	// tapGrantOpen: a button of a request whose grant is open, after a
	// restart (sentMessage.kept).
	tapGrantOpen = "This request was approved. To end its grant, tap Revoke."
	// tapPartApproved: the tap approved one part of a request in parts.
	tapPartApproved = "Approved. The request waits for its other parts."
	tapExpired      = "This request has expired."
	tapRefused      = "This button does not count."
	tapChanged      = "Someone else changed this message. This tap does not count."
	// tapTooOld: Telegram no longer shows the message to the broker
	// (message.tooOld). tapAskAgain goes after it for a request, and
	// tapRenewLater for a Renew.
	tapTooOld     = "This message is too old. This tap does not count."
	tapAskAgain   = " Ask again on the client, for a standing grant with nodkey preapprove."
	tapRenewLater = " A new warning comes 2 days before the end. If none came, make a new grant with nodkey preapprove."
	// tapReplaced: a Renew on a warning that a newer one replaced. The
	// grant may have ended since, so it does not say to tap there.
	tapReplaced      = "The broker sent a newer warning. Renew on this message no longer counts."
	tapChangedDenied = "Denied. Someone else changed this message."
	// tapAlreadyCounted: a second tap, in a group chat, of the person
	// whose tap counted on this message.
	tapAlreadyCounted = "Your tap already counted."
)

// Run gets the button presses with long polling (getUpdates) and passes
// each valid one to answer, until ctx ends or no answer can come any
// more. It always returns why it stopped, and never panics.
//
//   - Every button press gets answerCallbackQuery, so the phone never
//     shows a spinning button.
//   - A press that is not from the approver, not in the private chat with
//     the approver, on an inline message, or with button data that is not
//     valid never reaches answer. It is logged and goes to
//     Options.ForeignTap, and so does every press that answer refuses,
//     except one that came too early on a message that nobody else
//     changed.
//   - An Approve on a message that is not as Ask sent it, because someone
//     edited it (edit_date) or its buttons differ, never reaches answer.
//     The broker edits a message while its request waits only for the
//     second tap of a strong key (strong.go). If its request may still
//     wait, Run also sends an alert, at most one in changedAlertEvery: the
//     bot token may be stolen. A Deny is safe
//     whatever the message shows: while the request may wait, the Deny
//     button that Ask sent on such a message still reaches answer. So the
//     pause and the end of grants after a Deny still work. Like every
//     press on that message, it is reported with cause edited_message,
//     also when it counts, and the alert goes out after it.
//   - On approval.ErrTooEarly, the message stays as it is, so the person
//     can tap again. Only when no request waits on the message does Run
//     update it: if this approver ended it, it shows its result again; if
//     not, such as a message from before a restart, only its buttons are
//     removed, and its text stays.
//   - At most refusedTapsPerMinute refused presses of the approver in a
//     minute are logged and reported, and as many of other users. So
//     forged presses cannot crowd out the reports of the approver's own,
//     such as a press on a message that someone else changed. Run logs
//     how many more it dropped.
//   - While Telegram cannot be reached, Run keeps trying, with a growing
//     wait of at most pollMaxBackoff, and never shorter than Telegram asks
//     for with code 429.
//   - On a conflict (another program polls with the token, or a webhook
//     is set), it logs an alert, sends an alert message, and returns
//     ErrPollConflict. When Telegram refuses getUpdates in another way,
//     such as for a token that is no longer valid, it returns that error.
//     After 401 or 404, that error wraps ErrTokenRefused.
func (a *Approver) Run(ctx context.Context, answer func(approval.Answer) error) (err error) {
	if answer == nil {
		return errors.New("telegram: Run needs a function for the answers")
	}
	if !a.running.CompareAndSwap(false, true) {
		return errors.New("telegram: Run is running already; only one may poll with a bot token")
	}
	defer a.running.Store(false)
	// An answer to /id, and an edit, that are on their way end with Run.
	ctx, cancel := context.WithCancel(ctx)
	defer a.background.Wait()
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = errPanic
			a.logPanic(ctx)
		}
	}()
	return a.poll(ctx, answer)
}

// logPanic logs that Run stopped after a panic. The panic value may hold
// text from an update, so it is not logged. A panic of the logger itself
// is dropped, so Run still returns.
func (a *Approver) logPanic(ctx context.Context) {
	defer func() { _ = recover() }()
	a.log.LogAttrs(context.WithoutCancel(ctx), slog.LevelError, "telegram: polling stopped after a panic")
}

// poll is the loop of Run.
func (a *Approver) poll(ctx context.Context, answer func(approval.Answer) error) error {
	var offset int64
	var lastUpdate time.Time
	backoff := pollFirstBackoff
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("telegram: polling stopped: %w", err)
		}
		// Telegram can restart IDs after a quiet week. Drop the offset
		// a day early so a long poll cannot hide the first lower ID.
		if offset != 0 && quietFor(a.pollTime(), lastUpdate, pollQuiet) {
			offset = 0
		}
		updates, e := a.api.getUpdates(ctx, offset)
		if e != nil {
			switch {
			case ctx.Err() != nil:
				return fmt.Errorf("telegram: polling stopped: %w", ctx.Err())
			case errors.Is(e, ErrPollConflict):
				return a.conflict(ctx)
			case e.code >= 400 && e.code < 500 && e.code != http.StatusTooManyRequests:
				a.log.LogAttrs(ctx, slog.LevelError, "telegram: Telegram refused getUpdates; no answers can come any more",
					slog.String("error", e.Error()))
				return fmt.Errorf("telegram: polling stopped: %w", e)
			}
			// Never shorter than Telegram asks, and longer each time.
			wait := max(e.retryAfter, backoff)
			backoff = min(2*backoff, pollMaxBackoff)
			a.endedReports(ctx)
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: getUpdates failed; trying again",
				slog.String("error", e.Error()), slog.Duration("wait", wait))
			if err := a.api.sleep(ctx, wait); err != nil {
				return fmt.Errorf("telegram: polling stopped: %w", err)
			}
			continue
		}
		a.received = a.pollTime()
		a.endedReports(ctx)
		previous := offset
		// A batch entirely below the last ID starts a new sequence.
		// A batch ending at the last ID is a repeat.
		var next int64
		for _, u := range updates {
			if u.UpdateID >= 0 && u.UpdateID < math.MaxInt64 {
				next = max(next, u.UpdateID+1)
			}
		}
		if next > 0 && next < offset {
			offset = 0
		}
		for _, u := range updates {
			if u.UpdateID < offset || u.UpdateID < 0 || u.UpdateID == math.MaxInt64 {
				continue // handled before, or not a valid ID
			}
			// The next getUpdates confirms this update: Telegram then
			// forgets it.
			offset = u.UpdateID + 1
			a.handle(ctx, u, answer)
		}
		if offset != previous {
			lastUpdate = a.pollTime()
		} else if len(updates) > 0 {
			if err := a.api.sleep(ctx, backoff); err != nil {
				return fmt.Errorf("telegram: polling stopped: %w", err)
			}
			backoff = min(2*backoff, pollMaxBackoff)
			continue
		}
		backoff = pollFirstBackoff
	}
}

// quietFor reports whether at least d has passed from last to now, on the
// monotonic clock or on the wall clock: the monotonic clock stops while
// the host sleeps.
func quietFor(now, last time.Time, d time.Duration) bool {
	return now.Sub(last) >= d || now.Round(0).Sub(last.Round(0)) >= d
}

// pollTime returns the time now. The clock is read with a.mu held.
func (a *Approver) pollTime() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.now()
}

// conflict alerts after a polling conflict, and returns ErrPollConflict.
func (a *Approver) conflict(ctx context.Context) error {
	a.log.LogAttrs(ctx, slog.LevelError, "telegram: ALERT: Telegram reports a polling conflict: another program "+
		"polls with the bot token, or a webhook is set. The bot token may be stolen. No answer counts any more.")
	// The alert goes out even when ctx ends now. Alert has its own limit.
	if err := a.Alert(context.WithoutCancel(ctx), conflictAlert); err != nil {
		a.log.LogAttrs(ctx, slog.LevelError, "telegram: cannot send the alert message", slog.String("error", err.Error()))
	}
	return ErrPollConflict
}

// handle handles one update.
func (a *Approver) handle(ctx context.Context, u update, answer func(approval.Answer) error) {
	if u.malformed {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: skipped an update that does not have the expected form",
			slog.Int64("update_id", u.UpdateID))
		return
	}
	q := u.CallbackQuery
	if q == nil {
		if u.Message != nil {
			a.command(ctx, u.Message)
		}
		return
	}
	tctx, cancel := context.WithTimeout(ctx, tapTimeout)
	defer cancel()
	if a.changedAnswer(ctx, tctx, q) || a.forgedButton(ctx, tctx, q) {
		return
	}
	if isRevokeAll(q.Data) {
		a.revokeAllTap(ctx, tctx, q)
		return
	}
	if isResume(q.Data) {
		a.resumeTap(ctx, tctx, q)
		return
	}

	ans, cause, sending := a.check(q)
	if cause != "" {
		text := tapRefused
		if !a.isApprover(q.From.ID) || q.From.IsBot {
			text = "" // say nothing to other users
		}
		a.answerTap(tctx, q, text)
		a.report(ctx, q, cause)
		return
	}
	if sending && q.Message.EditDate == 0 {
		// The messages to the other approvers are still being sent. The
		// message stays as it is, so the person can tap again. A tap on
		// a message that someone else edited goes on to changed, and its
		// report and alert.
		a.answerTap(tctx, q, tapTooEarly)
		return
	}
	handled, changedDeny := a.changed(tctx, q, ans)
	if handled {
		return
	}
	if a.tooFast(q, ans.Action) {
		a.answerTap(tctx, q, tapConfirm)
		return
	}
	err := answer(ans)
	if errors.Is(err, approval.ErrConfirm) {
		// The first tap on a strong key. It is no foreign tap: the core
		// noted it for the audit log.
		a.answerTap(tctx, q, tapConfirm)
		a.askConfirm(ctx, tctx, q, ans.RequestID)
		a.noteFirstTap(q)
		return
	}
	decides := ans.Action == audit.AnswerApproveOnce || ans.Action == audit.AnswerApproveWindow ||
		ans.Action == approval.AnswerConfirm || ans.Action == audit.AnswerDeny
	if err == nil && decides {
		a.noteDecider(q)
	}
	text, cause := tapResult(ans.Action, err, func(id int64) string { return a.byName(id, q.From.ID) })
	if decides && a.counted(q, err) {
		// Never for a Revoke or a Renew: a late one must say that it
		// did not count.
		text = tapAlreadyCounted
	}
	if changedDeny {
		// A Deny on a message that someone else changed (see changed).
		// Like every tap on that message, it is reported with cause
		// edited_message, also when it counted. So the audit log shows
		// the edit next to the decision entry of the Deny.
		cause = audit.TapEditedMessage
		if err == nil {
			text = tapChangedDenied
		}
	}
	a.answerTap(tctx, q, text)
	switch {
	case changedDeny && err == nil:
		a.reportAs(ctx, q, cause, "telegram: a Deny counted on a message that someone else changed")
	case cause != "":
		a.reportPart(ctx, q, cause, err)
	case errors.Is(err, approval.ErrTooEarly):
		// The message is still being sent. It stays as it is, so the
		// person can tap again. That is no foreign tap.
		a.log.LogAttrs(ctx, slog.LevelInfo, "telegram: a button press came before its message was sent; the person may tap again",
			slog.String("request_id", ans.RequestID))
	}
	if errors.Is(err, approval.ErrUnknownRequest) {
		a.ended(tctx, q.Message)
	}
	if _, known := a.lookup(messageID(q.Message.Chat.ID, q.Message.MessageID)); errors.Is(err, approval.ErrWrongMessage) &&
		len(a.approvers) > 1 && !known && ans.Action != audit.AnswerRevoke && ans.Action != audit.AnswerRenew {
		// A message in the approver's own chat that the broker does not
		// know, such as one whose send ran out of time but went out: it
		// can never count, so its buttons go. Not for a Revoke or a
		// Renew: a forgotten message of a live grant keeps its button.
		a.ended(tctx, q.Message)
	}
	if changedDeny {
		// After the core, so that a slow alert cannot delay the Deny.
		a.alertChanged(ctx, q)
	}
}

// noteDecider notes who decided the request of a message in a group
// chat, at once, so that a second tap of that person before End gets
// "already counted" too.
func (a *Approver) noteDecider(q *callbackQuery) {
	m := messageID(q.Message.Chat.ID, q.Message.MessageID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.sent[m]; e != nil && e.chat != 0 && e.decidedBy == 0 {
		e.decidedBy = q.From.ID
	}
}

// counted reports whether err refuses a second tap, on a message in a
// group chat, of the person whose tap already counted there: on a part
// that this person approved, or on a request that this person decided.
func (a *Approver) counted(q *callbackQuery, err error) bool {
	sent, known := a.lookup(messageID(q.Message.Chat.ID, q.Message.MessageID))
	if !known || sent.chat == 0 {
		return false
	}
	var decided *approval.DecidedError
	if errors.As(err, &decided) {
		return decided.By == q.From.ID
	}
	return errors.Is(err, approval.ErrUnknownRequest) && sent.decidedBy == q.From.ID
}

// tapResult returns what the phone shows after the core's answer err to a
// press of the button action, and why the press did not count: "" when it
// counted, or when it came too early (approval.ErrTooEarly), so that it is
// not reported.
func tapResult(action audit.Answer, err error, names func(int64) string) (string, audit.TapCause) {
	var decided *approval.DecidedError
	var counted *approval.CountedError
	switch {
	case err == nil && action == audit.AnswerDeny:
		return tapCountedDeny, ""
	case err == nil && action == audit.AnswerRevoke:
		return tapCountedRevoke, ""
	case err == nil && action == audit.AnswerRenew:
		return tapCountedRenew, ""
	case err == nil:
		return tapCountedApprove, ""
	case errors.Is(err, approval.ErrTooEarly):
		return tapTooEarly, ""
	case errors.Is(err, approval.ErrPartApproved):
		return tapPartApproved, "" // it counted
	case errors.As(err, &counted):
		// It counted, and the request needs approvals by more people.
		return countedText(action, counted), ""
	case errors.Is(err, approval.ErrAlreadyCounted):
		// The same person counts once; this tap changes nothing.
		return tapAlreadyCounted, audit.TapNotAllowed
	case errors.As(err, &decided) && len(decided.All) > 1:
		return "This part is approved already, by " + joinNames(decided.All, names) + ".", audit.TapNotAllowed
	case errors.As(err, &decided):
		// A late tap on a part that is approved: it changes nothing.
		return "This part is approved already, by " + names(decided.By) + ".", audit.TapNotAllowed
	case errors.Is(err, approval.ErrUnknownRequest):
		return tapEnded, audit.TapUnknownRequest
	case errors.Is(err, approval.ErrExpired):
		return tapExpired, audit.TapExpired // the core ends it, and End updates the message
	}
	return tapRefused, refusalCause(err)
}

// countedText is the popup of a tap that counted on a request that needs
// approvals by more people (issue #266), such as "Approved 1 of 2. Waits
// for 1 more."
func countedText(action audit.Answer, c *approval.CountedError) string {
	verb := "Approved"
	if action == audit.AnswerRenew {
		verb = "Renew counted"
	}
	return verb + " " + strconv.Itoa(c.Count) + " of " + strconv.Itoa(c.Need) + ". Waits for " +
		strconv.Itoa(c.Need-c.Count) + " more."
}

// joinNames names the users ids for a message: "Ana", "Ana and Bea",
// "Ana, Bea and Cem".
func joinNames(ids []int64, name func(int64) string) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		names = append(names, name(id))
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// check makes the checks of the Telegram code: the user, the chat, the
// message and the button data. It returns the answer for the core, or why
// the press does not count. The press must come from an approver who is
// not a bot, on a message that was not forwarded, and either in the
// private chat with that approver, on a message that went to that
// approver, or in a request chat ([access.*] request_chat_id), a
// supergroup, on a message of the broker there. The core then checks
// that the approver is one of the part's (DESIGN.md section 7). The
// answer names the message that the core knows for the request of that
// message (coreMessage).
//
// sending is true when Ask still sends the other messages of the request
// of the tapped message (coreMessage).
func (a *Approver) check(q *callbackQuery) (ans approval.Answer, cause audit.TapCause, sending bool) {
	switch {
	case q.From.IsBot:
		return approval.Answer{}, audit.TapBot, false
	case !a.isApprover(q.From.ID):
		return approval.Answer{}, audit.TapOtherUser, false
	case q.InlineMessageID != "":
		return approval.Answer{}, audit.TapInlineMessage, false
	case q.Message == nil || q.Message.MessageID <= 0:
		return approval.Answer{}, audit.TapNoMessage, false
	case forwarded(q.Message):
		return approval.Answer{}, audit.TapForwarded, false
	}
	m := messageID(q.Message.Chat.ID, q.Message.MessageID)
	sent, known := a.lookup(m)
	switch {
	case known && sent.chat != 0, q.Message.Chat.Type == "supergroup" && a.isRequestChat(q.Message.Chat.ID):
		// A message in a request chat: the tap must be in that very
		// supergroup.
		if q.Message.Chat.Type != "supergroup" || (known && sent.chat != q.Message.Chat.ID) {
			return approval.Answer{}, audit.TapOtherChat, false
		}
	case q.Message.Chat.Type != "private" || q.Message.Chat.ID != q.From.ID:
		return approval.Answer{}, audit.TapOtherChat, false
	}
	if known && sent.user != 0 && sent.user != q.From.ID {
		// The message went to another approver. The message ID holds the
		// chat, so only a bug could get here.
		return approval.Answer{}, audit.TapOtherChat, false
	}
	action, id, ok := parseData(q.Data)
	if !ok || q.GameShortName != "" {
		return approval.Answer{}, audit.TapBadData, false
	}
	core, sending := a.coreMessage(m)
	return approval.Answer{
		RequestID: id,
		Action:    action,
		Message:   core,
		UserID:    q.From.ID,
		Own:       ownOf(m, core),
	}, "", sending
}

// forwarded reports whether m is a forwarded copy of a message.
func forwarded(m *message) bool {
	origin := strings.TrimSpace(string(m.ForwardOrigin))
	return (origin != "" && origin != "null") || m.ForwardDate != 0 || m.IsAutomaticForward
}

// changed handles a press on a message that is not as Ask sent it: it was
// edited (edit_date), or its buttons are not the ones Ask sent. The broker
// edits a message while its request waits only for the second tap on a
// strong key, and knows that edit (strong.go). It reports whether it
// handled the press; if not, the press goes to the core. deny says that
// the press is a Deny on a message that someone else changed.
//
//   - If this approver sent the message and End has not changed it, its
//     request may still wait: someone else changed it, so the bot token
//     may be stolen (THREAT-MODEL.md T6). An Approve on it never counts:
//     it is refused and reported, and the approver gets an alert, at most
//     one in changedAlertEvery. End later writes the whole text again,
//     with the result. A Deny is safe whatever the message shows, so the
//     Deny button that Ask sent on that message goes to the core, as on
//     any message (THREAT-MODEL.md T8). Then handle reports it with cause
//     edited_message, also when it counted, and sends the alert.
//   - Else End changed it, or this approver does not know it, such as a
//     message from before a restart. No request of this approver waits on
//     it, so this is a late press.
//   - Telegram may no longer show the message (tooOld), such as the warning
//     of a standing grant after two days. Then a press that gives a right
//     is refused without an alert, and a Deny is a normal Deny. But data
//     that the broker never put on the message of a request that may still
//     wait shows that someone else changed it.
func (a *Approver) changed(ctx context.Context, q *callbackQuery, ans approval.Answer) (handled, deny bool) {
	// The message that was tapped, not the one that the core knows.
	sent, known := a.lookup(messageID(q.Message.Chat.ID, q.Message.MessageID))
	if ans.Action == audit.AnswerRevoke {
		// A Revoke only takes a right away, so a changed message is no
		// reason to refuse it on the message of a grant (held), on one that
		// ended, or on one that this approver does not know (too old). The
		// other checks stay: the user, the chat, the data, and in the core
		// the grant of the request ID on this very message. But a message
		// whose request may still wait has no Revoke button: such a button
		// was put there by someone else, as a changed message.
		if known && sent.final == "" && !sent.held {
			a.answerTap(ctx, q, tapChanged)
			a.report(ctx, q, audit.TapEditedMessage)
			a.alertChanged(ctx, q)
			return true, false
		}
		return false, false
	}
	if ans.Action == audit.AnswerRenew && known && sent.held {
		// A Renew made this message the message of the new grant, with its
		// Revoke button: a second Renew is a late tap.
		if sent.kept && sent.final == "" {
			a.answerTap(ctx, q, tapGrantOpen)
			a.showRevoke(ctx, q.Message)
		} else {
			a.answerTap(ctx, q, tapEnded)
		}
		a.report(ctx, q, audit.TapUnknownRequest)
		return true, false
	}
	if known && sent.final == "" && sent.held {
		// The request of this message is decided; End gave it a Revoke
		// button. Only a Revoke can count on it. A button of its request is
		// a late tap, such as the second tap of a double tap. A button of
		// another request is not on this message by the broker's doing.
		if ans.RequestID != sent.heldID {
			a.answerTap(ctx, q, tapChanged)
			a.report(ctx, q, audit.TapEditedMessage)
			a.alertChanged(ctx, q)
			return true, false
		}
		if sent.kept {
			a.answerTap(ctx, q, tapGrantOpen)
			a.showRevoke(ctx, q.Message)
		} else {
			a.answerTap(ctx, q, lateText(sent, q))
		}
		a.report(ctx, q, audit.TapUnknownRequest)
		return true, false
	}
	if ans.Action == audit.AnswerRenew && known && sent.replaced {
		a.answerTap(ctx, q, tapReplaced)
		a.report(ctx, q, audit.TapUnknownRequest)
		a.ended(ctx, q.Message)
		return true, false
	}
	tooOld := q.Message.tooOld() && ans.Action != audit.AnswerDeny
	edited := q.Message.EditDate != 0 || tooOld
	if known && sent.final == "" {
		edited = otherThanSent(sent, q)
		if q.Message.tooOld() { // then only the data can show a change
			edited = !sent.hadButton(q.Data)
		}
		if tooOld && !edited {
			next := tapAskAgain
			if ans.Action == audit.AnswerRenew {
				next = tapRenewLater
			}
			a.answerTap(ctx, q, tapTooOld+next)
			a.report(ctx, q, audit.TapNoMessage)
			return true, false
		}
	}
	switch {
	case !edited:
		return false, false
	case known && a.lostConfirm(q, ans.RequestID):
		if ans.Action == audit.AnswerDeny {
			return false, false // nobody else changed it: a normal Deny
		}
		a.answerTap(ctx, q, tapConfirm)
		return true, false
	case known && sent.final == "" && ans.Action == audit.AnswerDeny && sentData(sent.keyboard, q.Data):
		return false, true
	case known && sent.final == "":
		a.answerTap(ctx, q, tapChanged)
		a.report(ctx, q, audit.TapEditedMessage)
		a.alertChanged(ctx, q)
		return true, false
	}
	a.answerTap(ctx, q, lateText(sent, q))
	a.report(ctx, q, audit.TapUnknownRequest)
	a.ended(ctx, q.Message)
	return true, false
}

// showRevoke gives the message m, of a grant from before a restart, its
// Revoke button: the broker stopped before End did it. The text stays. It
// does nothing when the grant ended since.
func (a *Approver) showRevoke(ctx context.Context, m *message) {
	a.editMu.Lock()
	defer a.editMu.Unlock()
	sent, known := a.lookup(messageID(m.Chat.ID, m.MessageID))
	if !known || !sent.held || sent.final != "" {
		return
	}
	err := a.api.call(ctx, "editMessageReplyMarkup", editMessageReplyMarkupParams{
		ChatID: m.Chat.ID, MessageID: m.MessageID, ReplyMarkup: inlineKeyboard{InlineKeyboard: revokeData(sent.heldID)},
	}, nil)
	if err != nil && !errors.Is(err, errNotModified) {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot show the Revoke button of a message", slog.String("error", err.Error()))
	}
}

// lateText is the popup of a late tap on the message sent: "already
// counted" for a second tap, in a group chat, of the person who decided
// its request; else that the request has ended.
func lateText(sent sentMessage, q *callbackQuery) string {
	if action, _, ok := parseData(q.Data); !ok || (action != audit.AnswerApproveOnce &&
		action != audit.AnswerApproveWindow && action != approval.AnswerConfirm && action != audit.AnswerDeny) {
		return tapEnded
	}
	if sent.chat != 0 && sent.decidedBy != 0 && sent.decidedBy == q.From.ID {
		return tapAlreadyCounted
	}
	return tapEnded
}

// alertChanged alerts that someone else changed a message of the broker
// whose request may still wait: it logs an alert, and sends an alert
// message, at most one in changedAlertEvery.
func (a *Approver) alertChanged(ctx context.Context, q *callbackQuery) {
	if !a.takeChangedAlert() {
		return
	}
	a.log.LogAttrs(ctx, slog.LevelError, "telegram: ALERT: someone else changed a message of the broker "+
		"while its request waited; the bot token may be stolen", slog.Int64("message_id", q.Message.MessageID))
	if err := a.Alert(context.WithoutCancel(ctx), changedAlert); err != nil {
		a.log.LogAttrs(ctx, slog.LevelError, "telegram: cannot send the alert message", slog.String("error", err.Error()))
	}
}

// sentData reports whether one of kb, the buttons that Ask sent, has the
// button data data.
func sentData(kb [][]inlineButton, data string) bool {
	return slices.ContainsFunc(kb, func(row []inlineButton) bool {
		return slices.ContainsFunc(row, func(b inlineButton) bool { return b.CallbackData == data })
	})
}

// hadButton reports whether the broker put a button with the data data on
// the message e, whose request may still wait: now, or before the edit for
// the second tap on a strong key (askConfirm), or perhaps, when it is not
// known whether that edit worked.
func (e sentMessage) hadButton(data string) bool {
	id, yes := strings.CutPrefix(data, dataConfirm)
	return sentData(e.keyboard, data) || sentData(e.before, data) ||
		yes && e.confirmTried && sentData(e.keyboard, dataOnce+id)
}

// sameKeyboard reports whether got, the buttons of a message as Telegram
// has them, are exactly want, the buttons that Ask sent: the same rows,
// labels and data.
func sameKeyboard(want [][]inlineButton, got *inlineKeyboard) bool {
	if got == nil || len(got.InlineKeyboard) != len(want) {
		return false
	}
	for i, row := range want {
		if !slices.Equal(row, got.InlineKeyboard[i]) {
			return false
		}
	}
	return true
}

// refusalCause says why the core refused an answer.
func refusalCause(err error) audit.TapCause {
	switch {
	case errors.Is(err, approval.ErrExpired):
		return audit.TapExpired
	case errors.Is(err, approval.ErrWrongMessage):
		return audit.TapWrongMessage
	case errors.Is(err, approval.ErrNotAllowed):
		return audit.TapNotAllowed
	case errors.Is(err, approval.ErrNotRowApprover):
		return audit.TapNotApprover
	}
	return audit.TapRefused
}

// answerTap answers the button press q, so the phone stops the spinning
// button. text is shown for a moment; "" shows nothing.
func (a *Approver) answerTap(ctx context.Context, q *callbackQuery, text string) {
	if q.ID == "" {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: a button press has no ID, so it cannot be answered")
		return
	}
	err := a.api.call(ctx, "answerCallbackQuery", answerCallbackQueryParams{CallbackQueryID: q.ID, Text: text}, nil)
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot answer a button press", slog.String("error", err.Error()))
	}
}

// report logs a button press that did not count, and passes it to
// Options.ForeignTap, at most refusedTapsPerMinute in a minute for each
// budget: the presses of each approver, and those of other users. So
// forged presses cannot crowd out the reports of an approver's own. It
// counts the others, and logs how many it dropped.
func (a *Approver) report(ctx context.Context, q *callbackQuery, cause audit.TapCause) {
	a.reportAs(ctx, q, cause, "telegram: refused a button press")
}

// reportPart is report, with the request and the part that the core
// named in err (approval.PartError), if it did.
func (a *Approver) reportPart(ctx context.Context, q *callbackQuery, cause audit.TapCause, err error) {
	var pe *approval.PartError
	if !errors.As(err, &pe) {
		a.report(ctx, q, cause)
		return
	}
	a.reportWith(ctx, q, cause, "telegram: refused a button press", func(t *audit.ForeignTap) {
		t.Client, t.Access, t.Part = pe.Client, strings.Join(pe.Access, ","), pe.Part
	})
}

// reportAs is report with the log message msg. handle uses it for a Deny
// that counted on a message that someone else changed: it is reported
// with cause edited_message too, but it was not refused.
func (a *Approver) reportAs(ctx context.Context, q *callbackQuery, cause audit.TapCause, msg string) {
	a.reportWith(ctx, q, cause, msg, nil)
}

// reportWith is reportAs, and add sets more fields of the entry.
func (a *Approver) reportWith(ctx context.Context, q *callbackQuery, cause audit.TapCause, msg string,
	add func(*audit.ForeignTap)) {
	// A press on a message that someone else changed is always the
	// approver's, as check runs first. It is named here too, so that its
	// report can never move to the budget of other users.
	own := a.isApprover(q.From.ID) || cause == audit.TapEditedMessage
	ok, dropped := a.takeReport(own, q.From.ID)
	a.logDropped(ctx, dropped, own)
	if !ok {
		return
	}
	tap := audit.ForeignTap{UserID: q.From.ID, Data: cutData(q.Data), Cause: cause}
	if q.Message != nil {
		tap.ChatID = q.Message.Chat.ID
		tap.MessageID = q.Message.MessageID
	}
	if add != nil {
		add(&tap)
	}
	a.log.LogAttrs(ctx, slog.LevelWarn, msg,
		slog.String("cause", string(cause)), slog.Int64("user_id", tap.UserID), slog.Int64("chat_id", tap.ChatID),
		slog.Int64("message_id", tap.MessageID), slog.String("data", tap.Data))
	if a.foreignTap != nil {
		a.foreignTap(tap)
	}
}

// endedReports logs how many reports of each budget were dropped in the
// last minute, if that minute has ended.
func (a *Approver) endedReports(ctx context.Context) {
	others, own := a.endReports()
	a.logDropped(ctx, others, false)
	a.logDropped(ctx, own, true)
}

// logDropped logs how many reports of one budget were dropped: of the
// approver's own presses (own), or of other users.
func (a *Approver) logDropped(ctx context.Context, dropped int, own bool) {
	if dropped <= 0 {
		return
	}
	from := "other_users"
	if own {
		from = "approver"
	}
	a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: dropped reports of refused button presses, to keep the log small",
		slog.Int("dropped", dropped), slog.Int("limit_per_minute", refusedTapsPerMinute), slog.String("from", from))
}

// cutData cuts button data to maxTapData bytes, at the start of a
// character. Telegram allows no more, so only a broken update has more.
func cutData(s string) string {
	if len(s) <= maxTapData {
		return s
	}
	n := maxTapData
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ended updates the message m after a tap when no request waits on it
// (approval.ErrUnknownRequest, or a late tap on a changed message):
//
//   - The approver sent m, and End has not updated it yet: nothing. End
//     will. This is the second tap of a double tap.
//   - The approver sent m, and End updated it: m gets that text again. A
//     tap that left the phone before the update must not change the
//     result it shows, and if End's update failed, this tries again.
//   - The approver does not know m, such as a message from before a
//     restart: only its buttons are removed. Its text stays, because it
//     may show a result, and the tap may be one that Telegram sent again
//     after the restart.
func (a *Approver) ended(ctx context.Context, m *message) {
	chatID, msgID := m.Chat.ID, m.MessageID
	a.editMu.Lock()
	defer a.editMu.Unlock()
	sent, known := a.lookup(messageID(chatID, msgID))
	switch {
	case known && sent.final == "":
		return
	case known:
		if err := a.edit(ctx, chatID, msgID, sent.final); err != nil {
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot update the message of a request that ended",
				slog.String("error", err.Error()))
		}
		return
	}
	err := a.api.call(ctx, "editMessageReplyMarkup", editMessageReplyMarkupParams{
		ChatID: chatID, MessageID: msgID, ReplyMarkup: emptyKeyboard(),
	}, nil)
	if err != nil && !errors.Is(err, errNotModified) {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot remove the buttons of a message", slog.String("error", err.Error()))
	}
}

// ownOf returns the Own of an answer on the message m, whose message in
// the core is core: m, when they differ; else "" (one approver, or the
// first message of the request).
func ownOf(m, core approval.MessageID) approval.MessageID {
	if m == core {
		return ""
	}
	return m
}
