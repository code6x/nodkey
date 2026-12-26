package telegram

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/code6x/nodkey/internal/approval"
)

// GrantsPerMinute is the most answers to /grants that the approver sends
// to one approver in one minute. More commands in that minute get no answer.
const GrantsPerMinute = 3

// IDsPerMinute is the most answers to /id that the bot sends in one
// minute, to all people together. More commands get no answer.
const IDsPerMinute = 3

// idTimeout bounds the answer to /id: one try.
const idTimeout = 3 * time.Second

// dateLayout is how the list shows the end date and the last use.
const dateLayout = "2006-01-02 15:04"

// SetGrantSource sets the function that lists the standing grants, for
// /grants and the weekly summary. The core calls it before Run.
func (a *Approver) SetGrantSource(f func() []approval.GrantInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.source = f
}

// isCommand reports whether s is the command name, such as /grants, also
// as /grants@botname, with nothing after it.
func isCommand(s, name string) bool {
	s = strings.TrimSpace(s)
	return s == name || strings.HasPrefix(s, name+"@") && !strings.ContainsAny(s, " \t\n")
}

// command handles a message to the bot. Four commands get an answer, each
// only in the private chat with the person who sent it: /id from anyone
// (tellID), and /grants, /pause and /resume (pause.go) from an approver.
// Every other message is ignored, and so is a command over its limit, but
// never a /pause. Nothing else is said to others.
func (a *Approver) command(ctx context.Context, m *message) {
	if m.Chat.Type != "private" || m.Chat.ID != m.From.ID || m.From.ID <= 0 || m.From.IsBot {
		return
	}
	if isCommand(m.Text, "/id") {
		a.tellID(ctx, m.From.ID)
		return
	}
	if !a.isApprover(m.From.ID) {
		return
	}
	if a.pauseCommand(ctx, m) || !isCommand(m.Text, "/grants") {
		return
	}
	a.mu.Lock()
	src := a.source
	a.mu.Unlock()
	if src == nil || !a.takeListed(m.From.ID) {
		return
	}
	t, err := grantsText(visibleTo(src(), m.From.ID), false)
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot show the standing grants", slog.Any("error", err))
		return
	}
	if a.paused != nil {
		if since, on := a.paused(); on {
			t.write("\n\n⏸ The broker is paused" + since + ": it refuses every request.")
		}
	}
	params := sendMessageParams{
		ChatID:             m.From.ID,
		Text:               t.html.String(),
		ParseMode:          "HTML",
		LinkPreviewOptions: noPreview,
	}
	key := ""
	if a.revokeAll != nil && m.From.ID == a.userID {
		key = newAllKey()
		params.ReplyMarkup = &inlineKeyboard{InlineKeyboard: [][]inlineButton{{
			{Text: revokeAllButton, CallbackData: dataRevokeAll + key},
		}}}
	}
	tctx, cancel := context.WithTimeout(ctx, tapTimeout)
	defer cancel()
	var sent message
	if err = a.api.call(tctx, "sendMessage", params, &sent); err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot send the standing grants", slog.Any("error", err))
		return
	}
	if key != "" && sent.MessageID > 0 && sent.Chat.ID == a.userID {
		a.mu.Lock()
		a.allKey, a.allMsg = key, messageID(sent.Chat.ID, sent.MessageID)
		a.mu.Unlock()
	}
}

// visibleTo returns the grants of list that the approver user may act
// on: those of every approver, and those of the user's rows.
func visibleTo(list []approval.GrantInfo, user int64) []approval.GrantInfo {
	var out []approval.GrantInfo
	for _, g := range list {
		if g.Approvers == nil || slices.Contains(g.Approvers, user) {
			out = append(out, g)
		}
	}
	return out
}

// Summary sends the weekly summary of the standing grants to the notice
// chat. A week has one, so it does not count toward the notices per
// minute. When a grant has its own approvers ([access.*] approvers), the
// summary goes instead to the private chat of each approver, with only
// the grants that approver may act on (issue #263).
func (a *Approver) Summary(ctx context.Context, grants []approval.GrantInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if slices.ContainsFunc(grants, func(g approval.GrantInfo) bool { return g.Approvers != nil }) {
		return a.privateSummaries(ctx, grants)
	}
	t, err := grantsText(grants, true)
	if err != nil {
		return err
	}
	return a.api.call(ctx, "sendMessage", sendMessageParams{
		ChatID:              a.noticeChat,
		Text:                t.html.String(),
		ParseMode:           "HTML",
		LinkPreviewOptions:  noPreview,
		DisableNotification: true,
	}, nil)
}

// grantsText returns the list of the standing grants: the client, the
// secrets, the windows, the last use and the end date of each. It has no
// token and no hash. weekly adds the name of the weekly summary to the
// title. A list that is too long is cut, with the count of the grants
// left out.
func grantsText(list []approval.GrantInfo, weekly bool) (*text, error) {
	title := "Standing grants"
	if weekly {
		title = "Weekly summary · standing grants"
	}
	t := &text{}
	if len(list) == 0 {
		t.write("📋 " + title + "\nNo standing grants.")
		return t, nil
	}
	for _, g := range list {
		if !namePattern.MatchString(g.Client) || (len(g.Secrets) == 0) == (g.Key == "") ||
			(len(g.Secrets) > 0 && !allSecrets(g.Secrets)) || (g.Key != "" && (!namePattern.MatchString(g.Key) || len(g.Hosts) == 0 || !allNames(g.Hosts) ||
			!remoteUserPattern.MatchString(g.RemoteUser))) ||
			g.End.IsZero() {
			return nil, errors.New("telegram: a standing grant in the list is not valid")
		}
	}
	t.write("📋 " + title + " · " + strconv.Itoa(len(list)))
	for i, g := range list {
		var e text
		e.write("\n\n✅ machine: " + g.Client)
		if g.Key != "" {
			e.write("\nkey: " + g.Key + ", as " + g.RemoteUser + " on " + strings.Join(g.Hosts, ", "))
		} else {
			e.write("\nsecrets: " + strings.Join(g.Secrets, ", "))
		}
		e.write("\nwindows: " + strings.Join(g.Windows, "; "))
		last := "never"
		if !g.LastUse.IsZero() {
			last = g.LastUse.Format(dateLayout)
		}
		e.write("\nlast use: " + last)
		e.write("\nends: " + g.End.Format(dateLayout))
		if t.units()+e.units() > maxAlertUnits {
			t.write("\n\n… and " + strconv.Itoa(len(list)-i) + " more")
			break
		}
		t.html.WriteString(e.html.String())
		t.plain.WriteString(e.plain.String())
	}
	return t, nil
}

// takeListed reports whether an answer to /grants may go to the approver
// user now, and counts it: at most GrantsPerMinute in any 60 seconds for
// each approver.
func (a *Approver) takeListed(user int64) bool {
	a.mu.Lock()
	sent := a.listed[user]
	a.mu.Unlock()
	ok := a.take(&sent, GrantsPerMinute)
	a.mu.Lock()
	a.listed[user] = sent
	a.mu.Unlock()
	return ok
}

// privateSummaries sends each approver the weekly summary of the grants
// that approver may act on, in the private chat. An approver with none
// gets the summary too, so a missing summary is never the sign of no
// grants. It returns the errors of the sends that failed.
func (a *Approver) privateSummaries(ctx context.Context, grants []approval.GrantInfo) error {
	var errs []error
	sent := false
	for _, user := range a.approvers {
		t, err := grantsText(visibleTo(grants, user), true)
		if err != nil {
			return err
		}
		err = a.api.call(ctx, "sendMessage", sendMessageParams{
			ChatID:              user,
			Text:                t.html.String(),
			ParseMode:           "HTML",
			LinkPreviewOptions:  noPreview,
			DisableNotification: true,
		}, nil)
		if err != nil {
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot send the weekly summary to one approver",
				slog.Int64("user_id", user), slog.String("error", err.Error()))
			errs = append(errs, err)
			continue
		}
		sent = true
	}
	if !sent && len(errs) > 0 {
		return errs[0]
	}
	// The caller logs it: a person who got no summary must be seen.
	return errors.Join(errs...)
}

// tellID answers /id: it tells the person user their own Telegram user
// ID, so that the owner can add them to [telegram] user_ids without a stop
// of the broker (docs/setup.md, "More than one approver"). Anyone may
// ask. So the answer has only what Telegram already knows of that person:
// it does not say what the bot is for, or who the approvers are. It goes
// out in the background, one at a time: the taps never wait for it. A
// command that comes while one is on its way gets no answer.
func (a *Approver) tellID(ctx context.Context, user int64) {
	if !a.idBusy.CompareAndSwap(false, true) {
		return
	}
	if !a.take(&a.ids, IDsPerMinute) {
		a.idBusy.Store(false)
		return
	}
	a.idWait.Go(func() {
		defer a.idBusy.Store(false)
		defer func() {
			if recover() != nil {
				a.log.LogAttrs(ctx, slog.LevelError, "telegram: the answer to /id panicked; the panic value is not logged")
			}
		}()
		var t text
		t.write("Your Telegram user ID is " + strconv.FormatInt(user, 10) + ".\nGive it to the owner of this bot in person or on a call.")
		if e := a.api.callOnce(ctx, "sendMessage", sendMessageParams{
			ChatID:             user,
			Text:               t.html.String(),
			ParseMode:          "HTML",
			LinkPreviewOptions: noPreview,
		}, nil, idTimeout); e != nil {
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot answer /id", slog.String("error", e.Error()))
		}
	})
}
