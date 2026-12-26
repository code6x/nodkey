// Package telegram is the Telegram approver of the broker (DESIGN.md
// section 7). It sends each request to the approver as a message with
// buttons, and passes the approver's button presses to the approval core.
//
// It has its own small client for the Telegram Bot API: long polling with
// getUpdates, sendMessage, editMessageText and answerCallbackQuery. There
// is no webhook, so the broker needs no open port to the internet.
//
// The bot token is in the URL of every call, and Go's HTTP errors hold the
// URL. So no error and no log line of this package holds Go's error text
// or the URL: an error names the Bot API method and a fixed reason
// (THREAT-MODEL.md T19).
//
// The message of a scheduled grant that started also has a Revoke button.
// A Revoke only takes a right away, so it skips the check of a changed
// message and never raises its alert, except on a message whose request
// may still wait: there it is refused as a changed message, with the
// alert. The other checks stay.
//
// With more than one approver ([telegram] user_ids), each request goes to
// the private chat of each approver: one message each. The core knows one
// message per request, the first that went out, and this package maps the
// message of each approver to it. The first valid tap decides; End then
// updates every message, and the others say who decided.
//
// A button press counts only if all of these are true (DESIGN.md section
// 7): it is from a configured user ID, in the private chat with that
// user, on the message that went to that user, on the message of its request, for a request that waits, before
// it expires, with a button that the request offers. An Approve counts
// only on a message that nobody else changed. A Deny is safe whatever the
// message shows, so it counts on a changed message too. This package
// checks the user, the chat, the button data, and that the message is as
// Ask sent it; for a Deny on a changed message, that Ask sent this Deny
// button on it. Then the approval core checks the user, the message, the
// request, the time and the button again.
package telegram

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// NoticesPerMinute is the most notices of "never ask" uses that Notify
// sends in any 60 seconds, for all clients together. Telegram allows about
// 20 messages per minute in a group. The core has its own, smaller limit
// for each client (approval.MaxNoticesPerMinute).
const NoticesPerMinute = 20

// InformsPerMinute is the most notices of the broker itself that Inform
// sends in any 60 seconds, such as a notice about a client that runs
// another version of nodkey. They have their own count, apart from
// NoticesPerMinute, so they never take the place of a notice of a "never
// ask" use. The number is small, so they take little of what Telegram
// allows in the notice chat.
const InformsPerMinute = 3

// sendEachTimeout bounds the send of a message to each approver, when
// there is more than one (sendToAll).
const sendEachTimeout = 20 * time.Second

// maxRemembered is the most messages whose state the approver keeps, for
// taps that come after their request ended.
const maxRemembered = 1024

// refusedTapsPerMinute is the most button presses that did not count that
// the approver logs and reports for the audit log in one minute, for each
// budget: the presses of other users, and the own presses of each
// approver. Every press on a message that someone else changed is the
// approver's. So forged buttons cannot crowd out the reports of the
// approver's taps, and neither budget can fill the journal or the disk.
// One person taps only a few times a minute, so 20 is enough for the
// approver's own. The approver counts the reports over a budget, and logs
// how many it dropped.
const refusedTapsPerMinute = 20

const (
	// alertTimeout bounds Alert, also when its context has no deadline.
	alertTimeout = 30 * time.Second
	// reachTimeout bounds the call to Telegram for one approver in
	// Unreached.
	reachTimeout = 10 * time.Second
	// changedAlertEvery is the shortest time between two alerts about a
	// message that someone else changed.
	changedAlertEvery = 10 * time.Minute
)

// changedAlert is the alert message when someone else changed a message
// of the broker whose request may still wait.
const changedAlert = "Someone else changed a message of the broker while its request waited for an answer. " +
	"The bot token may be stolen. Approve on that message does not count; Deny still does. Make a new token " +
	"with @BotFather, put it in the token file, and restart the broker."

var (
	// ErrPollConflict: getUpdates failed with a conflict. Another program
	// polls with the bot token, or a webhook is set, so the token may be
	// stolen (THREAT-MODEL.md T6). Run returns it after it sent an alert.
	// The broker writes an error entry with code poll_conflict, and stops.
	ErrPollConflict = errors.New("telegram: another program polls with the bot token, or a webhook is set; " +
		"the bot token may be stolen")
	// ErrNoticeLimit: Notify sent NoticesPerMinute notices in the last 60
	// seconds, so it sends no more. It wraps approval.ErrLimit, because
	// nothing was sent: the core denies the use with cause limit, and the
	// use does not count for max_per_day.
	ErrNoticeLimit = fmt.Errorf("telegram: too many notices in the last minute: %w", approval.ErrLimit)
	// ErrInformLimit: Inform sent InformsPerMinute notices in the last 60
	// seconds, so it sends no more.
	ErrInformLimit = errors.New("telegram: too many notices of the broker in the last minute")
	// ErrTokenRefused: Telegram answered a call with 401 or 404: it does
	// not accept the bot token, or does not know the bot, such as after
	// the token was revoked or the bot deleted. Only a new token helps.
	// When Run returns it, nodkey broker exits with its own code, so that
	// systemd does not start it again and again with the same token.
	ErrTokenRefused = errors.New("telegram: Telegram does not accept the bot token")
)

// Options are the optional parts of an Approver.
type Options struct {
	// Logger gets refused button presses and problems with Telegram. The
	// default drops them. No line holds the bot token or message text.
	Logger *slog.Logger
	// ForeignTap, if set, gets each button press that did not count: from
	// another user or chat, on an inline message, with button data that
	// is not valid, on a message that someone else changed, on another
	// message, or for a request that no longer waits. Its Cause says
	// which. A press that came too early (approval.ErrTooEarly) is not
	// passed, unless someone else changed its message. A Deny on a
	// message that someone else changed is passed, with cause
	// edited_message, also when it counted: then this entry shows the
	// edit next to the decision entry of the Deny. So is a Revoke all that
	// counted on such a message. ForeignTap gets at
	// most refusedTapsPerMinute presses of the approver in a minute, and
	// as many of other users; Run logs how many more it dropped. The
	// broker writes each to the audit log as a foreign_tap entry
	// (DESIGN.md section 9). Run calls it from its own goroutine, so it
	// must not block for long.
	ForeignTap func(audit.ForeignTap)
	// RevokeAll, if set, ends every grant and returns how many ended
	// (broker.Service.RevokeAll). The answer to /grants then has a
	// "Revoke all" button that calls it (DESIGN.md section 8, "Revoke
	// all"). Run calls it from its own goroutine.
	RevokeAll func() (int, error)
	// Pause, if set, pauses the broker for the approver user
	// (broker.Service.Pause): /pause calls it. It returns the text of the
	// answer, or "" when it sent an alert to every approver. Resume ends
	// the pause, after a tap on the button that /resume sends, and returns
	// the text of the answer to the tap, which the message then shows too.
	// When it did not work, the text says to send /resume again. Paused
	// says whether the broker is paused, and since when: "" or a text such
	// as " since 12:00" (DESIGN.md section 8, "The pause"). All three are
	// set, or none. Run calls them from its own goroutine.
	Pause  func(user int64) string
	Resume func(user int64) string
	Paused func() (since string, paused bool)
}

// Approver is the Telegram approver: an approval.Approver. Make it with
// New. Ask, End, Notify, Alert and Inform are safe for use by many
// goroutines. Run runs once at a time.
type Approver struct {
	api    *client
	userID int64 // the first approver; the private chat with an approver has the same ID as the approver
	// approvers are all approvers, userID first. names gives the name
	// that a message shows for another approver.
	approvers  []int64
	names      config.Telegram
	noticeChat int64
	log        *slog.Logger
	foreignTap func(audit.ForeignTap)
	revokeAll  func() (int, error)
	pause      func(user int64) string
	resume     func(user int64) string
	paused     func() (string, bool)
	now        func() time.Time // the clock of the limits; read with mu held; tests replace it

	running atomic.Bool // Run runs
	// received is when the newest updates came. Only the goroutine of Run
	// uses it.
	received time.Time

	// editMu orders the edit that adds a Revoke button (End) and the edit
	// that shows a result again after a late tap (ended), so that the
	// second cannot remove the button that the first adds.
	editMu sync.Mutex

	mu sync.Mutex
	// sent holds the messages that Ask sent. order holds its keys, oldest
	// first; there are at most maxRemembered.
	sent  map[approval.MessageID]*sentMessage
	order []approval.MessageID
	// notices holds when the newest notices of Notify were sent, and
	// informs those of Inform.
	notices, informs []time.Time
	// listed holds when the newest answers to /grants were sent, for
	// each approver, and source lists the standing grants
	// (SetGrantSource).
	listed map[int64][]time.Time
	source func() []approval.GrantInfo
	// ids holds when the newest answers to /id were sent, to anyone.
	ids []time.Time
	// idBusy is true while an answer to /id is on its way. edits holds a
	// value for each edit of an answer with a button that is on its way
	// (editAnswer). background waits for all of them.
	idBusy     atomic.Bool
	edits      chan struct{}
	background sync.WaitGroup
	// allKey is the random value in the Revoke all button of the newest
	// answer to /grants, and allMsg is that answer. "" when no such
	// button counts: a new answer, or a tap that counted, ends the old
	// one.
	allKey string
	allMsg approval.MessageID
	// resumeKey and resumeMsg are the same for the button of the newest
	// answer to /resume. A /pause ends it too. pauseReplies holds when the
	// newest answers to /pause and /resume were sent.
	resumeKey    string
	resumeMsg    approval.MessageID
	pauseReplies []time.Time
	// reports counts the reports of refused taps of other users in the
	// current minute, ownReports those of the first approver's own taps,
	// and moreReports those of each other approver of user_ids. Each is a
	// budget of its own, so the taps of others, or of another approver,
	// cannot crowd out the reports of an approver's taps.
	reports, ownReports reportWindow
	moreReports         map[int64]*reportWindow
	// changedAlertAt is when the last alert about a changed message went
	// out.
	changedAlertAt time.Time
	// groups are the request chats of the config in use ([access.*]
	// request_chat_id; SetChats), which CheckChats found to be
	// supergroups. A tap of an approver on a message there that the
	// approver does not know, such as one from before a restart, goes to
	// the core, which refuses it.
	groups map[int64]bool
}

// sentMessage is what the approver knows about a message that Ask sent.
type sentMessage struct {
	// keyboard is the buttons that Ask sent. An Approve on the message
	// counts only while the message has exactly these buttons. A Deny
	// counts if it is the Deny among them.
	keyboard [][]inlineButton
	// text is the text of the message with its formatting (message.shown),
	// as Telegram showed it when it was sent. confirm is true once the message has the buttons for the second
	// tap on a strong key (strong.go): keyboard is then those buttons,
	// before the ones that Ask sent, and editDate the edit_date of that
	// edit. confirmTried is true from the first try of the edit.
	text                  string
	before                [][]inlineButton
	confirm, confirmTried bool
	editDate              int64
	// confirmAt is when that edit was done: the second tap counts only
	// ConfirmDelay later. spoiled is true once the answer to the edit
	// showed that someone else had changed the text: no Approve on the
	// message counts any more.
	confirmAt time.Time
	spoiled   bool
	// firstTaps holds, by user, when the first tap of a strong key was
	// handled, with its popup and the new buttons. In a group chat the
	// buttons can be there before.
	firstTaps map[int64]time.Time
	// final is the HTML text that End gave the message, or "" before End.
	final string
	// replaced is true once End wrote that a newer warning took the place
	// of this one (Ending.Replaced): its grant may be live, but no Renew on
	// it counts.
	replaced bool
	// held is true once End gave the message its Revoke button: the
	// request of the message is decided, and only a Revoke can count on
	// it. heldID is the request ID in that button.
	held   bool
	heldID string
	// kept is true for the message of a grant from before a restart
	// (KeepMessage). The broker may have stopped before End gave it the
	// Revoke button, so it may still show the buttons of its request.
	kept bool
	// user is the approver that the message went to: its private chat.
	// It is 0 for a message in a group chat.
	user int64
	// chat is the group chat ([access.*] request_chat_id) of a message
	// that went to a group, or 0 for a private chat. decidedBy is then the
	// user ID of who decided its request, once End knows it.
	chat      int64
	decidedBy int64
	// group is the message that the core knows for the request of this
	// message: the message itself with one approver; with more, the first
	// message of the request. It is "" while Ask still sends the
	// messages of the request. members are all the messages of the
	// request, on the message that is the group only.
	group   approval.MessageID
	members []approval.MessageID
}

// reportWindow counts the reports of refused taps of one budget in one
// minute.
type reportWindow struct {
	start   time.Time // when the minute began; zero before the first report
	n       int       // the reports let through
	dropped int       // the reports dropped
}

// take reports whether one more report fits in the minute at now, and
// counts it. dropped is the number of reports dropped in the minute
// before, when that minute has just ended.
func (w *reportWindow) take(now time.Time) (ok bool, dropped int) {
	if w.start.IsZero() || now.Sub(w.start) >= time.Minute {
		dropped = w.dropped
		*w = reportWindow{start: now}
	}
	if w.n >= refusedTapsPerMinute {
		w.dropped++
		return false, dropped
	}
	w.n++
	return true, dropped
}

// end returns the number of reports dropped in the minute, when it has
// ended at now, and starts a new count.
func (w *reportWindow) end(now time.Time) int {
	if w.dropped == 0 || now.Sub(w.start) < time.Minute {
		return 0
	}
	dropped := w.dropped
	*w = reportWindow{}
	return dropped
}

// caVariables are the variables with which Go's TLS code on Linux takes
// its CA certificates from other places than the system's.
var caVariables = []string{"SSL_CERT_FILE", "SSL_CERT_DIR"}

var (
	_ approval.Approver   = (*Approver)(nil)
	_ approval.EachWarner = (*Approver)(nil)
)

// New returns the Telegram approver for the [telegram] section cfg. It
// reads the bot token from cfg.TokenFile with config.ReadPrivateFile. Only
// button presses of the approvers of cfg (cfg.Approvers) count; notices go to cfg.NoticeChatID.
// Errors never show the token.
func New(cfg config.Telegram, opts Options) (*Approver, error) {
	return newApprover(cfg, opts, config.ReadPrivateFile, defaultBaseURL)
}

// newApprover is New with the token reader and the address of the Bot API.
// Tests use a fake reader and a fake Telegram server.
func newApprover(cfg config.Telegram, opts Options, read func(string) ([]byte, error), base string) (*Approver, error) {
	if cfg.UserID <= 0 {
		return nil, errors.New("telegram: the approver's user ID must be more than 0")
	}
	approvers := slices.Clone(cfg.Approvers())
	if len(approvers) == 0 || len(approvers) > config.MaxApprovers || approvers[0] != cfg.UserID {
		return nil, errors.New("telegram: the list of approvers is not valid; check the config with nodkey broker check")
	}
	for i, id := range approvers {
		if id <= 0 || slices.Index(approvers, id) != i {
			return nil, errors.New("telegram: the list of approvers is not valid; check the config with nodkey broker check")
		}
	}
	if cfg.NoticeChatID == 0 {
		return nil, errors.New("telegram: the notice chat ID must not be 0")
	}
	data, err := read(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("telegram: cannot read the bot token: %w", err) // the error names the path, never the content
	}
	token, err := parseToken(data)
	clear(data)
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	switch proxy, ok := proxyFor(base); {
	case !ok:
		logger.LogAttrs(context.Background(), slog.LevelWarn,
			"telegram: the proxy setting in the environment is not valid, so no call to Telegram can work")
	case proxy != nil:
		// Only the host: the setting may hold a user name and a password.
		logger.LogAttrs(context.Background(), slog.LevelInfo,
			"telegram: calls to Telegram go through a proxy from the environment; a proxy that inspects TLS sees the bot token",
			slog.String("proxy_host", proxy.Host))
	}
	// Go takes the CA certificates that check Telegram's certificate from
	// these variables, when they are set, instead of the system's places.
	// A CA there could make a server that the broker takes for Telegram,
	// as a proxy that inspects TLS does. Only the name and the path are
	// logged.
	for _, name := range caVariables {
		if path, ok := os.LookupEnv(name); ok {
			logger.LogAttrs(context.Background(), slog.LevelInfo,
				"telegram: the CA certificates that check Telegram's certificate come from a place that the "+
					"environment sets; a CA there sees the bot token",
				slog.String("variable", name), slog.String("path", path))
		}
	}
	return &Approver{
		api:         newClient(token, base),
		userID:      cfg.UserID,
		approvers:   approvers,
		names:       cfg,
		noticeChat:  cfg.NoticeChatID,
		log:         logger,
		foreignTap:  opts.ForeignTap,
		revokeAll:   opts.RevokeAll,
		pause:       opts.Pause,
		resume:      opts.Resume,
		paused:      opts.Paused,
		now:         time.Now,
		sent:        make(map[approval.MessageID]*sentMessage),
		listed:      make(map[int64][]time.Time),
		moreReports: make(map[int64]*reportWindow),
		groups:      make(map[int64]bool),
		edits:       make(chan struct{}, maxAnswerEdits),
	}, nil
}

// Format shows only the type, never the token: fmt does not call the
// methods of unexported fields, so it would print the token's text.
func (*Approver) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "telegram.Approver") }

// String returns only the type, never the token.
func (*Approver) String() string { return "telegram.Approver" }

// Ask sends the message of p to the approver's private chat, with the
// buttons that p allows, and returns its ID and its text. It sends nothing
// when ctx has ended. It tries again after a server error or a network
// error until ctx ends (approval.Approver). It fails if p is not a prompt
// that the core makes, or if the message does not fit in one Telegram
// message; the core then denies the request.
//
// The text in Shown is the plain text that the person sees, with the
// buttons as a last line, as in DESIGN.md section 7. It goes into the
// audit log.
func (a *Approver) Ask(ctx context.Context, p approval.Prompt) (approval.Shown, error) {
	if err := ctx.Err(); err != nil {
		return approval.Shown{}, err
	}
	t, kb, err := promptMessage(p)
	if err != nil {
		return approval.Shown{}, err
	}
	to, err := a.recipients(p.Approvers)
	if err != nil {
		return approval.Shown{}, err
	}
	if p.Chat != 0 {
		// One message to the group chat of the block, in place of the
		// private chats (DESIGN.md section 7, "A group chat for a block").
		m, err := a.sendToGroup(ctx, p.Chat, t.html.String(), kb)
		if err != nil {
			return approval.Shown{}, err
		}
		return approval.Shown{ID: m, Text: t.plain.String() + "\n" + buttonsLine(kb)}, nil
	}
	m, failed, err := a.sendToAll(ctx, to, t.html.String(), kb)
	if err != nil {
		return approval.Shown{}, err
	}
	shown := approval.Shown{ID: m, Text: t.plain.String() + "\n" + buttonsLine(kb), Failed: failed}
	if len(a.approvers) > 1 {
		shown.Each = a.eachOf(a.membersOf(m))
	}
	return shown, nil
}

// recipients returns who gets the message of a prompt whose approvers
// are ids: every approver for nil, else ids, which must all be approvers
// of the broker (the core takes them from the config).
func (a *Approver) recipients(ids []int64) ([]int64, error) {
	if ids == nil {
		return a.approvers, nil
	}
	if len(ids) == 0 {
		return nil, errors.New("telegram: the prompt is not valid: an empty list of approvers")
	}
	for i, id := range ids {
		if !a.isApprover(id) || slices.Index(ids, id) != i {
			return nil, errors.New("telegram: the prompt is not valid: an approver that is not in [telegram] user_ids")
		}
	}
	return ids, nil
}

// sendToAll sends html with the buttons kb to the private chat of each
// approver in to, all at the same time, and remembers each message. It
// returns the message that the core knows: with one approver its message;
// with more, the first in the order of the config that went out. failed
// are the approvers whose message did not go out; each is logged. It
// fails only when no message went out.
func (a *Approver) sendToAll(ctx context.Context, to []int64, html string, kb inlineKeyboard) (approval.MessageID, []int64, error) {
	if len(to) == 1 {
		m, err := a.sendTo(ctx, to[0], html, kb)
		if err != nil {
			return "", nil, err
		}
		a.join([]approval.MessageID{m})
		return m, nil, nil
	}
	ids := make([]approval.MessageID, len(to))
	errs := make([]error, len(to))
	// Each send has its own, short deadline, so one approver whose chat
	// is slow does not hold up the others: until all sends end, a tap is
	// too early. A send that ends so may still have gone out; a tap on
	// that message does not count, because the approver does not know it.
	sctx, cancel := context.WithTimeout(ctx, sendEachTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for i, user := range to {
		wg.Go(func() { ids[i], errs[i] = a.sendTo(sctx, user, html, kb) })
	}
	wg.Wait()
	var members []approval.MessageID
	var failed []int64
	var first error
	for i, user := range to {
		if errs[i] != nil {
			failed = append(failed, user)
			if first == nil {
				first = errs[i]
			}
			// The error names the method and a fixed reason, never the URL.
			a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot send the message to one approver; the approver "+
				"may not have sent /start to the bot, or blocked it", slog.Int64("user_id", user), slog.String("error", errs[i].Error()))
			continue
		}
		members = append(members, ids[i])
	}
	if len(members) == 0 {
		return "", nil, fmt.Errorf("telegram: the message went out to no approver: %w", first)
	}
	a.join(members)
	return members[0], failed, nil
}

// sendTo sends html with the buttons kb to the private chat of the
// approver user, and remembers the message.
func (a *Approver) sendTo(ctx context.Context, user int64, html string, kb inlineKeyboard) (approval.MessageID, error) {
	var sent message
	err := a.api.call(ctx, "sendMessage", sendMessageParams{
		ChatID:             user,
		Text:               html,
		ParseMode:          "HTML",
		LinkPreviewOptions: noPreview,
		ReplyMarkup:        &kb,
	}, &sent)
	if err != nil {
		return "", err
	}
	if sent.MessageID <= 0 || sent.Chat.ID != user {
		return "", errors.New("telegram: sendMessage: the answer names another chat, or no message")
	}
	m := messageID(sent.Chat.ID, sent.MessageID)
	a.remember(m, kb.InlineKeyboard, sent.shown())
	return m, nil
}

// sendToGroup sends html with the buttons kb to the group chat, and
// remembers the message. The answer must name that chat.
func (a *Approver) sendToGroup(ctx context.Context, chat int64, html string, kb inlineKeyboard) (approval.MessageID, error) {
	if !config.IsSupergroupID(chat) {
		return "", errors.New("telegram: the prompt is not valid: the request chat is not a supergroup")
	}
	var sent message
	err := a.api.call(ctx, "sendMessage", sendMessageParams{
		ChatID:             chat,
		Text:               html,
		ParseMode:          "HTML",
		LinkPreviewOptions: noPreview,
		ReplyMarkup:        &kb,
	}, &sent)
	if err != nil {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot send the message to the request chat; check that "+
			"the bot is a member of the group and may post there", slog.Int64("chat_id", chat),
			slog.String("error", err.Error()))
		return "", err
	}
	if sent.MessageID <= 0 || sent.Chat.ID != chat {
		return "", errors.New("telegram: sendMessage: the answer names another chat, or no message")
	}
	m := messageID(sent.Chat.ID, sent.MessageID)
	a.mu.Lock()
	e := a.entryLocked(m)
	e.keyboard, e.chat, e.text = kb.InlineKeyboard, chat, sent.shown()
	a.mu.Unlock()
	a.join([]approval.MessageID{m})
	return m, nil
}

// CheckChats asks Telegram (getChat) for each request chat of chats, by
// [access.*] block name. Each must be a supergroup that the bot can
// open. The broker calls it at start and at reload, and refuses a
// config when it fails (DESIGN.md section 7). The error names the block
// and the key, and says how to fix it. It changes nothing: SetChats
// does, once the config is in use.
func (a *Approver) CheckChats(ctx context.Context, chats map[string]int64) error {
	for _, name := range slices.Sorted(maps.Keys(chats)) {
		id := chats[name]
		at := "[access." + name + "] request_chat_id"
		if !config.IsSupergroupID(id) {
			return fmt.Errorf("%s: %d is not the chat ID of a supergroup; a supergroup ID starts with -100", at, id)
		}
		var c chat
		if err := a.api.call(ctx, "getChat", getChatParams{ChatID: id}, &c); err != nil {
			return fmt.Errorf("%s: Telegram cannot open the chat %d (%s); add the bot to the group, check the ID, "+
				"and try again (docs/setup.md, \"A group chat for a block\")", at, id, err.Error())
		}
		if c.ID != id || c.Type != "supergroup" {
			return fmt.Errorf("%s: the chat %d is not a supergroup; use the ID of a supergroup "+
				"(docs/setup.md, \"A group chat for a block\")", at, id)
		}
	}
	return nil
}

// SetChats sets the request chats of the config in use, by [access.*]
// block name, after CheckChats passed on them. It replaces the chats of
// before.
func (a *Approver) SetChats(chats map[string]int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.groups = make(map[int64]bool, len(chats))
	for _, id := range chats {
		a.groups[id] = true
	}
}

// End updates the message m after its request ended: the same lines, with
// the result instead of the expiry, and no buttons. It always sends an
// empty keyboard. An edit without a keyboard removes the buttons too (the
// manual test of issue #17, 2026-10-15), but End does not depend on that.
//
// With more than one approver, End updates every message of the request.
// It sets the final text of every message before it edits any, so that a
// late tap on another approver's message is a normal late tap. The
// message of the approver who answered says "by you", the others say who.
func (a *Approver) End(ctx context.Context, m approval.MessageID, p approval.Prompt, e approval.Ending) error {
	chatID, _, ok := parseMessageID(m)
	sent, known := a.lookup(m)
	// A group message: also when the approver forgot it, since the core
	// gives only IDs that Ask returned, and a supergroup is never a user.
	group := (known && sent.chat != 0 && sent.chat == chatID) || config.IsSupergroupID(chatID)
	if !ok || (!a.isApprover(chatID) && !group) {
		return errors.New("telegram: End: the message ID is not one that Ask returned")
	}
	members := a.membersOf(m)
	texts := make([]string, len(members))
	for i, x := range members {
		user, _, _ := parseMessageID(x)
		name := func(id int64) string { return a.byName(id, user) }
		if group {
			// Everyone in the group sees it: never "you".
			name = a.groupName
		}
		by := name(e.By)
		if e.ApprovedBy != nil && e.Need > 1 && len(*e.ApprovedBy) >= e.Need && e.Answer != audit.AnswerDeny {
			// N of M approvals: every approver who approved (issue #266).
			by = joinNames(*e.ApprovedBy, name)
		}
		var extra string
		approved := e.Answer == audit.AnswerApproveOnce || e.Answer == audit.AnswerApproveWindow
		if e.ApprovedBy != nil && e.Need > 1 && len(*e.ApprovedBy) > 0 && !approved {
			// Not approved: who approved before it ended.
			extra = "\napprovals: " + approvedCount(*e.ApprovedBy, e.Need, name)
		}
		t := endingTextBy(p, e, by, name(e.EndedBy), extra)
		parts := partLines(p, e, name, false)
		if t.units()+utf16Len(parts) > maxTextUnits {
			// The body, when it fits, already names every secret.
			parts = partLines(p, e, name, true)
		}
		if t.units()+utf16Len(parts) <= maxTextUnits {
			t.write(parts)
		} else {
			t = endingTextBy(p, e, by, name(e.EndedBy), extra+parts)
		}
		texts[i] = t.html.String()
	}
	if group {
		a.mu.Lock()
		x := a.entryLocked(m)
		x.chat = chatID // also when the approver had forgotten m
		if e.Answer != "" && e.By != 0 {
			x.decidedBy = e.By
		}
		a.mu.Unlock()
	}
	if e.Revoke {
		// The message of a scheduled grant that started: it keeps the
		// Revoke button. A Revoke needs no check of the message (see
		// changed). The grant's end sets the final text.
		kb := revokeKeyboard(p)
		a.editMu.Lock()
		defer a.editMu.Unlock()
		for _, x := range members {
			a.hold(x, p.RequestID)
		}
		return a.editAll(ctx, members, texts, kb)
	}
	if e.GrantEnd != "" || e.Replaced {
		// The end of a grant, or of a warning: a late tap must not write
		// another text after this edit (see ended).
		a.editMu.Lock()
		defer a.editMu.Unlock()
	}
	// First, so that a tap that comes now sees that the broker itself
	// changes this message, and leaves the result as it is.
	for i, x := range members {
		a.setFinal(x, texts[i], e.Replaced)
	}
	return a.editAll(ctx, members, texts, emptyKeyboard())
}

// eachOf returns the messages of members by the approver they went to:
// the chat of a private chat is the user.
func (a *Approver) eachOf(members []approval.MessageID) map[int64]approval.MessageID {
	each := make(map[int64]approval.MessageID, len(members))
	for _, x := range members {
		if user, _, ok := parseMessageID(x); ok {
			each[user] = x
		}
	}
	return each
}

// editAll gives each message of members its text of texts, and the
// buttons kb, all at the same time.
func (a *Approver) editAll(ctx context.Context, members []approval.MessageID, texts []string, kb inlineKeyboard) error {
	errs := make([]error, len(members))
	var wg sync.WaitGroup
	for i, x := range members {
		chatID, msgID, ok := parseMessageID(x)
		if !ok {
			errs[i] = errors.New("telegram: End: a message ID of the request is not valid")
			continue
		}
		if len(members) == 1 {
			return a.editWith(ctx, chatID, msgID, texts[i], kb)
		}
		wg.Go(func() { errs[i] = a.editWith(ctx, chatID, msgID, texts[i], kb) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// byName returns how the message of the approver viewer names the
// approver id who answered: "you" when it is the viewer, or when id is 0
// (one approver, or not known); else the name from the config, or the
// user ID. Never Telegram's own display name: the user chooses it.
func (a *Approver) byName(id, viewer int64) string {
	if id == 0 || id == viewer {
		return "you"
	}
	return a.names.ApproverName(id)
}

// groupName returns how a message in a group chat names the approver id:
// the name from the config, or the user ID; "an approver" when it is
// not known.
func (a *Approver) groupName(id int64) string {
	if id == 0 {
		return "an approver"
	}
	return a.names.ApproverName(id)
}

// isRequestChat reports whether id is a request chat that CheckChats
// found to be a supergroup.
func (a *Approver) isRequestChat(id int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.groups[id]
}

// KeepMessage takes m, from the audit log, as the message of an open grant
// from before a restart, with the Revoke button for the request id
// (approval.MessageKeeper). m must be in the private chat of an approver
// (chat 0), or in the group chat chat.
func (a *Approver) KeepMessage(m approval.MessageID, chat int64, id string) bool {
	in, _, ok := parseMessageID(m)
	if !ok || (chat != 0 && (in != chat || !config.IsSupergroupID(in))) || (chat == 0 && !a.isApprover(in)) {
		return false
	}
	a.hold(m, id)
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entryLocked(m)
	e.kept = true
	if e.chat = chat; chat == 0 {
		e.user = in
	}
	return true
}

// isApprover reports whether id is the user ID of an approver.
func (a *Approver) isApprover(id int64) bool { return id > 0 && slices.Contains(a.approvers, id) }

// Notify sends a silent notice of the "never ask" use p to the notice
// chat. It sends nothing when ctx has ended, and nothing when it sent
// NoticesPerMinute notices in the last 60 seconds: then it returns
// ErrNoticeLimit, and the core denies the use with cause limit. Only
// ErrNoticeLimit is a limit for the core. Telegram's own code 429 after
// the last try is not: an earlier try may have sent the notice.
func (a *Approver) Notify(ctx context.Context, p approval.Prompt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t, err := noticeText(p)
	if err != nil {
		return err
	}
	if !a.takeNotice() {
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: too many notices in the last minute; the use is denied, or the notice is dropped",
			slog.String("request_id", p.RequestID), slog.Int("limit", NoticesPerMinute))
		return ErrNoticeLimit
	}
	return a.api.call(ctx, "sendMessage", sendMessageParams{
		ChatID:              a.noticeChat,
		Text:                t.html.String(),
		ParseMode:           "HTML",
		LinkPreviewOptions:  noPreview,
		DisableNotification: true,
	}, nil)
}

// Alarm sends the alarm of a standing grant to the notice chat, with a
// sound. It counts toward the notices per minute of Notify (DESIGN.md
// section 8): when the limit is reached it sends nothing and returns
// ErrNoticeLimit.
func (a *Approver) Alarm(ctx context.Context, al approval.Alarm) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t, err := alarmText(al)
	if err != nil {
		return err
	}
	if !a.takeNotice() {
		return ErrNoticeLimit
	}
	return a.api.call(ctx, "sendMessage", sendMessageParams{
		ChatID:             a.noticeChat,
		Text:               t.html.String(),
		ParseMode:          "HTML",
		LinkPreviewOptions: noPreview,
	}, nil)
}

// Unreached returns the approvers to whom the bot cannot write, in the
// order of the config: Telegram says that the person never sent /start to
// the bot, or blocked it. It asks with the chat action "typing" to each
// (sendChatAction): that sends no message, and getChat does not say it,
// because it also finds a person whom the bot knows only from a group. An
// approver about whom Telegram gives no clear answer, such as when it is
// down, is not in the list; the log says so.
func (a *Approver) Unreached(ctx context.Context) []int64 {
	errs := make([]*apiError, len(a.approvers))
	var wg sync.WaitGroup
	for i, user := range a.approvers {
		wg.Go(func() {
			errs[i] = a.api.callOnce(ctx, "sendChatAction", chatActionParams{ChatID: user, Action: "typing"}, nil, reachTimeout)
		})
	}
	wg.Wait()
	var out []int64
	for i, e := range errs {
		if e == nil {
			continue
		}
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: the bot may not be able to write to one approver",
			slog.Int64("user_id", a.approvers[i]), slog.String("error", e.Error()))
		if e.refused && (e.code == http.StatusBadRequest || e.code == http.StatusForbidden) {
			out = append(out, a.approvers[i])
		}
	}
	return out
}

// Alert sends msg to the approver's private chat, with a sound, for a
// problem the person must see, such as a polling conflict or a torn line
// in the audit log. msg is the broker's own text, never claimed text. It
// is HTML-escaped and cut to maxAlertUnits. Alert takes at most
// alertTimeout, also when ctx has no deadline: it does not wait long when
// Telegram asks to wait.
func (a *Approver) Alert(ctx context.Context, msg string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, alertTimeout)
	defer cancel()
	var t text
	t.write("⚠️ nodkey: " + cutUnits(strings.ToValidUTF8(msg, "�"), maxAlertUnits))
	params := func(user int64) sendMessageParams {
		return sendMessageParams{ChatID: user, Text: t.html.String(), ParseMode: "HTML", LinkPreviewOptions: noPreview}
	}
	if len(a.approvers) == 1 {
		return a.api.call(ctx, "sendMessage", params(a.userID), nil)
	}
	// Every approver gets the alert. It fails only when nobody got it.
	errs := make([]error, len(a.approvers))
	var wg sync.WaitGroup
	for i, user := range a.approvers {
		wg.Go(func() { errs[i] = a.api.call(ctx, "sendMessage", params(user), nil) })
	}
	wg.Wait()
	sent := false
	for i, err := range errs {
		if err == nil {
			sent = true
			continue
		}
		a.log.LogAttrs(ctx, slog.LevelWarn, "telegram: cannot send an alert to one approver",
			slog.Int64("user_id", a.approvers[i]), slog.String("error", err.Error()))
	}
	if !sent {
		return errs[0]
	}
	return nil
}

// Inform sends msg to the notice chat, without a sound: a notice of the
// broker itself that needs no answer, such as a client that runs another
// version of nodkey. msg is the broker's own text, with names from the
// config and checked values only. It is HTML-escaped and cut to
// maxAlertUnits.
//
// Inform never takes the place of a notice of a "never ask" use: it has
// its own count. When it sent InformsPerMinute notices in the last 60
// seconds, it sends nothing and returns ErrInformLimit. Inform makes one
// try, which takes at most callTimeout, and never tries again itself:
// the caller logs a notice that did not go out, and decides when to try
// again.
func (a *Approver) Inform(ctx context.Context, msg string) error {
	return a.inform(ctx, "ℹ️ nodkey: "+msg, true)
}

// InformLoud is Inform with a sound, for the notice about a security
// release of nodkey (DESIGN.md section 7). It shares the count of Inform.
// msg must start with the broker's own fixed words, such as "SECURITY
// UPDATE".
func (a *Approver) InformLoud(ctx context.Context, msg string) error {
	return a.inform(ctx, "⚠️ "+msg, false)
}

// inform sends text, without a sound when silent, for Inform and
// InformLoud.
func (a *Approver) inform(ctx context.Context, msg string, silent bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.take(&a.informs, InformsPerMinute) {
		return ErrInformLimit
	}
	var t text
	t.write(cutUnits(strings.ToValidUTF8(msg, "�"), maxAlertUnits))
	if e := a.api.callOnce(ctx, "sendMessage", sendMessageParams{
		ChatID:              a.noticeChat,
		Text:                t.html.String(),
		ParseMode:           "HTML",
		LinkPreviewOptions:  noPreview,
		DisableNotification: silent,
	}, nil, a.api.timeout); e != nil {
		return e
	}
	return nil
}

// edit replaces the text of a message with html, and removes its buttons.
func (a *Approver) edit(ctx context.Context, chatID, msgID int64, html string) error {
	return a.editWith(ctx, chatID, msgID, html, emptyKeyboard())
}

// editWith replaces the text of a message with html and its buttons with
// kb.
func (a *Approver) editWith(ctx context.Context, chatID, msgID int64, html string, kb inlineKeyboard) error {
	err := a.api.call(ctx, "editMessageText", editMessageTextParams{
		ChatID:             chatID,
		MessageID:          msgID,
		Text:               html,
		ParseMode:          "HTML",
		LinkPreviewOptions: noPreview,
		ReplyMarkup:        kb,
	}, nil)
	if errors.Is(err, errNotModified) {
		return nil // it shows this text already, with these buttons
	}
	return err
}

// remember notes the message m that Ask sent with these buttons. Its
// chat is the approver that it went to.
func (a *Approver) remember(m approval.MessageID, keyboard [][]inlineButton, text string) {
	user, _, _ := parseMessageID(m)
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entryLocked(m)
	e.keyboard, e.user, e.text = keyboard, user, text
}

// join notes that members, the messages that went out for one request,
// belong together. The first is the message that the core knows.
func (a *Approver) join(members []approval.MessageID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range members {
		a.entryLocked(x).group = members[0]
	}
	if len(members) > 1 {
		a.entryLocked(members[0]).members = slices.Clone(members)
	}
}

// membersOf returns the messages of the request whose message the core
// knows as m: m and the messages to the other approvers. It is only m
// with one approver, or when the approver forgot the others.
func (a *Approver) membersOf(m approval.MessageID) []approval.MessageID {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.sent[m]; e != nil && len(e.members) > 1 && e.group == m {
		return slices.Clone(e.members)
	}
	return []approval.MessageID{m}
}

// coreMessage returns the message that the core knows for the message m
// of an approver: its group. It is m when the approver does not know m;
// then the core refuses the tap. sending is true, with more than one
// approver, when Ask still sends the other messages of the request of m:
// a tap on it is too early. Both come from one look, under one lock.
func (a *Approver) coreMessage(m approval.MessageID) (core approval.MessageID, sending bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.sent[m]
	switch {
	case e == nil:
		return m, false
	case e.group != "":
		return e.group, false
	}
	return m, len(a.approvers) > 1 && e.final == "" && !e.held
}

// hold notes that the message m has a Revoke button for the request id,
// after End gave it its first result: its request is a scheduled grant that
// started. The message has no final text until the grant ends.
func (a *Approver) hold(m approval.MessageID, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entryLocked(m)
	e.keyboard, e.final, e.held, e.heldID = revokeData(id), "", true, id
}

// setFinal notes the text that End gives the message m, and whether a
// newer warning took its place.
func (a *Approver) setFinal(m approval.MessageID, html string, replaced bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entryLocked(m)
	e.final, e.replaced = html, replaced
}

// entryLocked returns the entry of m, and makes it if needed. When the
// approver holds maxRemembered messages for each approver, it forgets the oldest one whose
// request ended, so a message whose request waits stays known; only if
// none ended, it forgets the oldest. a.mu must be held.
func (a *Approver) entryLocked(m approval.MessageID) *sentMessage {
	if e := a.sent[m]; e != nil {
		return e
	}
	if len(a.order) >= maxRemembered*len(a.approvers) {
		i := slices.IndexFunc(a.order, func(k approval.MessageID) bool { return a.sent[k].final != "" })
		i = max(i, 0)
		delete(a.sent, a.order[i])
		a.order = slices.Delete(a.order, i, i+1)
	}
	e := &sentMessage{}
	a.sent[m] = e
	a.order = append(a.order, m)
	return e
}

// lookup returns what the approver knows about the message m. known is
// false when the approver did not send m, or forgot it.
func (a *Approver) lookup(m approval.MessageID) (e sentMessage, known bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := a.sent[m]; p != nil {
		return *p, true
	}
	return sentMessage{}, false
}

// takeReport reports whether a refused tap may be logged and reported now,
// and counts it in its budget: the own taps of the approver user (own),
// or the taps of other users. dropped is the number of reports of that budget dropped
// in the minute before, when that minute has just ended, so the caller
// logs it.
func (a *Approver) takeReport(own bool, user int64) (ok bool, dropped int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w := &a.reports
	switch {
	case own && user == a.userID:
		w = &a.ownReports
	case own:
		if w = a.moreReports[user]; w == nil {
			w = &reportWindow{}
			a.moreReports[user] = w
		}
	}
	return w.take(a.now())
}

// endReports returns the number of reports dropped in the last minute of
// each budget, of other users and of the approvers (all together), when
// that minute has ended, and starts a new count for it. Run calls it after each
// getUpdates, so the counts are logged even when no tap comes.
func (a *Approver) endReports() (others, own int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	own = a.ownReports.end(now)
	for _, w := range a.moreReports {
		own += w.end(now)
	}
	return a.reports.end(now), own
}

// takeChangedAlert reports whether an alert about a changed message may go
// out now: at most one in changedAlertEvery.
func (a *Approver) takeChangedAlert() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !a.changedAlertAt.IsZero() && now.Sub(a.changedAlertAt) < changedAlertEvery {
		return false
	}
	a.changedAlertAt = now
	return true
}

// takeNotice reports whether a notice of Notify may go out now, and
// counts it.
func (a *Approver) takeNotice() bool { return a.take(&a.notices, NoticesPerMinute) }

// take reports whether one more message may go out now, when sent holds
// when the newest ones went out and at most limit may go out in any 60
// seconds. If so, it counts the message in sent.
func (a *Approver) take(sent *[]time.Time, limit int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	*sent = slices.DeleteFunc(*sent, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(*sent) >= limit {
		return false
	}
	*sent = append(*sent, now)
	return true
}
