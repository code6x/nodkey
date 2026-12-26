package approval

import (
	"errors"
	"slices"
	"time"

	"github.com/code6x/nodkey/internal/audit"
)

// Strong keys (DESIGN.md section 8): a request that names a secret or key
// with strong in the config shows its warning first, and each approver
// taps twice. The first tap releases nothing.

// AnswerConfirm is the button of the second tap, "Yes, I expect this". It
// is only an answer to the core: the audit log has the first tap as a
// first_tap entry, and the second one as the approve_once that it makes.
const AnswerConfirm audit.Answer = "confirm"

// ConfirmDelay is how long after the first tap of an approver the second
// one counts. A double tap on one place of the phone is one decision.
const ConfirmDelay = time.Second

// ErrConfirm says that the tap was noted as the first tap of this approver
// on a request for a strong key, and that nothing is approved. The
// approver channel shows the buttons for the second tap.
var ErrConfirm = errors.New("approval: a strong key needs a second tap; nothing is approved yet")

// StrongWarning is one warning of a message: the text of strong in the
// config. Names are the secrets that it is for, as the message shows them, or nil when the request is
// for one secret or key only.
type StrongWarning struct {
	Names []string
	Text  string
}

// firstTap is the first tap of an approver on a part.
type firstTap struct {
	userID int64
	at     moment
}

// strong reports whether a secret or key of p is strong. Then the whole
// request is: also its parts with no strong secret.
func (p *pending) strong() bool {
	return slices.ContainsFunc(p.items, func(it item) bool { return it.rule.Strong != "" })
}

// strongNames returns the names of the strong secrets or the key of p, for
// the audit log.
func (p *pending) strongNames() []string {
	var names []string
	for i, it := range p.items {
		if it.rule.Strong != "" {
			names = append(names, p.itemName(i))
		}
	}
	return names
}

// itemName is the name of the item i of p, as in the subject.
func (p *pending) itemName(i int) string {
	switch {
	case i < len(p.subject.Secrets):
		return p.subject.Secrets[i]
	case p.subject.Key != "":
		return p.subject.Key
	}
	return p.subject.Logins
}

// warningName is the name of the item i of p in a warning. A project secret
// is named as in the line "secrets:", with the end of its ID: the client may
// have asked for it by its ID, and the person must see which one it is.
func (p *pending) warningName(i int) string {
	if p.items[i].ref.project || p.items[i].through.project {
		return p.labels[i]
	}
	return p.itemName(i)
}

// warnings returns the warnings of p, one for each text, in the order of
// the names.
func (p *pending) warnings() []StrongWarning {
	var ws []StrongWarning
	for i, it := range p.items {
		if it.rule.Strong == "" {
			continue
		}
		j := slices.IndexFunc(ws, func(w StrongWarning) bool { return w.Text == it.rule.Strong })
		if j < 0 {
			ws = append(ws, StrongWarning{Text: it.rule.Strong})
			j = len(ws) - 1
		}
		if len(p.items) > 1 {
			ws[j].Names = append(ws[j].Names, p.warningName(i))
		}
	}
	return ws
}

// confirmed notes a tap of the approver a.UserID on the part pt of a
// request for a strong key. It reports whether it is a second tap that
// counts: the Yes button, by a user whose first tap on this part came at
// least ConfirmDelay before. In a group chat the first tap of one person
// changes the buttons for all: the Yes of another person is then that
// person's first tap. c.mu must be held.
func (pt *part) confirmed(a Answer, now moment) bool {
	i := slices.IndexFunc(pt.first, func(f firstTap) bool { return f.userID == a.UserID })
	if i < 0 {
		pt.first = append(pt.first, firstTap{userID: a.UserID, at: now})
		return false
	}
	return a.Action == AnswerConfirm && !now.before(pt.first[i].at.add(ConfirmDelay))
}

// firstTapEvents returns the first_tap entries of a request for a strong
// key: also of a request that was then denied, expired or cancelled.
func (r *Result) firstTapEvents() []audit.Event {
	var events []audit.Event
	for i, taps := range r.firstTaps {
		part, parts := 0, 0
		if len(r.parts) > 1 {
			part, parts = i+1, len(r.parts)
		}
		for _, t := range taps {
			events = append(events, audit.FirstTap{
				Subject: r.Subject, UserID: t.userID, ChatID: r.chats[i],
				TappedAt: t.at.wall.UTC().Format(time.RFC3339), Part: part, Parts: parts,
			})
		}
	}
	return events
}
