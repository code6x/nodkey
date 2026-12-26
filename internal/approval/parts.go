package approval

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/code6x/nodkey/internal/audit"
)

// A request in parts (issue #263, DESIGN.md section 7, "Approvers of a
// block"). The secrets of one request may come from [access.*] blocks
// with different approvers. Then the core splits the request in parts:
// one part for each set of approvers, with its own message to each of
// them. The request passes only when every part is approved; any Deny
// denies all of it. A request whose items all have the same approvers,
// as every request had before #263, has one part, and works as before.

// MaxParts is the most parts of one request: the most messages that may
// wait for one client (MaxOpenMessages). A request with more is denied at
// once, as it could never go out.
const MaxParts = MaxOpenMessages

// part is one part of a request: the items whose rows have one set of
// approvers, and the message that goes to them.
type part struct {
	// approvers are the user IDs that get the message of the part and
	// whose taps count on it, in the order of [telegram] user_ids; nil
	// means every approver of the broker.
	approvers []int64
	// chat is the request chat of the part's rows ([access.*]
	// request_chat_id): the part's one message goes to this supergroup,
	// and only the approvers' taps there count. 0 means private chats.
	chat int64
	// items are the indexes in pending.items of the part's secrets or key.
	items []int
	// once and windowMinutes are the buttons of the part's message.
	once          bool
	windowMinutes int
	// need is the number of approvals the part needs, each by another
	// approver: the required_approvals of its rows, or 1 (issue #266).
	need int

	// Under Core.mu, once the message is out:
	msg        MessageID
	text       string
	each       map[int64]MessageID // Shown.Each
	sendFailed []int64             // Shown.Failed
	prompt     Prompt
	// approvals are the approvals that counted on the part, in order.
	approvals []partTap
	// first are the first taps on a request for a strong key (strong.go).
	first []firstTap
}

// partTap is one approval that counted on a part.
type partTap struct {
	userID        int64
	answer        audit.Answer
	windowMinutes int // the N of an approve_window tap; else 0
	at            moment
	seq           uint64 // the number of the answer (see Core.decisions)
}

// places returns the number of messages of p: one for each part, and at
// least one.
func (p *pending) places() int { return max(len(p.parts), 1) }

// approved reports whether the part has all the approvals it needs.
func (pt *part) approved() bool { return len(pt.approvals) >= pt.need }

// tappedBy reports whether an approval of the user id counted on the part.
func (pt *part) tappedBy(id int64) bool {
	return slices.ContainsFunc(pt.approvals, func(t partTap) bool { return t.userID == id })
}

// approvedBy returns the user IDs of the approvals that counted on the
// part, in order.
func (pt *part) approvedBy() []int64 {
	ids := make([]int64, 0, len(pt.approvals))
	for _, t := range pt.approvals {
		ids = append(ids, t.userID)
	}
	return ids
}

// result returns what the approvals of an approved part give (issue
// #266): "Approve once" when any of them chose it, so no window; else
// "Approve N min", whose grants end at the earliest end that a tap
// chose. A later tap never makes a grant longer than an earlier one
// chose. last is the approval that made the part approved.
func (pt *part) result() (answer audit.Answer, windowMinutes int, end moment, last partTap) {
	last = pt.approvals[len(pt.approvals)-1]
	answer = audit.AnswerApproveWindow
	for i, t := range pt.approvals {
		if t.answer != audit.AnswerApproveWindow {
			return audit.AnswerApproveOnce, 0, moment{}, last
		}
		e := t.at.add(time.Duration(t.windowMinutes) * time.Minute).wholeSecond()
		if i == 0 {
			end, windowMinutes = e, t.windowMinutes
			continue
		}
		// The earlier end on each clock: a wall clock that is set back
		// between two taps cannot make the grant longer.
		end, windowMinutes = earlier(end, e), min(windowMinutes, t.windowMinutes)
	}
	return answer, windowMinutes, end, last
}

// reached returns how many of the part's approvers its message reached:
// every approver of the part for a message in a group chat, else those
// whose private message went out. all are the approvers of the broker.
func (pt *part) reached(all []int64) int {
	who := pt.approvers
	if who == nil {
		who = all
	}
	if pt.chat != 0 {
		return len(who)
	}
	n := 0
	for _, id := range who {
		if !slices.Contains(pt.sendFailed, id) {
			n++
		}
	}
	return n
}

// allows reports whether the user id may answer on the part: one of its
// approvers, or, with nil approvers, anyone the core takes answers from.
func (pt *part) allows(id int64) bool {
	return pt.approvers == nil || slices.Contains(pt.approvers, id)
}

// makeParts splits p in parts by the approvers, the request chat and the
// number of approvals of its items (issues #265 and #266: two blocks with
// the same approvers but another chat, or another required_approvals, are
// two parts), in the order
// of the first item of each part. A request for SSH, a website login or
// an SSH grant has one item, so one part. The buttons of each part follow
// its own items: "Approve N min" only when every secret of the part has
// a "window" rule, with the shortest window of the part.
func (p *pending) makeParts() {
	p.parts = nil
	for i, it := range p.items {
		j := slices.IndexFunc(p.parts, func(pt *part) bool {
			return slices.Equal(pt.approvers, it.approvers) && pt.chat == it.chat && pt.need == max(it.need, 1)
		})
		if j < 0 {
			p.parts = append(p.parts, &part{approvers: slices.Clone(it.approvers), chat: it.chat, need: max(it.need, 1)})
			j = len(p.parts) - 1
		}
		p.parts[j].items = append(p.parts[j].items, i)
	}
	if len(p.parts) == 0 {
		p.parts = []*part{{need: 1}}
	}
	for _, pt := range p.parts {
		pt.once = p.once
		pt.windowMinutes = p.windowMinutes
		if len(p.parts) > 1 && p.perItemWindow() {
			its := make([]item, 0, len(pt.items))
			for _, i := range pt.items {
				its = append(its, p.items[i])
			}
			pt.windowMinutes = windowMinutes(its)
		}
		if p.strong() {
			pt.windowMinutes = 0 // no part of the request gets a grant
		}
	}
}

// perItemWindow reports whether the "Approve N min" button of p follows
// the windows of its items: a secrets request, an SSH login or a website
// login. An SSH grant and the pre-approvals set it in another way.
func (p *pending) perItemWindow() bool {
	return p.kind == audit.KindSecrets || p.kind == audit.KindSSHLogin || p.kind == audit.KindWebLogin
}

// tooFewReached returns an error when the message of a part of p
// reached fewer of its approvers than the part needs, so it could never
// be approved; else nil.
func (p *pending) tooFewReached() error {
	all := p.cfg.Telegram.Approvers()
	for i, pt := range p.parts {
		if pt.msg == "" || pt.need < 2 {
			continue
		}
		if n := pt.reached(all); n < pt.need {
			return fmt.Errorf("approval: the message of part %d reached %d of its approvers, but it needs %d "+
				"approvals; see the error entries of the approvers whose message did not go out", i+1, n, pt.need)
		}
	}
	return nil
}

// partOf returns the part whose message the core knows as m.
func (p *pending) partOf(m MessageID) (int, *part) {
	for i, pt := range p.parts {
		if pt.msg != "" && pt.msg == m {
			return i, pt
		}
	}
	return -1, nil
}

// allApproved reports whether every part of p is approved.
func (p *pending) allApproved() bool {
	return !slices.ContainsFunc(p.parts, func(pt *part) bool { return !pt.approved() })
}

// partSecrets returns the names in p.subject.Secrets of the part pt, in
// order. A request with one item that is not a secret gives nil.
func (p *pending) partSecrets(pt *part) []string {
	if len(p.subject.Secrets) != len(p.items) {
		return nil
	}
	var names []string
	for _, i := range pt.items {
		names = append(names, p.subject.Secrets[i])
	}
	return names
}

// partLabels returns the texts of the message for the secrets of pt.
func (p *pending) partLabels(pt *part) []string {
	var labels []string
	for _, i := range pt.items {
		if i < len(p.labels) {
			labels = append(labels, p.labels[i])
		}
	}
	return labels
}

// ErrPartApproved says that an approval counted on one part of a request
// in parts, and the request still waits for its other parts. Unlike the
// other errors of Answer, the answer changed something: the part is
// approved. The approver tells the person what is left.
var ErrPartApproved = errors.New("approval: the part is approved; the request waits for its other parts")

// CountedError says that an approval counted on a part that needs more
// approvals, each by another approver (issue #266): the part has Count of
// its Need approvals, and the request still waits. Like ErrPartApproved,
// the answer changed something. The approver tells the person the count.
type CountedError struct{ Count, Need int }

func (e *CountedError) Error() string {
	return fmt.Sprintf("approval: the approval counted, %d of %d; the request waits for more approvals", e.Count, e.Need)
}

// ErrAlreadyCounted: an approval of this user counted on this part
// already, on a part that needs more than one approval (issue #266). The
// same person counts once: the first approval stays, and this tap changes
// nothing. It matches ErrNotAllowed with errors.Is.
var ErrAlreadyCounted = fmt.Errorf("approval: the approval of this user counted already: %w", ErrNotAllowed)

// ErrNotRowApprover: the answer is from an approver of the broker, but not
// from an approver of the rows of the part it is on ([access.*]
// approvers). It changes nothing (foreign_tap, cause not_approver).
var ErrNotRowApprover = errors.New("approval: the answer is not from an approver of the rows of this request")

// PartError is an answer that the core refused on one part of a request:
// ErrNotRowApprover, or a *DecidedError. It names the request's client,
// the [access.*] blocks of the part and the part (from 1; 0 for a request
// in one part), for the foreign_tap entry. errors.Is and errors.As see
// Err.
type PartError struct {
	Err    error
	Client string
	Access []string
	Part   int
}

func (e *PartError) Error() string { return e.Err.Error() }

// Unwrap returns Err.
func (e *PartError) Unwrap() error { return e.Err }

// partError wraps err with the request p and its part i.
func (p *pending) partError(i int, err error) error {
	pe := &PartError{Err: err, Client: p.client}
	if len(p.parts) > 1 {
		pe.Part = i + 1
	}
	for _, j := range p.parts[i].items {
		if a := p.items[j].access; a != "" && !slices.Contains(pe.Access, a) {
			pe.Access = append(pe.Access, a)
		}
	}
	return pe
}

// DecidedError says that a part of the request is approved already, so
// an Approve on it changes nothing: a late tap for that part. By is the
// user ID of who approved it, or 0 on ntfy. All are the user IDs of
// every approval of a part that needs more than one (issue #266), else
// nil. It matches ErrNotAllowed with errors.Is.
type DecidedError struct {
	By  int64
	All []int64
}

func (e *DecidedError) Error() string {
	return fmt.Sprintf("approval: the part is approved already, by user %d", e.By)
}

// Is makes errors.Is(err, ErrNotAllowed) true.
func (e *DecidedError) Is(target error) bool { return target == ErrNotAllowed }

// PartInfo is one part of a request in a Prompt or an Ending: its
// secrets and its approvers, and in an Ending who decided it.
type PartInfo struct {
	// Secrets are the texts of the part's secrets, as in Prompt.Secrets.
	Secrets []string
	// Approvers are the user IDs of the part's approvers; nil means
	// every approver. Names are their names from [telegram] names (or
	// the user ID), in the same order.
	Approvers []int64
	Names     []string
	// By is the user ID of who approved the part, in an Ending; 0 when
	// nobody did. Answer is that approval. For a part that needs more than
	// one approval, By is the approval that made it approved, and Answer
	// and WindowMinutes are what all its approvals give (part.result).
	By     int64
	Answer audit.Answer
	// WindowMinutes is the N of an approve_window approval of the part.
	WindowMinutes int
	// Need is the number of approvals the part needs, each by another
	// approver; 0 or 1 means one (issue #266). ApprovedBy are the user IDs
	// of the approvals that counted on it, in order, when Need is more
	// than 1; in an Ending also when the part did not get them all.
	Need       int
	ApprovedBy []int64
	// Chat is the request chat of the part (a supergroup), or 0 for
	// private chats.
	Chat int64
}

// partInfos returns the parts of p for a Prompt or an Ending, or nil when
// p has one part.
func (p *pending) partInfos() []PartInfo {
	if len(p.parts) < 2 {
		return nil
	}
	out := make([]PartInfo, 0, len(p.parts))
	for _, pt := range p.parts {
		pi := PartInfo{Secrets: p.partLabels(pt), Approvers: slices.Clone(pt.approvers), Chat: pt.chat}
		for _, id := range pt.approvers {
			pi.Names = append(pi.Names, p.cfg.Telegram.ApproverName(id))
		}
		if pt.need > 1 {
			pi.Need, pi.ApprovedBy = pt.need, pt.approvedBy()
			if pt.approved() {
				answer, minutes, _, last := pt.result()
				pi.By, pi.Answer, pi.WindowMinutes = last.userID, answer, minutes
			}
		} else if len(pt.approvals) > 0 {
			t := pt.approvals[0]
			pi.By, pi.Answer, pi.WindowMinutes = t.userID, t.answer, t.windowMinutes
		}
		out = append(out, pi)
	}
	return out
}

// wholePrompt returns the prompt of the whole request from the prompt of
// one of its parts: every secret, no part and no approvers. A notice is
// one message to the notice chat, never in parts, with no request chat and
// no number of approvals.
func wholePrompt(pr Prompt) Prompt {
	pr.Chat, pr.ApproverNames, pr.Need = 0, nil, 0
	if pr.Part == 0 {
		return pr
	}
	var secrets []string
	for _, pi := range pr.Parts {
		secrets = append(secrets, pi.Secrets...)
	}
	pr.Secrets, pr.Part, pr.Parts, pr.Approvers = secrets, 0, nil, nil
	return pr
}

// staleApproval reports whether a Deny for a secret or key of an
// approved part came after the approval of that part: then the approval
// may not give the secret or start a grant (as a grant from a tap before
// a Deny does not start). Core.mu must be held.
func (c *Core) staleApproval(p *pending) bool {
	cs := c.client(p.client)
	for _, pt := range p.parts {
		if len(pt.approvals) == 0 {
			continue
		}
		seq := pt.approvals[0].seq
		for _, i := range pt.items {
			if cs.denied[p.items[i].ref] > seq {
				return true
			}
		}
	}
	return false
}

// allPartSecrets returns the names of the secrets of each part, or nil
// for a request in one part.
func (p *pending) allPartSecrets() [][]string {
	if len(p.parts) < 2 {
		return nil
	}
	out := make([][]string, len(p.parts))
	for i, pt := range p.parts {
		out[i] = p.partSecrets(pt)
	}
	return out
}

// approveParts makes what the approval of every part of p gives: the
// grants of each part's "Approve N min" tap, each ending at its own tap
// time plus its N, or for a pre-approval the scheduled grant. A part
// with more than one approval gives what part.result says: no window
// when any of them chose "Approve once", else the earliest end. Core.mu
// must be held.
func (c *Core) approveParts(p *pending, res *Result) {
	if p.kind.IsPreapprove() {
		c.approvePlan(p, res)
		return
	}
	for _, pt := range p.parts {
		if len(pt.approvals) == 0 {
			continue
		}
		answer, _, end, _ := pt.result()
		if answer != audit.AnswerApproveWindow {
			continue
		}
		// The first approval: a Deny of a secret of the part after it
		// stops the grant (StartGrants).
		w := windowGrant{seq: pt.approvals[0].seq}
		if p.kind == audit.KindSSHGrant {
			w.keys, w.end = p.newGrants(), p.grantEnds // the end shown in the message
		} else {
			for _, i := range pt.items {
				w.keys = append(w.keys, p.grantKey(p.items[i]))
			}
			// The message shows the time of the tap to the second, and
			// the minutes. The grants end at the start of the second that
			// they give, not later.
			w.end = end
		}
		res.windows = append(res.windows, w)
	}
}

// setsOf returns the approvers of each part of p, for its grant.
func (p *pending) setsOf() [][]int64 {
	sets := make([][]int64, 0, len(p.parts))
	for _, pt := range p.parts {
		sets = append(sets, slices.Clone(pt.approvers))
	}
	return sets
}

// planParts tells the grant that an approval of p makes, if any, who may
// see, Revoke and Renew it. Call it after makeParts.
func (p *pending) planParts() {
	if p.plan == nil {
		return
	}
	p.plan.approverSets = p.setsOf()
	for _, pt := range p.parts {
		p.plan.need = max(p.plan.need, pt.need)
	}
}

// mayEnd reports whether the user id may Revoke g, or see it: an approver
// of any of its rows.
func (g *grant) mayEnd(id int64) bool {
	if len(g.approverSets) == 0 {
		return true
	}
	return slices.ContainsFunc(g.approverSets, func(set []int64) bool { return set == nil || slices.Contains(set, id) })
}

// mayRenew reports whether the user id may Renew g: an approver of every
// one of its rows, as a new request for it would need.
func (g *grant) mayRenew(id int64) bool {
	return !slices.ContainsFunc(g.approverSets, func(set []int64) bool { return set != nil && !slices.Contains(set, id) })
}

// audience returns who may see g, in the order of all: every approver
// (nil) when a row of g has every approver.
func (g *grant) audience(all []int64) []int64 {
	if len(g.approverSets) == 0 || slices.ContainsFunc(g.approverSets, func(set []int64) bool { return set == nil }) {
		return nil
	}
	out := []int64{} // never nil: nil means every approver
	for _, id := range all {
		if g.mayEnd(id) {
			out = append(out, id)
		}
	}
	return out
}
