package approval

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/code6x/nodkey/internal/audit"
)

// Warning is what the approver shows warnDays before the end of a standing
// grant (DESIGN.md section 8): a message with a Renew button. It holds no
// token.
type Warning struct {
	// RequestID is the ID of the request that made the grant. The Renew
	// button carries it.
	RequestID, ShortCode string
	Client               string
	Secrets              []string
	// Key, Hosts and RemoteUser are the scope of a grant of a key;
	// Secrets is empty then.
	Key        string
	Hosts      []string
	RemoteUser string
	// Windows are the windows as text, such as "daily 03:00-05:00", and
	// Uses the uses in each.
	Windows []string
	Uses    int
	GrantID string
	// End is when the grant ends, in the broker's local time.
	End time.Time
	// Last says that no other warning comes before the end. Else one more
	// comes lastWarning before it, with a new button.
	Last bool
	// Approvers are who gets the warning: the approvers of the rows of
	// the grant, or nil for every approver.
	Approvers []int64
	// Need is the number of Renew taps, each by another approver, that
	// the renewal needs (issue #266); 0 or 1 means one.
	Need int
}

// Warner is an Approver that can send the warning before the end of a
// standing grant. It returns the message, which must be in the chat where
// the approver's taps count; a Renew counts only on it. The core sends a
// warning only to an approver that has this method.
type Warner interface {
	Warn(ctx context.Context, w Warning) (MessageID, error)
}

// EachWarner is a Warner that sends the warning to more than one
// approver. WarnedEach returns the message of each approver for the
// warning m that Warn returned, by user ID, or nil with one approver. A
// Renew, and later a Revoke, then count only on the tapper's own message.
type EachWarner interface {
	WarnedEach(m MessageID) map[int64]MessageID
}

// lastWarning is how long before the end of a standing grant its last
// warning comes. Telegram shows a message to the bot for only about 48
// hours, and a Renew does not count on a message that the broker cannot
// check. So the button of a warning that came earlier no longer works then,
// and this one works until about the end (issue #358).
const lastWarning = 48 * time.Hour

// warnItem is a queued warning and its grant.
type warnItem struct {
	g *grant
	w Warning
}

// warnSent is the message of a warning, and that of each approver.
type warnSent struct {
	msg  MessageID
	each map[int64]MessageID
}

// OnRenewed sets the function that writes the decision entry of a Renew.
// The new grant exists only after f returned nil; with no f, or when f
// fails, a Renew does not count. f is called from the approver's goroutine,
// not under the core's lock. Call it before Run.
func (c *Core) OnRenewed(f func(audit.Decision) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onRenewed = f
}

// OnApproval sets the function that writes the approval entry of a
// Renew tap on a standing grant that needs taps by more than one approver
// (issue #266). The tap counts only after f returned nil; with no f, or
// when f fails, it does not count. f is called as the function of
// OnRenewed. Call it before Run.
func (c *Core) OnApproval(f func(audit.Approval) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onApproval = f
}

// warnTime returns when the first warning of the standing grant g comes, if g
// was approved at now: warnDays before its end. A grant that is not longer
// than that gets no warning (zero).
func (c *Core) warnTime(g *grant, now time.Time) time.Time {
	at := g.end.wall.Add(-time.Duration(c.conf().Standing.WarnDays) * 24 * time.Hour)
	if !at.After(now) {
		return time.Time{}
	}
	return at
}

// pendingRenewal reports whether g is a renewal that waits for the next
// use of the token of the grant it renews. It has no token yet; it is not
// listed, has no alarms of its own and does not count toward max_grants.
func (g *grant) pendingRenewal() bool { return g.renewOf != nil }

// scanWarnings queues the warning of each standing grant whose warning
// time came. A grant that is not renewed gets at most two: the first
// warnDays before its end, and the last lastWarning before it. When the
// first is due only then, such as after a restart, it is the last too. A
// warning that cannot be sent is not sent again.
// Core.mu must be held.
func (c *Core) scanWarnings(now moment) {
	for _, g := range c.grants {
		if !g.standing() || g.warnAt.IsZero() || g.pendingRenewal() || g.next != nil ||
			now.wall.Before(g.warnAt) || !now.before(g.end) {
			continue
		}
		g.warned = true
		if last := g.end.wall.Add(-lastWarning); now.wall.Before(last) {
			g.warnAt = last
		} else {
			g.warnAt = time.Time{}
		}
		loc := c.clock.Wall().Location()
		w := Warning{RequestID: g.reqID, ShortCode: g.code, Client: g.client, Uses: g.perWindow,
			GrantID: g.id, End: g.end.wall.In(loc), Approvers: g.audience(c.conf().Telegram.Approvers()),
			Last: g.warnAt.IsZero()}
		if g.need > 1 {
			w.Need = g.need
		}
		for _, r := range g.refs {
			if r.key {
				w.Key, w.Hosts, w.RemoteUser = r.name, slices.Clone(g.origin.Hosts), g.user
				continue
			}
			w.Secrets = append(w.Secrets, r.text())
		}
		for _, x := range g.windows {
			w.Windows = append(w.Windows, windowText(x))
		}
		c.warnQueue = append(c.warnQueue, warnItem{g: g, w: w})
	}
}

// deliverWarnings sends the queued warnings. A send that fails is logged;
// an earlier warning of that grant then keeps its Renew button.
func (c *Core) deliverWarnings() {
	c.mu.Lock()
	q := c.warnQueue
	c.warnQueue = nil
	c.mu.Unlock()
	wr, ok := c.approver.(Warner)
	if !ok {
		return
	}
	for _, it := range q {
		c.mu.Lock()
		gone := !slices.Contains(c.grants, it.g) || it.g.next != nil
		it.g.warning = !gone
		c.mu.Unlock()
		if gone {
			continue // ended, as by a pause, or renewed since
		}
		ctx, cancel := c.callContext(c.stopCtx, endTimeout)
		m, err := wr.Warn(ctx, it.w)
		cancel()
		if err != nil || m == "" {
			c.logger.LogAttrs(ctx, slog.LevelWarn, "approval: cannot send the warning before the end of a standing grant",
				slog.String("grant_id", it.w.GrantID), slog.Any("error", err))
			c.mu.Lock()
			it.g.warning = false
			c.mu.Unlock()
			continue
		}
		var each map[int64]MessageID
		if ew, ok := c.approver.(EachWarner); ok {
			each = ew.WarnedEach(m)
		}
		c.mu.Lock()
		it.g.newWarn = &warnSent{msg: m, each: each}
		if !it.g.renewing {
			c.takeWarning(it.g)
		}
		c.mu.Unlock()
		c.deliverMessages(c.stopCtx) // an old button goes before the next, perhaps slow, send
	}
}

// takeWarning makes the warning that went out for g the one whose Renew
// button counts, and queues the update of the one before it, which loses
// its button. When g ended or was renewed while the warning was sent, the
// new warning loses its button instead. While the entry of a Renew is being
// written (renewing), it must wait for the end of that write. Core.mu must
// be held.
func (c *Core) takeWarning(g *grant) {
	w := g.newWarn
	if w == nil {
		return
	}
	g.newWarn, g.warning = nil, false
	why := g.endedAs
	if g.next != nil {
		why = audit.EndRenewed
	}
	if why != "" {
		x := *g
		x.msg, x.each = w.msg, w.each
		c.queueMessage(&x, why)
		return
	}
	if g.warnMsg != "" {
		c.msgQueue = append(c.msgQueue, msgUpdate{msg: g.warnMsg, prompt: g.prompt,
			ending: g.allApprovers(Ending{Answer: audit.AnswerApproveOnce, At: g.approved.In(c.clock.Wall().Location()), Replaced: true,
				By: c.shownIn(g.prompt.Chat, g.approvedBy)})})
		c.wakeGrants()
	}
	g.warnMsg, g.warnEach = w.msg, w.each
}

// renew makes a new standing grant for the Renew button on the warning of
// the grant of a.RequestID (DESIGN.md section 8): a new ID, the same scope,
// and the same length counted from now, at most max_days. It passes the
// same checks as an approval: the approver, the grant and its own warning
// message. The decision entry is written first; the new grant exists only
// after that. The new grant has no token: the next use of the old grant's
// token hands it over (handOver).
func (c *Core) renew(a Answer) error {
	c.mu.Lock()
	unlock := true
	defer func() {
		if unlock {
			c.mu.Unlock()
		}
	}()
	if c.stopped {
		return ErrStopped
	}
	if !c.fromApprover(a) {
		return ErrNotApprover
	}
	now := c.now()
	c.sweepGrants(now)
	i := slices.IndexFunc(c.grants, func(g *grant) bool {
		return g.standing() && !g.pendingRenewal() && g.reqID == a.RequestID
	})
	if i < 0 {
		return ErrUnknownRequest
	}
	g := c.grants[i]
	switch {
	case g.next != nil || (g.renewing && g.need < 2):
		return ErrUnknownRequest // renewed already
	case g.warned && g.warnMsg == "", g.warning && a.Message != g.warnMsg:
		return ErrTooEarly // perhaps on a warning that is still being sent
	case !g.mayRenew(a.UserID):
		return ErrNotRowApprover
	case g.warnMsg == "" || a.Message != g.warnMsg || !ownMessage(g.warnEach, a):
		return ErrWrongMessage
	case g.renewing:
		// The entry of another Renew tap is being written; the person
		// may tap again. Never ErrUnknownRequest: the warning keeps its
		// button.
		return ErrTooEarly
	case c.onRenewed == nil:
		return ErrNotAllowed
	}
	// Last, so that a warning that goes out during a write below takes its
	// place only when it is known what became of g.
	defer c.takeWarning(g)
	if g.need > 1 {
		// A Renew needs taps by g.need different approvers (issue #266).
		if err := c.renewTap(g, a); err != nil {
			return err
		}
		now = c.now() // the lock was let go while the entry was written
	}
	lim := c.conf().Standing
	// The new grant takes the place of g: g is counted, n is not.
	if c.standingCount(g.client) > lim.MaxGrants {
		return ErrNotAllowed
	}
	begin := g.start
	if begin.IsZero() || g.approved.After(begin) {
		begin = g.approved
	}
	length := min(g.end.wall.Sub(begin), time.Duration(lim.MaxDays)*24*time.Hour)
	from := now.wall
	if g.need > 1 && len(g.renewBy) > 0 {
		// The length counts from the first Renew tap: a later tap never
		// makes the renewal longer than an earlier one chose (issue #266).
		from = g.renewAt.wall
	}
	end := from.Add(length).Truncate(time.Second)
	if g.need > 1 && len(g.renewBy) > 0 {
		// Also on the monotonic clock from the first tap: a wall clock
		// that is set back between the taps cannot make it longer. The
		// end on the wall is then the one that the monotonic clock gives.
		if w := now.wall.Add(g.renewAt.mono.Add(length).Sub(now.mono)); w.Before(end) {
			end = w.Truncate(time.Second)
		}
	}
	endAt := moment{wall: end, mono: now.mono.Add(end.Sub(now.wall))}
	if length <= 0 || !now.wall.Before(end) {
		return ErrNotAllowed
	}
	id, err := newID(c.random)
	if err != nil {
		return ErrNotAllowed
	}
	reqID, err := newID(c.random)
	if err != nil {
		return ErrNotAllowed
	}
	n := &grant{
		kind: kindStanding, id: id, client: g.client, refs: slices.Clone(g.refs),
		hostKeys: slices.Clone(g.hostKeys), user: g.user,
		end: endAt, uses: noLimit,
		reqID: reqID, code: g.code, approved: now.wall, approvedBy: a.UserID,
		windows: slices.Clone(g.windows), perWindow: g.perWindow, scanned: now.wall,
		approverSets: slices.Clone(g.approverSets),
	}
	if g.need > 1 {
		n.approvedAll = append(slices.Clone(g.renewBy), a.UserID)
	}
	n.warnAt = c.warnTime(n, now.wall)
	n.origin = g.origin
	n.origin.RequestID, n.origin.GrantID = reqID, id
	n.origin.Secrets = slices.Clone(g.origin.Secrets)
	n.origin.Windows = slices.Clone(g.origin.Windows)
	n.origin.Hosts = slices.Clone(g.origin.Hosts)
	n.origin.NotBefore = now.wall.UTC().Truncate(time.Second).Format(time.RFC3339)
	n.origin.NotAfter = end.UTC().Format(time.RFC3339)
	loc := c.clock.Wall().Location()
	// As the message of g: each secret with its block or project rule, and
	// the secrets of every part.
	shown := wholePrompt(g.prompt)
	n.prompt = Prompt{RequestID: reqID, ShortCode: g.code, Kind: audit.KindStanding, Client: g.client,
		Secrets: slices.Clone(shown.Secrets), Key: n.origin.Key, Hosts: slices.Clone(n.origin.Hosts),
		RemoteUser: n.origin.RemoteUser, Access: shown.Access, Uses: g.perWindow, From: now.wall.In(loc), Until: end.In(loc),
		Windows: slices.Clone(g.origin.Windows)}
	ev := audit.Decision{Subject: n.origin, UserID: a.UserID, Channel: c.channel(), Answer: audit.AnswerRenew, RenewOf: g.id,
		MessageID: string(g.warnMsg), ScopeSHA256: c.scopeDigest(c.conf(), g.client, g.refs, g.hostKeys)}
	ev.Secrets = slices.Clone(n.origin.Secrets)
	ev.Hosts = slices.Clone(n.origin.Hosts)
	ev.Windows = slices.Clone(n.origin.Windows)
	if g.need > 1 {
		// renewTap does not count the last tap: it counts once the
		// renewal is made, so a renewal that fails leaves it out.
		ev.RequiredApprovals, ev.ApprovedBy, n.need = g.need, append(slices.Clone(g.renewBy), a.UserID), g.need
	}
	f := c.onRenewed
	g.renewing = true // a second tap waits for nothing: it is refused
	c.mu.Unlock()
	werr := f(ev)
	c.mu.Lock()
	g.renewing = false
	if werr != nil {
		return ErrNotAllowed
	}
	if !slices.Contains(c.grants, g) {
		// g ended while the entry was written: n ends as g did, and was
		// never usable, because only g's token could reach it.
		c.queueEnded([]audit.GrantEnded{{Subject: n.origin, Cause: g.endedAs}})
		return ErrUnknownRequest
	}
	n.renewOf, g.next = g, n
	// A grant is renewed once: when the renewal is revoked, g gets no other
	// warning, and the Renew taps of now count for no other renewal.
	g.warnAt, g.renewBy, g.renewAt = time.Time{}, nil, moment{}
	c.grants = append(c.grants, n)
	// The warning becomes the message of the new grant, with its Revoke
	// button.
	n.msg, n.each = g.warnMsg, g.warnEach
	g.warnMsg, g.warnEach = "", nil
	c.msgQueue = append(c.msgQueue, msgUpdate{msg: n.msg, prompt: n.prompt,
		ending: n.allApprovers(Ending{Answer: audit.AnswerApproveOnce, At: now.wall, Revoke: true, By: c.shownIn(n.prompt.Chat, n.approvedBy)})})
	c.wakeGrants()
	return nil
}

// renewTap counts the Renew tap a on the standing grant g, which needs
// taps by g.need different approvers. It returns nil when this tap is the
// last one needed: then the renewal goes on, and the tap is not added to
// g.renewBy (a renewal that fails leaves the tap out, so it may come
// again). Otherwise it returns why the tap changed nothing, or a
// *CountedError when it counted and more taps are needed. The approval entry of the tap is written first, without
// the lock; c.mu must be held, and is held again on return.
func (c *Core) renewTap(g *grant, a Answer) error {
	if slices.Contains(g.renewBy, a.UserID) {
		return ErrAlreadyCounted
	}
	f := c.onApproval
	if f == nil {
		return ErrNotAllowed
	}
	ev := audit.Approval{Subject: g.origin, UserID: a.UserID, Answer: audit.AnswerRenew, RenewOf: g.id,
		Count: len(g.renewBy) + 1, RequiredApprovals: g.need}
	ev.Secrets = slices.Clone(g.origin.Secrets)
	ev.Hosts = slices.Clone(g.origin.Hosts)
	ev.Windows = slices.Clone(g.origin.Windows)
	ev.GrantID = g.id
	at := c.now()     // the time of the tap, not of the end of the write
	g.renewing = true // a tap at the same time waits for nothing: it is refused
	c.mu.Unlock()
	werr := f(ev)
	c.mu.Lock()
	g.renewing = false
	switch {
	case werr != nil:
		return ErrNotAllowed
	case !slices.Contains(c.grants, g) || g.next != nil:
		return ErrUnknownRequest
	case slices.Contains(g.renewBy, a.UserID):
		return ErrAlreadyCounted
	}
	if len(g.renewBy)+1 >= g.need {
		return nil
	}
	if len(g.renewBy) == 0 {
		g.renewAt = at
	}
	g.renewBy = append(g.renewBy, a.UserID)
	return &CountedError{Count: len(g.renewBy), Need: g.need}
}

// handOver ends the standing grant g, which has a renewal, with cause
// renewed, and gives the renewal g's token, its old tokens and its counts:
// the token that g's client holds is now the renewal's, and an old token
// is still an alarm. It runs on the next use of g's token, or at g's end.
// Core.mu must be held.
func (c *Core) handOver(g *grant) *grant {
	n := g.next
	n.tokenHash, n.oldHashes = g.tokenHash, g.oldHashes
	n.winKey, n.winUsed, n.marked, n.used = g.winKey, g.winUsed, g.marked, g.used
	n.lastUse, n.prevUse, n.alarmMark = g.lastUse, g.prevUse, g.alarmMark
	n.scanned = g.scanned
	g.next, n.renewOf = nil, nil
	g.oldHashes, g.used = nil, nil
	c.queueEnded(c.endWhere(func(x *grant) audit.EndCause {
		if x == g {
			return audit.EndRenewed
		}
		return ""
	}))
	return n
}
