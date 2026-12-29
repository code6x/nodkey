package approval

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"sealtap.dev/sealtap/internal/audit"
)

// noLimit is the uses left of a grant that has no number of uses: the
// grants of "Approve N min" and of sealtap ssh-grant.
const noLimit = -1

// grant is one grant (DESIGN.md section 8). Core.mu guards it. A grant of
// an "Approve N min" tap or of sealtap ssh-grant covers one secret, or one
// key at one host key and for one remote user, until its end. A scheduled
// grant (sealtap preapprove) covers a set of secrets, or one key at a set of
// host keys and for one remote user, from its start until its end, for a
// number of uses.
type grant struct {
	// approverSets are the approvers of the rows of the grant, one set
	// for each part of the request that made it; a nil set is every
	// approver (issue #263). Only they may see it in /grants and the
	// summary, and get its warning; any of them may Revoke it, and only
	// a person in every set may Renew it.
	approverSets [][]int64
	// need is the most approvals that a row of the grant needs
	// (required_approvals, issue #266): a Renew needs taps by this many
	// different approvers. 0 or 1 means one tap. renewBy are the users
	// whose Renew tap counted so far.
	need    int
	renewBy []int64
	// kind says what the grant is. The zero value is a window grant.
	kind grantKind
	// id is the ID of a scheduled or standing grant. It is "" for a window
	// grant, which has no entry in the audit log of its own.
	id     string
	client string
	// refs are the secrets of the grant, or the one key.
	refs []ref
	// hostKeys are the host keys in SSH wire form that a key grant covers;
	// nil for secrets.
	hostKeys []string
	// user is the remote user of a key grant; "" for secrets.
	user string

	// start is the wall time before which the grant is not used. It is
	// zero for a grant that starts at once. Only the wall clock is read for
	// it: a start that waits for the monotonic clock would be late after a
	// host slept.
	start time.Time
	// end is when the grant ends, on both clocks.
	end moment
	// uses is the number of uses left, or noLimit.
	uses int
	// origin is the subject of the request that made a scheduled grant,
	// for its audit entries.
	origin audit.Subject
	// loginOrigin is the https origin of a pre-approval of one login
	// (DESIGN.md section 21). The grant covers only a request for the
	// same origin. It is "" for every other grant. The end of such a grant
	// is set at the tap (LoginPreapproveTime), not when it is asked for.
	loginOrigin string
	// reqID is the ID of the request that made a scheduled grant. The
	// Revoke button carries it.
	reqID string
	// msg is the message of that request and prompt is the prompt of it.
	// They are set when the grant starts, and are "" for a grant whose
	// message the core does not know.
	msg    MessageID
	prompt Prompt
	// approved is when the person approved it, and approvedBy the
	// Telegram user ID of who approved it (0 on ntfy, or when the core does
	// not know it). revokedBy is who tapped its Revoke button.
	approved   time.Time
	approvedBy int64
	revokedBy  int64
	// approvedAll are the user IDs of every approval of a grant whose
	// request needed more than one (issue #266), in order, for its
	// messages; else nil. renewAt is when the first Renew tap counted.
	approvedAll []int64
	renewAt     moment
	// each is the message of each approver, with more than one
	// (Shown.Each): a Revoke counts only on the tapper's own.
	each map[int64]MessageID

	// windows are the daily or weekly windows of a standing grant. A grant
	// without windows is live all the time before its end.
	windows []window
	// perWindow is the number of uses in each opening of a window of a
	// standing grant.
	perWindow int
	// winKey is the latest opening of a window that had a use, and winUsed
	// the uses in it. A later opening starts the count again.
	winKey  windowKey
	winUsed int
	// tokenHash is the SHA-256 hash of the current token of a standing
	// grant, and oldHashes are the hashes of the tokens that it had
	// before: one for each use. The grant never holds a token.
	tokenHash [32]byte
	oldHashes [][32]byte
	// alarmMark is the day of the last alarm outside the windows.
	alarmMark string
	// code is the short code of the request that made the grant, for its
	// alarms.
	code string
	// scanned is the wall time up to which the windows of a standing grant
	// were checked for a missed window. It starts at the later of the start
	// and the approval, and never goes back.
	scanned time.Time
	// used holds the openings of windows that had a use and have not been
	// checked yet.
	used map[windowKey]bool
	// marked is the opening that the last use marked in used.
	marked windowKey
	// lastUse is the wall time of the last use of a standing grant, and
	// prevUse the one before it (giveBackUse restores it). Zero: never.
	lastUse, prevUse time.Time

	// warnAt is when the next warning before the end of a standing grant
	// comes (zero: none), warned says that one was queued, and warnMsg is
	// the message of the newest one that went out, which has the only Renew
	// button that counts.
	warnAt  time.Time
	warned  bool
	warnMsg MessageID
	// warnEach is the message of the warning to each approver, with more
	// than one (EachWarner).
	warnEach map[int64]MessageID
	// warning is true while a warning is being sent, and until it is in
	// warnMsg. newWarn is that warning once it went out (takeWarning).
	warning bool
	newWarn *warnSent
	// next is the renewal of a standing grant, which waits for the next
	// use of this grant's token, and renewOf is the grant that a waiting
	// renewal renews. renewing is true while the entry of a Renew is
	// being written.
	next, renewOf *grant
	renewing      bool
	// endedAs is the cause with which the grant ended.
	endedAs audit.EndCause
}

// grantKind is the kind of a grant (DESIGN.md section 8, "The grant core").
type grantKind int

const (
	// kindWindow: "Approve N min" or sealtap ssh-grant. It must be the zero
	// value.
	kindWindow grantKind = iota
	// kindScheduled: a pre-approval with one time span.
	kindScheduled
	// kindStanding: a pre-approval with daily or weekly windows.
	kindStanding
)

// msgUpdate is a call to the approver about the message of a scheduled
// grant: End, and for a grant that ended with uses left also Notify. The
// calls wait in Core.msgQueue, so they run one after the other, in the
// order of the events.
type msgUpdate struct {
	msg    MessageID
	prompt Prompt
	ending Ending
	// notice says that the approver also gets a notice that the grant
	// ended with uses left. grantID is the grant's ID for it.
	notice  bool
	grantID string
	// tries counts the failed tries of an update that adds a Revoke button.
	tries int
}

// The tries of the update that adds a Revoke button: it can fail, such as
// by a timeout, and the grant may live for days. After a failed try, the
// next one comes after holdFirstWait, then twice as long, at most
// holdTries in all, and only while the grant lives (staleHold).
const (
	holdTries     = 3
	holdFirstWait = 10 * time.Second
)

// scheduled reports whether g is a scheduled grant.
func (g *grant) scheduled() bool { return g.kind == kindScheduled }

// standing reports whether g is a standing grant.
func (g *grant) standing() bool { return g.kind == kindStanding }

// audited reports whether g comes from sealtap preapprove, of any kind: it
// has an ID, entries in the audit log and a message.
func (g *grant) audited() bool { return g.kind != kindWindow }

// live reports whether g may be used at now: not before its start on the
// wall clock, and before its end on both clocks (moment.before), so a
// grant is never usable at or after its end. A wall clock that is set back
// cannot make it last longer, because the monotonic end stays.
//
// A grant with windows is live only inside one of them, read on the wall
// clock (window.go).
func (g *grant) live(now moment) bool {
	if now.wall.Before(g.start) || !now.before(g.end) {
		return false
	}
	if len(g.windows) == 0 {
		return true
	}
	_, _, in := windowAt(g.windows, now.wall)
	return in
}

// tryUse takes one use of the standing grant g at now, if it may be used.
// It tells apart a grant that is outside its windows and one whose uses in
// this window are spent, for the alarms. A standing grant without a valid
// window cannot be used.
func (g *grant) tryUse(now moment) useResult {
	if !g.standing() || len(g.windows) == 0 || !now.before(g.end) {
		return useNone
	}
	if now.wall.Before(g.start) {
		return useOutsideWindow // a valid token before the start is outside the windows
	}
	key, _, in := windowAt(g.windows, now.wall)
	if !in {
		return useOutsideWindow
	}
	// A later opening starts the count again. An earlier or equal one keeps
	// it, so a wall clock set back cannot give more uses.
	if key.after(g.winKey) {
		g.winKey, g.winUsed = key, 0
	}
	if g.winUsed >= g.perWindow {
		return useOverUses
	}
	g.winUsed++
	g.prevUse, g.lastUse = g.lastUse, now.wall
	if g.used == nil {
		g.used = make(map[windowKey]bool)
	}
	g.used[key], g.marked = true, key
	return useOK
}

// giveBackUse takes back the use that tryUse took, because the use did
// not happen.
func (g *grant) giveBackUse() {
	if g.standing() {
		g.winUsed = max(g.winUsed-1, 0)
		g.lastUse = g.prevUse
		if g.winUsed == 0 {
			delete(g.used, g.marked)
		}
		return
	}
	g.uses++
}

// covers reports whether g covers the item r of a request of client with
// the host key hostKey ("" for a secret) and the remote user user.
func (g *grant) covers(client string, r ref, hostKey, user string) bool {
	if g.client != client || g.user != user || !slices.Contains(g.refs, r) {
		return false
	}
	if hostKey == "" {
		return len(g.hostKeys) == 0
	}
	return slices.Contains(g.hostKeys, hostKey)
}

// touches reports whether g covers any of the items.
func (g *grant) touches(items []item) bool {
	return slices.ContainsFunc(items, func(it item) bool { return slices.Contains(g.refs, it.ref) })
}

// endWhere is the one place where grants end. It removes each grant for
// which cause returns a cause, and returns the audit entries of the
// scheduled ones among them. A renewal that waits for its handover ends
// with its grant, with the same cause, because it has no token of its own.
// Core.mu must be held.
func (c *Core) endWhere(cause func(*grant) audit.EndCause) []audit.GrantEnded {
	why := make(map[*grant]audit.EndCause)
	for _, g := range c.grants {
		if w := cause(g); w != "" {
			why[g] = w
		}
	}
	for _, g := range c.grants {
		if w := why[g]; w != "" && w != audit.EndRenewed && g.next != nil && why[g.next] == "" {
			why[g.next] = w
		}
	}
	var ended []audit.GrantEnded
	c.grants = slices.DeleteFunc(c.grants, func(g *grant) bool {
		w := why[g]
		if w == "" {
			return false
		}
		g.endedAs = w
		if g.renewOf != nil {
			g.renewOf.next = nil
		}
		if g.audited() {
			ge := audit.GrantEnded{Subject: g.origin, Cause: w, UsesLeft: max(g.uses, 0)}
			if w == audit.EndRevoked {
				ge.UserID = g.revokedBy
				if g.revokedBy != 0 && !c.paused { // a pause comes from a private chat
					ge.ChatID = g.prompt.Chat
				}
			}
			ended = append(ended, ge)
			c.queueMessage(g, w)
			if g.warnMsg != "" {
				// The warning loses its Renew button.
				x := *g
				x.msg = g.warnMsg
				c.queueMessage(&x, w)
			}
		}
		return true
	})
	return ended
}

// queueMessage queues the update of the message of g, which ended with
// cause why: no button, and how and when it ended. A grant that ended
// by time with uses left also queues a notice, also when its message is
// not known: a scheduled grant from before a restart. Core.mu must be held.
func (c *Core) queueMessage(g *grant, why audit.EndCause) {
	if g.msg == "" && (g.prompt.RequestID == "" || why != audit.EndEnded || g.uses < 1) {
		return
	}
	at := c.clock.Wall()
	if why == audit.EndEnded {
		at = g.end.wall
	}
	left := max(g.uses, 0)
	var endedBy int64
	if why == audit.EndRevoked {
		endedBy = g.revokedBy
	}
	c.msgQueue = append(c.msgQueue, msgUpdate{
		msg:    g.msg,
		prompt: g.prompt,
		ending: g.allApprovers(Ending{Answer: audit.AnswerApproveOnce, At: at, GrantEnd: why, UsesLeft: left, Approved: g.approved,
			By: c.shownIn(g.prompt.Chat, g.approvedBy), EndedBy: c.shownIn(g.prompt.Chat, endedBy)}),
		notice: why == audit.EndEnded && left > 0, grantID: g.id,
	})
	c.wakeGrants()
}

// sweepGrants removes the grants that have ended. The entries of the
// scheduled ones wait for the goroutine of watchGrants. Core.mu must be
// held.
func (c *Core) sweepGrants(now moment) {
	// A grant with a renewal hands its token over at its end: its client
	// gets the renewal's token on its next use.
	for _, g := range slices.Clone(c.grants) {
		if g.next != nil && !now.before(g.end) && now.before(g.next.end) {
			c.handOver(g)
		}
	}
	c.queueEnded(c.endWhere(func(g *grant) audit.EndCause {
		if !now.before(g.end) {
			return audit.EndEnded
		}
		return ""
	}))
}

// queueEnded queues entries for the goroutine of watchGrants to hand to
// the function of OnGrantEnded. Core.mu must be held.
func (c *Core) queueEnded(evs []audit.GrantEnded) {
	if len(evs) == 0 {
		return
	}
	c.endedQueue = append(c.endedQueue, evs...)
	c.wakeGrants()
}

// wakeGrants wakes watchGrants, so that it looks at the grants again.
func (c *Core) wakeGrants() {
	select {
	case c.grantWake <- struct{}{}:
	default: // it is awake already
	}
}

// OnGrantEnded sets the function that gets the audit entry of each
// scheduled grant that ends without a request to carry it: at its end, at
// a stop. The broker writes the entry. f is called from the core's own
// goroutines, not under its lock, one entry after the other. Call it
// before Run.
func (c *Core) OnGrantEnded(f func(audit.GrantEnded)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onEnded = f
}

// takeEnded returns the queued entries and the function to give them to.
func (c *Core) takeEnded() ([]audit.GrantEnded, func(audit.GrantEnded)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	evs := c.endedQueue
	c.endedQueue = nil
	return evs, c.onEnded
}

// deliverMessages makes the queued calls about the messages of scheduled
// grants, one after the other, until ctx ends. What it did not make stays
// in the queue. A call that fails is logged; the audit log has the end of
// the grant anyway.
func (c *Core) deliverMessages(ctx context.Context) {
	for ctx.Err() == nil {
		// The entries of the audit log first: a slow Telegram must not
		// delay them.
		c.deliverEnded()
		c.mu.Lock()
		if len(c.msgQueue) == 0 {
			c.mu.Unlock()
			return
		}
		u := c.msgQueue[0]
		c.msgQueue = c.msgQueue[1:]
		stale := u.ending.Revoke && c.staleHold(u)
		c.mu.Unlock()
		if stale {
			continue
		}
		if !c.updateMessage(ctx, u) {
			// The stop cut the call short: the next delivery makes it.
			c.mu.Lock()
			c.msgQueue = slices.Insert(c.msgQueue, 0, u)
			c.mu.Unlock()
		}
	}
}

// staleHold reports whether u, an update that adds a Revoke button, is
// not needed any more: its grant is gone or past its end, or the update
// of its end waits. Core.mu must be held.
func (c *Core) staleHold(u msgUpdate) bool {
	now := c.now()
	if !slices.ContainsFunc(c.grants, func(g *grant) bool { return g.msg == u.msg && now.before(g.end) }) {
		return true
	}
	return slices.ContainsFunc(c.msgQueue, func(q msgUpdate) bool { return q.msg == u.msg && q.ending.GrantEnd != "" })
}

// retryHold queues the update u, which adds a Revoke button and failed,
// again after a wait, unless it has used its tries. It does not block: the
// wait is in a goroutine of its own, which ends when the core stops.
func (c *Core) retryHold(u msgUpdate) {
	u.tries++
	if u.tries >= holdTries {
		return
	}
	wait := holdFirstWait << (u.tries - 1)
	t := c.clock.TimerAt(c.now().mono.Add(wait))
	go func() {
		defer t.Stop()
		select {
		case <-t.C():
		case <-c.stopCtx.Done():
			return
		}
		c.mu.Lock()
		c.msgQueue = append(c.msgQueue, u)
		c.mu.Unlock()
		c.wakeGrants()
	}()
}

// updateMessage makes the calls of u. It reports false when ctx ended
// before the message was updated.
func (c *Core) updateMessage(ctx context.Context, u msgUpdate) bool {
	ectx, cancel := context.WithTimeout(ctx, endTimeout)
	defer cancel()
	if err := c.endMessage(ectx, u); err != nil {
		if ctx.Err() != nil {
			return false
		}
		c.logger.LogAttrs(ectx, slog.LevelWarn, "approval: cannot update the message of a scheduled grant",
			slog.String("request_id", u.prompt.RequestID), slog.Any("error", err))
		if u.ending.Revoke {
			c.retryHold(u)
		}
	}
	if !u.notice {
		return true
	}
	// The grant did not run, or ran late. The approver's own limit of
	// notices applies; the limit per client does not, because the person
	// did not ask for this notice (DESIGN.md section 8).
	n := wholePrompt(u.prompt)
	n.Expires, n.TimeLeft, n.Once, n.WindowMinutes = time.Time{}, 0, false, 0
	n.GrantID, n.UsesLeft = u.grantID, u.ending.UsesLeft
	nctx, ncancel := context.WithTimeout(ctx, endTimeout)
	defer ncancel()
	if err := c.approver.Notify(nctx, n); err != nil {
		c.logger.LogAttrs(nctx, slog.LevelWarn, "approval: cannot send the notice of a scheduled grant that was not used",
			slog.String("request_id", n.RequestID), slog.Any("error", err))
	}
	return true
}

// endMessage updates the message of u. A u with no message, the notice of
// a grant from before a restart, has nothing to update.
func (c *Core) endMessage(ctx context.Context, u msgUpdate) error {
	if u.msg == "" {
		return nil
	}
	return c.approver.End(ctx, u.msg, u.prompt, u.ending)
}

// deliverEnded gives the queued entries to the function of OnGrantEnded.
// When it returns, every entry that was queued before the call has been
// handed out, also one that another goroutine took.
func (c *Core) deliverEnded() {
	c.endedMu.Lock()
	defer c.endedMu.Unlock()
	evs, f := c.takeEnded()
	if f == nil {
		return
	}
	for _, ev := range evs {
		f(ev)
	}
}

// watchGrants ends the scheduled grants when their time is up, and hands
// their entries out, until ctx ends or the core stops. A timer follows the
// monotonic clock only; a wall clock that moves forward is found by the
// next request, which sweeps first (begin). It also wakes at the end of
// the current window of each standing grant.
func (c *Core) watchGrants(ctx context.Context) {
	for {
		c.mu.Lock()
		now := c.now()
		c.sweepGrants(now)
		c.scanMissed(now)
		c.scanWarnings(now)
		next, ok := c.nextEnd()
		c.mu.Unlock()
		c.deliverEnded()
		c.deliverAlarms()
		c.deliverWarnings()
		c.deliverMessages(c.stopCtx)
		var timer <-chan time.Time
		var t Timer
		if ok {
			t = c.clock.TimerAt(next)
			timer = t.C()
		}
		select {
		case <-timer:
		case <-c.grantWake:
		case <-ctx.Done():
		case <-c.stopCtx.Done():
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil || c.stopCtx.Err() != nil {
			return
		}
	}
}

// nextEnd returns the earliest time that watchGrants must wake for, on
// the monotonic clock: the end of an audited grant, or the end of the
// next window of a standing grant (scanMissed looks for a missed
// window then). The end of a window is the wall clock time left until it,
// added to the monotonic clock; if the clocks change inside the window, the wake
// is early or late, and the one who reads it looks again. Core.mu must be
// held.
func (c *Core) nextEnd() (time.Time, bool) {
	var next time.Time
	found := false
	take := func(t time.Time) {
		if !found || t.Before(next) {
			next, found = t, true
		}
	}
	now := c.now()
	for _, g := range c.grants {
		if !g.audited() {
			continue
		}
		take(g.end.mono)
		if g.standing() && !g.warnAt.IsZero() && !g.pendingRenewal() && g.next == nil && now.before(g.end) {
			take(now.mono.Add(max(g.warnAt.Sub(now.wall), 0)))
		}
		if g.standing() && !g.pendingRenewal() && now.before(g.end) {
			if left, ok := nextWindowEnd(g, now.wall); ok {
				take(now.mono.Add(left))
			}
		}
	}
	return next, found
}

// dropScheduled ends every login pre-approval with cause stopped, when
// the core stops (DESIGN.md section 8, "Grants after a restart"). Window
// grants go with the core, and have no entry. Scheduled and standing
// grants get no entry: the next start opens them again from the log. It
// hands out the audit entries; the updates of the messages wait for
// FlushMessages.
func (c *Core) dropScheduled() {
	c.mu.Lock()
	c.queueEnded(c.endWhere(func(g *grant) audit.EndCause {
		// Scheduled and standing grants stay in the log, and the next
		// start opens them again (Restore). A login pre-approval is short,
		// and its login is only in memory.
		if g.audited() && g.loginOrigin != "" {
			return audit.EndStopped
		}
		return ""
	}))
	c.mu.Unlock()
	c.deliverEnded()
}

// FlushMessages makes the updates of the messages of scheduled grants that
// are still waiting, such as those of the grants that a stop dropped. The
// broker calls it after Run returned and after it denies every request,
// because Telegram can be slow: the calls take at most
// stopMessagesTimeout together, so a stop never waits for a Telegram that
// does not answer.
func (c *Core) FlushMessages() {
	ctx, cancel := context.WithTimeout(context.Background(), stopMessagesTimeout)
	defer cancel()
	c.deliverMessages(ctx)
}

// revoke ends the scheduled grant of the request a.RequestID, for the
// Revoke button. It takes rights away only, but it passes the same checks
// as every answer: the caller checked the user; here the grant must exist
// and the message must be its own. A grant that has ended is unknown.
func (c *Core) revoke(a Answer) error {
	now := c.now()
	c.sweepGrants(now)
	i := slices.IndexFunc(c.grants, func(g *grant) bool { return g.audited() && g.reqID == a.RequestID })
	if i < 0 {
		return ErrUnknownRequest
	}
	g := c.grants[i]
	if g.msg == "" || a.Message != g.msg || !ownMessage(g.each, a) {
		return ErrWrongMessage
	}
	if !g.mayEnd(a.UserID) {
		return ErrNotRowApprover
	}
	g.revokedBy = a.UserID
	c.queueEnded(c.endWhere(func(x *grant) audit.EndCause {
		if x == g {
			return audit.EndRevoked
		}
		return ""
	}))
	return nil
}

// RevokeAll ends every grant at once, of every client and kind: the
// grants of "Approve N min" and of sealtap ssh-grant, the scheduled grants,
// the login pre-approvals, the standing grants and the renewals that
// wait. It is the emergency stop of sealtap revoke --all and of the "Revoke
// all" button (DESIGN.md section 8): since a restart keeps scheduled and
// standing grants, a restart is no stop any more. Each scheduled or
// standing grant gets its grant_ended entry with cause revoked, through
// the function of OnGrantEnded, and its message loses the Revoke button.
// A window grant has no entry. A request that waits for a tap still waits,
// but an approval from before this call starts no grant after it. It
// returns how many grants ended, after the function of OnGrantEnded got
// every entry.
func (c *Core) RevokeAll() int {
	c.mu.Lock()
	c.revokedAt = c.decisions
	n := 0
	c.queueEnded(c.endWhere(func(*grant) audit.EndCause {
		n++
		return audit.EndRevoked
	}))
	c.mu.Unlock()
	c.deliverEnded()
	return n
}

// CancelGrant ends the scheduled or standing grant id of client at the client's
// request, without a tap. It returns the audit entry, which the caller
// writes; the entry of a renewal that waits goes to OnGrantEnded. It reports false for an ID that no grant of client has, and the
// answer is the same for the ID of another client: a client learns
// nothing about the grants of others.
func (c *Core) CancelGrant(client, id string) (audit.GrantEnded, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepGrants(c.now()) // a grant past its end is gone
	ended := c.endWhere(func(g *grant) audit.EndCause {
		if g.audited() && g.client == client && g.id == id {
			return audit.EndCancelled
		}
		return ""
	})
	if len(ended) == 0 {
		return audit.GrantEnded{}, false
	}
	// A renewal that waits ended with it: its entry goes the usual way.
	c.queueEnded(ended[1:])
	return ended[0], true
}

// granted reports whether a grant of "Approve N min" or of sealtap
// ssh-grant with the scope k is valid now.
func (c *Core) granted(k grantKey, now moment) bool {
	return slices.ContainsFunc(c.grants, func(g *grant) bool {
		return g.kind == kindWindow && g.covers(k.client, k.ref, k.hostKey, k.user) && g.live(now)
	})
}

// addWindowGrant adds the grant with the scope k, or makes the end of the
// grant with the same scope later: a second tap for the same scope keeps
// the later end. Core.mu must be held.
func (c *Core) addWindowGrant(k grantKey, end moment) {
	for _, g := range c.grants {
		if g.kind == kindWindow && g.covers(k.client, k.ref, k.hostKey, k.user) && len(g.refs) == 1 {
			if g.end.mono.Before(end.mono) {
				g.end = end
			}
			return
		}
	}
	g := &grant{kind: kindWindow, client: k.client, refs: []ref{k.ref}, user: k.user, end: end, uses: noLimit}
	if k.hostKey != "" {
		g.hostKeys = []string{k.hostKey}
	}
	c.grants = append(c.grants, g)
}

// scheduledCount returns how many scheduled grants client has. Core.mu
// must be held.
func (c *Core) scheduledCount(client string) int {
	n := 0
	for _, g := range c.grants {
		if g.scheduled() && g.client == client {
			n++
		}
	}
	return n
}

// standingCount returns how many standing grants client has. Core.mu must
// be held.
func (c *Core) standingCount(client string) int {
	n := 0
	for _, g := range c.grants {
		if g.standing() && !g.pendingRenewal() && g.client == client {
			n++
		}
	}
	return n
}

// findScheduled returns the scheduled grant that p uses now: of the same
// client, live, with a use left, and covering every item of p. A request
// that has an item outside one grant is not covered by it at all; grants
// are not mixed with each other or with other rules (DESIGN.md section 8).
// Of several, the one that ends first. Core.mu must be held.
func (c *Core) findScheduled(p *pending, now moment) *grant {
	if p.kind != audit.KindSecrets && p.kind != audit.KindSSHLogin && p.kind != audit.KindWebLogin || len(p.items) == 0 {
		return nil
	}
	var best *grant
	for _, g := range c.grants {
		if !g.scheduled() || g.uses < 1 || !g.live(now) {
			continue
		}
		// A login pre-approval covers the same origin only, and a login
		// request is covered by nothing else.
		if g.loginOrigin != p.origin || (p.kind == audit.KindWebLogin) != (g.loginOrigin != "") {
			continue
		}
		all := true
		for _, it := range p.items {
			if !g.covers(p.client, it.ref, p.hostKey, p.user) {
				all = false
				break
			}
		}
		if all && (best == nil || g.end.mono.Before(best.end.mono)) {
			best = g
		}
	}
	return best
}

// settle runs when the notice of a use of a scheduled grant has been
// tried, and the use counts: if it was the last use, the grant ends, with
// its entry in res, after the entries of the request. Core.mu is not held.
func (c *Core) settle(p *pending, res *Result) {
	if p.used == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	res.ended = append(res.ended, c.endWhere(func(g *grant) audit.EndCause {
		if g == p.used && g.uses < 1 {
			return audit.EndUsedUp
		}
		return ""
	})...)
}

// startScheduled starts the scheduled grant of r, at now. It does not
// start it when the end has passed, when a Deny or a RevokeAll came
// after the tap, or when the client has too many grants, or when the core has stopped (its
// grants were dropped already). Core.mu must be held.
func (c *Core) startScheduled(r *Result, now moment) {
	g := r.plan
	if g.loginOrigin != "" {
		// The time of a login pre-approval starts at the tap, not when
		// it was asked for: the person may take long to tap. It starts
		// at the tap, not here: the broker fetches the login between
		// the two, and on a slow host that takes many seconds (#190).
		// The end is counted from the tap on both clocks: a wall clock
		// that is set back during the fetch cannot make it later.
		tap := r.tap
		if tap.mono.IsZero() || tap.mono.After(now.mono) {
			tap = now
		}
		g.end = tap.add(LoginPreapproveTime)
		r.GrantFrom, r.GrantUntil = tap.wall, g.end.wall
	} else {
		// The end is an absolute time. Its monotonic reading is counted
		// from now, so a wall clock that is set back later cannot make it
		// later.
		g.end.mono = now.mono.Add(g.end.wall.Sub(now.wall))
	}
	if c.stopped {
		r.stopped = true
		return
	}
	c.sweepGrants(now)
	if !now.before(g.end) {
		return
	}
	if r.firstSeq <= c.revokedAt {
		return // every grant was ended (RevokeAll) after a tap that approved this one
	}
	if g.standing() {
		// A Deny of another request does not touch a standing grant
		// (DESIGN.md section 8).
		if c.standingCount(g.client) >= c.conf().Standing.MaxGrants {
			return
		}
	} else {
		if c.scheduledCount(g.client) >= c.conf().Preapprove.MaxGrants {
			return
		}
		for _, ref := range g.refs {
			if c.client(g.client).denied[ref] > r.seq {
				return // a Deny came after the tap
			}
		}
	}
	if g.standing() {
		g.warnAt = c.warnTime(g, now.wall)
		g.scanned = now.wall
		if g.start.After(g.scanned) {
			g.scanned = g.start
		}
	}
	c.grants = append(c.grants, g)
	r.live = true
	if r.msg != "" {
		g.msg, g.prompt, g.approved, g.approvedBy, g.each = r.msg, r.prompt, r.at, r.UserID, r.each
		if len(r.needs) == 1 && r.needs[0] > 1 {
			g.approvedAll = tapUsers(r.counted[0])
		}
		c.msgQueue = append(c.msgQueue, msgUpdate{msg: g.msg, prompt: g.prompt,
			ending: g.allApprovers(Ending{Answer: audit.AnswerApproveOnce, At: r.at, Revoke: true, By: c.shownIn(g.prompt.Chat, g.approvedBy)})})
	}
	c.wakeGrants()
}

// allApprovers adds to e every approver of g, when its request needed
// more than one approval (issue #266), so that its message keeps naming
// them all.
func (g *grant) allApprovers(e Ending) Ending {
	if len(g.approvedAll) > 1 {
		ids := slices.Clone(g.approvedAll)
		e.ApprovedBy, e.Need = &ids, len(ids)
	}
	return e
}
