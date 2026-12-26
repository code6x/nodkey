package approval

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// state is where a request is on its way to the person.
type state int

const (
	stateNew     state = iota // checked; no place yet
	stateQueued               // in the queue of its client
	stateAsking               // has a place; its message is about to be sent, or being sent
	stateWaiting              // its message waits for an answer, in Core.waiting
	stateDone                 // decided; result is set
	stateMerged               // an SSH login that waits for its merged request (merge.go)
	stateMerging              // a merged request, whose list may still grow
)

// errLeft is the error of a request that Decide left early, because the
// approver or OnWait panicked. No one gets its result.
var errLeft = errors.New("approval: the request ended in a panic")

// item is one secret or key of a request, with its rule.
type item struct {
	ref  ref
	rule config.Rule
	// through is the project secret that was asked for, when ref is the
	// [secret.*] entry whose rule it has. The project can make it strong.
	through ref
	// access is the [access.*] block of the row that gave rule, or "" for
	// a section in the old form.
	access string
	// approvers are the approvers of that row (config.Row.Approvers):
	// nil for every approver.
	approvers []int64
	// chat is the request chat of that row (config.Row.RequestChatID): a
	// supergroup, or 0 for private chats.
	chat int64
	// need is the number of different approvers whose taps the row needs
	// (config.Row.Need): 1, or its block's required_approvals.
	need int
}

// pending is one request inside Decide.
type pending struct {
	// cfg is the config that the checks of the request used (Core.conf at
	// the start of check).
	cfg      *config.Broker
	id, code string
	client   string
	kind     audit.Kind
	// access is the [access.*] block of the row of the key or the login
	// of the request, for the message; "" for the old form.
	access  string
	items   []item // the secrets, or the one key
	subject audit.Subject
	claim   Claim
	// labels are the texts of the message for the names in
	// subject.Secrets, in the same order: the name, and for a project
	// secret its rule and the end of its ID.
	labels []string

	hostKey       string     // KindSSHLogin: the host key in SSH wire form
	user          string     // KindSSHLogin, KindSSHGrant: the remote user
	grantHostKeys []string   // KindSSHGrant: the host keys of the hosts, in SSH wire form
	pin           config.Pin // KindPair: the pin of the new client
	grantEnds     moment     // KindSSHGrant: when its grants end
	plan          *grant     // KindPreapprove: the grant that an approval starts
	origin        string     // KindWebLogin, and a login pre-approval: the claimed https origin
	login         *LoginPrompt

	start, deadline moment
	once            bool // the message has "Approve once"
	windowMinutes   int  // the message has "Approve N min" with this N; 0: no
	notify          bool // a "never ask" rule with notify allowed it
	noTap           bool // Request.NoTap: deny when nothing covers the request

	// used is the scheduled grant that allowed p, and whose use p took.
	// preCounted says that p counts in clientState.preapproving.
	used       *grant
	preCounted bool

	// counted holds the uses of "never ask" rules that begin counted for
	// p, so that notify can take them back. Under Core.mu.
	counted []countedUse

	// parts are the parts of the request, by approvers (parts.go): one
	// message each. Decide makes them after the checks.
	parts []*part

	// merged is set for a merged request, and in for a login in one
	// (merge.go). gone are the short codes of the logins in the message
	// that an approval came too late for.
	merged *merging
	in     *pending
	gone   string

	// Under Core.mu:
	stale   func() bool // Request.Paused
	halted  bool        // Pause came while p was in Decide: it ends with a deny
	stopAsk func()      // ends the Ask calls of p, or nil before them
	state   state
	result  *Result
	ready   chan struct{} // closed when the request leaves the queue
	poke    chan struct{} // wakes the request in the queue to look again
	done    chan struct{} // closed when an answer has decided the request
}

// grantKey returns the scope of a grant for the item it of p.
func (p *pending) grantKey(it item) grantKey {
	return grantKey{client: p.client, ref: it.ref, hostKey: p.hostKey, user: p.user}
}

// newGrants returns the scopes of the grants that an approve_window answer
// to p makes: one for each secret, the one host key of an SSH login, or
// each host key of each host of an SSH grant.
func (p *pending) newGrants() []grantKey {
	if p.kind == audit.KindSSHGrant {
		keys := make([]grantKey, 0, len(p.grantHostKeys))
		for _, hk := range p.grantHostKeys {
			keys = append(keys, grantKey{client: p.client, ref: p.items[0].ref, hostKey: hk, user: p.user})
		}
		return keys
	}
	keys := make([]grantKey, 0, len(p.items))
	for _, it := range p.items {
		keys = append(keys, p.grantKey(it))
	}
	return keys
}

// partPrompt returns the prompt of the part i of p: its secrets, its
// approvers and its buttons, and every part of the request, so each
// message shows the whole request.
func (p *pending) partPrompt(now moment, i int) Prompt {
	pr := p.basePrompt(now)
	pt := p.parts[i]
	pr.Approvers = slices.Clone(pt.approvers)
	if pt.need > 1 {
		pr.Need = pt.need
	}
	if pt.chat != 0 || pt.need > 1 {
		pr.Chat = pt.chat
		for _, id := range pt.approvers {
			pr.ApproverNames = append(pr.ApproverNames, p.cfg.Telegram.ApproverName(id))
		}
	}
	pr.Once, pr.WindowMinutes = pt.once, pt.windowMinutes
	if len(p.parts) > 1 {
		if labels := p.partLabels(pt); len(labels) > 0 {
			pr.Secrets = labels
		}
		pr.Part, pr.Parts = i+1, p.partInfos()
	}
	return pr
}

// basePrompt returns the prompt of p as one message.
func (p *pending) basePrompt(now moment) Prompt {
	left := now.until(p.deadline)
	pr := Prompt{
		RequestID:     p.id,
		ShortCode:     p.code,
		Kind:          p.kind,
		Client:        p.client,
		Secrets:       slices.Clone(p.labels),
		Key:           p.subject.Key,
		Hosts:         slices.Clone(p.subject.Hosts),
		HostKey:       p.subject.HostKey,
		RemoteUser:    p.subject.RemoteUser,
		Access:        p.access,
		Strong:        p.warnings(),
		Claim:         p.claim,
		Expires:       now.wall.Add(left),
		TimeLeft:      left,
		Once:          p.once,
		WindowMinutes: p.windowMinutes,
	}
	if p.kind == audit.KindPair {
		pr.ClientPin = p.pin.String()
	}
	if p.kind == audit.KindSSHGrant {
		pr.GrantEnds = p.grantEnds.wall
	}
	if p.merged != nil {
		p.showMerged(&pr)
	}
	if p.login != nil {
		l := *p.login
		pr.Login = &l
	}
	if p.kind.IsPreapprove() && p.login != nil {
		// A login pre-approval has no span: its end comes from the tap.
		pr.Uses = p.plan.uses
	} else if p.kind.IsPreapprove() {
		loc := now.wall.Location()
		pr.Uses, pr.From, pr.Until = p.plan.uses, p.plan.start.In(loc), p.plan.end.wall.In(loc)
		if p.kind == audit.KindStanding {
			pr.Uses, pr.Windows = p.plan.perWindow, slices.Clone(p.subject.Windows)
		}
	}
	return pr
}

// notice returns the prompt of a notice: no buttons and no expiry.
func (p *pending) notice(now moment) Prompt {
	pr := p.basePrompt(now) // one notice with every secret, never in parts
	pr.Expires, pr.TimeLeft, pr.Once, pr.WindowMinutes = time.Time{}, 0, false, 0
	if p.used != nil {
		pr.Via = audit.ViaScheduled
	}
	return pr
}

// Decide decides the request r. It returns at once when a check fails, a
// limit denies it, or grants and "never ask" rules allow it. Otherwise it
// shows the request to the person and returns when the person answered,
// the request expired, ctx ended, or the approver stopped. ctx belongs to
// the client's connection: when the client hangs up, the request is
// cancelled.
//
// The result is never nil. If the approver or r.OnWait panics, Decide
// frees what the request holds, and the panic goes on.
func (c *Core) Decide(ctx context.Context, r *Request) *Result {
	p := &pending{start: c.now(), ready: make(chan struct{}), poke: make(chan struct{}, 1), done: make(chan struct{})}
	if err := c.register(p); err != nil {
		return &Result{Cause: audit.CauseError, Err: err, at: p.start.wall}
	}
	defer c.leave(p)
	if r == nil {
		return c.denied(p, audit.CauseNotAllowed)
	}
	p.stale = r.Paused
	if !c.check(r, p) || (r.NoTap && p.kind != audit.KindWebLogin) {
		return c.denied(p, audit.CauseNotAllowed)
	}
	p.deadline = p.start.add(timeout(p.cfg, r.Kind))
	p.makeParts()
	p.planParts()
	p.noTap = r.NoTap
	if p.kind == audit.KindPair {
		// After the end of the pairing, an approval would add nothing.
		p.deadline = earlier(p.deadline, moment{mono: p.start.mono.Add(r.NotAfter.Sub(p.start.wall)), wall: r.NotAfter})
	}
	if p.kind == audit.KindSSHGrant {
		// Its grants end at a fixed time. After it, an approval would
		// grant nothing, so the request ends then too.
		p.deadline = earlier(p.deadline, p.grantEnds)
	}
	if p.kind.IsPreapprove() {
		// Its grant ends at a fixed time, as an SSH grant's do: after it,
		// an approval would grant nothing. A login pre-approval has no
		// fixed end: its time starts at the tap.
		if p.login == nil {
			end := p.plan.end.wall
			p.deadline = earlier(p.deadline, moment{mono: p.start.mono.Add(end.Sub(p.start.wall)), wall: end})
		}
		if err := c.makeGrantID(p); err != nil {
			res := c.denied(p, audit.CauseError)
			res.Err = err
			return res
		}
	}
	if ctx.Err() != nil {
		return c.denied(p, audit.CauseCancelled)
	}
	if res := c.begin(p); res != nil {
		if res.Allowed && p.notify {
			return c.notify(ctx, p, res)
		}
		return res
	}
	if r.OnWait != nil {
		r.OnWait(p.code)
	}
	if p.in != nil {
		return c.waitMerged(ctx, p)
	}
	if res := c.waitQueue(ctx, p); res != nil {
		return res
	}
	return c.ask(ctx, p)
}

// leave runs when Decide returns, also when the approver or OnWait panics.
// It frees the request ID and the short code of p, and what p still holds:
// its place in the queue, its place for a message, or its place in the
// waiting list. After a normal return, p holds none of them.
func (c *Core) leave(p *pending) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.ids, p.id)
	delete(c.codes, p.code)
	if p.preCounted {
		if p.kind == audit.KindStanding {
			c.client(p.client).standingPending--
		} else {
			c.client(p.client).preapproving--
		}
	}
	switch p.state {
	case stateQueued:
		// A request in parts at the head of the queue may have held back
		// a smaller one behind it: let it go now.
		cs := c.client(p.client)
		cs.remove(p)
		c.dispatch(cs, c.now())
	case stateWaiting:
		delete(c.waiting, p.id)
		fallthrough
	case stateAsking:
		cs := c.client(p.client)
		cs.releaseN(p.places())
		c.dispatch(cs, c.now())
	case stateMerged, stateMerging:
	default:
		return
	}
	c.finish(p, c.failed(p, errLeft))
}

// begin decides what happens to p next. It returns the result if p is
// decided at once. Otherwise p has a place for its message (stateAsking),
// it waits in the queue (stateQueued), or it shares a message with other
// logins (stateMerged).
func (c *Core) begin(p *pending) *Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused || p.halted || (p.stale != nil && p.stale()) {
		return c.denied(p, audit.CausePaused)
	}
	now := c.now()
	c.sweepGrants(now)
	cs := c.client(p.client)
	if p.kind.IsPreapprove() {
		// The grants that are approved and not ended, and the requests
		// that wait for a tap (StartGrants checks the first again).
		if p.kind == audit.KindStanding {
			if c.standingCount(p.client)+cs.standingPending >= c.conf().Standing.MaxGrants {
				return c.denied(p, audit.CauseLimit)
			}
			cs.standingPending++
		} else {
			if c.scheduledCount(p.client)+cs.preapproving >= c.conf().Preapprove.MaxGrants {
				return c.denied(p, audit.CauseLimit)
			}
			cs.preapproving++
		}
		p.preCounted = true
	}
	if vias, ok := c.covered(p, now); ok {
		notify := false
		for i, it := range p.items {
			notify = notify || (vias[i] == audit.ViaNeverRule && it.rule.Notify)
		}
		if notify {
			// Each use sends a notice. Without a limit, one client could
			// fill the phone and use up Telegram's limits for the chat.
			if cs.notices.recent(now.mono) >= MaxNoticesPerMinute {
				return c.denied(p, audit.CauseLimit)
			}
			cs.notices = cs.notices.add(now.mono, MaxNoticesPerMinute)
		}
		// The uses count now, under the lock, so requests at the same
		// time cannot pass max_per_day. If the approver's limit stops the
		// notice, notify takes them back.
		for i, it := range p.items {
			if vias[i] == audit.ViaNeverRule {
				k := useKey{p.client, it.ref}
				c.uses[k] = c.uses[k].add(useDay(it.rule, now.wall))
				p.counted = append(p.counted, countedUse{key: k, day: c.uses[k].day})
			}
		}
		p.notify = notify
		res := c.newResult(p)
		res.Allowed = true
		res.vias = vias
		return res
	}
	// A strong key always asks, also when a grant of the [secret.*] entry of
	// a secret in a strong project would cover it.
	if g := c.findScheduled(p, now); g != nil && !p.strong() {
		// Each use of a scheduled grant sends a notice, as a use of a
		// "never ask" rule does, and counts toward the same limit. A use
		// that the limit stops is not taken.
		if cs.notices.recent(now.mono) >= MaxNoticesPerMinute {
			return c.denied(p, audit.CauseLimit)
		}
		cs.notices = cs.notices.add(now.mono, MaxNoticesPerMinute)
		g.uses--
		p.used, p.notify = g, true
		res := c.newResult(p)
		res.Allowed = true
		res.usedID = g.id
		res.vias = make([]audit.Via, len(p.items))
		for i := range res.vias {
			res.vias[i] = audit.ViaScheduled
		}
		return res
	}
	if p.noTap {
		// Nothing covers it, and the client asked for no tap: no message.
		return c.denied(p, audit.CauseNoTap)
	}
	if !c.stopped && !cs.isPaused(p.items, now) && p.mayMerge() && c.merge(p) {
		return nil
	}
	return c.place(p, now)
}

// place gives p, which needs a tap, a place for its message (stateAsking)
// or one in the queue (stateQueued). It returns the result if p is denied
// instead. Core.mu must be held.
func (c *Core) place(p *pending, now moment) *Result {
	cs := c.client(p.client)
	if c.stopped {
		return c.failed(p, ErrStopped)
	}
	if cs.isPaused(p.items, now) || p.places() > MaxParts {
		// A request in more parts than may wait at once could never go
		// out: it is denied at once.
		return c.denied(p, audit.CauseLimit)
	}
	c.dispatch(cs, now) // so the queue keeps its order
	switch {
	case len(cs.queue) == 0 && cs.canSendN(now, p.places()):
		cs.reserveN(now, p.places())
		p.state = stateAsking
	case len(cs.queue) < MaxQueued && now.until(p.deadline) >= MinTimeLeft:
		cs.queue = append(cs.queue, p)
		p.state = stateQueued
	default:
		// The queue is full, or the request could never leave it in time.
		return c.denied(p, audit.CauseLimit)
	}
	return nil
}

// waitQueue waits while p is in the queue. It returns nil when p has a
// place for its message, or the result that ended p.
func (c *Core) waitQueue(ctx context.Context, p *pending) *Result {
	for {
		res, wake, queued := c.queueLook(ctx, p)
		if !queued {
			return res
		}
		t := c.clock.TimerAt(wake)
		select {
		case <-p.ready:
		case <-p.poke:
		case <-t.C():
		case <-ctx.Done():
		case <-c.stopCtx.Done():
		}
		t.Stop()
	}
}

// queueLook looks at p, which was in the queue. It returns the result that
// ended p, or nil when p has a place, or, when p still waits, the time on
// the monotonic clock to look again.
func (c *Core) queueLook(ctx context.Context, p *pending) (res *Result, wake time.Time, queued bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	cs := c.client(p.client)
	if p.state == stateQueued {
		// The minute of the rate limit may have moved on.
		c.dispatch(cs, now)
	}
	switch p.state {
	case stateDone:
		return p.result, time.Time{}, false
	case stateAsking:
		if ctx.Err() == nil && !c.stopped && !p.halted {
			return nil, time.Time{}, false
		}
		// It got a place, but it ends now: give the place back.
		cs.releaseN(p.places())
		c.dispatch(cs, now)
		return c.finish(p, c.ended(ctx, p)), time.Time{}, false
	}
	switch {
	case ctx.Err() != nil || c.stopped:
		cs.remove(p)
		c.dispatch(cs, now) // a request behind p may fit now
		return c.finish(p, c.ended(ctx, p)), time.Time{}, false
	case now.until(p.deadline) < MinTimeLeft:
		cs.remove(p)
		c.dispatch(cs, now)
		return c.finish(p, c.denied(p, audit.CauseLimit)), time.Time{}, false
	}
	// Look again when less than MinTimeLeft is left: with exactly
	// MinTimeLeft, p may still leave the queue. A timer can only follow
	// the monotonic clock; if the wall clock ends p first, the next look
	// finds it.
	wake = p.deadline.mono.Add(-MinTimeLeft + time.Nanosecond)
	if at, limited := cs.rateFreeN(now, p.places()); limited && at.Before(wake) {
		wake = at
	}
	return nil, wake, true
}

// ask sends the message of p, which has a place, and waits for the
// answer.
func (c *Core) ask(ctx context.Context, p *pending) *Result {
	prompts, res := c.beforeAsk(ctx, p)
	if res != nil {
		return res
	}
	actx, cancel := c.callContext(ctx, prompts[0].TimeLeft)
	c.mu.Lock()
	p.stopAsk = cancel
	if p.halted { // a pause came since beforeAsk
		cancel()
	}
	c.mu.Unlock()
	shown, errs := c.askAll(actx, prompts)
	cancel()
	if res = c.afterAsk(ctx, p, prompts, shown, errs); res == nil {
		res = c.wait(ctx, p)
	}
	// The entries of the grants that a Deny ended come first: the messages
	// must not say "Denied" while a crash can still bring a grant back.
	c.deliverEnded()
	c.endAll(ctx, p, res)
	res.asked = p.parts[0].msg
	if first := p.parts[0]; first.msg != "" && res.plan != nil {
		// The grant keeps the message of the first part, with a Revoke
		// button, once it starts (startScheduled).
		res.msg, res.prompt, res.each = first.msg, first.prompt, first.each
	}
	return res
}

// askAll sends the messages of all prompts at the same time: the parts
// of one request go out together. A message that the approver does not
// name is an error. If Ask panics, the panic goes on in the caller, so
// that Decide frees what the request holds.
func (c *Core) askAll(ctx context.Context, prompts []Prompt) ([]Shown, []error) {
	shown := make([]Shown, len(prompts))
	errs := make([]error, len(prompts))
	one := func(i int) {
		shown[i], errs[i] = c.approver.Ask(ctx, prompts[i])
		if errs[i] == nil && shown[i].ID == "" {
			errs[i] = errors.New("approval: the approver did not name the message it sent")
		}
	}
	if len(prompts) == 1 {
		one(0)
		return shown, errs
	}
	var wg sync.WaitGroup
	panics := make([]any, len(prompts))
	for i := range prompts {
		wg.Go(func() {
			defer func() { panics[i] = recover() }()
			one(i)
		})
	}
	wg.Wait()
	for _, v := range panics {
		if v != nil {
			panic(v)
		}
	}
	return shown, errs
}

// endAll updates every message of p after p ended, all at the same time.
func (c *Core) endAll(ctx context.Context, p *pending, res *Result) {
	var sent []*part
	for _, pt := range p.parts {
		if pt.msg != "" {
			sent = append(sent, pt)
		}
	}
	if len(sent) == 1 {
		c.end(ctx, p, sent[0], res)
		return
	}
	var wg sync.WaitGroup
	for _, pt := range sent {
		wg.Go(func() {
			defer func() {
				if v := recover(); v != nil {
					c.logger.LogAttrs(ctx, slog.LevelError, "approval: the approver panicked while it updated a message",
						slog.String("request_id", p.id), slog.Any("panic", v))
				}
			}()
			c.end(ctx, p, pt, res)
		})
	}
	wg.Wait()
}

// beforeAsk checks, just before the message goes out, that the person can
// still answer it: the time is not up, the client has not hung up, and
// answers can come. Then it returns the prompt. Otherwise it gives the
// place back and ends p without a message.
func (c *Core) beforeAsk(ctx context.Context, p *pending) ([]Prompt, *Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	var res *Result
	switch {
	case ctx.Err() != nil || c.stopped || p.halted:
		res = c.ended(ctx, p)
	case !now.before(p.deadline):
		res = c.denied(p, audit.CauseExpired)
	case p.cfg != c.conf() && !sameApprovers(c.conf(), p):
		// A reload changed its approvers before its messages went out.
		res = c.denied(p, audit.CauseConfigChanged)
	default:
		if p.merged != nil {
			p.trimMerged()
			if len(p.merged.members) == 0 {
				// Every client hung up, a moment before it ended p.
				res = c.denied(p, audit.CauseCancelled)
				break
			}
		}
		prompts := make([]Prompt, len(p.parts))
		for i := range p.parts {
			prompts[i] = p.partPrompt(now, i)
		}
		return prompts, nil
	}
	cs := c.client(p.client)
	cs.releaseN(p.places())
	c.dispatch(cs, now)
	return nil, c.finish(p, res)
}

// afterAsk records the messages that Ask sent, and puts p in the waiting
// list. It returns the result instead if Ask failed for any part (a part
// that reached none of its approvers denies the request), or if p ended
// while its messages were being sent.
func (c *Core) afterAsk(ctx context.Context, p *pending, prompts []Prompt, shown []Shown, errs []error) *Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.merged != nil {
		close(p.merged.sent)
	}
	var err error
	for i, pt := range p.parts {
		if errs[i] != nil {
			err = cmp.Or(err, errs[i])
			continue
		}
		s := shown[i]
		pt.msg, pt.text, pt.sendFailed, pt.each = s.ID, s.Text, slices.Clone(s.Failed), maps.Clone(s.Each)
		pt.prompt = prompts[i]
	}
	now := c.now()
	var res *Result
	switch {
	case p.halted && ctx.Err() == nil:
		// A pause came, and ended Ask when it was still sending.
		res = c.denied(p, audit.CausePaused)
	case err != nil:
		// A part has no message, or none that the core knows. The
		// messages of the other parts get the result.
		res = c.failed(p, err)
	case p.tooFewReached() != nil:
		// A part whose message reached fewer approvers than it needs can
		// never pass (issue #266).
		res = c.failed(p, p.tooFewReached())
	case ctx.Err() != nil || c.stopped || p.halted:
		res = c.ended(ctx, p)
	case !now.before(p.deadline):
		res = c.denied(p, audit.CauseExpired)
	case p.cfg != c.conf() && !sameApprovers(c.conf(), p):
		// A reload changed its approvers while its messages went out.
		res = c.denied(p, audit.CauseConfigChanged)
	default:
		p.state = stateWaiting
		c.waiting[p.id] = p
		return nil
	}
	cs := c.client(p.client)
	cs.releaseN(p.places())
	c.dispatch(cs, now)
	return c.finish(p, res)
}

// wait waits until an answer decides p, p expires, ctx ends, or the
// approver stops.
func (c *Core) wait(ctx context.Context, p *pending) *Result {
	t := c.clock.TimerAt(p.deadline.mono)
	defer func() { t.Stop() }()
	for {
		select {
		case <-p.done:
		case <-t.C():
		case <-ctx.Done():
		case <-c.stopCtx.Done():
		}
		if res := c.waitLook(ctx, p); res != nil {
			return res
		}
		// The timer fired before the deadline. Wait on.
		t.Stop()
		t = c.clock.TimerAt(p.deadline.mono)
	}
}

// waitLook ends p if it has expired, its client hung up, or the approver
// stopped. It returns the result of p, or nil if p still waits. Taking p
// out of the waiting list decides it: no answer can count after this.
func (c *Core) waitLook(ctx context.Context, p *pending) *Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.state != stateWaiting {
		return p.result // an answer came first
	}
	now := c.now()
	var res *Result
	switch {
	case ctx.Err() != nil || c.stopped:
		res = c.ended(ctx, p)
	case !now.before(p.deadline):
		res = c.denied(p, audit.CauseExpired)
	default:
		return nil
	}
	delete(c.waiting, p.id)
	cs := c.client(p.client)
	cs.releaseN(p.places())
	c.dispatch(cs, now)
	return c.finish(p, res)
}

// Answer passes the person's answer to the core. The approver calls it
// for each button press. The answer counts only if all of these are true
// (DESIGN.md section 7):
//
//   - it is from an approver: a.UserID is in cfg.Telegram.Approvers() (with [ntfy]: 0);
//   - the request a.RequestID waits for an answer;
//   - it is on the request's own message;
//   - the request has not expired, on either clock;
//   - the request offers that button.
//
// Taking the request out of the waiting list and deciding it is one step
// under one lock, so the first valid answer wins and no second answer can
// count. Answer returns nil when the answer counted. Otherwise it returns
// why not, and the answer changed nothing:
//
//   - ErrTooEarly: the message of the request is still being sent. The
//     approver must leave the message as it is, so the person can tap
//     again.
//   - ErrUnknownRequest: no request with this ID is in progress. Only then
//     should the approver mark the message as expired.
//   - ErrNotApprover, ErrWrongMessage, ErrExpired, ErrNotAllowed or
//     ErrStopped.
func (c *Core) Answer(a Answer) error {
	if a.Action == audit.AnswerRenew {
		return c.renew(a) // it writes an entry, so it takes the lock itself
	}
	err := c.answer(a)
	if a.Action == audit.AnswerDeny || a.Action == audit.AnswerRevoke {
		// The grants that it ended: their entries are written before the
		// phone gets its answer.
		c.deliverEnded()
	}
	return err
}

// answer is Answer for every button but Renew.
func (c *Core) answer(a Answer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return ErrStopped
	}
	if !c.fromApprover(a) {
		return ErrNotApprover
	}
	if a.Action == audit.AnswerRevoke {
		return c.revoke(a)
	}
	p := c.waiting[a.RequestID]
	if p == nil {
		if q := c.ids[a.RequestID]; q != nil && q.state == stateAsking {
			return ErrTooEarly
		}
		return ErrUnknownRequest
	}
	i, pt := p.partOf(a.Message)
	if pt == nil || !ownMessage(pt.each, a) {
		return ErrWrongMessage
	}
	if !pt.allows(a.UserID) {
		// An approver of the broker, but not of this part's rows.
		return p.partError(i, ErrNotRowApprover)
	}
	now := c.now()
	if !now.before(p.deadline) {
		return ErrExpired
	}
	tap := partTap{userID: a.UserID, answer: a.Action, at: now}
	asked := a // with the button that was tapped
	switch a.Action {
	case audit.AnswerApproveOnce:
		if !pt.once {
			return ErrNotAllowed
		}
	case AnswerConfirm:
		if !pt.once || !p.strong() {
			return ErrNotAllowed
		}
		a.Action, tap.answer = audit.AnswerApproveOnce, audit.AnswerApproveOnce
	case audit.AnswerApproveWindow:
		if pt.windowMinutes < 1 || p.strong() {
			return ErrNotAllowed
		}
		tap.windowMinutes = pt.windowMinutes
	case audit.AnswerDeny:
		// A Deny on any message denies the whole request, also on the
		// message of a part that is approved.
	default:
		return ErrNotAllowed
	}
	if a.Action != audit.AnswerDeny {
		if pt.need > 1 && pt.tappedBy(a.UserID) {
			// The same person counts once (issue #266): the first
			// approval stays, also when this tap chose another button.
			return p.partError(i, ErrAlreadyCounted)
		}
		if len(pt.approvals) > 0 && (pt.approved() || pt.tappedBy(a.UserID)) {
			// A late tap for this part: it changes nothing, so a later
			// tap never makes a window that the deciding approver did
			// not choose.
			d := &DecidedError{By: c.shownOn(pt, pt.approvals[0].userID)}
			if pt.need > 1 {
				d.All = pt.approvedBy()
			}
			return p.partError(i, d)
		}
		if p.strong() && !pt.confirmed(asked, now) {
			return ErrConfirm
		}
		c.decisions++
		tap.seq = c.decisions
		pt.approvals = append(pt.approvals, tap)
		if !pt.approved() {
			// The part needs approvals by more approvers.
			return &CountedError{Count: len(pt.approvals), Need: pt.need}
		}
		if !p.allApproved() {
			return ErrPartApproved
		}
	}
	res := c.newResult(p)
	res.Answer = a.Action
	res.UserID = a.UserID
	res.ChatID = pt.chat
	res.Channel = c.channel()
	res.part = i
	if a.Action != audit.AnswerDeny && pt.need > 1 {
		// What all the approvals of the part give (part.result), also
		// for a deny after a stale approval. A time that starts at the
		// tap, as the one minute of a login pre-approval, starts at the
		// first approval: a later tap never makes it longer.
		res.Answer, res.WindowMinutes, _, _ = pt.result()
		res.tap = pt.approvals[0].at
	}
	switch {
	case a.Action == audit.AnswerDeny:
		res.Cause = audit.CauseApprover
	case (len(p.parts) > 1 || pt.need > 1) && c.staleApproval(p):
		// A Deny of another request for a secret of an approved part came
		// after that part's first tap: the pause after it covers this
		// request.
		res.Cause = audit.CauseLimit
	default:
		res.Allowed = true
		if pt.need < 2 {
			res.WindowMinutes = tap.windowMinutes
		}
		c.approveParts(p, res)
	}

	// The answer decides the request: take it out.
	delete(c.waiting, p.id)
	if a.Action == audit.AnswerDeny {
		c.decisions++
	}
	res.seq = c.decisions
	res.firstSeq = res.seq
	for _, pt := range p.parts {
		if len(pt.approvals) > 0 {
			res.firstSeq = min(res.firstSeq, pt.approvals[0].seq)
		}
	}
	cs := c.client(p.client)
	cs.releaseN(p.places())
	c.finish(p, res)
	if a.Action == audit.AnswerDeny {
		c.deny(cs, p, now, res.seq)
	}
	c.dispatch(cs, now)
	close(p.done)
	return nil
}

// ownMessage reports whether a is on the message of the user who tapped:
// with more than one approver (each is set), the message that went to
// a.UserID; with one, the message of the request itself (Own is empty or
// the same).
func ownMessage(each map[int64]MessageID, a Answer) bool {
	if each == nil {
		return a.Own == "" || a.Own == a.Message
	}
	own := a.Own
	if own == "" {
		own = a.Message
	}
	m, ok := each[a.UserID]
	return ok && m != "" && m == own
}

// shownOn is shownBy for the message of the part pt: a message in a
// group chat always names who decided, as everyone in the group sees it,
// so "you" would be wrong there.
func (c *Core) shownOn(pt *part, id int64) int64 { return c.shownIn(pt.chat, id) }

// shownIn is shownBy for a message in the request chat chat (0 for a
// private chat).
func (c *Core) shownIn(chat, id int64) int64 {
	if chat != 0 {
		return id
	}
	return c.shownBy(id)
}

// end updates the message of the part pt of p after p ended.
func (c *Core) end(ctx context.Context, p *pending, pt *part, res *Result) {
	prompt := pt.prompt
	by := func(id int64) int64 { return c.shownOn(pt, id) }
	e := Ending{Answer: res.Answer, WindowMinutes: res.WindowMinutes, Cause: res.Cause, At: res.at, By: by(res.UserID),
		Gone: p.gone}
	if len(p.parts) > 1 {
		parts := slices.Clone(res.parts)
		for j := range parts {
			parts[j].By = by(parts[j].By)
		}
		e.Parts = &parts
		if res.Allowed && len(pt.approvals) > 0 {
			// The message of each part says how its own part was approved.
			t := pt.approvals[0]
			e.Answer, e.WindowMinutes, e.By = t.answer, t.windowMinutes, by(t.userID)
		}
	}
	if !res.Allowed && res.Answer != audit.AnswerDeny && slices.ContainsFunc(p.parts, func(x *part) bool { return x.need > 1 }) {
		// The approvals came, but the request was denied after them (a
		// Deny of the same secret came between them): the message says
		// denied, never approved.
		e.Answer, e.WindowMinutes, e.By = "", 0, 0
	}
	if pt.need > 1 {
		// Every message says who approved its part, also when the request
		// did not pass (issue #266).
		ids := pt.approvedBy()
		e.ApprovedBy, e.Need = &ids, pt.need
		if res.Allowed && pt.approved() {
			var end moment
			var last partTap
			e.Answer, e.WindowMinutes, end, last = pt.result()
			e.By = by(last.userID)
			if e.Answer == audit.AnswerApproveWindow && p.kind != audit.KindSSHGrant {
				e.GrantUntil = end.wall
			}
		}
	}
	// The client may have hung up, or the approver stopped polling; the
	// message must still show how the request ended.
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endTimeout)
	defer cancel()
	if err := c.approver.End(ectx, pt.msg, prompt, e); err != nil {
		c.logger.LogAttrs(ectx, slog.LevelWarn, "approval: cannot update the message of a request that ended",
			slog.String("request_id", p.id), slog.Any("error", err))
	}
}

// notify sends the notice of a use of a "never ask" rule or a scheduled
// grant. If the notice
// cannot be sent, the request is denied: notify = true promises that no
// use goes unseen (DESIGN.md section 12).
//
// If the approver's own limit stopped the notice (ErrLimit), nothing was
// sent, so the use did not happen: the cause is limit, as for the limit
// per client, and the use does not count for max_per_day. After any other
// error, or a hang-up, the notice may have gone out, so the use still
// counts: an unclear case keeps the stricter count, and the next use may
// ask the person.
func (c *Core) notify(ctx context.Context, p *pending, res *Result) *Result {
	now := c.now()
	nctx, cancel := c.callContext(ctx, now.until(p.deadline))
	err := c.approver.Notify(nctx, p.notice(now))
	cancel()
	out := res
	switch {
	case errors.Is(err, ErrLimit):
		c.uncount(p)
		return c.denied(p, audit.CauseLimit)
	case ctx.Err() != nil:
		out = c.denied(p, audit.CauseCancelled)
	case err != nil:
		out = c.failed(p, err)
	}
	// The use counts, also in a deny: the log must say so for the next
	// start. If it was the last, the grant ends.
	if p.used != nil && !out.Allowed {
		out.spentID = p.used.id
	}
	c.settle(p, out)
	return out
}

// makeGrantID gives the scheduled grant of p its ID.
func (c *Core) makeGrantID(p *pending) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, err := newID(c.random)
	p.plan.id = id
	return err
}

// approvePlan makes the grant that an approval of p starts (StartGrants),
// and tells res about it. Core.mu must be held.
func (c *Core) approvePlan(p *pending, res *Result) {
	res.Subject.GrantID = p.plan.id
	g := *p.plan
	g.reqID, g.code = p.id, p.code
	g.origin = res.Subject
	g.origin.Secrets = slices.Clone(res.Subject.Secrets)
	g.origin.Hosts = slices.Clone(res.Subject.Hosts)
	g.origin.Windows = slices.Clone(res.Subject.Windows)
	res.plan = &g
	if g.standing() {
		// Kept apart: the hash in the grant changes with each use.
		res.firstHash = g.tokenHash
	}
	res.GrantID = g.id
	res.scope = c.scopeDigest(p.cfg, g.client, g.refs, g.hostKeys)
	loc := c.clock.Wall().Location()
	if g.loginOrigin != "" {
		return // the end comes at the tap (startScheduled)
	}
	res.GrantFrom, res.GrantUntil = g.start.In(loc), g.end.wall.In(loc)
}

// uncount takes back the uses of "never ask" rules that begin counted for
// p.
func (c *Core) uncount(p *pending) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, u := range p.counted {
		c.uses[u.key] = c.uses[u.key].remove(u.day)
	}
	p.counted = nil
	if g := p.used; g != nil && slices.Contains(c.grants, g) {
		g.giveBackUse() // the use did not happen
	}
	p.used = nil
}

// newResult returns the result of p, not yet decided.
func (c *Core) newResult(p *pending) *Result {
	s := p.subject
	s.RequestID = p.id
	s.Secrets = slices.Clone(s.Secrets)
	s.ProjectSecrets = slices.Clone(s.ProjectSecrets)
	s.Access = slices.Clone(s.Access)
	s.Hosts = slices.Clone(s.Hosts)
	now := c.now()
	var text []string
	var notSent []int64
	var counted [][]partTap
	var needs []int
	var chats []int64
	var firsts [][]firstTap
	if p.strong() {
		s.Strong = p.strongNames()
		for _, pt := range p.parts {
			firsts = append(firsts, slices.Clone(pt.first))
		}
	}
	for _, pt := range p.parts {
		var taps []partTap
		if pt.need > 1 {
			taps = slices.Clone(pt.approvals)
		}
		counted, needs, chats = append(counted, taps), append(needs, pt.need), append(chats, pt.chat)
	}
	for i, pt := range p.parts {
		if pt.msg == "" {
			continue
		}
		t := pt.text
		if len(p.parts) > 1 {
			t = fmt.Sprintf("Part %d of %d:\n%s", i+1, len(p.parts), t)
		}
		text = append(text, t)
		notSent = append(notSent, pt.sendFailed...)
	}
	return &Result{
		RequestID:   p.id,
		ShortCode:   p.code,
		Message:     strings.Join(text, "\n\n"),
		Subject:     s,
		notSentTo:   notSent,
		parts:       p.partInfos(),
		partSecrets: p.allPartSecrets(),
		counted:     counted,
		firstTaps:   firsts,
		needs:       needs,
		chats:       chats,
		core:        c,
		cfg:         p.cfg,
		at:          now.wall,
		tap:         now,
	}
}

// denied returns a deny of p for cause.
func (c *Core) denied(p *pending, cause audit.Cause) *Result {
	res := c.newResult(p)
	res.Cause = cause
	return res
}

// failed returns a deny of p because the approver failed with err.
func (c *Core) failed(p *pending, err error) *Result {
	res := c.denied(p, audit.CauseError)
	res.ErrorCode = audit.CodeApproverFailed
	res.Err = err
	return res
}

// ended returns the deny of p when ctx ended, a pause came or the approver
// stopped.
func (c *Core) ended(ctx context.Context, p *pending) *Result {
	if ctx.Err() != nil {
		return c.denied(p, audit.CauseCancelled)
	}
	if p.halted {
		return c.denied(p, audit.CausePaused)
	}
	return c.failed(p, ErrStopped)
}

// finish records res as the end of p. Core.mu must be held.
func (c *Core) finish(p *pending, res *Result) *Result {
	p.state = stateDone
	p.result = res
	if p.merged != nil {
		c.finishMembers(p, res)
	}
	return res
}
