package approval

import (
	"context"
	"log/slog"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// Merged SSH logins (DESIGN.md section 7, "Merged SSH logins"): with
// merge_ssh_logins, logins of one client with one key that arrive within
// MergeWait share one message. The core makes a request of its own for
// that message, the merged request: it has its own ID, for the buttons,
// and the limits count it as one. The logins in it, its members, wait for
// it. Its list is closed after MergeWait, before the message can go out.
// When the merged request ends, each member ends the same way, with a
// result, grants and audit entries of its own.

const (
	// MergeWait is how long the first login waits for others.
	MergeWait = time.Second
	// MaxMerged is the most logins in one message.
	MaxMerged = config.MaxMergedLogins
	// MaxMergedClaim is the most UTF-16 code units of the claimed command
	// line of ssh, and of the claimed reason, of a login that shares a
	// message. The command lines of its parents do not count: the message
	// says how many it leaves out. With
	// MaxMerged, the whole list fits in one message of Telegram, so
	// nothing is cut (TestMergedFits in package telegram).
	MaxMergedClaim = 150
)

// MergedLogin is one login of a message for more than one.
type MergedLogin struct {
	ShortCode, Host, HostKey, RemoteUser string
	// Claim.Command is the command line of ssh alone, and LeftOut how many
	// command lines of its parents the message leaves out.
	Claim   Claim
	LeftOut int
}

// ownLine returns the claimed command line of ssh, without its parents.
func (c Claim) ownLine() string {
	if c.Parents > 0 {
		return c.SSH
	}
	return c.Command
}

// mergeKey names the logins that may share a message.
type mergeKey struct {
	client string
	ref    ref
}

// merging is the merged request of a pending, under Core.mu.
type merging struct {
	key mergeKey
	// members are the logins, in the order that they came. closed is true
	// once no login can join.
	members []*pending
	closed  bool
	full    chan struct{} // closed when MaxMerged logins are in
	// cancel ends the merged request; over is closed when it has ended and
	// its message shows the result.
	cancel context.CancelFunc
	over   chan struct{}
	// sent is closed when Ask has returned: then it is known whether the
	// message is out.
	sent chan struct{}
	// failed says that the approver panicked. It is set before over is
	// closed, and read only after that.
	failed bool
}

// mayMerge reports whether p, which needs a tap, may share a message: an
// SSH login whose own command line and reason are short, and never for a strong key.
func (p *pending) mayMerge() bool {
	units := func(s string) int { return len(utf16.Encode([]rune(s))) }
	return p.cfg.Telegram.MergeSSHLogins && p.cfg.Ntfy == nil && p.kind == audit.KindSSHLogin && !p.strong() &&
		len(p.items) == 1 && len(p.subject.Hosts) == 1 && p.claim.Vars == "" && p.claim.Dir == "" &&
		units(p.claim.ownLine()) <= MaxMergedClaim && units(p.claim.Reason) <= MaxMergedClaim
}

// count is how many requests of clients p stands for: 1, or the logins of a
// merged request that still wait. Core.mu must be held.
func (p *pending) count() int {
	if p.merged == nil {
		return 1
	}
	n := 0
	for _, m := range p.merged.members {
		if m.state != stateDone {
			n++
		}
	}
	return n
}

// merge puts p in the merged request that is open for its client and key,
// or in a new one. When it cannot make one, it returns false, and p gets a
// message of its own. Core.mu must be held.
func (c *Core) merge(p *pending) bool {
	key := mergeKey{client: p.client, ref: p.items[0].ref}
	if g := c.merges[key]; g != nil {
		// runMerged closes the list a moment after its time is over, so look
		// at the time here too.
		if g.merged.members[0].cfg == p.cfg && c.now().before(g.start.add(MergeWait)) {
			c.join(g, p)
			return true
		}
		c.closeMerge(g)
	}
	g := &pending{
		cfg: p.cfg, client: p.client, kind: p.kind, access: p.access, items: slices.Clone(p.items),
		subject: audit.Subject{Client: p.client, Kind: p.kind, Key: p.subject.Key},
		start:   p.start, deadline: p.deadline, once: p.once, windowMinutes: p.windowMinutes,
		ready: make(chan struct{}), poke: make(chan struct{}, 1), done: make(chan struct{}),
		state: stateMerging,
	}
	if c.registerLocked(g) != nil {
		return false
	}
	g.makeParts()
	ctx, cancel := context.WithCancel(context.Background())
	g.merged = &merging{key: key, full: make(chan struct{}), cancel: cancel, over: make(chan struct{}),
		sent: make(chan struct{})}
	c.merges[key] = g
	c.join(g, p)
	go c.runMerged(ctx, g)
	return true
}

// join adds p to the open merged request g. Core.mu must be held.
func (c *Core) join(g, p *pending) {
	p.state, p.in = stateMerged, g
	g.merged.members = append(g.merged.members, p)
	if len(g.merged.members) == MaxMerged {
		c.closeMerge(g)
		close(g.merged.full)
	}
}

// closeMerge closes the list of g. Core.mu must be held.
func (c *Core) closeMerge(g *pending) {
	g.merged.closed = true
	if c.merges[g.merged.key] == g {
		delete(c.merges, g.merged.key)
	}
}

// runMerged is Decide for the merged request g. It returns when g has
// ended and its message shows how. Its members wait for that, so it never
// outlives the requests of the clients.
func (c *Core) runMerged(ctx context.Context, g *pending) {
	defer close(g.merged.over)
	defer g.merged.cancel()
	defer func() {
		if recover() != nil {
			// Without a list, this panic would end Decide. So a login that g
			// approved panics in its own Decide (waitMerged) and gets nothing.
			// leave has denied the others.
			g.merged.failed = true
			c.logger.LogAttrs(ctx, slog.LevelError, "approval: the approver panicked; the merged requests are denied",
				slog.String("request_id", g.id), slog.String("where", panicPlace()))
		}
	}()
	defer c.leave(g)
	t := c.clock.TimerAt(g.start.mono.Add(MergeWait))
	select {
	case <-t.C():
	case <-g.merged.full:
	case <-ctx.Done():
	case <-c.stopCtx.Done():
	}
	t.Stop()
	if c.placeMerged(ctx, g) || c.waitQueue(ctx, g) != nil {
		return
	}
	c.ask(ctx, g)
}

// panicPlace names the function, the file and the line that panicked, for a
// deferred function that has recovered. The value of the panic is not
// logged: it could hold anything from the request.
func panicPlace() string {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for below := false; ; {
		f, more := frames.Next()
		if below && !strings.HasPrefix(f.Function, "runtime.") {
			return f.Function + " " + f.File + ":" + strconv.Itoa(f.Line)
		}
		below = below || f.Function == "runtime.gopanic"
		if !more {
			return "unknown"
		}
	}
}

// placeMerged closes the list of g and gives g a place for its message, or
// one in the queue. It reports whether g ended instead.
func (c *Core) placeMerged(ctx context.Context, g *pending) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeMerge(g)
	if g.state == stateDone {
		return true
	}
	var res *Result
	if ctx.Err() != nil {
		res = c.ended(ctx, g)
	} else {
		res = c.place(g, c.now())
	}
	if res != nil {
		c.finish(g, res)
	}
	return res != nil
}

// trimMerged drops the members of g that ended before the message is made,
// such as those whose client hung up. The message shows the others, and
// only they can get anything. Core.mu must be held.
func (g *pending) trimMerged() {
	g.merged.members = slices.DeleteFunc(g.merged.members, func(m *pending) bool { return m.state == stateDone })
}

// showMerged writes the members of g into its prompt: one login as in a
// message of its own, and more as a list.
func (g *pending) showMerged(pr *Prompt) {
	if ms := g.merged.members; len(ms) == 1 {
		s := ms[0].subject
		pr.ShortCode, pr.Hosts, pr.HostKey, pr.RemoteUser = ms[0].code, slices.Clone(s.Hosts), s.HostKey, s.RemoteUser
		pr.Claim = ms[0].claim
		return
	}
	for _, m := range g.merged.members {
		pr.Merged = append(pr.Merged, MergedLogin{
			ShortCode: m.code, Host: m.subject.Hosts[0], HostKey: m.subject.HostKey, RemoteUser: m.subject.RemoteUser,
			Claim:   Claim{Command: m.claim.ownLine(), Reason: m.claim.Reason, Vars: m.claim.Vars, Dir: m.claim.Dir},
			LeftOut: m.claim.Parents,
		})
	}
}

// finishMembers ends each member of g that still waits as res ended g.
// Core.mu must be held.
func (c *Core) finishMembers(g *pending, res *Result) {
	now := c.now()
	var gone []string
	for _, m := range g.merged.members {
		if m.state == stateDone {
			gone = append(gone, m.code)
			continue
		}
		m.parts = g.parts // the message and the approvals of g are those of m
		r := c.newResult(m)
		r.asked = g.parts[0].msg
		if res.Allowed && !now.before(m.deadline) {
			r.Cause = audit.CauseExpired
			gone = append(gone, m.code)
		} else {
			r.Allowed, r.Cause, r.ErrorCode, r.Err = res.Allowed, res.Cause, res.ErrorCode, res.Err
			r.Answer, r.UserID, r.Channel, r.ChatID = res.Answer, res.UserID, res.Channel, res.ChatID
			r.WindowMinutes, r.at, r.tap, r.seq, r.firstSeq = res.WindowMinutes, res.at, res.tap, res.seq, res.firstSeq
			if res.Allowed {
				c.approveParts(m, r)
			}
		}
		c.finish(m, r)
		close(m.done)
	}
	if res.Allowed {
		g.gone = strings.Join(gone, ", ")
	}
}

// waitMerged waits until the merged request of p has ended, or p expires,
// its client hung up, or the approver stopped. Then p has ended by itself:
// a later tap on the message gives it nothing.
func (c *Core) waitMerged(ctx context.Context, p *pending) *Result {
	t := c.clock.TimerAt(p.deadline.mono)
	defer func() { t.Stop() }()
	for {
		select {
		case <-p.done:
		case <-t.C():
		case <-ctx.Done():
		case <-c.stopCtx.Done():
		}
		if res, last := c.mergedLook(ctx, p); res != nil {
			c.noteShown(p, res)
			if last {
				<-p.in.merged.over // the message shows the result now
				if p.in.merged.failed && res.Allowed {
					panic("approval: the approver panicked after the approval of a merged request")
				}
			}
			return res
		}
		t.Stop()
		t = c.clock.TimerAt(p.deadline.mono)
	}
}

// mergedLook returns the result of p, or nil while it waits. last says
// that no member of its merged request waits any more. When the last one
// hung up, the merged request ends too.
func (c *Core) mergedLook(ctx context.Context, p *pending) (res *Result, last bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := p.in
	if p.state != stateDone {
		if pt := g.parts[0]; pt.msg != "" {
			p.parts = g.parts // for the audit log: the person saw p in this message
		}
		switch {
		case ctx.Err() != nil || c.stopped:
			res = c.ended(ctx, p)
		case !c.now().before(p.deadline):
			res = c.denied(p, audit.CauseExpired)
		default:
			return nil, false
		}
		c.finish(p, res)
	}
	last = !slices.ContainsFunc(g.merged.members, func(m *pending) bool { return m.state != stateDone })
	if last && ctx.Err() != nil {
		c.closeMerge(g) // a login whose client is there must not join it now
		g.merged.cancel()
	}
	return p.result, last
}

// noteShown puts the text of the message into res, the result of p, when p
// ended while the message was being sent: the person sees p in it, so the
// audit log must say so. It waits until that is known.
func (c *Core) noteShown(p *pending, res *Result) {
	if res.Message != "" {
		return
	}
	g := p.in
	c.mu.Lock()
	sending := g.state == stateAsking
	c.mu.Unlock()
	if sending {
		select {
		case <-g.merged.sent:
		case <-g.merged.over:
		}
	}
	// The message can also have gone out after p ended and before this look:
	// then its text is here now.
	c.mu.Lock()
	defer c.mu.Unlock()
	if pt := g.parts[0]; pt.msg != "" && slices.Contains(g.merged.members, p) {
		p.parts = g.parts
		r := c.newResult(p)
		res.Message, res.notSentTo, res.parts, res.partSecrets = r.Message, r.notSentTo, r.parts, r.partSecrets
		res.counted, res.needs, res.chats = r.counted, r.needs, r.chats
	}
}
