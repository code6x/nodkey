// Package approval is the approval core of the broker (DESIGN.md sections
// 7 and 8). For each request, it decides whether to ask the person, and it
// turns the person's answer, or no answer, into approve or deny.
//
// The broker checks a request first: the client's TLS key, the names, and
// for SSH the session-bind and the host key. Then it calls Core.Decide.
// The core:
//
//   - checks the request again against the broker config, and denies it on
//     any problem, such as a rule that is not "always", "window" or
//     "never", or a "never" rule for a key without hosts;
//   - allows it without a tap when grants and "never ask" rules cover
//     every secret or key in it;
//   - else shows it to the person through an Approver, such as Telegram,
//     within the limits per client, and takes the first valid answer, until
//     the request expires or the client hangs up.
//
// Grants (also scheduled ones), the pauses after a Deny and the uses of
// "never ask" rules live only in memory, so a restart ends them. Time limits use the monotonic
// clock; requests and grants also end on the wall clock, so a host that
// slept does not make them longer (see Clock).
//
// The core fails closed: an error, a timeout, a cancel, a rule it does not
// know, or any other unclear case is a deny.
//
// The core does not write the audit log. Result.Events returns the entries
// of a request, and the broker writes them. The broker calls
// Result.StartGrants only after the decision entry is on disk, so a grant
// never exists without its record.
package approval

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// Limits per client, so a broken or hostile agent cannot flood the phone
// (DESIGN.md section 8). Requests that grants and "never ask" rules allow
// do not count, and are not limited, except for the notices of "never ask"
// uses.
const (
	// MaxOpenMessages is the most messages that wait for an answer.
	MaxOpenMessages = 5
	// MaxNewMessagesPerMinute is the most new messages in any 60 seconds.
	MaxNewMessagesPerMinute = 6
	// MaxQueued is the most requests that wait for a place, without a
	// message.
	MaxQueued = 10
	// MinTimeLeft is the least time a request must have left to leave the
	// queue and get a message.
	MinTimeLeft = 30 * time.Second
	// DenyPause is how long new requests for a secret or key are denied
	// without a message after the person pressed Deny for it.
	DenyPause = 60 * time.Second
	// MaxNoticesPerMinute is the most notices of "never ask" uses in any
	// 60 seconds. A use that would need one more is denied.
	MaxNoticesPerMinute = 6
)

// MaxPreapproveSecrets is the most secrets in one scheduled grant (the most
// variables of one run, DESIGN.md section 5).
const MaxPreapproveSecrets = 32

// MaxGrantHosts is the most hosts in one SSH grant (nodkey ssh-grant,
// DESIGN.md section 13).
const MaxGrantHosts = 20

// endTimeout bounds End. The request is decided already, and Decide
// returns after End, so an approved SSH login must not wait long: sshd
// drops a login after LoginGraceTime.
const endTimeout = 5 * time.Second

// stopMessagesTimeout bounds all updates of the messages of scheduled
// grants when the core stops (dropScheduled), so a stop never waits for a
// Telegram that does not answer.
const stopMessagesTimeout = 5 * time.Second

// Options are the optional parts of a Core.
type Options struct {
	// Clock is the time source. The default is the real clock.
	Clock Clock
	// Logger gets problems that do not change a decision, such as a
	// message that could not be updated. The default drops them.
	Logger *slog.Logger
	// KeyFingerprint returns the fingerprint of the public key of the
	// [key.*] section name, as the broker holds it now, or "" when it has
	// none: the core cannot read key files. It must not call the core.
	// Without it, no scheduled or standing grant for a key opens again
	// after a restart.
	KeyFingerprint func(name string) string
}

// Core decides requests. Make it with New, and call Run. It is safe for
// use by many goroutines.
type Core struct {
	cfgp     atomic.Pointer[config.Broker] // the config; Reload changes it
	approver Approver
	clock    Clock
	logger   *slog.Logger
	// keyFingerprint is Options.KeyFingerprint; it may be nil.
	keyFingerprint func(name string) string
	random         io.Reader // crypto/rand.Reader; tests of IDs replace it

	// stopCtx ends when Run returns: then no answer can come any more.
	// The calls to the approver about a request end with it.
	stopCtx  context.Context
	stopRuns context.CancelFunc

	mu      sync.Mutex
	ids     map[string]*pending     // the requests in Decide, by ID
	codes   map[string]bool         // the short codes of the requests in Decide
	waiting map[string]*pending     // the requests whose message waits for an answer, by ID
	clients map[string]*clientState // by client name
	merges  map[mergeKey]*pending   // the merged requests whose list is open (merge.go)
	grants  []*grant                // the grants that have not ended
	uses    map[useKey]dayUses      // uses of "never ask" rules
	// endedQueue holds the entries of scheduled grants that ended, until
	// watchGrants hands them to onEnded.
	endedQueue []audit.GrantEnded
	onEnded    func(audit.GrantEnded)
	// endedMu is held while deliverEnded hands entries out, so that a
	// second call returns only when the entries of the first are written
	// too. Take it before mu.
	endedMu sync.Mutex
	// alarmQueue holds the missed-window alarms, until watchGrants writes
	// and sends them.
	alarmQueue []missedAlarm
	onAlarm    func(audit.GrantAlarm)
	// warnQueue holds the warnings before the end of standing grants,
	// until watchGrants sends them. onRenewed writes the entry of a Renew.
	warnQueue []warnItem
	onRenewed func(audit.Decision) error
	// onApproval writes the entry of a Renew tap that counted on a
	// grant that needs more than one (issue #266).
	onApproval func(audit.Approval) error
	// msgQueue holds the updates of the messages of scheduled grants that
	// ended, until watchGrants makes them.
	msgQueue  []msgUpdate
	grantWake chan struct{} // wakes watchGrants; it has room for one
	decisions uint64        // counts the answers that counted
	revokedAt uint64        // decisions at the last RevokeAll: no approval up to it starts a grant
	running   bool          // Run has started
	stopped   bool          // Run has returned: no answer can come any more
	paused    bool          // Pause: every request is denied until Resume
	restored  bool          // Restore has run
}

// New returns a core that decides requests by the rules of cfg and asks
// the person through a. cfg must come from config.LoadBroker, and nothing
// may change it later. With [telegram], the approvers' user IDs,
// cfg.Telegram.Approvers(), are the only ones whose answers count. With [ntfy],
// nobody's identity is known: the ntfy approver checks the random value of
// the request, and the core takes its answers with user ID 0.
func New(cfg *config.Broker, a Approver, opts Options) (*Core, error) {
	switch {
	case cfg == nil:
		return nil, errors.New("approval: the broker config is missing")
	case a == nil:
		return nil, errors.New("approval: the approver is missing")
	case cfg.Ntfy == nil && !validApprovers(cfg.Telegram.Approvers()):
		return nil, errors.New("approval: the broker config has no approver user ID")
	}
	if t, ssh := cfg.Timeouts(); t <= 0 || ssh <= 0 {
		return nil, errors.New("approval: the broker config has no request timeouts")
	}
	stopCtx, stopRuns := context.WithCancel(context.Background())
	c := &Core{

		approver: a,
		clock:    opts.Clock,
		logger:   opts.Logger,

		keyFingerprint: opts.KeyFingerprint,
		random:         rand.Reader,
		stopCtx:        stopCtx,
		stopRuns:       stopRuns,
		ids:            make(map[string]*pending),
		codes:          make(map[string]bool),
		waiting:        make(map[string]*pending),
		clients:        make(map[string]*clientState),
		merges:         make(map[mergeKey]*pending),
		grantWake:      make(chan struct{}, 1),
		uses:           make(map[useKey]dayUses),
	}
	c.cfgp.Store(cfg)
	if c.clock == nil {
		c.clock = realClock{}
	}
	if c.logger == nil {
		c.logger = slog.New(slog.DiscardHandler)
	}
	return c, nil
}

// Run passes the person's answers from the approver to the core, until ctx
// ends or the approver stops. Then no answer can come any more: the core
// denies every request that waits for the person (audit cause error, code
// approver_failed), and every new request that needs a message. The
// context of each call to Ask and Notify ends too, so a "never ask" use
// that needs a notice is denied as well. Grants still allow requests, and
// so do "never ask" rules with notify = false; the broker should stop.
//
// Run returns why it stopped. It can run only once. If the approver's Run
// panics, the core stops too, and the panic goes on.
func (c *Core) Run(ctx context.Context) error {
	if !c.start() {
		return errors.New("approval: Run can run only once")
	}
	if gl, ok := c.approver.(GrantLister); ok {
		gl.SetGrantSource(c.ListStanding)
	}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		c.watchGrants(ctx)
	}()
	summed := make(chan struct{})
	go func() {
		defer close(summed)
		c.watchSummary(ctx)
	}()
	defer func() {
		c.stopAll()
		<-watched
		<-summed
		c.dropScheduled()
	}()
	if err := c.approver.Run(ctx, c.Answer); err != nil {
		return err
	}
	return ErrStopped
}

// conf returns the config that the core uses now. Reload changes it.
func (c *Core) conf() *config.Broker { return c.cfgp.Load() }

// start marks that Run has started. It reports false if Run ran before.
func (c *Core) start() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return false
	}
	c.running = true
	return true
}

// stopAll marks that no answer can come any more, and wakes every request
// that waits for one.
func (c *Core) stopAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true // first, so a request that wakes sees it
	c.stopRuns()
}

// callContext returns the context of a call to the approver about a
// request: it ends after d, when ctx ends, or when Run returns.
func (c *Core) callContext(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	cctx, cancel := context.WithTimeout(ctx, d)
	unhook := context.AfterFunc(c.stopCtx, cancel)
	if c.stopCtx.Err() != nil {
		// Run has returned. AfterFunc cancels in a goroutine of its own,
		// maybe after the call has begun; end the context now.
		cancel()
	}
	return cctx, func() {
		unhook()
		cancel()
	}
}

// timeout returns how long a request of kind k waits for an answer with
// the config cfg. SSH logins have their own, shorter time, below sshd's
// LoginGraceTime (DESIGN.md section 6). An SSH grant is not a login, so it
// has the time of secrets.
//
// A reload can change the times. So cfg is the config that the checks of
// the request used (pending.cfg), never the one of now: else a reload
// between the two reads gives a request the rules of one config and the
// time of another.
func timeout(cfg *config.Broker, k audit.Kind) time.Duration {
	t, ssh := cfg.Timeouts()
	if k == audit.KindSSHLogin {
		return ssh
	}
	return t
}

// fromApprover reports whether a comes from an approver. With [telegram],
// that is one of the configured user IDs. With [ntfy], the ntfy approver
// has checked the value of the request already, and a has no user ID.
func (c *Core) fromApprover(a Answer) bool {
	if c.conf().Ntfy != nil {
		return a.UserID == 0
	}
	return a.UserID > 0 && slices.Contains(c.conf().Telegram.Approvers(), a.UserID)
}

// shownBy returns the user ID that an Ending names as who answered: id
// when [telegram] has more than one approver, so the message of another
// approver can say who decided. With one approver, and on ntfy, it is 0:
// the message says "by you", as before there could be more.
func (c *Core) shownBy(id int64) int64 {
	if c.conf().Ntfy != nil || len(c.conf().Telegram.Approvers()) < 2 {
		return 0
	}
	return id
}

// validApprovers reports whether ids is a list of approvers that the core
// can use: 1 to config.MaxApprovers user IDs, each more than 0, none twice.
func validApprovers(ids []int64) bool {
	if len(ids) == 0 || len(ids) > config.MaxApprovers {
		return false
	}
	for i, id := range ids {
		if id <= 0 || slices.Index(ids, id) != i {
			return false
		}
	}
	return true
}

// channel returns the entry text that says which channel an answer came
// by, or "" for Telegram, where the user ID says it.
func (c *Core) channel() string {
	if c.conf().Ntfy != nil {
		return audit.ChannelNtfyPrefix + c.conf().Ntfy.AnswerTopic
	}
	return ""
}
