package approval

import (
	"encoding/hex"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// Request is one request, after the broker's own checks (DESIGN.md
// sections 5, 6 and 13). The core checks it again against the config.
type Request struct {
	// Client is the client name. It comes only from the client's pinned
	// TLS key.
	Client string
	// Kind says what the request asks for.
	Kind audit.Kind

	// Secrets are the secret names of a KindSecrets request. A name may
	// be there more than once, such as for two variables; it counts once.
	Secrets []string
	// Projects are the secrets of the names SECTION/KEY in Secrets, by
	// name, as the broker found them in their project (DESIGN.md section
	// 14, "Projects"). A name SECTION/KEY that is not here is denied.
	Projects map[string]ProjectSecret

	// Key is the key name of a KindSSHLogin or KindSSHGrant request.
	Key string
	// HostKey is the host key of a KindSSHLogin request, from the
	// session-bind whose signature the broker has checked.
	HostKey ssh.PublicKey
	// RemoteUser is the remote user name of a KindSSHLogin or KindSSHGrant
	// request.
	RemoteUser string
	// Hosts are the host names of a KindSSHGrant request, as in the
	// broker's known_hosts. A name may be there more than once; it counts
	// once.
	Hosts []string
	// For is how long the grants of a KindSSHGrant request should last
	// (nodkey ssh-grant --for). The core uses whole minutes.
	For time.Duration

	// Uses, NotBefore and NotAfter are the number of uses and the span
	// of a KindPreapprove request, which names its secrets in Secrets, or
	// its key, remote user and hosts in Key, RemoteUser and Hosts. The
	// times are whole seconds. The core checks them against the limits of
	// the config.
	Uses                int
	NotBefore, NotAfter time.Time

	// Windows and TokenHash are for a KindStanding request, which names
	// secrets only. Uses is then the number of uses in each window.
	// TokenHash is the SHA-256 hash of the token that the broker made for
	// the grant (grantkey.Hash); the core never sees the token.
	Windows   []WindowSpec
	TokenHash [32]byte

	// Login is the website login of a KindWebLogin request, and of a
	// KindPreapprove request for one login (Uses 1, no times).
	Login *LoginScope

	// ClientPin is the pin of the key of a KindPair request: Client is then
	// the name of a client that the config does not have yet. NotAfter is
	// when the pairing ends.
	ClientPin config.Pin

	// Claim is the claimed text, made safe by the caller (see Claim).
	Claim Claim

	// NoTap is for a KindWebLogin request only: when no grant and no
	// pre-approval covers it, it is denied with audit.CauseNoTap at once,
	// and no message is sent (DESIGN.md section 21.10). The core denies a
	// request of another kind with NoTap.
	NoTap bool

	// OnWait, if set, is called once, with the short code, when the
	// request starts to wait for the person: when it goes into the queue
	// or its message is about to be sent. The client prints the code. It
	// must not block for long.
	OnWait func(shortCode string)
	// Paused, if set, reports whether the broker was paused since the
	// request came (DESIGN.md section 8, "The pause"): then it is denied
	// with cause paused, also after the pause ended. The core calls it
	// under its lock, so it must not wait or call the core.
	Paused func() bool
}

// LoginScope describes one website login (DESIGN.md section 21). The
// broker fills it from the Bitwarden item it read, after its own checks.
// The core checks it against the config again.
type LoginScope struct {
	// Section is the [logins.NAME] section that holds the item.
	Section string
	// Item is the item ID in lower case.
	Item string
	// Name and Username are text from the vault. The core cleans them
	// before they reach a message, and they never go into the audit log.
	Name, Username string
	// Origin is the https origin of the page, as the client claimed it.
	Origin string
	// Clients, Rule and Access are the row that config.Logins.RowFor gave
	// for the item and the client: the clients and the rule of the row,
	// and its [access.*] block ("" for the old form). For an item with
	// "master password re-prompt", the broker sets Rule.Ask to
	// config.AskAlways.
	Clients []string
	Rule    config.Rule
	Access  string
}

// WindowSpec is one daily or weekly window of a KindStanding request, in
// the broker's local time. It does not pass midnight: From is before To,
// and To is at most 24 hours.
type WindowSpec struct {
	// Days are the weekdays of a weekly window. Empty means every day.
	Days     []time.Weekday
	From, To time.Duration // time of day
}

// Result is the decision about one request. Anything that is not a clear
// approval is a deny.
type Result struct {
	// RequestID is the request's random ID: 16 bytes in base64url without
	// padding. It is empty only when no ID could be made.
	RequestID string
	// ShortCode is the code for people, such as "k3f9".
	ShortCode string

	// Allowed is true when the broker may hand out the secrets, sign, or,
	// for an SSH grant, call StartGrants.
	Allowed bool
	// Answer is the person's answer, if the person answered.
	Answer audit.Answer
	// UserID is the Telegram user ID that answered.
	UserID int64
	// Channel is "ntfy:TOPIC" for an answer through ntfy, else empty.
	Channel string
	// ChatID is the request chat (a supergroup) of the message that the
	// deciding answer was on, or 0 for a private chat.
	ChatID int64
	// WindowMinutes is the length of the grants of an approve_window
	// answer.
	WindowMinutes int

	// Cause says why the request was denied. It is empty when Allowed.
	Cause audit.Cause
	// ErrorCode says what failed, when Cause is audit.CauseError.
	ErrorCode audit.Code
	// Err is the error behind audit.CauseError, for the broker's own log.
	Err error

	// Message is the exact text of the message the person saw, if one was
	// sent.
	Message string
	// Subject names the request in audit entries. It holds only names
	// that passed the checks, and claimed text that is one clean line.
	Subject audit.Subject

	// GrantID, GrantFrom and GrantUntil describe the scheduled grant of an
	// approved KindPreapprove request: its ID, and its span in the
	// broker's local time. They are empty for any other result.
	GrantID               string
	GrantFrom, GrantUntil time.Time

	// notSentTo are the approvers of [telegram] user_ids whose message did
	// not go out, while it went out to another (Shown.Failed).
	notSentTo []int64

	core      *Core
	cfg       *config.Broker      // the config that the checks used
	reloaded  bool                // StartGrants started nothing: a reload came after the checks
	at        time.Time           // when the request was decided, on the wall clock
	tap       moment              // when the request was decided, on both clocks
	plan      *grant              // the scheduled grant of an approved KindPreapprove request
	asked     MessageID           // the message of the first part, if one was sent; for the decision entry
	firstHash [32]byte            // with a standing plan: the hash of the first token, for the decision entry
	msg       MessageID           // with plan: the message of the request, and its prompt
	each      map[int64]MessageID // with plan: the message of each approver (Shown.Each)
	prompt    Prompt
	su        *standingUse       // the use path of a standing grant
	usedID    string             // the scheduled grant that allowed the request
	ended     []audit.GrantEnded // entries of grants that this request ended
	vias      []audit.Via        // what allowed each secret or key without a tap
	windows   []windowGrant      // the grants of the approve_window answers, one per part
	seq       uint64             // the number of the answer (see Core.decisions)
	// spentID is the scheduled grant that lost a use to this denied
	// request: its notice may have gone out (notify).
	spentID string
	// scope is the digest of what the approved scheduled or standing grant
	// covers (scopeDigest), for its decision entries.
	scope string
	// firstSeq is the number of the oldest approval that an allowed
	// request needed: RevokeAll after it stops a scheduled grant.
	firstSeq uint64
	// part is the index of the part whose answer decided the request.
	// parts and partSecrets are the parts of a request in parts (nil
	// with one part): for the messages, and the names of the secrets of
	// each part for its decision entry.
	part        int
	parts       []PartInfo
	partSecrets [][]string
	// counted are the approvals that counted on each part that needs
	// more than one (issue #266), by part; nil for the other parts.
	// needs are the approvals each part needs, and chats the request
	// chat of each part (0 for private chats).
	counted [][]partTap
	// firstTaps are the first taps on each part of a request for a strong
	// key (strong.go), else nil.
	firstTaps [][]firstTap
	needs     []int
	chats     []int64
	started   bool // StartGrants ran; under core.mu
	live      bool // a grant started; under core.mu
	stopped   bool // the scheduled grant did not start: the core had stopped; under core.mu
}

// Events returns the audit entries of the request, in order (DESIGN.md
// section 9). The broker appends each one, and denies the request if one
// cannot be written:
//
//   - first, always, a request entry, with the message text if a message
//     was sent;
//   - if the person answered, a decision entry; after a Deny also a
//     denied entry with cause approver;
//   - if a grant, a "never ask" rule or a scheduled grant allowed it, a
//     grant_used entry for each of the three that was used, with the
//     secrets it covered;
//   - if it was denied without an answer, for cause error an error entry,
//     then a denied entry. If it took a use of a scheduled grant (its
//     notice failed), a grant_used entry comes before them.
//
// The grant_ended entry of a scheduled grant whose last use this request
// took comes last in Events, so it follows the entries above. The entries
// of the grants that a Deny ended are not here: they went to the function
// of OnGrantEnded at the tap. For an allowed request, the
// broker writes secret_sent or signed later, once it has handed out the
// values or the signature: so for the last use, grant_ended comes after
// grant_used and before secret_sent or signed.
func (r *Result) Events() []audit.Event {
	events := r.mainEvents()
	if r.su != nil && r.su.alarm != "" {
		s := r.Subject
		s.GrantID = r.su.grantID
		events = append(events, audit.GrantAlarm{Subject: s, Cause: r.su.alarm})
	}
	for _, ev := range r.ended {
		events = append(events, ev)
	}
	return events
}

// mainEvents returns the entries of Events but the ends of grants.
func (r *Result) mainEvents() []audit.Event {
	events := []audit.Event{audit.Request{Subject: r.Subject, Message: r.Message}}
	for _, id := range r.notSentTo {
		// The message went out to another approver: the request goes on.
		events = append(events, audit.Failure{Subject: r.Subject, Code: audit.CodeApproverFailed, UserID: id})
	}
	events = append(events, r.firstTapEvents()...)
	// Each approval that counted on a part that needs more than one, also
	// when the request ended in another way (issue #266).
	events = append(events, r.approvalEvents()...)
	if len(r.parts) > 1 {
		// The approvals of parts are in the log, also when the request
		// ended in another way, such as a part that was not answered.
		events = append(events, r.partDecisions()...)
	}
	switch {
	case r.Answer != "" && len(r.parts) > 1:
		if !r.Allowed {
			events = append(events, audit.Denied{Subject: r.Subject, Cause: r.Cause})
		}
	case r.Answer != "":
		d := audit.Decision{
			Subject: r.Subject, UserID: r.UserID, Channel: r.Channel, ChatID: r.ChatID, Answer: r.Answer,
			WindowMinutes: r.WindowMinutes, MessageID: string(r.asked), TokenHash: r.firstTokenHash(),
			ScopeSHA256: r.scope,
		}
		if r.Answer != audit.AnswerDeny && len(r.needs) == 1 && r.needs[0] > 1 {
			d.RequiredApprovals, d.ApprovedBy = r.needs[0], tapUsers(r.counted[0])
		}
		events = append(events, d)
		if !r.Allowed {
			events = append(events, audit.Denied{Subject: r.Subject, Cause: r.Cause})
		}
	case r.Allowed:
		for _, via := range []audit.Via{audit.ViaGrant, audit.ViaNeverRule, audit.ViaScheduled, audit.ViaStanding} {
			used := false
			var secrets []string
			for i, v := range r.vias {
				if v != via {
					continue
				}
				used = true
				if r.Subject.Kind == audit.KindSecrets && i < len(r.Subject.Secrets) {
					secrets = append(secrets, r.Subject.Secrets[i])
				}
			}
			if !used {
				continue
			}
			s := r.Subject
			if s.Kind == audit.KindSecrets {
				s = onlySecrets(s, secrets)
			}
			gu := audit.GrantUsed{Subject: s, Via: via}
			if via == audit.ViaScheduled || via == audit.ViaStanding {
				gu.GrantID = r.usedID
			}
			if via == audit.ViaStanding {
				gu.NewTokenHash = r.newTokenHash()
			}
			events = append(events, gu)
		}
	default:
		if r.spentID != "" {
			s := r.Subject
			s.GrantID = r.spentID
			events = append(events, audit.GrantUsed{Subject: s, Via: audit.ViaScheduled})
		}
		if r.Cause == audit.CauseError && r.ErrorCode != "" {
			events = append(events, audit.Failure{Subject: r.Subject, Code: r.ErrorCode})
		}
		events = append(events, audit.Denied{Subject: r.Subject, Cause: r.Cause})
	}
	return events
}

// GrantStopped reports whether StartGrants started no scheduled grant
// because the core had stopped. Then the request is an error, not a limit.
func (r *Result) GrantStopped() bool {
	if r == nil || r.core == nil {
		return false
	}
	r.core.mu.Lock()
	defer r.core.mu.Unlock()
	return r.stopped
}

// GrantStarted reports whether StartGrants started the scheduled grant of
// an approved KindPreapprove request, or at least one grant of an approve
// window answer or an SSH grant. It is false before StartGrants, for any
// other result, and when no grant started.
func (r *Result) GrantStarted() bool {
	if r == nil || r.core == nil {
		return false
	}
	r.core.mu.Lock()
	defer r.core.mu.Unlock()
	return r.live
}

// StartGrants starts the grants of an "Approve N min" answer, of an
// approved SSH grant, or of an approved scheduled grant (DESIGN.md
// sections 8 and 13). Call it after the decision entry from Events is on
// disk, and before the broker hands out anything. If that entry cannot be
// written, do not call it; the grants then never start. So a grant never
// exists without its record.
//
// The grants end when the answer said: N minutes after the tap, or at the
// end shown in the message of an SSH grant or a scheduled grant, each cut
// to the start of its second, as a message shows a time. Calling
// StartGrants later does not make them last longer. For an SSH grant and a
// scheduled grant, the broker does not call it when the client hung up
// after the tap: the grants are all they give. A grant for a secret or key
// that the person denied after this tap does not start: a Deny ends the
// client's grants for it, also those that have not started yet. Nor does
// any grant whose tap came before a RevokeAll. A
// scheduled grant also does not start when its client has too many. For
// any other result, and on a second call, StartGrants does nothing.
func (r *Result) StartGrants() {
	if r == nil || r.core == nil || !r.Allowed || (len(r.windows) == 0 && r.plan == nil) {
		return
	}
	c := r.core
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.started {
		return
	}
	r.started = true
	if r.cfg != c.conf() {
		// A reload came after the checks: the grants start only from a
		// request that the config of now checked (Reload).
		r.reloaded = true
		return
	}
	now := c.now()
	if r.plan != nil {
		c.startScheduled(r, now)
		return
	}
	c.sweepGrants(now)
	for _, w := range r.windows {
		if !now.before(w.end) {
			continue
		}
		for _, k := range w.keys {
			if c.client(k.client).denied[k.ref] > w.seq || w.seq <= c.revokedAt {
				continue // a Deny or a RevokeAll came after the tap
			}
			// A grant of the same scope from a later tap stays as it is.
			c.addWindowGrant(k, w.end)
			r.live = true
		}
	}
}

// windowGrant is the grants of the approve_window tap on one part: their
// scopes, their end, and the number of the tap (see Core.decisions).
type windowGrant struct {
	keys []grantKey
	end  moment
	seq  uint64
}

// onlySecrets returns s with only the secrets in names: its secrets, its
// project secrets and its access blocks.
func onlySecrets(s audit.Subject, names []string) audit.Subject {
	s.Secrets = slices.Clone(names)
	s.ProjectSecrets = slices.DeleteFunc(slices.Clone(s.ProjectSecrets), func(ps audit.ProjectSecret) bool {
		return !slices.Contains(names, ps.Name)
	})
	s.Strong = slices.DeleteFunc(slices.Clone(s.Strong), func(n string) bool { return !slices.Contains(names, n) })
	if len(s.Strong) == 0 {
		s.Strong = nil
	}
	if len(s.ProjectSecrets) == 0 {
		s.ProjectSecrets = nil
	}
	s.Access = slices.DeleteFunc(slices.Clone(s.Access), func(a audit.AccessUse) bool {
		return !slices.Contains(names, a.Name)
	})
	if len(s.Access) == 0 {
		s.Access = nil
	}
	return s
}

// approvalEvents returns an approval entry for each approval that
// counted on a part that needs more than one (issue #266), by part and
// in order: who tapped, which button, and its number among the part's
// approvals.
func (r *Result) approvalEvents() []audit.Event {
	var events []audit.Event
	for i, taps := range r.counted {
		if len(taps) == 0 {
			continue
		}
		s := r.Subject
		part, parts := 0, 0
		if len(r.parts) > 1 {
			part, parts = i+1, len(r.parts)
			if i < len(r.partSecrets) && r.partSecrets[i] != nil {
				s = onlySecrets(s, r.partSecrets[i])
			}
		}
		chat := r.chats[i]
		for k, t := range taps {
			events = append(events, audit.Approval{
				Subject: s, UserID: t.userID, ChatID: chat, Answer: t.answer, WindowMinutes: t.windowMinutes,
				Count: k + 1, RequiredApprovals: r.needs[i], Part: part, Parts: parts,
			})
		}
	}
	return events
}

// tapUsers returns the user IDs of taps, in order.
func tapUsers(taps []partTap) []int64 {
	ids := make([]int64, 0, len(taps))
	for _, t := range taps {
		ids = append(ids, t.userID)
	}
	return ids
}

// firstTokenHash returns the hash of the first token of an approved
// standing request, in hex, for its decision entry; else "".
func (r *Result) firstTokenHash() string {
	if !r.Allowed || r.firstHash == [32]byte{} {
		return ""
	}
	return hex.EncodeToString(r.firstHash[:])
}

// partDecisions returns the decision entries of a request in parts: one
// for each approval that counted on a part, in the order of the parts,
// and the Deny that decided it, if one did. A request that ended without
// an answer has the entries of its approved parts, then its error and
// denied entries. Each names its part, the
// number of parts, and the secrets of its part with their blocks.
func (r *Result) partDecisions() []audit.Event {
	var events []audit.Event
	subject := func(i int) audit.Subject {
		s := r.Subject
		if i < len(r.partSecrets) && r.partSecrets[i] != nil {
			s = onlySecrets(s, r.partSecrets[i])
		}
		return s
	}
	for i, pt := range r.parts {
		if pt.By == 0 && pt.Answer == "" {
			continue
		}
		d := audit.Decision{
			Subject: subject(i), UserID: pt.By, Channel: r.Channel, ChatID: pt.Chat, Answer: pt.Answer,
			WindowMinutes: pt.WindowMinutes,
			Part:          i + 1, Parts: len(r.parts),
		}
		if pt.Answer == audit.AnswerApproveOnce {
			d.TokenHash, d.ScopeSHA256 = r.firstTokenHash(), r.scope
		}
		if i == 0 {
			d.MessageID = string(r.asked)
		}
		if pt.Need > 1 {
			d.RequiredApprovals, d.ApprovedBy = pt.Need, slices.Clone(pt.ApprovedBy)
		}
		events = append(events, d)
	}
	if r.Answer == audit.AnswerDeny {
		events = append(events, audit.Decision{
			Subject: subject(r.part), UserID: r.UserID, Channel: r.Channel, ChatID: r.ChatID, Answer: r.Answer,
			Part: r.part + 1, Parts: len(r.parts),
		})
	}
	return events
}
