package approval

import (
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/config"
)

// remoteUserPattern is the rule for remote user names (DESIGN.md section
// 6). The broker checks it first; the core checks it again, because the
// name is a verified line in the message and part of a grant's scope.
var remoteUserPattern = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$`)

// check checks r against the config and fills p: the items with their
// rules, the buttons, and the audit subject. It reports whether every
// check passed. The subject gets only the names that passed, and only
// claimed text that is one clean line (DESIGN.md section 9).
//
// It denies, among others:
//
//   - a client, secret, key or host that is not in the config, and a
//     secret or key that the client may not use;
//   - a rule whose ask is not "always", "window" or "never", also the
//     empty value; a "window" rule whose window is not from
//     config.MinWindow to config.MaxWindow; a "never" rule that does not
//     name exactly one client; a "never" rule for a key that has no hosts;
//   - fields of another kind of request, such as a host key in a secrets
//     request.
func (c *Core) check(r *Request, p *pending) bool {
	p.cfg = c.conf() // one config for all the checks, also when a reload comes
	ok := true
	if r.Kind == audit.KindPair {
		return c.checkPair(r, p)
	}
	if _, known := p.cfg.Clients[r.Client]; known {
		p.client = r.Client
		p.subject.Client = r.Client
	} else {
		ok = false
	}
	switch r.Kind {
	case audit.KindSecrets, audit.KindSSHLogin, audit.KindSSHGrant, audit.KindPreapprove, audit.KindStanding, audit.KindWebLogin:
		p.kind = r.Kind
		p.subject.Kind = r.Kind
	default:
		return false
	}
	ok = c.checkClaim(r.Claim, p) && ok
	if r.Login != nil && r.Kind != audit.KindWebLogin && r.Kind != audit.KindPreapprove {
		ok = false // a login belongs to a website login only
	}
	switch r.Kind {
	case audit.KindSecrets:
		ok = c.checkSecrets(r, p) && ok
	case audit.KindSSHLogin:
		ok = c.checkLogin(r, p) && ok
	case audit.KindSSHGrant:
		ok = c.checkGrant(r, p) && ok
	case audit.KindWebLogin:
		ok = c.checkWebLogin(r, p) && ok
	case audit.KindPreapprove:
		if r.Login != nil {
			ok = c.checkLoginPreapprove(r, p) && ok
		} else {
			ok = c.checkPreapprove(r, p) && ok
		}
	case audit.KindStanding:
		ok = c.checkStanding(r, p) && ok
	}
	if ok && p.strong() && (p.kind.IsPreapprove() || p.kind == audit.KindSSHGrant) {
		return false // nothing ahead of time; the config refuses it too
	}
	return ok
}

// checkPair checks the request of a new client (DESIGN.md section 10,
// "Pairing a new client"). It is the one kind whose client is not in the
// config: the name and the pin must both be new. It has no item, so no
// grant and no rule can ever allow it: only a tap on "Approve".
func (c *Core) checkPair(r *Request, p *pending) bool {
	if !pairNamePattern.MatchString(r.Client) || r.ClientPin == (config.Pin{}) {
		return false
	}
	p.kind, p.client, p.pin = r.Kind, r.Client, r.ClientPin
	p.subject.Kind, p.subject.Client, p.subject.ClientPin = r.Kind, r.Client, r.ClientPin.String()
	if _, known := p.cfg.Clients[r.Client]; known {
		return false
	}
	for _, cl := range p.cfg.Clients {
		if cl.Pin == r.ClientPin {
			return false
		}
	}
	if len(r.Secrets) != 0 || len(r.Projects) != 0 || r.Key != "" || r.HostKey != nil || r.RemoteUser != "" ||
		len(r.Hosts) != 0 || r.For != 0 || r.Uses != 0 || !r.NotBefore.IsZero() || r.NotAfter.IsZero() ||
		len(r.Windows) != 0 || r.Login != nil || r.Claim != (Claim{}) {
		return false
	}
	p.once = true
	return true
}

// pairNamePattern is the rule of a client name, as in package config.
var pairNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// checkClaim checks that each claimed field is one clean line, as
// claim.Line makes it. The claimed text goes into the message and the
// audit log; a newline or a direction mark there could fake the look of
// the message (THREAT-MODEL.md T3).
func (c *Core) checkClaim(cl Claim, p *pending) bool {
	ok := cl.Parents >= 0
	for _, f := range []string{cl.Vars, cl.Command, cl.SSH, cl.Dir, cl.Reason} {
		ok = isClean(f) && ok
	}
	if !ok {
		return false
	}
	p.claim = cl
	p.subject.Command = cl.Command
	p.subject.Reason = cl.Reason
	return true
}

// isClean reports whether claim.Line leaves s as it is: one line, with no
// control or invisible characters, at most claim.MaxInput bytes.
func isClean(s string) bool {
	return len(s) <= claim.MaxInput && claim.Line(s, utf8.RuneCountInString(s)+1) == s
}

func (c *Core) checkSecrets(r *Request, p *pending) bool {
	ok := r.Key == "" && r.HostKey == nil && r.RemoteUser == "" && len(r.Hosts) == 0 && r.For == 0
	if len(r.Secrets) == 0 {
		ok = false
	}
	seen := make(map[string]bool)
	for _, name := range r.Secrets {
		if seen[name] {
			continue // two variables for one secret
		}
		seen[name] = true
		it, row, label, known := secretItem(p, name, r.Projects)
		if !known || !validRow(row, p.client) {
			ok = false
			continue
		}
		if !p.addSecret(name, label, it, r.Projects) {
			ok = false
			continue
		}
	}
	if !ok {
		return false
	}
	p.once = true
	p.windowMinutes = windowMinutes(p.items)
	return true
}

func (c *Core) checkLogin(r *Request, p *pending) bool {
	ok := len(r.Secrets) == 0 && len(r.Hosts) == 0 && r.For == 0
	k, row, keyOK := c.checkKey(r.Key, p)
	ok = keyOK && ok
	if keyOK && row.Rule.Ask == config.AskNever && len(k.Hosts) == 0 {
		ok = false // a "never" key rule must list its hosts
	}
	ok = c.checkUser(r.RemoteUser, p) && ok
	if r.HostKey == nil {
		return false
	}
	p.hostKey = string(r.HostKey.Marshal())
	p.subject.HostKey = ssh.FingerprintSHA256(r.HostKey)
	host, known := p.cfg.KnownHosts.NameFor(r.HostKey)
	if !known || !keyOK || (len(k.Hosts) > 0 && !slices.Contains(k.Hosts, host)) {
		return false
	}
	p.subject.Hosts = []string{host}
	if !ok {
		return false
	}
	p.once = true
	p.windowMinutes = windowMinutes(p.items)
	return true
}

func (c *Core) checkGrant(r *Request, p *pending) bool {
	ok := len(r.Secrets) == 0 && r.HostKey == nil
	k, row, keyOK := c.checkKey(r.Key, p)
	// An SSH grant is an "Approve N min" for many hosts at once, so the
	// key must have the "window" rule (DESIGN.md section 13).
	if keyOK && row.Rule.Ask != config.AskWindow {
		keyOK = false
	}
	ok = keyOK && ok
	ok = c.checkUser(r.RemoteUser, p) && ok

	hosts, valid := c.addGrantHosts(r.Hosts, k, keyOK, p)
	if !valid {
		return false // the hosts are left out of the subject
	}
	ok = hosts && ok

	// The grants last whole minutes: at least 1, and at most the key's
	// window.
	minutes := int(r.For / time.Minute)
	if r.For <= 0 || minutes < 1 || !keyOK || r.For > row.Rule.Window {
		ok = false
	}
	if !ok {
		return false
	}
	p.windowMinutes = minutes
	// The message shows the end to the second. The grants end at the
	// start of that second, not later.
	p.grantEnds = p.start.add(time.Duration(minutes) * time.Minute).wholeSecond()
	return true
}

// addGrantHosts checks the host names of an SSH grant or a scheduled
// grant for the key k, which passed its own checks if keyOK. It adds each
// host that passed to the subject of p, and its host keys to
// p.grantHostKeys. ok is false when a host did not pass. valid is false
// when the list has no host or more than MaxGrantHosts; then nothing is
// added.
func (c *Core) addGrantHosts(names []string, k config.Key, keyOK bool, p *pending) (ok, valid bool) {
	ok = true
	var hosts []string
	seen := make(map[string]bool)
	for _, h := range names {
		if seen[h] {
			continue
		}
		seen[h] = true
		if hosts = append(hosts, h); len(hosts) > MaxGrantHosts {
			break
		}
	}
	if len(hosts) == 0 || len(hosts) > MaxGrantHosts {
		return false, false
	}
	for _, h := range hosts {
		keys := p.cfg.KnownHosts.KeysFor(h)
		if len(keys) == 0 || !keyOK || (len(k.Hosts) > 0 && !slices.Contains(k.Hosts, h)) {
			ok = false
			continue
		}
		p.subject.Hosts = append(p.subject.Hosts, h)
		// One tap makes a grant for each host key of each host (a host
		// can have one host key of each key type).
		for _, hk := range keys {
			p.grantHostKeys = append(p.grantHostKeys, string(hk.Marshal()))
		}
	}
	return ok, true
}

// checkPreapprove checks a request for a scheduled grant (DESIGN.md
// section 8). It names secrets, or a key with a remote user and hosts. Each
// secret or key must have preapprove = true in its rule, which a "never"
// rule cannot have. The number of uses and the span must be inside the
// limits of [preapprove]; a limit that is not set (0) allows nothing.
func (c *Core) checkPreapprove(r *Request, p *pending) bool {
	lim := p.cfg.Preapprove
	ok := r.Login == nil && r.HostKey == nil && r.For == 0
	allowed := func(row config.Row) bool {
		return row.Rule.Preapprove && row.Rule.Ask != config.AskNever && validRow(row, p.client)
	}
	var refs []ref
	var hostKeys []string
	if len(r.Secrets) > 0 {
		ok = ok && r.Key == "" && r.RemoteUser == "" && len(r.Hosts) == 0
		seen := make(map[string]bool)
		for _, name := range r.Secrets {
			if seen[name] {
				continue
			}
			seen[name] = true
			it, row, label, known := secretItem(p, name, r.Projects)
			if !known || !allowed(row) {
				ok = false
				continue
			}
			if !p.addSecret(name, label, it, r.Projects) {
				ok = false
				continue
			}
			refs = append(refs, it.ref)
		}
		if len(refs) > MaxPreapproveSecrets {
			ok = false
		}
	} else {
		k, row, keyOK := c.checkKey(r.Key, p)
		if keyOK && !allowed(row) {
			keyOK = false
		}
		ok = keyOK && ok
		ok = c.checkUser(r.RemoteUser, p) && ok
		hostsOK, valid := c.addGrantHosts(r.Hosts, k, keyOK, p)
		if !valid {
			return false
		}
		ok = hostsOK && ok
		if keyOK {
			refs = []ref{p.items[0].ref}
		}
		hostKeys = p.grantHostKeys
	}
	// The times are whole seconds, so a message shows exactly what is
	// granted. The span is in the limits, and has not ended.
	span := r.NotAfter.Sub(r.NotBefore)
	if r.Uses < 1 || r.Uses > lim.MaxUses || r.NotBefore.IsZero() || r.NotAfter.IsZero() ||
		r.NotBefore.Nanosecond() != 0 || r.NotAfter.Nanosecond() != 0 ||
		span <= 0 || span > lim.MaxOpen ||
		!p.start.wall.Before(r.NotAfter) || r.NotBefore.Sub(p.start.wall) > lim.MaxAhead {
		ok = false
	}
	if !ok || len(refs) == 0 {
		return false
	}
	p.once = true // the one "Approve" button
	p.subject.Uses = r.Uses
	p.subject.NotBefore = r.NotBefore.UTC().Format(time.RFC3339)
	p.subject.NotAfter = r.NotAfter.UTC().Format(time.RFC3339)
	loc := c.clock.Wall().Location() // not the zone of the request: a message shows the end
	p.plan = &grant{
		kind: kindScheduled, client: p.client, refs: refs, hostKeys: hostKeys, user: p.user,
		start: r.NotBefore.In(loc), end: moment{wall: r.NotAfter.In(loc)}, uses: r.Uses,
	}
	return true
}

// checkKey checks that the key exists, that the client has a row for it
// and that the row's rule is valid. It adds the key to p.
func (c *Core) checkKey(name string, p *pending) (config.Key, config.Row, bool) {
	k, known := p.cfg.Keys[name]
	if !known {
		return config.Key{}, config.Row{}, false
	}
	row, found := k.Row(p.client)
	if !found || !validRow(row, p.client) {
		return config.Key{}, config.Row{}, false
	}
	p.items = []item{{ref: ref{key: true, name: name}, rule: row.Rule, access: row.Access, approvers: row.Approvers, chat: row.RequestChatID, need: row.Need()}}
	p.subject.Key = name
	p.noteAccess(name, row.Access)
	p.access = row.Access
	return k, row, true
}

// validRow reports whether row is a row of client with a valid rule
// (validRule). The core checks the row again, also when the config check
// passed: a "never" rule must name exactly one client, the row's.
func validRow(row config.Row, client string) bool {
	return client != "" && row.Client == client && slices.Contains(row.Clients, client) &&
		validRule(row.Rule, row.Clients)
}

// noteAccess notes in p the [access.*] block of the row of name, for the
// message and the audit entry. A row of the old form has none.
func (p *pending) noteAccess(name, access string) {
	if access == "" {
		return
	}
	p.subject.Access = append(p.subject.Access, audit.AccessUse{Name: name, Access: access})
}

// checkUser checks the remote user name.
func (c *Core) checkUser(user string, p *pending) bool {
	if !remoteUserPattern.MatchString(user) {
		return false
	}
	p.user = user
	p.subject.RemoteUser = user
	return true
}

// validRule reports whether r is one of the three rules, with valid
// values (config.Rule says how code must use a rule). clients are the
// clients of its secret or key.
func validRule(r config.Rule, clients []string) bool {
	switch r.Ask {
	case config.AskAlways:
		return true
	case config.AskWindow:
		return r.Window >= config.MinWindow && r.Window <= config.MaxWindow
	case config.AskNever:
		// A "never" rule is an open door for one client only (DESIGN.md
		// section 12).
		return len(clients) == 1 && r.MaxPerDay >= 0
	default:
		return false
	}
}

// windowMinutes returns N for the "Approve N min" button: the shortest
// window of the items, in whole minutes, rounded down so a grant is never
// longer than a window. It returns 0, no button, when an item has no
// "window" rule. A valid window is at least config.MinWindow, so N is then
// at least 1.
func windowMinutes(items []item) int {
	n := 0
	for i, it := range items {
		if it.rule.Ask != config.AskWindow {
			return 0
		}
		m := int(it.rule.Window / time.Minute)
		if i == 0 || m < n {
			n = m
		}
	}
	return n
}
