package approval

import (
	"slices"
	"time"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// Reload makes next the config of the core (DESIGN.md section 14,
// "Reload"). next must come from config.LoadBroker, and must pass
// ReloadFixed against the config that the core has now; nothing may change
// it later. sameKey reports whether the key file of the [key.*] section
// name holds the same key as before; the core cannot read key files.
//
// Every grant that the new config does not allow in the same way ends at
// once: its client, a secret or the key is gone or changed, the client
// lost access to it, or a host of a key grant is no longer allowed. The
// other grants stay, with the same uses left and the same end. The entries
// of the scheduled and standing grants that end (cause config_changed) go
// to the function of OnGrantEnded, and their messages lose the Revoke
// button.
//
// A request that the core checked with the old config, and that waits
// for a tap, is still decided, but its approval starts no grant. The
// broker checks it again before it hands out a value or signs. But a
// request for which the new config has other approvers, in the queue or
// waiting, is denied at once (cause config_changed): a person who was
// just removed must not decide it (issue #263).
//
// Reload returns how many grants ended.
func (c *Core) Reload(next *config.Broker, sameKey func(name string) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.conf()
	c.cfgp.Store(next)
	n := 0
	c.queueEnded(c.endWhere(func(g *grant) audit.EndCause {
		if keeps(old, next, sameKey, g) {
			return ""
		}
		n++
		return audit.EndConfig
	}))
	c.denyNewApprovers(next)
	return n
}

// denyNewApprovers denies each request in a queue or waiting for a tap
// whose approvers next changes. Core.mu must be held.
func (c *Core) denyNewApprovers(next *config.Broker) {
	// The queues first, so that a place that a waiting request frees
	// never goes to a queued request that is denied here.
	freed := make(map[*clientState]bool)
	for _, cs := range c.clients {
		cs.queue = slices.DeleteFunc(cs.queue, func(q *pending) bool {
			if sameApprovers(next, q) {
				return false
			}
			c.finish(q, c.denied(q, audit.CauseConfigChanged))
			close(q.ready)
			freed[cs] = true // a request behind q may fit now
			return true
		})
	}
	for _, p := range c.waiting {
		if sameApprovers(next, p) {
			continue
		}
		delete(c.waiting, p.id)
		cs := c.client(p.client)
		cs.releaseN(p.places())
		c.finish(p, c.denied(p, audit.CauseConfigChanged))
		close(p.done)
		freed[cs] = true
	}
	now := c.now()
	for cs := range freed {
		c.dispatch(cs, now)
	}
}

// sameApprovers reports whether cfg gives each secret or key of p the
// approvers, the request chat, the number of approvals and the warning of
// a strong key that p has.
// A row that is gone counts as changed when the item had approvers, a
// request chat or more than one approval (fail closed). For an item with every approver, it
// is left to the check of the broker after the tap, as before approvers
// (section 14, "Reload", rule 6). A login cannot change without a
// restart, so it is the same.
func sameApprovers(cfg *config.Broker, p *pending) bool {
	for _, it := range p.items {
		var row config.Row
		var ok bool
		switch {
		case it.ref.login:
			continue
		case it.ref.key:
			k, found := cfg.Keys[it.ref.name]
			row, ok = k.Row(p.client)
			ok = ok && found
		case it.ref.project:
			section, id := splitProjectRef(it.ref)
			if pr, found := cfg.RuleFor(section, id); found {
				row, ok = pr.Row(p.client)
			}
		default:
			s, found := cfg.Secrets[it.ref.name]
			row, ok = s.Row(p.client)
			ok = ok && found
		}
		if !ok {
			if it.approvers != nil || it.chat != 0 || it.need > 1 || it.rule.Strong != "" {
				return false
			}
			continue
		}
		if it.through.project {
			// The entry of a project secret: its project can be strong too.
			row.Rule.Strong = ""
			section, id := splitProjectRef(it.through)
			if pr, found := cfg.RuleFor(section, id); found {
				r, _ := pr.Row(p.client)
				row.Rule.Strong = r.Rule.Strong
			}
		}
		if !slices.Equal(row.Approvers, it.approvers) || row.RequestChatID != it.chat || row.Need() != max(it.need, 1) ||
			row.Rule.Strong != it.rule.Strong {
			return false
		}
	}
	return true
}

// Config returns the config that the core used to check the request of
// r. The broker compares it with the config of now before it hands out
// anything (DESIGN.md section 14, "Reload").
func (r *Result) Config() *config.Broker {
	if r == nil {
		return nil
	}
	return r.cfg
}

// UsedGrantID returns the ID of the scheduled or standing grant whose use
// allowed the request of r, or "" when no such grant allowed it (a tap, a
// window grant or a "never ask" rule). The broker uses it to find the
// login that it fetched at the tap of a login pre-approval (DESIGN.md
// section 21.3).
func (r *Result) UsedGrantID() string {
	if r == nil || !r.Allowed {
		return ""
	}
	return r.usedID
}

// SinceTap returns how long ago the core decided the request of r (the
// tap, for a request that the person approved), on the core's monotonic
// clock. A wall clock that is set back does not change it. With no core
// it returns LoginPreapproveTime: the broker then keeps no login (DESIGN.md
// section 21.3).
func (r *Result) SinceTap() time.Duration {
	if r == nil || r.core == nil || r.tap.mono.IsZero() {
		return LoginPreapproveTime
	}
	return max(r.core.clock.Now().Sub(r.tap.mono), 0)
}

// SkippedByReload reports whether StartGrants started nothing because a
// reload came after the core checked the request of r.
func (r *Result) SkippedByReload() bool {
	if r == nil || r.core == nil {
		return false
	}
	r.core.mu.Lock()
	defer r.core.mu.Unlock()
	return r.reloaded
}

// keeps reports whether the grant g of the config old is allowed in the
// same way by the config next.
func keeps(old, next *config.Broker, sameKey func(string) bool, g *grant) bool {
	if !old.SameClient(next, g.client) || len(g.refs) == 0 {
		return false
	}
	for _, r := range g.refs {
		if r.login {
			if !keepsLogin(old, next, r.name, g.client) {
				return false
			}
			continue
		}
		if r.project {
			if !keepsProject(old, next, r, g.client) {
				return false
			}
			continue
		}
		if !r.key {
			if !old.SameSecret(next, r.name, g.client) {
				return false
			}
			continue
		}
		if sameKey == nil || !sameKey(r.name) || !old.SameKey(next, r.name, g.client) {
			return false
		}
		for _, hk := range g.hostKeys {
			if !next.KeyHost(r.name, []byte(hk)) {
				return false
			}
		}
	}
	return true
}
