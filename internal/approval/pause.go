package approval

import "github.com/code6x/nodkey/internal/audit"

// Pause is the kill switch (DESIGN.md section 8, "The pause"): it ends
// every grant, as RevokeAll does, and denies every request that is in
// Decide now, in a queue or waiting for a tap, with cause paused. Until
// Resume, every new request is denied with that cause at once, also one
// that a "never ask" rule allows. No approval from before it starts a
// grant.
//
// user is the approver who paused, for the messages and the entries of the
// grants, or 0 when it is not known. Pause returns how many requests it
// denied, and how many grants it ended. The messages of the requests are
// updated as at any deny.
func (c *Core) Pause(user int64) (requests, grants int) {
	c.mu.Lock()
	c.paused = true
	c.revokedAt = c.decisions
	// The queues first, so that a place that a waiting request frees never
	// goes to a request in a queue.
	for _, cs := range c.clients {
		for _, q := range cs.queue {
			c.finish(q, c.denied(q, audit.CausePaused))
			close(q.ready)
			requests++
		}
		cs.queue = nil
	}
	for id, p := range c.waiting {
		delete(c.waiting, id)
		c.client(p.client).releaseN(p.places())
		c.finish(p, c.denied(p, audit.CausePaused))
		close(p.done)
		requests++
	}
	for _, p := range c.ids {
		// Being checked, or its messages are being sent: Decide looks at
		// halted before the next step.
		p.halted = true
		if p.stopAsk != nil {
			p.stopAsk() // no message goes out from now on
		}
		if p.state == stateAsking {
			requests++
		}
	}
	for _, g := range c.grants {
		g.revokedBy = user // the messages of the grants name who ended them
	}
	c.queueEnded(c.endWhere(func(*grant) audit.EndCause {
		grants++
		return audit.EndRevoked
	}))
	c.mu.Unlock()
	c.deliverEnded()
	return requests, grants
}

// Resume ends a Pause. No request and no grant from before it comes back.
func (c *Core) Resume() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paused = false
}
