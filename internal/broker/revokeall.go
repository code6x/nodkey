package broker

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// RevokeAll ends every grant of the core of Run, of every client and kind
// (approval.Core.RevokeAll), and drops every login that a login
// pre-approval keeps (DESIGN.md section 8, "Revoke all"). It is the
// emergency stop: since scheduled and standing grants survive a restart,
// a restart is no stop any more. by says who asked, such as "nodkey
// revoke --all on the broker host"; it is the broker's own text, never
// text of a client.
//
// Each scheduled or standing grant gets its grant_ended entry (cause
// revoked). Then a grants_reset entry (cause revoked) says that no grant
// from before it may open again. It also covers a grant whose end another
// request has not written yet. Only when it is on disk is the result a
// success; else the error holds approval.ErrNotRecorded: the grants ended,
// but a restart may open them again. A grant that starts between the two
// steps goes on, and ends at the next restart.
//
// The approver gets one alert that says which of the two happened. It
// returns how many grants ended. Before Run, and after the core stopped, it
// ends nothing and returns an error.
func (s *Service) RevokeAll(by string) (int, error) {
	s.mu.Lock()
	core, closed := s.core, s.closed
	s.mu.Unlock()
	if core == nil || closed || s.coreStopped.Load() {
		return 0, errors.New("broker: the service does not run, so it cannot end the grants; start the broker " +
			"(systemctl start nodkey), as root, then run nodkey revoke --all again")
	}
	n := core.RevokeAll()
	s.forgetLogins()
	if _, err := s.append(audit.GrantsReset{Cause: audit.ResetRevoked}); err != nil {
		s.log.Error("broker: ALERT: every grant ended, as the person asked, but the audit log does not have it: a "+
			"restart may open grants again", slog.String("by", by), slog.Int("grants_ended", n))
		s.sendAlert(fmt.Sprintf("Every grant ended (%s): %d grant(s). But the audit log could not record it, so a "+
			"restart may open grants again. Check the disk, restart the broker, then run nodkey revoke --all "+
			"on the broker host, as root.", by, n))
		return n, fmt.Errorf("broker: %d grant(s) ended, but %w; check the disk, restart the broker "+
			"(systemctl restart nodkey), as root, then run nodkey revoke --all again", n, approval.ErrNotRecorded)
	}
	s.log.Warn("broker: every grant ended, as the person asked", slog.String("by", by), slog.Int("grants_ended", n))
	next := "Each later request needs a tap again, unless a \"never ask\" rule allows it. " +
		"A client may ask for a new grant with nodkey preapprove."
	if _, on := s.Paused(); on {
		next = "The broker is still paused: it refuses every request. " + s.resumeHow()
	}
	s.sendAlert(fmt.Sprintf("Every grant ended (%s): %d grant(s). %s", by, n, next))
	return n, nil
}
