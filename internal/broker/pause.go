package broker

import (
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/pause"
)

// The pause is the kill switch on the phone (DESIGN.md section 8, "The
// pause"). An approver sends /pause to the bot: the broker ends every
// grant, denies the requests that wait, and refuses every new request at
// once, until the first approver resumes. The pause file keeps the pause
// over a restart.

// pauseState is the pause of a Service.
type pauseState struct {
	// file is the pause file, or "" for a Service that cannot be paused.
	// write and clear are pause.Write and pause.Clear; tests replace them.
	file  string
	write func(path string, st pause.State) error
	clear func(path string) error

	// changing is held during a whole Pause or Resume. Take it before
	// Service.mu.
	changing sync.Mutex
	// recorded is true when the pause file and the entries of this pause
	// are on disk: a second Pause then has nothing to do. Under changing.
	recorded bool

	// on and state are the pause of now. Under Service.mu.
	on    bool
	state pause.State

	// count counts the pauses since the start. A request that came before
	// a pause gets nothing after it (request.paused, pairing.paused), also
	// when the pause has ended since. It changes under Service.mu.
	count atomic.Uint64

	// began is closed while the broker is paused, so that a request that
	// waits for a place to read its body ends at once, and an open pairing
	// too. Under Service.mu.
	began chan struct{}

	// changed gets a value after each Pause and Resume.
	changed chan struct{}
}

// init sets the pause as the pause file says.
func (p *pauseState) init(file string) {
	p.file, p.write, p.clear = file, pause.Write, pause.Clear
	p.changed = make(chan struct{}, 1)
	if file == "" {
		p.began = make(chan struct{})
		return
	}
	p.state, p.on = pause.Read(file)
	// Read also reports a pause when it cannot tell. Then the next /pause
	// writes the file, so that the pause stays when the disk works again.
	p.recorded = p.on && pause.Exists(file)
	p.began = make(chan struct{})
	if p.on {
		close(p.began)
	}
}

// Paused reports whether the broker is paused, and since when and by whom,
// as far as the pause file says.
func (s *Service) Paused() (pause.State, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pause.state, s.pause.on
}

// PauseChanged gets a value after the broker was paused or resumed, for
// the status file of nodkey broker.
func (s *Service) PauseChanged() <-chan struct{} { return s.pause.changed }

// Pause pauses the broker for the approver user (telegram.Options.Pause).
// From the first step on, every new request is refused. Then it writes the
// pause file, denies the requests that wait and ends every grant
// (approval.Core.Pause), and writes the entries requests_paused and
// grants_reset.
// So nothing that fails later can leave the broker open.
//
// Every approver gets an alert that says what happened, also what did not
// work. When the broker was paused already, Pause returns the text of the
// answer for user, and sends no alert.
func (s *Service) Pause(user int64) string {
	p := &s.pause
	if p.file == "" {
		return "This broker cannot be paused."
	}
	p.changing.Lock()
	defer p.changing.Unlock()
	s.mu.Lock()
	if p.on && p.recorded {
		st := p.state
		s.mu.Unlock()
		return "The broker is paused already" + st.SinceText() + ": it refuses every request. " + s.resumeHow()
	}
	if !p.on {
		p.on, p.state = true, pause.State{Since: s.now().UTC().Truncate(time.Second), By: user}
		p.count.Add(1)
		close(p.began)
	} else if p.state.Since.IsZero() {
		// Paused since a start that could not read the file: this is the
		// first /pause that the broker knows of.
		p.state = pause.State{Since: s.now().UTC().Truncate(time.Second), By: user}
	}
	st, core := p.state, s.core
	s.mu.Unlock()

	// The file before the entries that core.Pause writes for each grant: a
	// crash between them must not lose the pause.
	werr := p.write(p.file, st)
	requests, grants := 0, 0
	if core != nil {
		requests, grants = core.Pause(user)
	}
	s.forgetLogins()
	if werr != nil {
		s.log.Error("broker: ALERT: the broker is paused, but the pause file cannot be written: a restart ends the pause",
			slog.String("error", errorText(werr)))
	}
	_, aerr := s.append(audit.RequestsPaused{UserID: user})
	if aerr == nil {
		_, aerr = s.append(audit.GrantsReset{Cause: audit.ResetRevoked})
	}
	p.recorded = werr == nil && aerr == nil
	s.log.Warn("broker: paused, as an approver asked; every request is refused until the first approver resumes",
		slog.Int64("user_id", user), slog.Int("requests_denied", requests), slog.Int("grants_ended", grants))
	msg := fmt.Sprintf("PAUSED%s. The broker refuses every request from now on. %d waiting request(s) denied, %d grant(s) ended.",
		s.byApprover(user), requests, grants)
	switch {
	case werr != nil:
		msg += " But the pause could not be saved on the disk: a RESTART WOULD END IT, and may open grants again. " +
			"Stop the broker on its host, as root (systemctl stop nodkey), or free some space there and send /pause again."
	case aerr != nil:
		msg += " It stays paused after a restart. But the audit log could not record the pause. Check the disk of the broker host, " +
			"then restart the broker."
	default:
		msg += " It stays paused after a restart. " + s.resumeHow()
	}
	s.sendAlert(msg + alertTime(st.Since))
	s.pauseChanged()
	return ""
}

// Resume ends the pause for the approver user, who tapped the button
// (telegram.Options.Resume). First the requests_resumed entry, then the
// pause file goes, and only then does the broker take requests. When a
// step fails, the broker stays paused. It returns the text of the answer
// to the tap, which the message shows too. The tap used up the button, so
// after a failure the text says to send /resume again. No grant from before
// the pause comes back.
func (s *Service) Resume(user int64) string {
	const failed = "Still paused: "
	p := &s.pause
	p.changing.Lock()
	defer p.changing.Unlock()
	s.mu.Lock()
	on, core, closed := p.on, s.core, s.closed
	s.mu.Unlock()
	switch {
	case !on:
		return "The broker is not paused."
	case core == nil || closed || s.coreStopped.Load():
		return failed + "the broker is starting or stopping. Send /resume again in a minute."
	case s.broken.Load():
		return failed + "the audit log cannot be written. Check the disk of the broker host, restart the broker, then send /resume again."
	}
	if _, err := s.append(audit.RequestsResumed{UserID: user}); err != nil {
		return failed + "the audit log could not record it. Check the disk of the broker host, restart the broker, then send /resume again."
	}
	if err := p.clear(p.file); err != nil {
		s.log.Error("broker: cannot remove the pause file; the broker stays paused", slog.String("error", errorText(err)))
		// The log says resumed: say again that the broker is paused. The
		// file may be gone already, so write it again too.
		s.mu.Lock()
		st := p.state
		s.mu.Unlock()
		werr := p.write(p.file, st)
		_, aerr := s.append(audit.RequestsPaused{UserID: user})
		p.recorded = werr == nil && aerr == nil
		if werr != nil {
			s.log.Error("broker: ALERT: the broker is paused, but the pause file cannot be written: a restart ends the pause",
				slog.String("error", errorText(werr)))
			return failed + "the pause file could not be changed, and a RESTART MAY END THE PAUSE. Check the disk of the broker host, then send /resume again."
		}
		return failed + "the pause file could not be removed. The journal of the broker says why. Fix that, then send /resume again."
	}
	core.Resume()
	s.mu.Lock()
	p.on, p.state, p.began = false, pause.State{}, make(chan struct{})
	s.mu.Unlock()
	p.recorded = false
	s.log.Warn("broker: resumed, as an approver asked; it takes requests again", slog.Int64("user_id", user))
	s.sendAlert("RESUMED" + s.byApprover(user) + ". The broker takes requests again. No grant from before the pause is open. " +
		`"Never ask" rules work again.` + alertTime(s.now()))
	s.pauseChanged()
	return "Resumed. The broker takes requests again."
}

// pauseChanged wakes the reader of PauseChanged.
func (s *Service) pauseChanged() {
	select {
	case s.pause.changed <- struct{}{}:
	default: // it is awake already
	}
}

// alertTime ends an alert about the pause with the time of the event: two
// alerts can arrive in another order than they were sent, and a PAUSED that
// comes after its RESUMED must not look like a new pause.
func alertTime(t time.Time) string {
	return " Time: " + t.Local().Format("2006-01-02 15:04:05 MST") + "."
}

// byApprover is " by NAME" for an alert to more than one approver, or ""
// for one approver.
func (s *Service) byApprover(user int64) string {
	tg := s.view().cfg.Telegram
	if len(tg.Approvers()) < 2 {
		return ""
	}
	return " by " + tg.ApproverName(user)
}

// PausedNotice returns the alert after the start of a paused broker, or ""
// when it is not paused.
func (s *Service) PausedNotice() string {
	st, on := s.Paused()
	if !on {
		return ""
	}
	return "The broker started, and it is STILL PAUSED" + st.SinceText() + ": it refuses every request, and no grant from " +
		"before is open. " + s.resumeHow()
}

// resumeHow says how to end the pause.
func (s *Service) resumeHow() string {
	cfg := s.view().cfg
	if cfg.Ntfy != nil {
		return "ntfy has no command for it. To end the pause, put [telegram] back into the broker config, restart the " +
			"broker, and send /resume to the bot."
	}
	tg := cfg.Telegram
	if ids := tg.Approvers(); len(ids) > 1 {
		return "Only " + tg.ApproverName(ids[0]) + " can end the pause: send /resume to this bot."
	}
	return "To end the pause, send /resume to this bot."
}

// pauseBegan returns a channel that is closed while the broker is paused.
func (s *Service) pauseBegan() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pause.began
}

// paused reports whether a pause came since the request began.
func (rq *request) paused() bool { return rq.s.pause.count.Load() != rq.pauses }

// denyPaused denies a request that the core allowed, or was about to
// allow, because a pause came: cause paused, 423.
func (rq *request) denyPaused() {
	rq.ended = true
	_, _ = rq.s.append(audit.Denied{Subject: rq.sub, Cause: audit.CausePaused})
	rq.answer(statusFor(audit.CausePaused))
}
