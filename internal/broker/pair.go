package broker

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/pair"
	"github.com/code6x/nodkey/internal/transport"
)

// Pairing a new client (DESIGN.md section 10).

// PairServer is the part of transport.Server that a pairing needs.
type PairServer interface {
	OwnPin() config.Pin
	OpenPairing(h transport.PairHandler) (*transport.PairWindow, error)
}

// pairNamePattern is the rule of a client name, as in package config.
var pairNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// The ends of a pairing that added nothing. root sees them on the broker
// host.
var (
	ErrPairName    = errors.New("the name must be 1 to 64 letters, digits, \".\", \"_\" and \"-\", and start with a letter or a digit")
	ErrPairKnown   = errors.New("the config has a client with this name already; to give it a new key, change its pin in the config by hand (docs/setup.md section 13)")
	ErrPairEnded   = errors.New("no machine was paired: the 5 minutes are over, or the broker stopped or loaded a new config; run the command again for a new code")
	ErrPairRefused = errors.New("no machine was paired: the request was not approved on the phone, or it failed (journalctl -u nodkey says why); the code is used up")
	ErrPairPaused  = errors.New("no machine was paired: an approver paused the broker, so it pairs nobody until the pause ends; once it is safe, " +
		"the first approver sends /resume to the bot in Telegram, and taps Resume (with ntfy: DESIGN.md section 8, \"The pause\"); then run the " +
		"command again for a new code")
)

// pairing is one open pairing.
type pairing struct {
	s    *Service
	srv  PairServer
	win  *transport.PairWindow
	v    *view // the config of its start
	name string
	code pair.Code
	ctx  context.Context
	end  time.Time
	// pauses is how many pauses there were at the start. After one more, no
	// side gets a pin (paused).
	pauses uint64

	mu   sync.Mutex
	used bool // a right proof came: the code takes no other
	done chan pairResult
}

type pairResult struct {
	pin config.Pin
	err error
}

// Pair opens a pairing for a new client name with code, calls opened, and
// waits until a client was approved, or the pairing ended: after pair.Life,
// when ctx ends, at a pause, at a reload, or when the broker stops. A paused
// broker opens none. It returns the pin of the client after the client got
// its answer. It changes no config.
func (s *Service) Pair(ctx context.Context, srv PairServer, name string, code pair.Code, opened func() error) (config.Pin, error) {
	if !pairNamePattern.MatchString(name) {
		return config.Pin{}, ErrPairName
	}
	ctx, cancel := context.WithTimeout(ctx, pair.Life)
	defer cancel()
	stop := context.AfterFunc(s.stopCtx, cancel)
	defer stop()
	p := &pairing{s: s, srv: srv, name: name, code: code, ctx: ctx, done: make(chan pairResult, 1), end: time.Now().Add(pair.Life)}
	win, err := srv.OpenPairing(p.serve)
	if err != nil {
		return config.Pin{}, err
	}
	defer win.Close()
	s.mu.Lock()
	s.endPairing = cancel
	// In one step, so that a pause is seen here, or closes pauseBegan.
	paused, pauseBegan, pauses := s.pause.on, s.pause.began, s.pause.count.Load()
	s.mu.Unlock()
	if paused {
		return config.Pin{}, ErrPairPaused
	}
	// After endPairing is set, so that a reload in between is seen.
	v := s.view()
	p.mu.Lock()
	p.win, p.v, p.pauses = win, v, pauses
	p.mu.Unlock()
	if _, known := v.cfg.Clients[name]; known {
		return config.Pin{}, ErrPairKnown
	}
	if err := opened(); err != nil {
		return config.Pin{}, err
	}
	s.log.Info("broker: a pairing is open", slog.String("client", name))
	defer s.log.Info("broker: the pairing ended", slog.String("client", name))
	select {
	case r := <-p.done:
		return r.pin, r.err
	case <-ctx.Done():
	case <-pauseBegan:
	}
	// A request that runs sees the end of ctx or the pause too, and says how
	// it ended.
	p.mu.Lock()
	used := p.used
	p.used = true
	p.mu.Unlock()
	if used {
		r := <-p.done
		return r.pin, r.err
	}
	if p.paused() {
		return config.Pin{}, ErrPairPaused
	}
	return config.Pin{}, ErrPairEnded
}

// paused reports whether a pause came since the start of the pairing, also
// one that has ended.
func (p *pairing) paused() bool { return p.s.pause.count.Load() != p.pauses }

// serve answers one request with a proof.
func (p *pairing) serve(w http.ResponseWriter, r *http.Request, peer transport.PairPeer) {
	req, err := transport.ReadJSON[pair.Request](w, r)
	if err != nil {
		return
	}
	own := p.srv.OwnPin()
	p.mu.Lock()
	// The proof and the use of the code are one step. The person needs
	// time to answer, so a proof at the very end does not count.
	ok := p.win != nil && !p.used && p.ctx.Err() == nil && time.Until(p.end) > approval.MinTimeLeft &&
		p.code.Equal(req.Proof, p.code.ClientProof(peer.Pin, own))
	if ok {
		p.used = true
	}
	p.mu.Unlock()
	if !ok {
		peer.Refuse(w)
		return
	}
	p.win.Shut()
	peer.Keep()
	res := pairResult{err: ErrPairRefused}
	defer func() { p.done <- res }() // also when the approver panics
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	sub, ok := p.approved(ctx, peer.Pin)
	if !ok {
		if p.paused() {
			res.err = ErrPairPaused
		}
		// Never why: this machine is not a client.
		transport.WriteError(w, http.StatusForbidden)
		// Now, before the end of the pairing closes the connection.
		_ = http.NewResponseController(w).Flush()
		return
	}
	err = transport.WriteJSON(w, http.StatusOK, pair.Answer{Name: p.name, Proof: p.code.BrokerProof(peer.Pin, own, p.name)})
	if err == nil {
		if err = http.NewResponseController(w).Flush(); errors.Is(err, http.ErrNotSupported) {
			err = nil
		}
	}
	if err != nil {
		p.s.log.Warn("broker: cannot write the answer of the pairing; the client is not added", slog.String("client", p.name))
		_, _ = p.s.append(audit.Denied{Subject: sub, Cause: audit.CauseCancelled})
		return
	}
	res = pairResult{pin: peer.Pin}
}

// approved asks the approver about the key pin, and writes the entries of
// the answer. It reports true only for an approval that is on disk, while
// the pairing is still open, the config is still the one of its start, and
// no pause came. Then the pairing is done: a later pause stops no side.
func (p *pairing) approved(ctx context.Context, pin config.Pin) (audit.Subject, bool) {
	s := p.s
	adm := s.enter(p.name)
	defer s.leave(p.name, adm)
	if adm.status != 0 {
		if adm.cause == audit.CausePaused { // the pause came after the right proof
			rq := &request{s: s, client: p.name, kind: audit.KindPair}
			rq.recordDenied(audit.Subject{ClientPin: pin.String()}, adm.cause, adm.code, false)
		}
		return audit.Subject{}, false
	}
	res := adm.core.Decide(ctx, &approval.Request{Client: p.name, Kind: audit.KindPair, ClientPin: pin, NotAfter: p.end, Paused: p.paused})
	if res.Err != nil {
		s.log.Warn("broker: the approver failed; the pairing is denied", slog.String("request_id", res.RequestID),
			slog.String("client", p.name), slog.String("error", errorText(res.Err)))
	}
	for _, ev := range res.Events() {
		if _, err := s.append(ev); err != nil {
			return res.Subject, false
		}
	}
	if !res.Allowed {
		return res.Subject, false
	}
	var cause audit.Cause
	switch {
	case s.coreStopped.Load() || s.broken.Load() || ctx.Err() != nil || s.view() != p.v:
		cause = audit.CauseCancelled
	case p.paused():
		// Keep this check the last one. Before it, no side has a pin; after
		// it, both get theirs, so a pause never leaves only one with it.
		cause = audit.CausePaused
	default:
		return res.Subject, true
	}
	_, _ = s.append(audit.Denied{Subject: res.Subject, Cause: cause})
	return res.Subject, false
}

// stopPairing ends the open pairing, if any (Reload).
func (s *Service) stopPairing() {
	s.mu.Lock()
	end := s.endPairing
	s.mu.Unlock()
	if end != nil {
		end()
	}
}
