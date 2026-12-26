package broker

// Tests of a pause while a client is paired (DESIGN.md section 10,
// "Pairing a new client"). The tests of the commands are in cmd/nodkey.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/pair"
	"github.com/code6x/nodkey/internal/transport"
)

// openPairing is a Pair that runs in its own goroutine.
type openPairing struct {
	code pair.Code
	done chan pairResult
}

// openPair opens a pairing of web-1 on srv, and returns once it is open.
func (e *env) openPair(srv PairServer) *openPairing {
	e.t.Helper()
	code, err := pair.New()
	if err != nil {
		e.t.Fatal(err)
	}
	p := &openPairing{code: code, done: make(chan pairResult, 1)}
	opened := make(chan struct{})
	go func() {
		pin, err := e.svc.Pair(e.t.Context(), srv, "web-1", code, func() error { close(opened); return nil })
		p.done <- pairResult{pin, err}
	}()
	select {
	case <-opened:
	case r := <-p.done:
		e.t.Fatalf("Pair: %v", r.err)
	case <-time.After(waitLimit):
		e.t.Fatal("Pair did not open")
	}
	return p
}

// wait returns the end of Pair.
func (p *openPairing) wait(t testing.TB) pairResult {
	t.Helper()
	select {
	case r := <-p.done:
		return r
	case <-time.After(waitLimit):
		t.Fatal("Pair did not end")
		return pairResult{}
	}
}

// join sends the proof of a new client with key, as nodkey pair does. It
// returns nil only when the client got the pin of the broker: an answer
// with the right proof.
func (e *env) join(ctx context.Context, key tlsKey, code pair.Code) error {
	ctx, cancel := context.WithTimeout(ctx, waitLimit)
	defer cancel()
	broker, ans, err := transport.SendPair(ctx, e.addr, key.cert, func(b config.Pin) ([]byte, error) {
		return code.ClientProof(key.pin, b), nil
	})
	if err != nil {
		return err
	}
	if broker != e.broker.pin || !code.Equal(ans.Proof, code.BrokerProof(key.pin, broker, ans.Name)) {
		return errors.New("the answer has no right proof")
	}
	return nil
}

// startJoin runs join in its own goroutine.
func (e *env) startJoin(key tlsKey, code pair.Code) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- e.join(e.t.Context(), key, code) }()
	return ch
}

// mustRefusePair fails unless err is a plain 403: a machine that is not a
// client learns nothing about the pause.
func mustRefusePair(t testing.TB, err error) {
	t.Helper()
	var refused *transport.PairError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden {
		t.Errorf("the new client got %v, want 403", err)
	}
}

// mustNotPair fails unless r is the end of a pairing by a pause.
func mustNotPair(t testing.TB, r pairResult) {
	t.Helper()
	if !errors.Is(r.err, ErrPairPaused) || r.pin != (config.Pin{}) {
		t.Errorf("Pair = %s, %v; want no pin and ErrPairPaused", r.pin, r.err)
	}
}

// TestPairWhilePaused: a paused broker opens no pairing, and the error says
// how to end the pause. After Resume a pairing opens again.
func TestPairWhilePaused(t *testing.T) {
	check := func(t *testing.T, e *env) {
		t.Helper()
		code, err := pair.New()
		if err != nil {
			t.Fatal(err)
		}
		pin, err := e.svc.Pair(t.Context(), e.srv, "web-1", code, func() error {
			return errors.New("the pairing is open")
		})
		mustNotPair(t, pairResult{pin, err})
		if err == nil || !strings.Contains(err.Error(), "/resume") {
			t.Errorf("the error does not say how to end the pause: %v", err)
		}
		if err := e.join(t.Context(), newTLSKey(t, ""), code); err == nil {
			t.Error("a new client got the pin of a paused broker")
		}
		if got := e.svc.Resume(approverID); !strings.HasPrefix(got, "Resumed.") {
			t.Fatalf("Resume = %q", got)
		}
		e.openPair(e.srv)
	}
	t.Run("a pause", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.svc.Pause(approverID)
		check(t, e)
	})
	t.Run("a pause file that cannot be read", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "audit.jsonl.paused")
		if err := os.Mkdir(file, 0o700); err != nil { // no regular file: the broker cannot read it
			t.Fatal(err)
		}
		e := newEnv(t, envOptions{pauseFile: file})
		e.waitRunning()
		check(t, e)
	})
}

// TestPauseEndsOpenPairing: a pause ends a pairing that no client has
// answered yet, and Resume does not bring it back.
func TestPauseEndsOpenPairing(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := e.openPair(e.srv)
	e.svc.Pause(approverID)
	mustNotPair(t, p.wait(t))
	key := newTLSKey(t, "")
	if err := e.join(t.Context(), key, p.code); err == nil {
		t.Error("a new client was paired while paused")
	}
	e.svc.Resume(approverID)
	if err := e.join(t.Context(), key, p.code); err == nil {
		t.Error("a new client was paired after Resume")
	}
	// The next pairing has another code: the old one is of no use there.
	e.openPair(e.srv)
	mustRefusePair(t, e.join(t.Context(), key, p.code))
	if n := len(e.approver.Asked()); n != 0 {
		t.Errorf("%d messages, want none", n)
	}
}

// TestPauseEndsWaitingPairing: a pause denies a pairing that waits for the
// tap. Neither side gets a pin, the entries name the pause, and a tap on
// the old message does nothing after Resume.
func TestPauseEndsWaitingPairing(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := e.openPair(e.srv)
	key := newTLSKey(t, "")
	joined := e.startJoin(key, p.code)
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.svc.Pause(approverID)
	mustRefusePair(t, <-joined)
	mustNotPair(t, p.wait(t))
	events := requestEvents(e.audit.all(), id)
	mustEvents(t, events, "request denied:paused")
	if s := subjectOf(events[len(events)-1]); s.Kind != audit.KindPair || s.ClientPin != key.pin.String() {
		t.Errorf("the entry is about %+v", s)
	}
	waitLog(t, e.alerts, "1 waiting request(s) denied")
	e.svc.Resume(approverID)
	if err := e.approver.Tap(id, audit.AnswerApproveOnce); err == nil {
		t.Error("a tap on the message from before the pause counted")
	}
}

// TestPauseAfterThePairingTap: the pause comes after the tap, while the
// decision is written. Neither side has a pin yet, and neither gets one,
// also when the pause has ended by then.
func TestPauseAfterThePairingTap(t *testing.T) {
	for _, resume := range []bool{false, true} {
		t.Run(fmt.Sprintf("resume=%v", resume), func(t *testing.T) {
			e := newEnv(t, envOptions{})
			gate := make(chan struct{})
			e.audit.mu.Lock()
			e.audit.gate = gate
			e.audit.gateFor = func(ev audit.Event) bool { _, ok := ev.(audit.Decision); return ok }
			e.audit.mu.Unlock()
			p := e.openPair(e.srv)
			joined := e.startJoin(newTLSKey(t, ""), p.code)
			id := e.waitAsked(1)[0].Prompt.RequestID
			e.tap(id, audit.AnswerApproveOnce)
			e.audit.waitGated(t)
			e.svc.Pause(approverID)
			if resume {
				e.svc.Resume(approverID)
			}
			close(gate)
			mustRefusePair(t, <-joined)
			mustNotPair(t, p.wait(t))
			mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_once denied:paused")
		})
	}
}

// answerHook calls then just before the first byte of the answer to a new
// client goes out.
type answerHook struct {
	PairServer
	then func()
}

func (s answerHook) OpenPairing(h transport.PairHandler) (*transport.PairWindow, error) {
	return s.PairServer.OpenPairing(func(w http.ResponseWriter, r *http.Request, p transport.PairPeer) {
		h(hookedWriter{w, s.then}, r, p)
	})
}

type hookedWriter struct {
	http.ResponseWriter
	then func()
}

func (w hookedWriter) WriteHeader(status int) {
	w.then()
	w.ResponseWriter.WriteHeader(status)
}

func (w hookedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// TestPauseAfterThePairingIsDone: a pause after the last check, before the
// first byte of the answer, comes too late for both sides: each gets the
// pin of the other, and the paused broker still loads the new config.
func TestPauseAfterThePairingIsDone(t *testing.T) {
	e := newEnv(t, envOptions{})
	p := e.openPair(answerHook{e.srv, func() { e.svc.Pause(approverID) }})
	key := newTLSKey(t, "")
	joined := e.startJoin(key, p.code)
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.tap(id, audit.AnswerApproveOnce)
	if err := <-joined; err != nil {
		t.Errorf("the new client: %v", err)
	}
	if r := p.wait(t); r.err != nil || r.pin != key.pin {
		t.Errorf("Pair = %s, %v; want the pin of the client", r.pin, r.err)
	}
	mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_once")
	if _, on := e.svc.Paused(); !on {
		t.Error("not paused")
	}
	if _, err := e.svc.Reload(e.cfg, e.svc.view().keys, strings.Repeat("0", 64)); err != nil {
		t.Errorf("a reload while paused: %v", err)
	}
}

// TestPairProofAfterPauseAndResume: a pause that ended at once still ended
// the pairing, also for a right proof that comes before Pair could see the
// pause.
func TestPairProofAfterPauseAndResume(t *testing.T) {
	e := newEnv(t, envOptions{})
	code, err := pair.New()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := e.svc.Pair(t.Context(), e.srv, "web-1", code, func() error {
		// Pair waits for the end of this function.
		e.svc.Pause(approverID)
		e.svc.Resume(approverID)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		mustRefusePair(t, e.join(ctx, newTLSKey(t, ""), code))
		return nil
	})
	mustNotPair(t, pairResult{pin, err})
	if n := len(e.approver.Asked()); n != 0 {
		t.Errorf("%d messages, want none", n)
	}
}

// TestPauseBeforeThePairingIsAsked: the pause comes between the right proof
// and the question on the phone. The phone shows nothing, and the entries
// say why.
func TestPauseBeforeThePairingIsAsked(t *testing.T) {
	for _, resume := range []bool{false, true} {
		t.Run(fmt.Sprintf("resume=%v", resume), func(t *testing.T) {
			e := newEnv(t, envOptions{})
			p := &pairing{s: e.svc, v: e.svc.view(), name: "web-1", end: time.Now().Add(pair.Life)}
			e.svc.Pause(approverID)
			if resume {
				e.svc.Resume(approverID)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if _, ok := p.approved(ctx, newTLSKey(t, "").pin); ok {
				t.Error("approved")
			}
			if n := len(e.approver.Asked()); n != 0 {
				t.Errorf("%d messages, want none", n)
			}
			var events []audit.Event
			for _, ev := range e.audit.all() {
				if subjectOf(ev).Kind == audit.KindPair {
					events = append(events, ev)
				}
			}
			mustEvents(t, events, "request denied:paused")
		})
	}
}

// TestPauseRacesPairing: a tap and a pause at the same time. Whichever is
// first, both sides have the pin of the other, or neither has.
func TestPauseRacesPairing(t *testing.T) {
	e := newEnv(t, envOptions{})
	both := 0
	for n := 1; n <= 40; n++ {
		p := e.openPair(e.srv)
		key := newTLSKey(t, "")
		joined := e.startJoin(key, p.code)
		id := e.waitAsked(n)[n-1].Prompt.RequestID
		tapped := make(chan struct{})
		go func() {
			defer close(tapped)
			_ = e.approver.Tap(id, audit.AnswerApproveOnce) // the pause may be first
		}()
		time.Sleep(time.Duration(n%10*30) * time.Microsecond)
		e.svc.Pause(approverID)
		err, r := <-joined, p.wait(t)
		<-tapped
		switch {
		case err == nil && r.err == nil && r.pin == key.pin:
			both++
		case err != nil && r.err != nil:
			mustRefusePair(t, err)
			mustNotPair(t, r)
		default:
			t.Errorf("round %d: the client got %v, and Pair %s, %v", n, err, r.pin, r.err)
		}
		if got := e.svc.Resume(approverID); !strings.HasPrefix(got, "Resumed.") {
			t.Fatalf("Resume = %q", got)
		}
		e.clock.Advance(time.Minute) // the limit of messages in a minute
	}
	t.Logf("%d of 40 were done before the pause", both)
}
