package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/pair"
)

// Pairing (DESIGN.md section 10, "Pairing a new client"): while a window is
// open, and only then, a peer with an unknown key may finish the handshake
// and send one request to pair.Path. It never gets a client name, so
// ClientName and verifiedClient refuse it as before.

// Limits of the peers of a pairing.
const (
	maxPairPeers = 4
	// pairPeerTime is the time for the handshake, the headers and the body
	// together. It ends when the handler calls Keep.
	pairPeerTime = 5 * time.Second
)

// Errors of OpenPairing.
var (
	ErrPairingOpen = errors.New("another pairing is open; wait for its end (at most 5 minutes), or stop it with Ctrl-C")
	errPairKey     = errors.New("nodkey: the peer sent the broker's own key")
)

// PairPeer is the peer of one pairing request.
type PairPeer struct {
	// Pin is the pin of its key, from the finished handshake.
	Pin   config.Pin
	lease *pairLease
}

// Keep lets the request go on after pairPeerTime: its proof was right.
func (p PairPeer) Keep() { p.lease.timer.Stop() }

// Refuse answers 403 to a wrong proof. Any peer can cause it, so its log
// line counts to the limit of the lines about unknown keys (logs.go).
func (p PairPeer) Refuse(w http.ResponseWriter) {
	s := p.lease.w.s
	s.logLine(s.pinLimit, slog.LevelWarn, "transport: refused a pairing: the code is wrong, used up or too old", "pin", p.Pin.String())
	WriteError(w, http.StatusForbidden)
}

// PairHandler answers a request to pair.Path.
type PairHandler func(w http.ResponseWriter, r *http.Request, p PairPeer)

// PairWindow is an open pairing.
type PairWindow struct {
	s       *Server
	handler PairHandler
	mu      sync.Mutex
	shut    bool // no new peer
	closed  bool // no request either
	leases  map[*pairLease]bool
}

// pairLease is the place of one peer. It is freed when the time is up or
// its request ended; both close the connection.
type pairLease struct {
	w     *PairWindow
	pin   config.Pin
	conn  net.Conn
	timer *time.Timer
	used  bool // under w.mu
}

// OwnPin returns the pin of the broker's own key.
func (s *Server) OwnPin() config.Pin { return s.own }

// OpenPairing opens a window. There is at most one.
func (s *Server) OpenPairing(h PairHandler) (*PairWindow, error) {
	w := &PairWindow{s: s, handler: h, leases: make(map[*pairLease]bool)}
	if !s.pairing.CompareAndSwap(nil, w) {
		return nil, ErrPairingOpen
	}
	return w, nil
}

// Shut takes no more peers.
func (w *PairWindow) Shut() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.shut = true
}

// Close ends the window and closes the connections of its peers.
func (w *PairWindow) Close() {
	w.s.pairing.CompareAndSwap(w, nil)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.shut, w.closed = true, true
	for l := range w.leases {
		w.free(l)
	}
}

// free ends l. It needs w.mu.
func (w *PairWindow) free(l *pairLease) {
	if w.leases[l] {
		delete(w.leases, l)
		l.timer.Stop()
		_ = l.conn.Close()
	}
}

func (w *PairWindow) end(l *pairLease) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.free(l)
}

// admit gives the peer on conn a place, or nil.
func (w *PairWindow) admit(conn net.Conn, pin config.Pin) *pairLease {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.shut || conn == nil || len(w.leases) >= maxPairPeers {
		return nil
	}
	l := &pairLease{w: w, pin: pin, conn: conn}
	l.timer = time.AfterFunc(pairPeerTime, func() { w.end(l) })
	w.leases[l] = true
	return l
}

// take marks l as used by its one request.
func (l *pairLease) take() bool {
	l.w.mu.Lock()
	defer l.w.mu.Unlock()
	if l.w.closed || l.used || !l.w.leases[l] {
		return false
	}
	l.used = true
	return true
}

// admitUnknown gives a peer with an unknown key a place in the open
// window. It reports false when there is none.
func (s *Server) admitUnknown(p *peer, conn net.Conn, pin config.Pin) (bool, error) {
	w := s.pairing.Load()
	if w == nil {
		return false, nil
	}
	if pin == s.own {
		return false, errPairKey
	}
	l := w.admit(conn, pin)
	if l == nil {
		return false, nil
	}
	return true, p.setPairing(l)
}

// setPairing marks the connection as one of a pairing, with no name.
func (p *peer) setPairing(l *pairLease) error {
	if err := p.set("", l.pin); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lease = l
	return nil
}

// pairingLease returns the place of the connection of r, or nil when it
// is a connection of a client.
func pairingLease(r *http.Request) *pairLease {
	p, ok := r.Context().Value(peerKey{}).(*peer)
	if !ok || p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lease
}

// route sends the request of a pairing peer to the window, and every other
// request to next.
func (s *Server) route(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := pairingLease(r)
		if l == nil {
			next.ServeHTTP(w, r)
			return
		}
		defer func() {
			if v := recover(); v != nil {
				l.w.end(l)
				s.handlerPanicked(v)
			}
		}()
		w.Header().Set("Connection", "close")
		cs := r.TLS
		if cs == nil || !cs.HandshakeComplete || cs.DidResume || len(cs.PeerCertificates) != 1 ||
			PinOf(cs.PeerCertificates[0]) != l.pin || r.URL.Path != pair.Path || r.Method != http.MethodPost || !l.take() {
			s.logLine(s.connLimit, slog.LevelWarn, "transport: refused a request of a key that is not paired",
				"remote", remoteText(r.RemoteAddr))
			WriteError(w, http.StatusForbidden)
			l.w.release(l)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, pair.MaxBody)
		l.w.handler(w, r, PairPeer{Pin: l.pin, lease: l})
		_ = http.NewResponseController(w).Flush()
		// The place goes back now; net/http closes the connection itself
		// after the answer.
		l.w.release(l)
	})
}

// release frees the place of l, and leaves the connection to net/http.
func (w *PairWindow) release(l *pairLease) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.leases, l)
	l.timer.Stop()
}

// PairError is a refusal of the broker, by its HTTP status.
type PairError struct{ Status int }

func (e *PairError) Error() string { return "the broker answered " + http.StatusText(e.Status) }

// SendPair makes one connection to the broker at addr with the key of the
// client, takes the pin of whatever key the other side shows, and sends the
// proof that proof returns for that pin, on that one connection. An error of
// proof ends it with nothing sent. It returns
// the pin and the answer. The caller must check the proof in the answer
// before it trusts the pin or shows anything of the answer.
func SendPair(ctx context.Context, addr string, key tls.Certificate, proof func(broker config.Pin) ([]byte, error)) (config.Pin, *pair.Answer, error) {
	own, err := certificatePin(key)
	if err != nil {
		return config.Pin{}, nil, err
	}
	var broker config.Pin
	cfg := ClientTLSConfig(key, broker)
	// The one connection of the client that accepts an unknown key. The
	// proof is bound to that key, and nothing secret goes over it.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		pin, err := peerPin(cs)
		if err == nil && pin == own {
			err = ErrBrokerKey
		}
		broker = pin
		return err
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return config.Pin{}, nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	mac, err := proof(broker)
	if err != nil {
		return config.Pin{}, nil, err
	}
	body, err := json.Marshal(pair.Request{Proof: mac})
	if err != nil {
		return config.Pin{}, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://nodkey"+pair.Path, bytes.NewReader(body))
	if err != nil {
		return config.Pin{}, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Close = true
	if err := req.Write(conn); err != nil {
		return config.Pin{}, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, maxResponseHeaderBytes+pair.MaxBody)), req)
	if err != nil {
		return config.Pin{}, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return config.Pin{}, nil, &PairError{resp.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, pair.MaxBody+1))
	if err != nil {
		return config.Pin{}, nil, err
	}
	ans, err := decodeJSON[pair.Answer](data)
	if err != nil {
		return config.Pin{}, nil, err
	}
	return broker, ans, nil
}
