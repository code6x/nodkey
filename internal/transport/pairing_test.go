package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/pair"
)

func pairProof(config.Pin) ([]byte, error) { return []byte("proof"), nil }

// pairAnswer is a handler that answers every proof.
func pairAnswer(t *testing.T, want config.Pin) PairHandler {
	return func(w http.ResponseWriter, r *http.Request, p PairPeer) {
		if p.Pin != want {
			t.Errorf("the handler got the pin %s, want %s", p.Pin, want)
		}
		if name, ok := ClientName(r.Context()); ok || name != "" {
			t.Errorf("a peer of a pairing has the client name %q", name)
		}
		if _, err := ReadJSON[pair.Request](w, r); err == nil {
			_ = WriteJSON(w, http.StatusOK, pair.Answer{Name: "web-1", Proof: []byte("x")})
		}
	}
}

// TestPairingWindow: an unknown key gets through only while a window is
// open, only to the one path, and never to the handler of the clients.
func TestPairingWindow(t *testing.T) {
	broker, laptop, stranger := newTestKey(t), newTestKey(t), newTestKey(t)
	b := startBroker(t, broker, clientTable(map[string]config.Pin{"laptop": laptop.pin}), nil)
	send := func(key testKey) (config.Pin, *pair.Answer, error) {
		return SendPair(t.Context(), b.addr, key.cert, pairProof)
	}
	if _, _, err := send(stranger); err == nil {
		t.Fatal("an unknown key got an answer with no pairing open")
	}
	w, err := b.srv.OpenPairing(pairAnswer(t, stranger.pin))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.srv.OpenPairing(pairAnswer(t, stranger.pin)); !errors.Is(err, ErrPairingOpen) {
		t.Errorf("a second pairing: %v", err)
	}
	if pin, ans, err := send(stranger); err != nil || pin != broker.pin || ans.Name != "web-1" {
		t.Fatalf("SendPair = %s, %v, %v", pin, ans, err)
	}
	// Every other path and method is refused, and the clients go on.
	c := newTestClient(t, b, stranger, broker.pin)
	if name, err := ask(t, c, b.addr); err == nil {
		t.Errorf("an unknown key reached the handler of the clients as %q", name)
	}
	if n := b.calls.Load(); n != 0 {
		t.Errorf("%d requests of an unknown key reached the handler of the clients", n)
	}
	if name, err := ask(t, newTestClient(t, b, laptop, broker.pin), b.addr); err != nil || name != "laptop" {
		t.Errorf("a client during a pairing: %q, %v", name, err)
	}
	// A client with a name does not get to the pairing.
	if _, _, err := send(laptop); err == nil {
		t.Error("a client of the config got an answer of the pairing")
	}
	// The broker's own key is never a client.
	if _, _, err := send(broker); err == nil {
		t.Error("the broker's own key got an answer of the pairing")
	}
	w.Shut()
	if _, _, err := send(stranger); err == nil {
		t.Error("an unknown key got an answer after Shut")
	}
	w.Close()
	if _, _, err := send(stranger); err == nil {
		t.Error("an unknown key got an answer after Close")
	}
}

// TestPairingPlaces: silent peers hold at most maxPairPeers places, and
// lose them after pairPeerTime or at Close.
func TestPairingPlaces(t *testing.T) {
	broker, stranger := newTestKey(t), newTestKey(t)
	b := startBroker(t, broker, nil, nil) // a broker with no clients starts, and can pair the first one
	w, err := b.srv.OpenPairing(pairAnswer(t, stranger.pin))
	if err != nil {
		t.Fatal(err)
	}
	places := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.leases)
	}
	var conns []net.Conn
	for range maxPairPeers {
		c, err := (&tls.Dialer{Config: ClientTLSConfig(stranger.cert, broker.pin)}).DialContext(t.Context(), "tcp", b.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		conns = append(conns, c)
	}
	for end := time.Now().Add(3 * time.Second); places() < maxPairPeers && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if _, _, err := SendPair(t.Context(), b.addr, stranger.cert, pairProof); err == nil {
		t.Errorf("one more than %d peers", maxPairPeers)
	}
	// The broker ends the silent ones, and then there is a place again.
	_ = conns[0].SetReadDeadline(time.Now().Add(pairPeerTime + 5*time.Second))
	if _, err := conns[0].Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a silent peer: %v", err)
	}
	for end := time.Now().Add(3 * time.Second); places() > 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if _, _, err := SendPair(t.Context(), b.addr, stranger.cert, pairProof); err != nil {
		t.Errorf("after the silent peers: %v", err)
	}
	w.Close()
	if n := places(); n != 0 {
		t.Errorf("%d places after Close", n)
	}
}

// TestPairingRefusalsAreLimited: a stranger who sends wrong proofs again and
// again cannot fill the journal.
func TestPairingRefusalsAreLimited(t *testing.T) {
	broker, stranger := newTestKey(t), newTestKey(t)
	b := startBroker(t, broker, nil, nil)
	w, err := b.srv.OpenPairing(func(w http.ResponseWriter, _ *http.Request, p PairPeer) { p.Refuse(w) })
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for range logLinesPerWindow + 20 {
		var pe *PairError
		if _, _, err := SendPair(t.Context(), b.addr, stranger.cert, pairProof); !errors.As(err, &pe) || pe.Status != http.StatusForbidden {
			t.Fatalf("a refused proof: %v", err)
		}
	}
	if n := strings.Count(b.logs.String(), "refused a pairing"); n == 0 || n > 2*logLinesPerWindow {
		t.Errorf("%d lines for %d refusals", n, logLinesPerWindow+20)
	} else if n == logLinesPerWindow+20 {
		t.Error("the lines are not limited")
	}
}
