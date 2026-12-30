package client

// Tests of sealtap ssh-agent --grant-token: each signature sends the token
// of the standing grant and saves the new one before ssh gets the
// signature (DESIGN.md section 8, "An SSH key").

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/api"
	"sealtap.dev/sealtap/internal/grantkey"
	"sealtap.dev/sealtap/internal/transport"
)

// tokenBroker is a fake broker that signs with signer when the request
// has the current token, and answers with a new one. answer, if set,
// replaces the token of the answer.
type tokenBroker struct {
	*fakeBroker
	mu      sync.Mutex
	current grantkey.Token
	seen    []string // the tokens that came, in order
	busy    bool
	overlap bool // two requests with a token ran at the same time
}

func newTokenBroker(t *testing.T, signer ssh.AlgorithmSigner, first grantkey.Token, answer func(grantkey.Token) string) *tokenBroker {
	t.Helper()
	tb := &tokenBroker{current: first}
	tb.fakeBroker = newFakeBroker(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == api.PathKeys {
			_, _ = transport.ReadJSON[api.KeysRequest](w, r)
			_ = transport.WriteJSON(w, http.StatusOK, api.KeysAnswer{Keys: []api.Key{{Name: "deploy", PublicKey: signer.PublicKey().Marshal()}}})
			return
		}
		req, err := transport.ReadJSON[api.SignRequest](w, r)
		if err != nil {
			return
		}
		got := r.Header.Values(api.GrantTokenHeader)
		tb.mu.Lock()
		if tb.busy {
			tb.overlap = true
		}
		tb.busy = true
		tb.seen = append(tb.seen, strings.Join(got, ","))
		ok := len(got) == 1 && got[0] == tb.current.Reveal()
		next, _ := grantkey.New()
		if ok {
			tb.current = next
		}
		tb.mu.Unlock()
		defer func() { tb.mu.Lock(); tb.busy = false; tb.mu.Unlock() }()
		if !ok {
			transport.WriteError(w, http.StatusForbidden)
			return
		}
		sig, err := signer.SignWithAlgorithm(rand.Reader, req.Data, "")
		if err != nil {
			transport.WriteError(w, http.StatusInternalServerError)
			return
		}
		raw := next.Reveal()
		if answer != nil {
			raw = answer(next)
		}
		_ = transport.WriteJSON(w, http.StatusOK, api.SignAnswer{Format: sig.Format, Blob: sig.Blob, GrantToken: api.HiddenToken(raw)})
	})
	return tb
}

func tokenFileWith(t *testing.T, tok grantkey.Token) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "token")
	if err := SaveGrantToken(file, tok); err != nil {
		t.Fatal(err)
	}
	return file
}

// TestAgentGrantTokenRotates: logins one after the other and at the same
// time each send the current token once, and the file ends with the last
// token. No line holds a token.
func TestAgentGrantTokenRotates(t *testing.T) {
	t.Parallel()
	deploy, _ := newSSHKey(t)
	first := newToken(t)
	file := tokenFileWith(t, first)
	tb := newTokenBroker(t, deploy, first, nil)
	au := startAgent(t, tb.b, agentOptions{tokenFile: file})
	for range 2 {
		data := []byte("data " + rand.Text())
		if sig := signOnce(t, au, deploy.PublicKey(), data, 0); sig == nil || deploy.PublicKey().Verify(data, sig) != nil {
			t.Fatalf("no valid signature; lines %q", au.lines())
		}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if sig := signOnce(t, au, deploy.PublicKey(), []byte("data "+rand.Text()), 0); sig == nil {
				t.Errorf("no signature; lines %q", au.lines())
			}
		})
	}
	wg.Wait()
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.overlap || len(tb.seen) != 6 {
		t.Fatalf("overlap %v, %d requests, want 6 one after the other", tb.overlap, len(tb.seen))
	}
	if tb.seen[0] != first.Reveal() {
		t.Error("the first request did not send the token of the file")
	}
	got, err := readGrantToken(file)
	if err != nil || got != tb.current {
		t.Errorf("the file does not hold the last token: %v", err)
	}
	for _, s := range append(tb.seen, tb.current.Reveal()) {
		if strings.Contains(au.log.String(), s) {
			t.Error("a line holds a token")
		}
	}
}

// TestAgentGrantTokenBadAnswer: an answer without a valid new token gives
// ssh no signature, and the file keeps its token.
func TestAgentGrantTokenBadAnswer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		answer func(grantkey.Token) string
		want   string
	}{
		{"no token", func(grantkey.Token) string { return "" }, "it has no new token"},
		{"not a token", func(grantkey.Token) string { return "nkg_x" }, "its new token is not a token"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			deploy, _ := newSSHKey(t)
			first := newToken(t)
			file := tokenFileWith(t, first)
			tb := newTokenBroker(t, deploy, first, tt.answer)
			au := startAgent(t, tb.b, agentOptions{tokenFile: file})
			if sig := signOnce(t, au, deploy.PublicKey(), []byte("data"), 0); sig != nil {
				t.Fatal("the agent gave ssh a signature")
			}
			if lines := au.lines(); len(lines) != 1 || !strings.Contains(lines[0], tt.want) {
				t.Errorf("the agent wrote %q; want %q", lines, tt.want)
			}
			if got, err := readGrantToken(file); err != nil || got != first {
				t.Errorf("the file changed: %v", err)
			}
		})
	}
}

// TestAgentGrantTokenHangUp: with a token, a hang-up of ssh does not cancel
// the request, so the new token is saved. But ssh gets no signature.
func TestAgentGrantTokenHangUp(t *testing.T) {
	t.Parallel()
	deploy, _ := newSSHKey(t)
	first := newToken(t)
	file := tokenFileWith(t, first)
	var c net.Conn
	tb := newTokenBroker(t, deploy, first, func(next grantkey.Token) string {
		// Only its half for writing, so the test still reads the answer.
		if uc, ok := c.(*net.UnixConn); !ok || uc.CloseWrite() != nil {
			t.Error("ssh did not hang up")
		}
		return next.Reveal()
	})
	au := startAgent(t, tb.b, agentOptions{tokenFile: file})
	c = au.conn(t)
	if err := writeAgentMessage(c, signRequestMessage(deploy.PublicKey().Marshal(), []byte("data"), 0)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(waitLimit))
	if answer, err := readAgentMessage(c); err != nil || !bytes.Equal(answer, failureMessage) {
		t.Errorf("ssh did not get SSH_AGENT_FAILURE after its hang-up: %v", err)
	}
	if lines := au.lines(); !slices.Equal(lines, []string{"sealtap: no signature: ssh closed its connection while the request waited"}) {
		t.Errorf("the agent wrote %q", lines)
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if got, err := readGrantToken(file); err != nil || got != tb.current || got == first {
		t.Errorf("the file does not hold the new token: %v", err)
	}
}

// TestAgentGrantTokenHangUpBefore: an ssh that hung up while another login
// used the token sends no request, so it spends no use of the grant.
func TestAgentGrantTokenHangUpBefore(t *testing.T) {
	t.Parallel()
	deploy, _ := newSSHKey(t)
	first := newToken(t)
	file := tokenFileWith(t, first)
	request := signRequestMessage(deploy.PublicKey().Marshal(), []byte("data"), 0)
	var gone net.Conn
	tb := newTokenBroker(t, deploy, first, func(next grantkey.Token) string {
		// The first login has the token until this answer is there.
		if err := writeAgentMessage(gone, request); err != nil {
			t.Error(err)
		}
		if uc, ok := gone.(*net.UnixConn); !ok || uc.CloseWrite() != nil {
			t.Error("ssh did not hang up")
		}
		return next.Reveal()
	})
	au := startAgent(t, tb.b, agentOptions{tokenFile: file})
	gone = au.conn(t)
	if sig := signOnce(t, au, deploy.PublicKey(), []byte("data"), 0); sig == nil {
		t.Fatal("the first login got no signature")
	}
	_ = gone.SetReadDeadline(time.Now().Add(waitLimit))
	if answer, err := readAgentMessage(gone); err != nil || !bytes.Equal(answer, failureMessage) {
		t.Errorf("ssh did not get SSH_AGENT_FAILURE after its hang-up: %v", err)
	}
	if lines := au.lines(); !slices.Equal(lines, []string{"sealtap: no signature: ssh closed its connection while the request waited"}) {
		t.Errorf("the agent wrote %q", lines)
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if len(tb.seen) != 1 {
		t.Errorf("the broker got %d requests with a token, want 1", len(tb.seen))
	}
}

// signalProc is a contextReader without any process. It closes read when the
// agent asks for the claimed context, right before it waits for the token.
type signalProc struct{ read chan struct{} }

func (p signalProc) claimedContext(int32, func() bool) ([][]string, string) {
	close(p.read)
	return [][]string{}, ""
}

// TestAgentGrantTokenStops: a login that waits for the token when the agent
// stops sends no request, and the line says that the agent stops.
func TestAgentGrantTokenStops(t *testing.T) {
	t.Parallel()
	deploy, _ := newSSHKey(t)
	first := newToken(t)
	tb := newTokenBroker(t, deploy, first, nil)
	self, err := currentUID()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(shortTempDir(t), "a", socketName)
	sock, err := listenAgent(t.Context(), path, self, noDirCheck)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	proc := signalProc{read: make(chan struct{})}
	a := newSSHAgent(tb.b, newAgentLog(&out), proc, peerCredentials, self)
	a.tokenFile = tokenFileWith(t, first)
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan struct{})
	a.tokenMu.Lock() // as another login with the token does
	go func() {
		defer close(done)
		a.serve(ctx, sock.ln)
		sock.close()
	}()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := writeAgentMessage(c, signRequestMessage(deploy.PublicKey().Marshal(), []byte("data"), 0)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-proc.read:
	case <-time.After(waitLimit):
		t.Fatal("the agent did not read the request")
	}
	cancel(interrupted{sig: 15})
	// The agent closes the connection, and then the token is free.
	_ = c.SetReadDeadline(time.Now().Add(waitLimit))
	if _, err := readAgentMessage(c); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the connection is still open: %v", err)
	}
	a.tokenMu.Unlock()
	select {
	case <-done:
	case <-time.After(waitLimit):
		t.Fatal("the agent did not stop")
	}
	if got := linesOf(out.String()); !slices.Equal(got, []string{"sealtap: no signature: the agent stops"}) {
		t.Errorf("the agent wrote %q", got)
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if len(tb.seen) != 0 {
		t.Errorf("the broker got %d requests with a token, want none", len(tb.seen))
	}
}

// TestAgentGrantTokenSaveFails: when the new token cannot be saved, ssh
// gets no signature, and the line says why.
func TestAgentGrantTokenSaveFails(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root can write to a folder without the write bit")
	}
	deploy, _ := newSSHKey(t)
	first := newToken(t)
	file := tokenFileWith(t, first)
	tb := newTokenBroker(t, deploy, first, nil)
	au := startAgent(t, tb.b, agentOptions{tokenFile: file})
	dir := filepath.Dir(file)
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a test folder without the write bit.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: the test folder of the token file.
	if sig := signOnce(t, au, deploy.PublicKey(), []byte("data"), 0); sig != nil {
		t.Fatal("the agent gave ssh a signature without saving the new token")
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if strings.Contains(au.log.String(), tb.current.Reveal()) || strings.Contains(au.log.String(), first.Reveal()) {
		t.Fatal("a line holds a token")
	}
	if lines := au.lines(); len(lines) != 1 || !strings.Contains(lines[0], "cannot make a file") {
		t.Errorf("the agent wrote %q", lines)
	}
}

// TestAgentRotateToken: the checks of the new token of a sign answer.
func TestAgentRotateToken(t *testing.T) {
	t.Parallel()
	a := &sshAgent{}
	if err := a.rotateToken(newToken(t).Reveal()); err == nil {
		t.Error("a token for an agent without a file passed")
	}
	if err := a.rotateToken(""); err != nil {
		t.Error(err)
	}
	a.tokenFile = filepath.Join(t.TempDir(), "token")
	tok := newToken(t)
	if err := a.rotateToken(tok.Reveal()); err != nil {
		t.Fatal(err)
	}
	if got, err := readGrantToken(a.tokenFile); err != nil || got != tok {
		t.Errorf("the token was not saved: %v", err)
	}
}

// TestAgentGrantTokenArgs: --grant-token is read once, needs a value, and
// a token file that is not safe stops the agent before it serves.
func TestAgentGrantTokenArgs(t *testing.T) {
	t.Parallel()
	sock, file, _, err := parseAgentArgs([]string{"--socket", "/run/a.sock", "--grant-token=/x/token"})
	if err != nil || sock != "/run/a.sock" || file != "/x/token" {
		t.Errorf("got %q %q %v", sock, file, err)
	}
	for _, args := range [][]string{
		{"--grant-token"}, {"--grant-token", ""}, {"--grant-token", "a", "--grant-token", "b"},
	} {
		if _, _, _, err := parseAgentArgs(args); err == nil {
			t.Errorf("%q passed", args)
		}
	}
	bad := filepath.Join(t.TempDir(), "token")
	if err := SaveGrantToken(bad, newToken(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bad, 0o644); err != nil { //nolint:gosec // G302: the test makes a bad mode.
		t.Fatal(err)
	}
	var out syncBuffer
	r := agentRunner{getenv: func(string) string { return "" }}
	code := r.run(t.Context(), []string{"--socket", filepath.Join(shortTempDir(t), "a.sock"), "--grant-token", bad}, &out)
	if code != exitUsage || !strings.Contains(out.String(), "token") {
		t.Errorf("exit %d, %q; want exit 64 for a token file that others can read", code, out.String())
	}
}
