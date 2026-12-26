package broker

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/sshauth"
)

// TestStillAllowed: before a value goes out, the request needs the pin
// that the config of now has for its client. The secret or SSH key
// must still be allowed after a reload. Each failure is a deny with 403.
func TestStillAllowed(t *testing.T) {
	e := newEnv(t, envOptions{})
	cfg := e.svc.view().cfg
	pin := cfg.Clients["laptop"].Pin
	otherItem := *cfg
	otherItem.Secrets = maps.Clone(cfg.Secrets)
	s := otherItem.Secrets["github-token"]
	s.ID = "00000000-0000-4000-8000-0000000000ff"
	otherItem.Secrets["github-token"] = s
	for _, c := range []struct {
		name    string
		hasPin  bool
		pin     config.Pin
		decided *config.Broker
		want    bool
	}{
		{"all the same", true, pin, cfg, true},
		{"no pin from the server", false, pin, cfg, false},
		{"another pin", true, config.Pin{7}, cfg, false},
		{"no decided config", true, pin, nil, false},
		{"the core decided with another item", true, pin, &otherItem, false},
	} {
		w := httptest.NewRecorder()
		rq := &request{s: e.svc, v: e.svc.view(), w: w, client: "laptop", kind: audit.KindSecrets,
			hasPin: c.hasPin, pin: c.pin}
		if got := rq.stillAllowed(c.decided, []string{"github-token"}, "", nil); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if !c.want && w.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", c.name, w.Code)
		}
	}

	// Keep the section and file name as they were. A different public
	// key in that file and a removed host must each deny the request.
	for _, name := range []string{"same key and host", "key file replaced", "host removed"} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			before := e.svc.view()
			next := *before.cfg
			next.Keys = maps.Clone(next.Keys)
			keys := maps.Clone(before.keys)
			k := next.Keys["web"]
			switch name {
			case "key file replaced":
				_, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys["web"], err = sshauth.NewKey("web", private, k.Hosts)
				if err != nil {
					t.Fatal(err)
				}
			case "host removed":
				k.Hosts = []string{"web-2"}
				next.Keys["web"] = k
			}
			if _, err := e.svc.Reload(&next, keys, strings.Repeat("a", 64)); err != nil {
				t.Fatal(err)
			}

			w := httptest.NewRecorder()
			rq := &request{s: e.svc, v: before, w: w, client: "laptop", kind: audit.KindSSHLogin,
				hasPin: true, pin: before.cfg.Clients["laptop"].Pin}
			hostKey := e.hosts["web-1"].PublicKey().Marshal()
			want := name == "same key and host"
			if got := rq.stillAllowed(before.cfg, nil, "web", hostKey); got != want {
				t.Errorf("stillAllowed = %v, want %v", got, want)
			}
			if !want && w.Code != http.StatusForbidden {
				t.Errorf("status %d, want 403", w.Code)
			}
		})
	}
}

// TestReloadDuringFirstFetch: a request has two secrets, and a reload
// takes the second one away while the store fetches the first. The program
// of the second secret must not run: a program can do more than print a
// value.
func TestReloadDuringFirstFetch(t *testing.T) {
	e := newEnv(t, envOptions{})
	next := *e.cfg
	next.Secrets = maps.Clone(next.Secrets)
	delete(next.Secrets, "db-password")
	e.main.set(func(f *fakeStore) {
		f.during = func() {
			if _, err := e.svc.Reload(&next, e.svc.view().keys, strings.Repeat("a", 64)); err != nil {
				t.Errorf("Reload: %v", err)
			}
		}
	})
	req := secretsRequest("GH_TOKEN", "github-token")
	req.Secrets = append(req.Secrets, api.SecretRef{Var: "DB_PASSWORD", Name: "db-password"})
	p := e.start(e.httpClient("laptop"), api.PathSecrets, req)
	id := e.waitAsked(1)[0].Prompt.RequestID
	e.tap(id, audit.AnswerApproveOnce)
	mustStatus(t, p.wait(t), http.StatusForbidden)
	mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_once denied:not_allowed")
	e.vault.set(func(f *fakeStore) {
		if f.fetches != 0 {
			t.Errorf("the store of the second secret ran %d times after the reload, want 0", f.fetches)
		}
	})
	e.main.checkCleared(t) // the first value was fetched, then cleared
}

// countingSigner counts calls to the broker's private key, including the
// self-check that sshauth.NewKey runs when loading it.
type countingSigner struct {
	crypto.Signer
	calls atomic.Int32
}

func (s *countingSigner) Sign(r io.Reader, data []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls.Add(1)
	return s.Signer.Sign(r, data, opts)
}

func TestSSHLoginHostRemovedDuringApproval(t *testing.T) {
	e := newEnv(t, envOptions{})
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := &countingSigner{Signer: &private}
	oldKey := e.cfg.Keys["web"]
	newKey := oldKey
	newKey.Hosts = []string{"web-2"}

	oldKeys := maps.Clone(e.svc.view().keys)
	oldKeys["web"], err = sshauth.NewKey("web", signer, oldKey.Hosts)
	if err != nil {
		t.Fatal(err)
	}
	newKeys := maps.Clone(oldKeys)
	newKeys["web"], err = sshauth.NewKey("web", signer, newKey.Hosts)
	if err != nil {
		t.Fatal(err)
	}
	e.userKeys["web"], err = ssh.NewSignerFromSigner(&private)
	if err != nil {
		t.Fatal(err)
	}

	sum := strings.Repeat("a", 64)
	if _, err := e.svc.Reload(e.cfg, oldKeys, sum); err != nil {
		t.Fatal(err)
	}
	callsBeforeRequest := signer.calls.Load()
	p := e.start(e.httpClient("laptop"), api.PathSign, e.signRequest(t, "web", "web-1", "deploy"))
	id := e.waitAsked(1)[0].Prompt.RequestID

	next := *e.cfg
	next.Keys = maps.Clone(next.Keys)
	next.Keys["web"] = newKey
	if _, err := e.svc.Reload(&next, newKeys, sum); err != nil {
		t.Fatal(err)
	}
	e.tap(id, audit.AnswerApproveOnce)

	res := p.wait(t)
	if res.err != nil || res.status != http.StatusForbidden {
		t.Fatalf("SSH login: status %d, error %v, want 403", res.status, res.err)
	}
	e.svc.waitIdle(t, "laptop")
	mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_once denied:not_allowed")
	if calls := signer.calls.Load() - callsBeforeRequest; calls != 0 {
		t.Errorf("the broker called the private key %d times, want 0", calls)
	}
}
