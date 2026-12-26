package broker

// Tests of the pause, the kill switch on the phone (DESIGN.md section 8,
// "The pause").

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/pause"
	"github.com/code6x/nodkey/internal/store"
)

// pausingStore calls then after each Fetch, before the value goes back.
type pausingStore struct {
	*fakeStore
	then func()
}

func (s pausingStore) Fetch(ctx context.Context, id string) (store.Value, error) {
	v, err := s.fakeStore.Fetch(ctx, id)
	s.then()
	return v, err
}

// TestPause: the whole way. A waiting request ends at once with 423, the
// grants end, every endpoint refuses at once without a message, and the
// entries say all of it. After Resume a request is asked for again.
func TestPause(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit.jsonl.paused")
	e := newEnv(t, envOptions{config: preapproveOn, pauseFile: file})
	c := e.httpClient("laptop")
	e.preapprove(c, preReq(2, "github-token"), 1)
	waiting := e.start(c, api.PathSecrets, secretsRequest("DB", "db-password"))
	e.waitAsked(2)
	before := len(e.audit.all())

	if reply := e.svc.Pause(approverID); reply != "" {
		t.Errorf("Pause = %q, want an alert only", reply)
	}
	mustStatus(t, waiting.wait(t), http.StatusLocked)
	e.audit.waitFor(t, before+5)
	// The request ends beside the pause, so its entries have no fixed place.
	var own, request []audit.Event
	for _, ev := range e.audit.all()[before:] {
		if subjectOf(ev).RequestID == "" {
			own = append(own, ev)
		} else {
			request = append(request, ev)
		}
	}
	for _, ev := range request {
		if n := eventName(ev); n != "request" && n != "denied:paused" && n != "grant_ended:revoked" {
			t.Errorf("entry %s", n)
		}
	}
	if got := eventNames(own); !strings.HasSuffix(got, "requests_paused grants_reset") {
		t.Errorf("entries %s", got)
	}
	waitLog(t, e.alerts, "PAUSED. The broker refuses every request from now on. 1 waiting request(s) denied, 1 grant(s) ended. "+
		"It stays paused after a restart. To end the pause, send /resume to this bot. Time: ")
	if st, on := pause.Read(file); !on || st.By != approverID || st.Since.IsZero() {
		t.Errorf("the pause file: %+v, %v", st, on)
	}

	for _, path := range []string{api.PathKeys, api.PathSecrets, api.PathSign, api.PathSSHGrant, api.PathPreapprove,
		api.PathPreapproveCancel, api.PathLoginList, api.PathLogin, api.PathLoginTOTP} {
		mustStatus(t, e.post(t.Context(), c, path, map[string]any{}), http.StatusLocked)
	}
	mustStatus(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token")), http.StatusLocked)
	// A "never ask" rule allows nothing either.
	mustStatus(t, e.post(t.Context(), e.httpClient("ci"), api.PathSecrets, secretsRequest("B", "backup-token")), http.StatusLocked)
	if n := len(e.approver.Asked()); n != 2 {
		t.Errorf("%d messages, want 2", n)
	}
	if n := e.main.fetched() + e.vault.fetched(); n != 0 {
		t.Errorf("%d values fetched while paused", n)
	}

	// A second Pause changes nothing.
	n := len(e.audit.all())
	if reply := e.svc.Pause(approverID); !strings.HasPrefix(reply, "The broker is paused already since ") {
		t.Errorf("a second Pause = %q", reply)
	}
	if got := e.svc.Resume(approverID); got != "Resumed. The broker takes requests again." {
		t.Errorf("Resume = %q", got)
	}
	mustEvents(t, e.audit.all()[n:], "requests_resumed")
	waitLog(t, e.alerts, "RESUMED. The broker takes requests again. No grant from before the pause is open. "+
		`"Never ask" rules work again. Time: `)
	if _, on := pause.Read(file); on {
		t.Error("the pause file is there after Resume")
	}
	if got := e.svc.Resume(approverID); got != "The broker is not paused." {
		t.Errorf("a second Resume = %q", got)
	}
	e.clock.Advance(time.Hour) // the start of the grant that the pause ended
	p := e.start(c, api.PathSecrets, secretsRequest("GH_TOKEN", "github-token"))
	id := e.waitAsked(3)[2].Prompt.RequestID
	e.tap(id, audit.AnswerApproveOnce)
	if got := secretsOf(t, p.wait(t)); got["GH_TOKEN"] != e.values["github-token"] {
		t.Error("no secret after Resume")
	}
}

// TestPauseStopsAnApprovedRequest: a pause that comes after the approval,
// while the store is asked, stops the value. A Resume right after it does
// not bring the request back.
func TestPauseStopsAnApprovedRequest(t *testing.T) {
	for _, resume := range []bool{false, true} {
		t.Run(fmt.Sprintf("resume=%v", resume), func(t *testing.T) {
			var e *env
			value := madeUp("db")
			vault := newFakeStore()
			vault.items[idDB] = value
			e = newEnv(t, envOptions{vault: pausingStore{vault, func() {
				e.svc.Pause(approverID)
				if resume {
					e.svc.Resume(approverID)
				}
			}}})
			p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB", "db-password"))
			id := e.waitAsked(1)[0].Prompt.RequestID
			e.tap(id, audit.AnswerApproveOnce)
			res := p.wait(t)
			mustStatus(t, res, http.StatusLocked)
			if strings.Contains(string(res.body), value) {
				t.Error("the answer holds the value")
			}
			mustEvents(t, requestEvents(e.audit.all(), id), "request decision:approve_once denied:paused")
		})
	}
}

// TestPauseStopsGrantStarts: a pause between the tap and the start of an
// SSH grant or a scheduled grant: no grant, and 423.
func TestPauseStopsGrantStarts(t *testing.T) {
	for _, tt := range []struct {
		path, point string
		body        any
		action      audit.Answer
	}{
		{api.PathSSHGrant, "before", api.GrantRequest{Key: "deploy", User: "deploy", Hosts: []string{"web-1"},
			Seconds: 15 * 60, Reason: "r"}, audit.AnswerApproveWindow},
		{api.PathPreapprove, "before", preReq(2, "github-token"), audit.AnswerApproveOnce},
		{api.PathPreapprove, "after", preReq(2, "github-token"), audit.AnswerApproveOnce},
	} {
		t.Run(tt.path+" "+tt.point, func(t *testing.T) {
			e := newEnv(t, envOptions{config: preapproveOn})
			e.svc.startHook = func(point string) {
				if point == tt.point {
					e.svc.Pause(approverID)
					e.svc.Resume(approverID)
				}
			}
			p := e.start(e.httpClient("laptop"), tt.path, tt.body)
			id := e.waitAsked(1)[0].Prompt.RequestID
			e.tap(id, tt.action)
			mustStatus(t, p.wait(t), http.StatusLocked)
			if n := e.core.RevokeAll(); n != 0 {
				t.Errorf("%d open grants, want none", n)
			}
			got := eventNames(requestEvents(e.audit.all(), id))
			if !strings.HasSuffix(got, "denied:paused") {
				t.Errorf("entries %s", got)
			}
		})
	}
}

// pausingBody pauses and resumes the broker before the first byte of the
// body of a request, after the broker let the request in.
type pausingBody struct {
	io.ReadCloser
	once  *sync.Once
	pause func()
}

func (b pausingBody) Read(p []byte) (int, error) {
	b.once.Do(b.pause)
	return b.ReadCloser.Read(p)
}

// TestPauseStopsAnOlderRequest: a request that came before the pause, and
// reaches the core only after the end of the pause, is denied without a
// message.
func TestPauseStopsAnOlderRequest(t *testing.T) {
	for _, path := range []string{api.PathSecrets, api.PathSSHGrant, api.PathPreapprove} {
		t.Run(path, func(t *testing.T) {
			var e *env
			once := new(sync.Once)
			e = newEnv(t, envOptions{config: preapproveOn, wrap: func(h http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.Body = pausingBody{r.Body, once, func() {
						e.svc.Pause(approverID)
						e.svc.Resume(approverID)
					}}
					h.ServeHTTP(w, r)
				})
			}})
			body := map[string]any{
				api.PathSecrets: secretsRequest("GH_TOKEN", "github-token"),
				api.PathSSHGrant: api.GrantRequest{Key: "deploy", User: "deploy", Hosts: []string{"web-1"},
					Seconds: 15 * 60, Reason: "r"},
				api.PathPreapprove: preReq(2, "github-token"),
			}[path]
			mustStatus(t, e.post(t.Context(), e.httpClient("laptop"), path, body), http.StatusLocked)
			if n := len(e.approver.Asked()); n != 0 {
				t.Errorf("%d messages, want none", n)
			}
			events := e.audit.all()
			mustEvents(t, requestEvents(events, lastRequestID(t, events)), "request denied:paused")
		})
	}
}

// TestPauseStopsAnOlderKeyList: the same for the list of keys.
func TestPauseStopsAnOlderKeyList(t *testing.T) {
	var e *env
	once := new(sync.Once)
	e = newEnv(t, envOptions{wrap: func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = pausingBody{r.Body, once, func() { e.svc.Pause(approverID) }}
			h.ServeHTTP(w, r)
		})
	}})
	mustStatus(t, e.post(t.Context(), e.httpClient("laptop"), api.PathKeys, api.KeysRequest{}), http.StatusLocked)
}

// TestPauseFileComesFirst: the pause file is written before the entries of
// the grants that end, so a crash at any of them does not lose the pause.
func TestPauseFileComesFirst(t *testing.T) {
	e := newEnv(t, envOptions{config: preapproveOn})
	c := e.httpClient("laptop")
	e.preapprove(c, preReq(2, "github-token"), 1)
	before := len(e.audit.all())
	write, atWrite, status := e.svc.pause.write, -1, 0
	e.svc.pause.write = func(path string, st pause.State) error {
		atWrite = len(e.audit.all())
		status = e.post(t.Context(), c, api.PathKeys, api.KeysRequest{}).status
		return write(path, st)
	}
	e.svc.Pause(approverID)
	if atWrite != before {
		t.Errorf("%d entries before the pause file, want none", atWrite-before)
	}
	if status != http.StatusLocked {
		t.Errorf("a request while the file is written: %d, want %d", status, http.StatusLocked)
	}
	if got := eventNames(e.audit.all()[before:]); got != "grant_ended:revoked requests_paused grants_reset" {
		t.Errorf("entries %s", got)
	}
}

// pauseAtEntry runs send, pauses the broker while the entry that match
// names is being written, and returns the answer.
func (e *env) pauseAtEntry(match func(audit.Event) bool, send func() *result) *result {
	e.t.Helper()
	gate := make(chan struct{})
	e.audit.mu.Lock()
	e.audit.gate, e.audit.gateFor = gate, match
	e.audit.mu.Unlock()
	res := make(chan *result, 1)
	go func() { res <- send() }()
	e.audit.waitGated(e.t)
	e.svc.Pause(approverID)
	close(gate)
	return <-res
}

// TestPauseWhileTheEntryIsWritten: the pause comes while the last entry
// before the answer is written. Nothing goes out, and an entry says so.
func TestPauseWhileTheEntryIsWritten(t *testing.T) {
	check := func(t *testing.T, e *env, res *result, want string) {
		t.Helper()
		mustStatus(t, res, http.StatusLocked)
		if got := eventNames(e.audit.all()); !strings.HasSuffix(got, want) {
			t.Errorf("entries %s, want %s at the end", got, want)
		}
	}
	t.Run("secret", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		ci := e.httpClient("ci")
		res := e.pauseAtEntry(func(ev audit.Event) bool { _, ok := ev.(audit.SecretSent); return ok }, func() *result {
			return e.post(t.Context(), ci, api.PathSecrets, secretsRequest("B", "backup-token"))
		})
		check(t, e, res, "secret_sent denied:paused")
	})
	t.Run("grant", func(t *testing.T) {
		e := newEnv(t, envOptions{config: preapproveOn})
		c := e.httpClient("laptop")
		res := e.pauseAtEntry(func(ev audit.Event) bool { _, ok := ev.(audit.GrantStarted); return ok }, func() *result {
			p := e.start(c, api.PathPreapprove, preReq(2, "github-token"))
			e.tap(e.waitAsked(1)[0].Prompt.RequestID, audit.AnswerApproveOnce)
			return p.wait(t)
		})
		check(t, e, res, "grant_started denied:paused")
	})
	t.Run("list", func(t *testing.T) {
		l := newLoginEnv(t, nil)
		res := l.pauseAtEntry(func(ev audit.Event) bool { _, ok := ev.(audit.LoginList); return ok },
			func() *result { return l.listReq(pageShop) })
		check(t, l.env, res, "login_list")
		if last := lastOf[audit.LoginList](l.audit.all()); last.Cause != audit.ListPaused {
			t.Errorf("the last entry: %+v", last)
		}
	})
	t.Run("TOTP", func(t *testing.T) {
		l := newLoginEnv(t, nil)
		mustStatus(t, l.approveLogin(itemShop, pageShop, audit.AnswerApproveOnce), http.StatusOK)
		res := l.pauseAtEntry(func(ev audit.Event) bool { _, ok := ev.(audit.LoginTOTP); return ok },
			func() *result { return l.totp(itemShop, pageShop) })
		check(t, l.env, res, "login_totp:false:paused")
	})
}

// lastOf returns the last event of type E, or its zero value.
func lastOf[E audit.Event](events []audit.Event) (last E) {
	for _, ev := range events {
		if e, ok := ev.(E); ok {
			last = e
		}
	}
	return last
}

// TestPauseStopsLogins: a pause while the vault is asked stops a TOTP code
// that a window grant or an earlier login allows, with the right cause. A
// login from before the pause allows no code after it.
func TestPauseStopsLogins(t *testing.T) {
	for _, action := range []audit.Answer{audit.AnswerApproveOnce, audit.AnswerApproveWindow} {
		t.Run(string(action), func(t *testing.T) {
			l := newLoginEnv(t, nil)
			mustStatus(t, l.approveLogin(itemShop, pageShop, action), http.StatusOK)
			var once sync.Once
			l.vs.lmu.Lock()
			l.vs.onFetch = func(int) { once.Do(func() { l.svc.Pause(approverID) }) }
			l.vs.lmu.Unlock()
			mustStatus(t, l.totp(itemShop, pageShop), http.StatusLocked)
			if last := lastOf[audit.LoginTOTP](l.audit.all()); last.Cause != audit.TOTPPaused {
				t.Errorf("the entry: %+v", last)
			}
			mustStatus(t, l.listReq(pageShop), http.StatusLocked)
			l.svc.Resume(approverID)
			mustStatus(t, l.totp(itemShop, pageShop), http.StatusForbidden)
		})
	}
}

// TestPauseEntriesAtTheDoor: a refused request for a secret has its
// entries, at most 20 of them in a minute.
func TestPauseEntriesAtTheDoor(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.svc.Pause(approverID)
	before := len(e.audit.all())
	c := e.httpClient("laptop")
	for range refusedEntriesPerMinute + 5 {
		mustStatus(t, e.post(t.Context(), c, api.PathSecrets, secretsRequest("DB", "db-password")), http.StatusLocked)
	}
	want := strings.TrimSpace(strings.Repeat("request denied:paused ", refusedEntriesPerMinute))
	mustEvents(t, e.audit.all()[before:], want)
}

// TestRevokeAllWhilePaused: the alert does not say that requests are taken.
func TestRevokeAllWhilePaused(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.svc.Pause(approverID)
	if _, err := e.svc.RevokeAll("a test"); err != nil {
		t.Fatal(err)
	}
	waitLog(t, e.alerts, "Every grant ended (a test): 0 grant(s). The broker is still paused: it refuses every request.")
}

// TestPauseAtStart: with the pause file there, also an unreadable one, the
// broker starts paused, says so, and can be resumed.
func TestPauseAtStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit.jsonl.paused")
	since := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	if err := pause.Write(file, pause.State{Since: since, By: approverID}); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, envOptions{pauseFile: file})
	if st, on := e.svc.Paused(); !on || !st.Since.Equal(since) {
		t.Fatalf("Paused = %+v, %v", st, on)
	}
	if got := e.svc.PausedNotice(); !strings.Contains(got, "STILL PAUSED since 2026-10-14 ") ||
		!strings.Contains(got, "send /resume to this bot") {
		t.Errorf("PausedNotice = %q", got)
	}
	ci := e.httpClient("ci")
	mustStatus(t, e.post(t.Context(), ci, api.PathSecrets, secretsRequest("B", "backup-token")), http.StatusLocked)
	e.waitRunning()
	if got := e.svc.Resume(approverID); !strings.HasPrefix(got, "Resumed.") {
		t.Fatalf("Resume = %q", got)
	}
	secretsOf(t, e.post(t.Context(), ci, api.PathSecrets, secretsRequest("B", "backup-token")))
	if got := e.svc.PausedNotice(); got != "" {
		t.Errorf("PausedNotice after Resume = %q", got)
	}
}

// waitRunning waits until Run gave the core to the service.
func (e *env) waitRunning() {
	e.t.Helper()
	for end := time.Now().Add(waitLimit); time.Now().Before(end); time.Sleep(time.Millisecond) {
		e.svc.mu.Lock()
		core := e.svc.core
		e.svc.mu.Unlock()
		if core != nil {
			return
		}
	}
	e.t.Fatal("Run did not start")
}

// mustStayPaused checks got, the answer to a tap on Resume that did not
// work: it says why, and to send /resume again, as the button is used up.
// It fits in the popup of Telegram, which holds 200 characters.
func mustStayPaused(t *testing.T, got, why string) {
	t.Helper()
	if !strings.HasPrefix(got, "Still paused: "+why) || !strings.Contains(got, "end /resume again") || len(got) > 200 {
		t.Errorf("Resume = %q (%d bytes), want why (%s) and what to do, in at most 200", got, len(got), why)
	}
}

// TestPauseBeforeRun: a pause before Run works, and a Resume then does not.
func TestPauseBeforeRun(t *testing.T) {
	e := newEnv(t, envOptions{noRun: true})
	e.svc.Pause(approverID)
	mustStayPaused(t, e.svc.Resume(approverID), "the broker is starting or stopping")
	if _, on := e.svc.Paused(); !on {
		t.Error("not paused")
	}
}

// TestPauseNotSaved: when the pause file or the entries cannot be written,
// the broker is paused all the same, the alert says what is missing, and
// the next /pause tries again.
func TestPauseNotSaved(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		write := e.svc.pause.write
		e.svc.pause.write = func(string, pause.State) error { return errors.New("made-up: no space left") }
		e.svc.Pause(approverID)
		waitLog(t, e.alerts, "a RESTART WOULD END IT")
		mustStatus(t, e.post(t.Context(), e.httpClient("laptop"), api.PathKeys, api.KeysRequest{}), http.StatusLocked)
		e.svc.pause.write = write
		if got := e.svc.Pause(approverID); got != "" {
			t.Errorf("a second Pause = %q", got)
		}
		waitLog(t, e.alerts, "It stays paused after a restart.")
	})
	t.Run("entry", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		e.audit.setFail(func(audit.Event) error {
			return fmt.Errorf("%w (made-up: no space left on the disk)", audit.ErrBroken)
		})
		e.svc.Pause(approverID)
		waitLog(t, e.alerts, "But the audit log could not record the pause.")
		mustStayPaused(t, e.svc.Resume(approverID), "the audit log cannot be written")
		if _, on := e.svc.Paused(); !on {
			t.Error("not paused")
		}
	})
}

// TestResumeFails: when the entry or the pause file stands in the way, the
// broker stays paused, on disk too, and says so.
func TestResumeFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit.jsonl.paused")
	e := newEnv(t, envOptions{pauseFile: file})
	e.svc.Pause(approverID)
	before := len(e.audit.all())
	e.svc.pause.clear = func(path string) error {
		_ = pause.Clear(path)
		return errors.New("made-up: cannot sync")
	}
	mustStayPaused(t, e.svc.Resume(approverID), "the pause file could not be removed")
	mustEvents(t, e.audit.all()[before:], "requests_resumed requests_paused")
	write := e.svc.pause.write
	e.svc.pause.write = func(string, pause.State) error { return errors.New("made-up: no space left") }
	mustStayPaused(t, e.svc.Resume(approverID), "the pause file could not be changed, and a RESTART MAY END THE PAUSE")
	e.svc.pause.write = write
	mustStayPaused(t, e.svc.Resume(approverID), "the pause file could not be removed") // it is back
	e.audit.setFail(func(audit.Event) error { return errors.New("made-up") })
	e.svc.pause.clear = pause.Clear
	mustStayPaused(t, e.svc.Resume(approverID), "the audit log could not record it")
	if _, on := pause.Read(file); !on {
		t.Error("the pause file is gone")
	}
	mustStatus(t, e.post(t.Context(), e.httpClient("laptop"), api.PathKeys, api.KeysRequest{}), http.StatusLocked)
}

// TestPauseNamesTheApprover: with two approvers the alert says who paused
// and who can resume. With ntfy it says how to get a way to resume.
func TestPauseNamesTheApprover(t *testing.T) {
	e := newEnv(t, envOptions{config: func(cfg *config.Broker) {
		cfg.Telegram.List = &config.ApproverList{UserIDs: []int64{approverID, approverID + 1}}
	}})
	e.svc.Pause(approverID + 1)
	tg := e.cfg.Telegram
	waitLog(t, e.alerts, "PAUSED by "+tg.ApproverName(approverID+1)+".")
	waitLog(t, e.alerts, "Only "+tg.ApproverName(approverID)+" can end the pause: send /resume to this bot.")
	e = newEnv(t, envOptions{noRun: true, config: func(cfg *config.Broker) { cfg.Ntfy = &config.Ntfy{Timeout: time.Minute, SSHTimeout: time.Minute} }})
	if got := e.svc.resumeHow(); !strings.Contains(got, "put [telegram] back") {
		t.Errorf("with ntfy: %q", got)
	}
}

// TestPauseAfterUnsureStart: when the broker cannot tell at its start
// whether the pause file is there, it is paused, and a /pause still writes
// the file. So the pause stays after a restart with a disk that works.
func TestPauseAfterUnsureStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(dir, nil, 0o600); err != nil { // no directory, so Lstat below it fails
		t.Fatal(err)
	}
	file := filepath.Join(dir, "audit.jsonl.paused")
	e := newEnv(t, envOptions{pauseFile: file})
	if _, on := e.svc.Paused(); !on {
		t.Fatal("not paused, but the pause file cannot be checked")
	}
	if err := errors.Join(os.Remove(dir), os.Mkdir(dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	if reply := e.svc.Pause(approverID); reply != "" {
		t.Errorf("Pause = %q, want an alert only", reply)
	}
	if st, on := pause.Read(file); !on || st.By != approverID || st.Since.IsZero() {
		t.Errorf("the pause file: %+v, %v; want the approver and the time", st, on)
	}
	if reply := e.svc.Pause(approverID); !strings.Contains(reply, "paused already") {
		t.Errorf("the second Pause = %q", reply)
	}
}

// TestPauseEndsWaitForBody: a request that waits for a place to read its
// body gets 423 at once when the pause comes.
func TestPauseEndsWaitForBody(t *testing.T) {
	old := bodyWait
	bodyWait = time.Hour
	t.Cleanup(func() { bodyWait = old })
	e := newEnv(t, envOptions{})
	for range maxBodiesPerClient {
		e.svc.clientBodies["laptop"] <- struct{}{}
	}
	p := e.start(e.httpClient("laptop"), api.PathSecrets, secretsRequest("DB", "db-password"))
	for e.inflight("laptop") == 0 {
		time.Sleep(time.Millisecond)
	}
	e.svc.Pause(approverID)
	mustStatus(t, p.wait(t), http.StatusLocked)
}

// inflight returns how many requests of client are in progress.
func (e *env) inflight(client string) int {
	e.svc.mu.Lock()
	defer e.svc.mu.Unlock()
	return e.svc.inflight[client]
}
