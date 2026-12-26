package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
)

// say queues a message of the approver to the bot, in the private chat.
func (f *fakeTelegram) say(text string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextUpdate++
	raw, err := json.Marshal(map[string]any{
		"update_id": f.nextUpdate,
		"message": map[string]any{
			"message_id": 5, "date": 1, "text": text,
			"from": map[string]any{"id": approverID, "is_bot": false, "first_name": "Test"},
			"chat": map[string]any{"id": approverID, "type": "private"},
		},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.updates = append(f.updates, tgUpdate{id: f.nextUpdate, raw: raw})
	f.notifyLocked()
}

// resume sends /resume, waits for the button and presses it. It returns
// the text that the phone shows, once the message shows it too, with no
// button.
func (f *fakeTelegram) resume() string {
	f.t.Helper()
	f.say("/resume")
	var c tgCall
	f.waitFor("a Resume button", func() bool {
		for _, call := range slices.Backward(f.calls) {
			if len(call.buttons) == 1 && strings.HasPrefix(call.buttons[0], "u:") {
				c = call
				return true
			}
		}
		return false
	})
	got := f.waitTapAnswer(f.tap(c.msgID, c.buttons[0]))
	f.waitFor("the result in the message", func() bool {
		return slices.ContainsFunc(f.calls, func(call tgCall) bool {
			return call.method == "editMessageText" && strings.Contains(string(call.body), `"message_id":`+strconv.FormatInt(c.msgID, 10)+",") &&
				strings.Contains(string(call.body), strconv.Quote(got)) && strings.Contains(string(call.body), `"inline_keyboard":[]`)
		})
	})
	return got
}

// waitPauseStatus waits until reload-status.json says paused.
func (e *brokerEnv) waitPauseStatus(paused bool) {
	e.t.Helper()
	want := `"paused":` + strconv.FormatBool(paused)
	var got string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(e.auditPath), reloadStatusName))
		got = strings.ReplaceAll(string(data), `": `, `":`)
		if err == nil && strings.Contains(got, want) && strings.Contains(got, `"paused_since"`) == paused {
			return
		}
	}
	e.t.Fatalf("the status file does not say %s: %s", want, got)
}

// TestBrokerPause: /pause in Telegram ends a scheduled grant and stops
// every request at once, also after a restart. The status file and one
// alert at the start say so. After Resume a request is asked for again,
// and the grant stays ended.
func TestBrokerPause(t *testing.T) {
	t.Parallel()
	e := startListening(t, brokerOptions{preapprove: true})
	e.waitPauseStatus(false)
	c := e.httpClient()
	mustStatus(t, e.approve(c, api.PathPreapprove, api.PreapproveRequest{
		Secrets: []string{"github-token"}, Uses: 2, Reason: "job nightly-backup",
		From:  time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		Until: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}), http.StatusOK)

	e.tg.say("/pause")
	e.tg.waitAlert("PAUSED. The broker refuses every request")
	mustStatus(t, e.post(c, api.PathSecrets, githubSecrets), http.StatusLocked)
	e.waitPauseStatus(true)

	e.restart()
	c = e.httpClient()
	mustStatus(t, e.post(c, api.PathSecrets, githubSecrets), http.StatusLocked)
	e.waitPauseStatus(true)
	e.tg.waitAlert("STILL PAUSED")

	if got := e.tg.resume(); got != "Resumed. The broker takes requests again." {
		t.Errorf("the press on Resume: %q", got)
	}
	e.waitPauseStatus(false)
	e.mustAskAndDeny(c)
	e.restart()
	e.mustAskAndDeny(e.httpClient())
	e.signal(syscall.SIGTERM)
	e.mustExit(exitOK)

	var got []string
	for _, ev := range e.auditEntries() {
		switch ev["event"] {
		case "requests_paused", "requests_resumed", "grants_reset", "grant_ended":
			got = append(got, ev["event"].(string))
		}
	}
	want := "grant_ended requests_paused grants_reset grants_reset requests_resumed"
	if s := strings.Join(got, " "); s != want {
		t.Errorf("entries %s\nwant %s", s, want)
	}
	if n := e.tg.alertCount("STILL PAUSED"); n != 1 {
		t.Errorf("%d alerts about the pause at a start, want 1", n)
	}
}
