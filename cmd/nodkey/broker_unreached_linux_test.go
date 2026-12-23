package main

// Tests of the check of the approvers after the start of the broker
// (issue #300). The IDs are made up.

import (
	"encoding/json"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestBrokerUnreached: a broker with an approver to whom the bot cannot
// write starts, and tells the others. When nobody can be reached, it tells
// the notice chat. When everybody can, it tells nobody.
func TestBrokerUnreached(t *testing.T) {
	t.Parallel()
	const one, two, notice int64 = 7000001, 7000005, -100700003
	const text = "the bot cannot write to "
	for _, c := range []struct {
		name      string
		unreached []int64
		want      string
		to        []int64
	}{
		{"one", []int64{two}, text + "approver Bea (7000005) in the private chat,", []int64{one}},
		{"nobody", []int64{one, two}, text + "one or more approvers in the private chat,", []int64{notice}},
		{"everybody", nil, "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newBrokerEnv(t, brokerOptions{})
			replaceConfig(t, e, "user_id = 7000001", "user_ids = [7000001, 7000005]\nnames = [\"Ana\", \"Bea\"]\nnotice_chat_id = -100700003")
			e.tg.mu.Lock()
			e.tg.unreached = c.unreached
			e.tg.mu.Unlock()
			e.start()
			if !e.stderr.waitOrEnd(t, lineListening) {
				t.Fatalf("the broker did not start; log:\n%s", e.stderr.text())
			}
			// told returns the chats that got the alert.
			told := func() (chats []int64) {
				for _, call := range e.tg.calls {
					var p struct {
						ChatID int64  `json:"chat_id"`
						Text   string `json:"text"`
					}
					if json.Unmarshal(call.body, &p) == nil && call.method == "sendMessage" && strings.Contains(p.Text, text) {
						// The notice chat gets no name and no user ID.
						if p.ChatID == notice && (strings.Contains(p.Text, "Bea") || strings.Contains(p.Text, "7000005")) {
							t.Errorf("the notice chat got %q", p.Text)
						}
						if chat := p.ChatID; slices.Contains(c.unreached, chat) {
							continue // a try that Telegram refused
						}
						if !strings.Contains(p.Text, c.want) || !strings.Contains(p.Text, "sends /start") {
							t.Errorf("the alert says %q, want %q", p.Text, c.want)
						}
						if chat := p.ChatID; c.want != "" && !slices.Contains(c.unreached, chat) {
							chats = append(chats, chat)
						}
					}
				}
				return chats
			}
			e.tg.waitFor("the check of the approvers", func() bool {
				n := 0
				for _, call := range e.tg.calls {
					if call.method == "sendChatAction" {
						n++
					}
				}
				return n == 2 && len(told()) >= len(c.to)
			})
			e.signal(syscall.SIGINT)
			e.mustExit(exitOK)
			e.tg.mu.Lock()
			defer e.tg.mu.Unlock()
			if got := told(); len(got) != len(c.to) || (len(got) == 1 && got[0] != c.to[0]) {
				t.Errorf("the alert went to %v, want %v", got, c.to)
			}
			if c.want == "" {
				for _, call := range e.tg.calls {
					if strings.Contains(string(call.body), text) {
						t.Errorf("an alert with every approver reached: %s", call.body)
					}
				}
			}
		})
	}
}

// TestBrokerUnreachedStop: a stop does not wait for the check of the
// approvers when Telegram does not answer it.
func TestBrokerUnreachedStop(t *testing.T) {
	t.Parallel()
	e := newBrokerEnv(t, brokerOptions{})
	replaceConfig(t, e, "user_id = 7000001", "user_ids = [7000001, 7000005]\nnotice_chat_id = -100700003")
	e.tg.mu.Lock()
	e.tg.holdReach = true
	e.tg.mu.Unlock()
	e.start()
	if !e.stderr.waitOrEnd(t, lineListening) {
		t.Fatalf("the broker did not start; log:\n%s", e.stderr.text())
	}
	e.tg.waitFor("the check of the approvers", func() bool {
		return slices.ContainsFunc(e.tg.calls, func(c tgCall) bool { return c.method == "sendChatAction" })
	})
	start := time.Now()
	e.signal(syscall.SIGINT)
	e.mustExit(exitOK)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the stop took %s", took)
	}
}
