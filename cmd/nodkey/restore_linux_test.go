package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

func restoreTestLog(t *testing.T) (*audit.Logger, string) {
	t.Helper()
	path := filepath.Join(privateTestDir(t), "audit.jsonl")
	l, err := audit.Open(path, audit.Options{Journal: io.Discard, Alert: func(audit.Recovery) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, path
}

func logEvents(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: a file in the test's own temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var names []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		_, rest, _ := strings.Cut(s.Text(), `"event":"`)
		name, _, _ := strings.Cut(rest, `"`)
		names = append(names, name)
	}
	return names
}

func droppedGrant(reason approval.DropReason) approval.RestoredGrant {
	return approval.RestoredGrant{Reason: reason, UsesLeft: 2, Subject: audit.Subject{
		RequestID: "AAAAAAAAAAAAAAAAAAAAAA", GrantID: "BBBBBBBBBBBBBBBBBBBBBB", Client: "laptop",
		Kind: audit.KindPreapprove, Secrets: []string{"github-token"}, Uses: 3,
		NotBefore: "2026-10-14T12:00:00Z", NotAfter: "2026-10-14T14:00:00Z", Reason: "claimed <b>text</b>",
	}}
}

// TestRestoredWrite: a refused log gets one grants_reset entry; each
// dropped grant gets a grant_ended entry with its cause.
func TestRestoredWrite(t *testing.T) {
	l, path := restoreTestLog(t)
	if err := (restored{cause: audit.ResetClock}).write(l); err != nil {
		t.Fatal(err)
	}
	r := restored{dropped: []approval.RestoredGrant{droppedGrant(approval.DropEnded), droppedGrant(approval.DropClient), droppedGrant(approval.DropRenewed), droppedGrant(approval.DropParent)}}
	if err := r.write(l); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(logEvents(t, path), " "); got != "grants_reset grant_ended grant_ended grant_ended grant_ended" {
		t.Errorf("entries %q", got)
	}
	b, _ := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory.
	if !strings.Contains(string(b), `"cause":"renewed"`) || !strings.Contains(string(b), `"cause":"stopped"`) ||
		!strings.Contains(string(b), `"cause":"ended"`) || !strings.Contains(string(b), `"cause":"config_changed"`) {
		t.Errorf("the causes are not in the log: %s", b)
	}
}

// TestRestoredNotice: the notice lists the grants by ID, never with
// claimed text; a refused log says so; nothing gives no notice.
func TestRestoredNotice(t *testing.T) {
	if msg := (restored{}).notice(); msg != "" {
		t.Errorf("no grants: notice %q", msg)
	}
	r := restored{open: []approval.RestoredGrant{droppedGrant("")}, dropped: []approval.RestoredGrant{droppedGrant(approval.DropHead)}}
	msg := r.notice()
	if !strings.Contains(msg, "1 grant(s) from before are open again, 1 dropped") ||
		!strings.Contains(msg, "BBBBBBBBBBBBBBBBBBBBBB: laptop, github-token, open") ||
		!strings.Contains(msg, "dropped: its last use is not proven") || strings.Contains(msg, "claimed") {
		t.Errorf("notice %q", msg)
	}
	for reason, want := range map[approval.DropReason]string{
		approval.DropRenewed:    "dropped: its renewal took over",
		approval.DropParent:     "dropped: the old grant ended without a handover",
		approval.DropEnded:      "dropped: it ended while the broker was stopped",
		approval.DropConfig:     "dropped: the config no longer allows it",
		approval.DropClient:     "dropped: its client is gone from the config",
		approval.DropScope:      "dropped: one of its names means something else now",
		approval.DropNotStarted: "dropped: the audit log does not show that it started",
		approval.DropHead:       "dropped: its last use is not proven by the audit log",
	} {
		if msg := (restored{dropped: []approval.RestoredGrant{droppedGrant(reason)}}).notice(); !strings.Contains(msg, want) {
			t.Errorf("reason %s: notice %q", reason, msg)
		}
	}
	for _, c := range []audit.ResetCause{audit.ResetChain, audit.ResetHead, audit.ResetClock, audit.ResetFormat} {
		if msg := (restored{cause: c}).notice(); !strings.Contains(msg, "did not open any grant") || !strings.Contains(msg, "nodkey audit verify") {
			t.Errorf("cause %s: notice %q", c, msg)
		}
	}
}

// TestRestoreNoHead: a log with entries but no head file opens nothing,
// writes one grants_reset barrier without an alarm, and the barrier makes
// the head file, so a later head never opens a grant from before it.
func TestRestoreNoHead(t *testing.T) {
	l, path := restoreTestLog(t)
	if _, err := l.Append(audit.Decision{Subject: droppedGrant("").Subject, UserID: 1, Answer: audit.AnswerApproveOnce}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + audit.HeadSuffix); err != nil {
		t.Fatal(err)
	}
	r := restoreGrants(nil, path, time.Now(), false)
	if !r.barrier || r.cause != "" || r.err != nil || r.notice() != "" {
		t.Fatalf("restoreGrants = %+v; want a barrier, no cause and no notice", r)
	}
	if err := r.write(l); err != nil {
		t.Fatal(err)
	}
	if ev := logEvents(t, path); ev[len(ev)-1] != "grants_reset" {
		t.Errorf("events %v; want a grants_reset last", ev)
	}
	if _, err := audit.ReadHead(path); err != nil {
		t.Errorf("no head file after the barrier: %v", err)
	}
}
