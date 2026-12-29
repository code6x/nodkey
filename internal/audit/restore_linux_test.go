package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// restoreLog makes a log with a broker_started, a scheduled decision and a
// broker_stopped, and returns its path, its logger and the seq of the
// decision. Close the logger before the log is changed.
func restoreLog(t *testing.T) (string, *testLog, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := mustOpen(t, path, testHooks())
	mustAppend := func(ev Event) Anchor {
		t.Helper()
		a, err := l.Append(ev)
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		return a
	}
	mustAppend(BrokerStarted{Version: "1.2.0"})
	a := mustAppend(Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce})
	mustAppend(BrokerStopped{})
	return path, l, a.Seq
}

func readForRestoreCause(t *testing.T, path string, wall time.Time) (RestoreLog, ResetCause) {
	t.Helper()
	got, cause, err := ReadForRestore(path, wall)
	if (cause == "") != (err == nil) {
		t.Fatalf("cause %q with error %v: want an error exactly with a cause", cause, err)
	}
	if cause != "" && got.Records != nil {
		t.Errorf("cause %q with %d records, want none", cause, len(got.Records))
	}
	return got, cause
}

// TestReadForRestore: a log that matches its head file gives its records
// and the head.
func TestReadForRestore(t *testing.T) {
	path, l, seq := restoreLog(t)
	_ = l.Close()
	got, cause := readForRestoreCause(t, path, testTime)
	if cause != "" || got.Head != seq || len(got.Records) != 3 {
		t.Fatalf("got head %d, %d records, cause %q; want head %d, 3 records", got.Head, len(got.Records), cause, seq)
	}
}

// TestReadForRestoreNothing: no log, or no head file, is no cause, and
// nothing makes a grant.
func TestReadForRestoreNothing(t *testing.T) {
	dir := t.TempDir()
	if got, cause := readForRestoreCause(t, filepath.Join(dir, "audit.jsonl"), testTime); cause != "" || got.Head != 0 {
		t.Errorf("no log: head %d, cause %q", got.Head, cause)
	}
	path, l, _ := restoreLog(t)
	_ = l.Close()
	if err := os.Remove(path + HeadSuffix); err != nil {
		t.Fatal(err)
	}
	// A broken log with no head file is not read: nothing can be rebuilt.
	writeFile(t, path, []byte("not a log\n"))
	if got, cause := readForRestoreCause(t, path, testTime); cause != "" || got.Head != 0 || got.Records != nil {
		t.Errorf("no head file: head %d, %d records, cause %q; want nothing", got.Head, len(got.Records), cause)
	}
}

// TestReadForRestoreRefuses: a changed log, a cut or older log, a log of
// another head, a missing log with a head, an entry in another format,
// and a clock set back each give their cause.
func TestReadForRestoreRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(t *testing.T, path string, l *testLog)
		wall  time.Time
		cause ResetCause
	}{
		{name: "changed", cause: ResetChain, edit: func(t *testing.T, path string, _ *testLog) {
			b, _ := os.ReadFile(path) //nolint:gosec // G304: the test reads the log it made in its own temporary directory.
			writeFile(t, path, bytes.Replace(b, []byte(`"user_id":1`), []byte(`"user_id":2`), 1))
		}},
		{name: "cut", cause: ResetHead, edit: func(t *testing.T, path string, _ *testLog) {
			b, _ := os.ReadFile(path) //nolint:gosec // G304: the test reads the log it made in its own temporary directory.
			writeFile(t, path, b[:bytes.IndexByte(b, '\n')+1])
		}},
		{name: "older copy", cause: ResetHead, edit: func(t *testing.T, path string, l *testLog) {
			l2 := reopen(t, path, l)
			old, _ := os.ReadFile(path) //nolint:gosec // G304: the test reads the log it made in its own temporary directory.
			if _, err := l2.Append(Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce}); err != nil {
				t.Fatal(err)
			}
			_ = l2.Close()
			writeFile(t, path, old)
		}},
		{name: "older copy before a revoke", cause: ResetHead, edit: func(t *testing.T, path string, l *testLog) {
			l2 := reopen(t, path, l)
			old, _ := os.ReadFile(path) //nolint:gosec // G304: the test reads the log it made in its own temporary directory.
			s := preapproveSubject()
			s.GrantID = testRequestID(7)
			if _, err := l2.Append(GrantEnded{Subject: s, Cause: EndRevoked, UsesLeft: 1}); err != nil {
				t.Fatal(err)
			}
			_ = l2.Close()
			writeFile(t, path, old)
		}},
		{name: "cut right after a use", cause: ResetHead, edit: func(t *testing.T, path string, l *testLog) {
			l2 := reopen(t, path, l)
			use := secretsSubject()
			use.GrantID = testRequestID(7)
			mustAppend(t, l2, GrantUsed{Subject: use, Via: ViaStanding, NewTokenHash: strings.Repeat("cd", 32)})
			old, _ := os.ReadFile(path) //nolint:gosec // G304: the test reads the log it made in its own temporary directory.
			mustAppend(t, l2, SecretSent{Subject: use})
			_ = l2.Close()
			writeFile(t, path, old)
		}},
		{name: "other log", cause: ResetHead, edit: func(t *testing.T, path string, _ *testLog) {
			// A log with another line 1, and the same entries after it.
			other := filepath.Join(t.TempDir(), "audit.jsonl")
			l2 := mustOpen(t, other, testHooks())
			for _, ev := range []Event{BrokerStarted{Version: "9.9.9"},
				Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce}} {
				if _, err := l2.Append(ev); err != nil {
					t.Fatal(err)
				}
			}
			_ = l2.Close()
			b, _ := os.ReadFile(other + HeadSuffix) //nolint:gosec // G304: a file in the test's own temporary directory.
			writeFile(t, path+HeadSuffix, b)
		}},
		{name: "log missing", cause: ResetHead, edit: func(t *testing.T, path string, _ *testLog) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "bad head file", cause: ResetHead, edit: func(t *testing.T, path string, _ *testLog) {
			writeFile(t, path+HeadSuffix, []byte("x\n"))
		}},
		{name: "format", cause: ResetFormat, edit: func(t *testing.T, path string, l *testLog) {
			line := appendLine(nil, l.last.Seq+1, testTime, "future_event", l.last.Hash, []byte(`{"x":1}`))
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: a file in the test's own temporary directory.
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}},
		{name: "clock", cause: ResetClock, wall: testTime.Add(-time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, l, _ := restoreLog(t)
			_ = l.Close()
			if tc.edit != nil {
				tc.edit(t, path, l)
			}
			wall := tc.wall
			if wall.IsZero() {
				wall = testTime
			}
			if _, cause := readForRestoreCause(t, path, wall); cause != tc.cause {
				t.Errorf("cause %q, want %q", cause, tc.cause)
			}
		})
	}
}

// TestReadForRestoreAddedDecision: a decision added while the broker was
// stopped is after the head, and the head file still matches.
func TestReadForRestoreAddedDecision(t *testing.T) {
	path, l, seq := restoreLog(t)
	_ = l.Close()
	head, _ := os.ReadFile(path + HeadSuffix) //nolint:gosec // G304: a file in the test's own temporary directory.
	l2 := reopen(t, path, l)
	a, err := l2.Append(Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce})
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
	writeFile(t, path+HeadSuffix, head)
	got, cause := readForRestoreCause(t, path, testTime)
	if cause != "" || got.Head != seq || got.Head >= a.Seq {
		t.Fatalf("head %d, cause %q; want head %d, before the added entry %d", got.Head, cause, seq, a.Seq)
	}
}

// TestGrantsResetMovesTheHead: a grants_reset entry is the new head, so the
// next start matches it.
func TestGrantsResetMovesTheHead(t *testing.T) {
	path, l, _ := restoreLog(t)
	a, err := l.Append(GrantsReset{Cause: ResetClock})
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if got, cause := readForRestoreCause(t, path, testTime); cause != "" || got.Head != a.Seq {
		t.Fatalf("head %d, cause %q; want the grants_reset entry %d", got.Head, cause, a.Seq)
	}
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: the path is in the test's own temporary directory.
		t.Fatal(err)
	}
}

// reopen opens the log at path again, after l was closed.
func reopen(t *testing.T, path string, _ *testLog) *testLog {
	t.Helper()
	return mustOpen(t, path, testHooks())
}

// tornRestart appends torn bytes to the log at path, as a power cut leaves
// them, and opens it again at the time now, so that Open writes a
// log_recovered entry with that time.
func tornRestart(t *testing.T, path string, now time.Time) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, append(b, `{"seq":4,"ti`...))
	h := testHooks()
	h.now = func() time.Time { return now }
	l := mustOpen(t, path, h)
	if len(l.alerts) != 1 {
		t.Fatalf("%d torn line alerts, want 1", len(l.alerts))
	}
	_ = l.Close()
}

// TestReadForRestoreClockAfterATornLine: the clock is compared with the
// last entry before the crash, not with the log_recovered entry that the
// start itself wrote.
func TestReadForRestoreClockAfterATornLine(t *testing.T) {
	path, l, _ := restoreLog(t)
	_ = l.Close()
	early := testTime.Add(-time.Hour)
	tornRestart(t, path, early)
	if _, cause := readForRestoreCause(t, path, early); cause != ResetClock {
		t.Errorf("a clock set back over a torn line: cause %q, want %q", cause, ResetClock)
	}

	path, l, _ = restoreLog(t)
	_ = l.Close()
	late := testTime.Add(time.Hour)
	tornRestart(t, path, late)
	got, cause := readForRestoreCause(t, path, late)
	if at, ok := LastBeforeRecovery(got.Records); cause != "" || !ok || !at.Equal(testTime) {
		t.Errorf("a right clock: cause %q, last entry before the crash %v (%v); want none, %v", cause, at, ok, testTime)
	}
	// The start with the early clock wrote its broker_started, and lost its
	// grants_reset.
	path2, l, _ := restoreLog(t)
	_ = l.Close()
	h := testHooks()
	h.now = func() time.Time { return early }
	l = mustOpen(t, path2, h)
	mustAppend(t, l, BrokerStarted{Version: "1.2.0"})
	_ = l.Close()
	tornRestart(t, path2, early)
	if _, cause := readForRestoreCause(t, path2, early); cause != ResetClock {
		t.Errorf("a clock set back, after a start that lost its grants_reset: cause %q, want %q", cause, ResetClock)
	}
	// A clock earlier than the first of two log_recovered entries.
	path3, l, _ := restoreLog(t)
	_ = l.Close()
	tornRestart(t, path3, late)
	tornRestart(t, path3, testTime)
	if _, cause := readForRestoreCause(t, path3, testTime); cause != ResetClock {
		t.Errorf("a clock before the first of two log_recovered entries: cause %q, want %q", cause, ResetClock)
	}
	// A clock earlier than the log_recovered entry of an earlier start.
	if _, cause := readForRestoreCause(t, path, testTime); cause != ResetClock {
		t.Errorf("a clock before the log_recovered entry: cause %q, want %q", cause, ResetClock)
	}
}

// TestReadForRestoreOldFormatBeforeBarrier: once a grants_reset is after an
// entry that does not decode, the next start finds nothing wrong.
func TestReadForRestoreOldFormatBeforeBarrier(t *testing.T) {
	path, l, _ := restoreLog(t)
	_ = l.Close()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a file in the test's own temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	line := appendLine(nil, l.last.Seq+1, testTime, "future_event", l.last.Hash, []byte(`{"x":1}`))
	writeFile(t, path, append(append(b, line...), '\n'))
	if _, cause := readForRestoreCause(t, path, testTime); cause != ResetFormat {
		t.Fatalf("cause %q, want %q", cause, ResetFormat)
	}
	l2 := reopen(t, path, l)
	reset, err := l2.Append(GrantsReset{Cause: ResetFormat})
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Close()
	got, cause := readForRestoreCause(t, path, testTime)
	if cause != "" || got.Head != reset.Seq {
		t.Errorf("the start after the barrier: head %d, cause %q; want head %d and no cause", got.Head, cause, reset.Seq)
	}
}

// TestBrokenLogRebuildsNothing: after a run whose log broke, with a
// grant_ended entry that never reached the disk, the next start finds the
// cause broken, once: the grants_reset entry clears the mark.
func TestBrokenLogRebuildsNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		writeErr error
		partial  int
		syncErr  error
	}{
		{name: "the disk is full", writeErr: errDiskFull},
		{name: "torn line", writeErr: errDiskFull, partial: 12},
		{name: "sync fails", syncErr: errIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			ff := &faultyFile{}
			l := mustOpen(t, path, faultyHooks(ff))
			mustAppend(t, l, Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce})
			ff.set(tc.writeErr, tc.partial, tc.syncErr)
			if _, err := l.Append(GrantEnded{Subject: preapproveSubject(), Cause: EndRevoked}); !errors.Is(err, ErrBroken) {
				t.Fatalf("Append: %v; want ErrBroken", err)
			}
			_ = l.Close()

			// Two starts that stop before their grants_reset entry.
			for range 2 {
				_ = mustOpen(t, path, testHooks()).Close()
				if _, cause := readForRestoreCause(t, path, testTime); cause != ResetBroken {
					t.Fatalf("cause %q, want %q", cause, ResetBroken)
				}
			}
			l = mustOpen(t, path, testHooks())
			reset := mustAppend(t, l, GrantsReset{Cause: ResetBroken})
			mustAppend(t, l, Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce})
			_ = l.Close()
			got, cause := readForRestoreCause(t, path, testTime)
			if cause != "" || got.Head != reset.Seq+1 {
				t.Errorf("after the barrier: head %d, cause %q; want head %d and no cause", got.Head, cause, reset.Seq+1)
			}
		})
	}
}

// TestBrokenLogWithoutGrants: a log that never made a grant has nothing to
// lose, so a failed write leaves no mark and no alarm.
func TestBrokenLogWithoutGrants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	ff := &faultyFile{}
	l := mustOpen(t, path, faultyHooks(ff))
	ff.set(errDiskFull, 0, nil)
	if _, err := l.Append(Request{Subject: secretsSubject()}); !errors.Is(err, ErrBroken) {
		t.Fatalf("Append: %v; want ErrBroken", err)
	}
	_ = l.Close()
	if _, cause := readForRestoreCause(t, path, testTime); cause != "" {
		t.Errorf("cause %q, want none", cause)
	}
}

// TestBrokenAtStop: when only the last entry of a stop fails, every end is
// on disk: the next start finds nothing wrong.
func TestBrokenAtStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	ff := &faultyFile{}
	l := mustOpen(t, path, faultyHooks(ff))
	a := mustAppend(t, l, Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce})
	ff.set(errDiskFull, 0, nil)
	if _, err := l.Append(BrokerStopped{}); !errors.Is(err, ErrBroken) {
		t.Fatalf("Append: %v; want ErrBroken", err)
	}
	_ = l.Close()
	if got, cause := readForRestoreCause(t, path, testTime); cause != "" || got.Head != a.Seq {
		t.Errorf("head %d, cause %q; want head %d and no cause", got.Head, cause, a.Seq)
	}
}

// TestBrokenLogCannotBeMarked: when even the mark fails, the error says
// that a restart may open a grant again.
func TestBrokenLogCannotBeMarked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	ff := &faultyFile{}
	h := faultyHooks(ff)
	l := mustOpen(t, path, h)
	mustAppend(t, l, Decision{Subject: preapproveSubject(), UserID: 1, Answer: AnswerApproveOnce})
	l.syncDir = func(string) error { return errIO }
	ff.set(errDiskFull, 0, nil)
	_, err := l.Append(GrantEnded{Subject: preapproveSubject(), Cause: EndRevoked})
	if !errors.Is(err, ErrBroken) || !errors.Is(err, errDiskFull) || !strings.Contains(err.Error(), "sealtap revoke --all") {
		t.Errorf("Append: %v; want ErrBroken, the cause and what to do", err)
	}
}
