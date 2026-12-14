package approval_test

// Tests of approvers on an [access.*] block, and of a request split in
// parts by approvers (issue #263). Ana is approverID, Bea secondID and
// Cem thirdID; all IDs are made up.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

const (
	ana = approverID
	bea = secondID
	cem = thirdID
)

// approvers moves the secret name to an [access.*] block of its own with
// the approvers ids (nil: every approver), and the same clients and rule.
func approvers(cfg *config.Broker, name string, ids ...int64) {
	s := cfg.Secrets[name]
	if len(s.Access) > 0 {
		s.Access[0].Approvers = ids
	} else {
		s.Access = []config.Access{{Name: name + "-block", Clients: s.Clients, Rule: s.Rule, Approvers: ids}}
		s.Clients, s.Rule = nil, config.Rule{}
	}
	cfg.Secrets[name] = s
}

// split is the config of most tests: three approvers; db-password
// ("always") is Ana's, github-token (window 15 min) is Bea's and Cem's,
// npm-token (window 5 min) is Bea's and Cem's too.
func split(cfg *config.Broker) {
	team(cfg)
	cfg.Telegram.List.Names = map[int64]string{ana: "Ana", bea: "Bea", cem: "Cem"}
	approvers(cfg, "db-password", ana)
	approvers(cfg, "github-token", bea, cem)
	approvers(cfg, "npm-token", bea, cem)
}

// partAsked returns the message of the part n (from 1) of the newest
// request, from the messages that the fake approver got.
func partAsked(t *testing.T, e *env, n int) approvaltest.Asked {
	t.Helper()
	asked := e.fake.Asked()
	for i := len(asked) - 1; i >= 0; i-- {
		if asked[i].Prompt.Part == n {
			return asked[i]
		}
	}
	t.Fatalf("no message of part %d in %d messages", n, len(asked))
	return approvaltest.Asked{}
}

// on answers on the message of part n as user.
func on(t *testing.T, e *env, n int, user int64, action audit.Answer) error {
	t.Helper()
	m := partAsked(t, e, n)
	return e.fake.Answer(approval.Answer{RequestID: m.Prompt.RequestID, Action: action, Message: m.Message, UserID: user})
}

// denyAs presses Deny on the message n (from 1) as user, and checks that
// it counted.
func denyAs(t *testing.T, e *env, n int, user int64) {
	t.Helper()
	if err := e.answer(n, func(a *approval.Answer) { a.UserID, a.Action = user, audit.AnswerDeny }); err != nil {
		t.Fatalf("Deny on message %d: %v", n, err)
	}
}

// TestPartsMessages: a request whose secrets have two sets of approvers
// goes out in two parts, together. Each message goes to its part's
// approvers only, has its own buttons, and shows the whole request.
func TestPartsMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token", "npm-token"))
		e.asked(2)
		one, two := partAsked(t, e, 1), partAsked(t, e, 2)
		if !slices.Equal(one.Prompt.Approvers, []int64{ana}) || !slices.Equal(two.Prompt.Approvers, []int64{bea, cem}) {
			t.Errorf("approvers %v and %v; want [Ana] and [Bea Cem]", one.Prompt.Approvers, two.Prompt.Approvers)
		}
		if !slices.Equal(one.Prompt.Secrets, []string{"db-password (access db-password-block)"}) ||
			len(two.Prompt.Secrets) != 2 {
			t.Errorf("secrets %q and %q", one.Prompt.Secrets, two.Prompt.Secrets)
		}
		// "Approve N min" per part: db-password is "always"; the other
		// part has the shortest window of its secrets.
		if !one.Prompt.Once || one.Prompt.WindowMinutes != 0 || two.Prompt.WindowMinutes != 5 {
			t.Errorf("buttons: part 1 once %v window %d, part 2 window %d; want true, 0, 5",
				one.Prompt.Once, one.Prompt.WindowMinutes, two.Prompt.WindowMinutes)
		}
		for _, m := range []approvaltest.Asked{one, two} {
			if len(m.Prompt.Parts) != 2 || !slices.Equal(m.Prompt.Parts[0].Names, []string{"Ana"}) ||
				!slices.Equal(m.Prompt.Parts[1].Names, []string{"Bea", "Cem"}) {
				t.Errorf("part %d shows the parts %+v", m.Prompt.Part, m.Prompt.Parts)
			}
		}
		if open, _ := e.core.Counts("laptop"); open != 2 {
			t.Errorf("open messages %d; the limits count parts, want 2", open)
		}
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatalf("Ana's approval: %v, want ErrPartApproved", err)
		}
		mustWait(t, ch)
		if len(e.fake.Ended()) != 0 {
			t.Error("a message was changed while the request waits")
		}
		if err := on(t, e, 2, cem, audit.AnswerApproveWindow); err != nil {
			t.Fatalf("Cem's approval: %v", err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		checkEvents(t, r, "request", "decision:approve_once", "decision:approve_window")
		ev := r.Events()
		d1, d2 := ev[1].(audit.Decision), ev[2].(audit.Decision)
		if d1.Part != 1 || d1.Parts != 2 || d1.UserID != ana || !slices.Equal(d1.Secrets, []string{"db-password"}) ||
			len(d1.Access) != 1 || d1.Access[0].Access != "db-password-block" {
			t.Errorf("decision of part 1: %+v", d1)
		}
		if d2.Part != 2 || d2.UserID != cem || d2.Answer != audit.AnswerApproveWindow || d2.WindowMinutes != 5 ||
			!slices.Equal(d2.Secrets, []string{"github-token", "npm-token"}) {
			t.Errorf("decision of part 2: %+v", d2)
		}
		if open, _ := e.core.Counts("laptop"); open != 0 {
			t.Errorf("open messages after the end: %d", open)
		}
		// At the end every message gets the result and who decided each
		// part.
		ended := e.fake.Ended()
		if len(ended) != 2 {
			t.Fatalf("updates %d, want 2", len(ended))
		}
		for _, x := range ended {
			if x.Ending.Parts == nil || (*x.Ending.Parts)[0].By != ana || (*x.Ending.Parts)[1].By != cem {
				t.Errorf("the ending of part %d does not name who decided each part: %+v", x.Prompt.Part, x.Ending)
			}
		}
	})
}

// TestPartsTapGate: only the approvers of a part's rows count on it. A
// tap by another approver of the broker, by someone who is not an
// approver, or on the message of the other part, changes nothing.
func TestPartsTapGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		for _, tc := range []struct {
			name string
			part int
			user int64
			want error
		}{
			{"Bea on Ana's part", 1, bea, approval.ErrNotRowApprover},
			{"Ana on Bea's part", 2, ana, approval.ErrNotRowApprover},
			{"a stranger", 1, strangerID, approval.ErrNotApprover},
			{"no user", 2, 0, approval.ErrNotApprover},
		} {
			for _, action := range []audit.Answer{audit.AnswerApproveOnce, audit.AnswerDeny} {
				if err := on(t, e, tc.part, tc.user, action); !errors.Is(err, tc.want) {
					t.Errorf("%s, %s: %v, want %v", tc.name, action, err, tc.want)
				}
			}
		}
		var pe *approval.PartError
		if err := on(t, e, 1, bea, audit.AnswerApproveOnce); !errors.As(err, &pe) || pe.Client != "laptop" ||
			pe.Part != 1 || !slices.Equal(pe.Access, []string{"db-password-block"}) {
			t.Errorf("the refusal does not name the request and its part: %v %+v", err, pe)
		}
		// Ana's tap with the message of part 2 named is not on her part.
		two := partAsked(t, e, 2)
		err := e.fake.Answer(approval.Answer{RequestID: two.Prompt.RequestID, Action: audit.AnswerApproveOnce,
			Message: "message-999", UserID: ana})
		if !errors.Is(err, approval.ErrWrongMessage) {
			t.Errorf("a tap on an unknown message: %v, want ErrWrongMessage", err)
		}
		mustWait(t, ch)
		if err := on(t, e, 1, ana, audit.AnswerDeny); err != nil {
			t.Fatal(err)
		}
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
	})
}

// TestPartsOneDenied: a Deny on one part denies the whole request, also
// after the other part was approved, and the 60-second pause covers
// every secret of the request.
func TestPartsOneDenied(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		if err := on(t, e, 2, bea, audit.AnswerDeny); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseApprover)
		checkEvents(t, r, "request", "decision:approve_once", "decision:deny", "denied:approver")
		if d := r.Events()[2].(audit.Decision); d.Part != 2 || d.UserID != bea || d.Answer != audit.AnswerDeny {
			t.Errorf("the Deny entry: %+v", d)
		}
		// The pause covers Ana's secret too, though Ana approved it.
		for _, name := range []string{"db-password", "github-token"} {
			checkDenied(t, e.now(secretsReq("laptop", name)), audit.CauseLimit)
		}
		e.clock.Advance(approval.DenyPause)
		ch = e.decide(secretsReq("laptop", "db-password"))
		e.asked(3)
		denyAs(t, e, 3, ana)
		mustResult(t, ch)
	})
}

// TestPartsDenyOnApprovedPart: a Deny on the message of a part that is
// approved still denies the request while the other part waits.
func TestPartsDenyOnApprovedPart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		if err := on(t, e, 1, ana, audit.AnswerDeny); err != nil {
			t.Fatalf("a Deny on the approved part: %v", err)
		}
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
	})
}

// TestPartsExpire: a part that is not answered in time denies the whole
// request, at the one deadline of the request.
func TestPartsExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 2, bea, audit.AnswerApproveWindow); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		e.clock.Advance(secretsTimeout - time.Second)
		mustWait(t, ch)
		e.clock.Advance(time.Second)
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseExpired)
		// No grant came from the approved part.
		chk := e.decide(secretsReq("laptop", "github-token"))
		e.asked(3)
		denyAs(t, e, 3, bea)
		mustResult(t, chk)
		// A late tap on the old messages.
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("a late tap: %v, want ErrUnknownRequest", err)
		}
	})
}

// TestPartsSecondApprove: a further Approve on a part that is approved,
// by anyone and with any button, changes nothing; its error names who
// approved the part.
func TestPartsSecondApprove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 2, bea, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			user   int64
			action audit.Answer
		}{{cem, audit.AnswerApproveWindow}, {bea, audit.AnswerApproveWindow}, {bea, audit.AnswerApproveOnce}} {
			err := on(t, e, 2, tc.user, tc.action)
			var d *approval.DecidedError
			if !errors.As(err, &d) || d.By != bea || !errors.Is(err, approval.ErrNotAllowed) {
				t.Errorf("a second %s by %d: %v, want DecidedError by Bea", tc.action, tc.user, err)
			}
		}
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		r.StartGrants()
		// Bea chose "once": the later window taps made no grant.
		ch = e.decide(secretsReq("laptop", "github-token"))
		e.asked(3)
		denyAs(t, e, 3, bea)
		mustResult(t, ch)
	})
}

// TestPartsOnePersonInTwoParts: a person who is an approver of two parts
// gets two messages, and taps each.
func TestPartsOnePersonInTwoParts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			split(cfg)
			approvers(cfg, "github-token", ana, bea)
		})
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		if err := on(t, e, 2, ana, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		checkAllowed(t, mustResult(t, ch))
	})
}

// TestPartsTapsAtOnce: taps on two parts at the same time. Exactly one
// of them decides the request; the other only approves its part.
func TestPartsTapsAtOnce(t *testing.T) {
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, split)
			defer e.stop()
			ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
			e.asked(2)
			var wg sync.WaitGroup
			errs := make([]error, 2)
			wg.Go(func() { errs[0] = on(t, e, 1, ana, audit.AnswerApproveOnce) })
			wg.Go(func() { errs[1] = on(t, e, 2, cem, audit.AnswerApproveWindow) })
			wg.Wait()
			decided := 0
			for _, err := range errs {
				switch {
				case err == nil:
					decided++
				case !errors.Is(err, approval.ErrPartApproved):
					t.Errorf("a tap: %v", err)
				}
			}
			if decided != 1 {
				t.Errorf("%d taps decided the request, want 1", decided)
			}
			r := mustResult(t, ch)
			checkAllowed(t, r)
			checkEvents(t, r, "request", "decision:approve_once", "decision:approve_window")
		})
	}
	// A Deny and an Approve at the same time: the request is denied, or
	// the Deny comes after it ended. Never an approval with a Deny that
	// counted.
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, split)
			defer e.stop()
			ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
			e.asked(2)
			if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var deny, approve error
			wg.Go(func() { deny = on(t, e, 1, ana, audit.AnswerDeny) })
			wg.Go(func() { approve = on(t, e, 2, bea, audit.AnswerApproveOnce) })
			wg.Wait()
			r := mustResult(t, ch)
			switch {
			case deny == nil && approve == nil:
				t.Error("both the Deny and the last Approve counted")
			case deny == nil:
				checkDenied(t, r, audit.CauseApprover)
			case approve == nil:
				checkAllowed(t, r)
			default:
				t.Errorf("neither counted: %v, %v", deny, approve)
			}
		})
	}
}

// TestPartsWindowGrants: "Approve N min" is per part; no grant starts
// before the last part is approved, and each part's grants end at its
// own tap time plus its N.
func TestPartsWindowGrants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			split(cfg)
			s := cfg.Secrets["db-password"]
			s.Access[0].Rule = config.Rule{Ask: config.AskWindow, Window: 10 * time.Minute}
			cfg.Secrets["db-password"] = s
		})
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if partAsked(t, e, 1).Prompt.WindowMinutes != 10 || partAsked(t, e, 2).Prompt.WindowMinutes != 15 {
			t.Fatal("each part must have the window of its own secrets")
		}
		if err := on(t, e, 1, ana, audit.AnswerApproveWindow); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		// No grant yet: a new request for db-password asks again.
		other := e.decide(secretsReq("laptop", "db-password"))
		e.asked(3)
		e.clock.Advance(time.Minute)
		if err := on(t, e, 2, bea, audit.AnswerApproveWindow); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		denyAs(t, e, 3, ana) // this Deny is newer than both taps
		mustResult(t, other)
		r.StartGrants()
		// The Deny of the other request ended the grant of db-password
		// before it started; github-token keeps its grant.
		checkAllowed(t, e.now(secretsReq("laptop", "github-token")))
	})
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			split(cfg)
			s := cfg.Secrets["db-password"]
			s.Access[0].Rule = config.Rule{Ask: config.AskWindow, Window: 10 * time.Minute}
			cfg.Secrets["db-password"] = s
		})
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 1, ana, audit.AnswerApproveWindow); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		e.clock.Advance(time.Minute)
		if err := on(t, e, 2, bea, audit.AnswerApproveWindow); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		r.StartGrants()
		checkAllowed(t, e.now(secretsReq("laptop", "db-password")))
		// Ana's grant ends 10 min after her tap, not after Bea's.
		e.clock.Advance(9 * time.Minute)
		ch = e.decide(secretsReq("laptop", "db-password"))
		e.asked(3)
		denyAs(t, e, 3, ana)
		mustResult(t, ch)
		// Bea's grant ends 15 min after her tap.
		e.clock.Advance(6*time.Minute - time.Second)
		checkAllowed(t, e.now(secretsReq("laptop", "github-token")))
		e.clock.Advance(time.Second)
		ch = e.decide(secretsReq("laptop", "github-token"))
		e.asked(4)
		denyAs(t, e, 4, bea)
		mustResult(t, ch)
	})
}

// manyParts gives the secrets s1 to s6 each its own set of approvers.
func manyParts(cfg *config.Broker) {
	split(cfg)
	sets := [][]int64{{ana}, {bea}, {cem}, {ana, bea}, {ana, cem}, {bea, cem}}
	for i, set := range sets {
		name := fmt.Sprintf("s%d", i+1)
		cfg.Secrets[name] = config.Secret{Name: name, Access: []config.Access{{
			Name: name, Clients: []string{"laptop"}, Rule: config.Rule{Ask: config.AskAlways}, Approvers: set,
		}}}
	}
}

// TestPartsLimits: the limits count parts. A request in 5 parts goes
// out; one in 6 parts is denied at once. A request whose parts do not
// all fit waits in the queue, and all its parts go out together.
func TestPartsLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, manyParts)
		defer e.stop()
		checkDenied(t, e.now(secretsReq("laptop", "s1", "s2", "s3", "s4", "s5", "s6")), audit.CauseLimit)
		e.asked(0)
		ch := e.decide(secretsReq("laptop", "s1", "s2", "s3", "s4", "s5"))
		e.asked(5)
		if open, _ := e.core.Counts("laptop"); open != 5 {
			t.Errorf("open %d, want 5", open)
		}
		// A request in two parts must wait: the 5 messages fill the limit.
		queued := e.decide(secretsReq("laptop", "s1", "s2"))
		mustWait(t, queued)
		if _, q := e.core.Counts("laptop"); q != 1 {
			t.Errorf("queued %d, want 1", q)
		}
		e.asked(5)
		if err := on(t, e, 3, cem, audit.AnswerDeny); err != nil {
			t.Fatal(err)
		}
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
		// The Deny paused s1 and s2: the queued request is denied.
		checkDenied(t, mustResult(t, queued), audit.CauseLimit)
	})
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, manyParts)
		defer e.stop()
		// 3 + 3 parts: 6 messages may not wait at once, and 6 new ones in
		// a minute is the most; the second request waits for a place.
		first := e.decide(secretsReq("laptop", "s1", "s2", "s3"))
		e.asked(3)
		second := e.decide(secretsReq("laptop", "s4", "s5", "s6"))
		mustWait(t, second)
		e.asked(3)
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		if err := on(t, e, 2, bea, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		if err := on(t, e, 3, cem, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		checkAllowed(t, mustResult(t, first))
		e.asked(6) // all 3 parts of the second request went out together
		if open, q := e.core.Counts("laptop"); open != 3 || q != 0 {
			t.Errorf("open %d, queued %d; want 3, 0", open, q)
		}
		e.stop()
		mustResult(t, second)
	})
}

// TestPartsNotSent: a part whose message reached none of its approvers
// denies the request, and the messages of the other parts get the result.
func TestPartsNotSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		e.fake.FailAsk(errors.New("no message went out"))
		r := e.now(secretsReq("laptop", "db-password", "github-token"))
		checkDenied(t, r, audit.CauseError)
		if open, _ := e.core.Counts("laptop"); open != 0 {
			t.Errorf("open %d after a failed send", open)
		}
	})
}

// TestPartsPreapprove: a scheduled grant for secrets of two sets of
// approvers is split the same way, and starts only after both parts.
func TestPartsPreapprove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t, func(cfg *config.Broker) {
			split(cfg)
			for _, name := range []string{"db-password", "github-token"} {
				s := cfg.Secrets[name]
				s.Access[0].Rule.Preapprove = true
				cfg.Secrets[name] = s
			}
		})
		defer e.stop()
		ch := e.decide(preSecrets("laptop", 2, time.Hour, 2*time.Hour, "db-password", "github-token"))
		e.asked(2)
		if partAsked(t, e, 1).Prompt.Kind != audit.KindPreapprove {
			t.Fatal("not a pre-approval")
		}
		if err := on(t, e, 2, bea, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		mustWait(t, ch)
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if r.GrantID == "" {
			t.Error("no scheduled grant")
		}
		checkEvents(t, r, "request", "decision:approve_once", "decision:approve_once")
	})
}

// TestPartsReload: a reload that changes the approvers of a row denies
// its waiting request (cause config_changed); the removed approver's tap
// after it does not count. A reload that keeps them leaves it waiting.
func TestPartsReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token"))
		e.asked(1)
		same, _ := testConfig(t)
		split(same)
		e.core.Reload(same, nil)
		mustWait(t, ch)
		next, _ := testConfig(t)
		split(next)
		approvers(next, "github-token", cem) // Bea is removed
		e.core.Reload(next, nil)
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseConfigChanged)
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = bea }); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("the removed approver's tap: %v, want ErrUnknownRequest", err)
		}
		// A new request goes to Cem only.
		ch = e.decide(secretsReq("laptop", "github-token"))
		asked := e.asked(2)
		if !slices.Equal(asked[1].Prompt.Approvers, []int64{cem}) {
			t.Errorf("approvers %v, want [Cem]", asked[1].Prompt.Approvers)
		}
		if err := e.answer(2, func(a *approval.Answer) { a.UserID = bea }); !errors.Is(err, approval.ErrNotRowApprover) {
			t.Errorf("Bea's tap: %v, want ErrNotRowApprover", err)
		}
		denyAs(t, e, 2, cem)
		mustResult(t, ch)
	})
}

// TestBlockApproversOnePart: when every secret has the same approvers,
// the request is one message to those approvers, with no part lines.
func TestBlockApproversOnePart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token", "npm-token"))
		asked := e.asked(1)
		if asked[0].Prompt.Part != 0 || asked[0].Prompt.Parts != nil ||
			!slices.Equal(asked[0].Prompt.Approvers, []int64{bea, cem}) {
			t.Errorf("prompt %+v; want one part for Bea and Cem", asked[0].Prompt)
		}
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = ana }); !errors.Is(err, approval.ErrNotRowApprover) {
			t.Errorf("Ana's tap: %v, want ErrNotRowApprover", err)
		}
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = bea; a.Action = audit.AnswerApproveWindow }); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkEvents(t, r, "request", "decision:approve_window")
		if d := r.Events()[1].(audit.Decision); d.Part != 0 || d.Parts != 0 {
			t.Errorf("a request in one part names a part: %+v", d)
		}
	})
}

// TestPartsDenyAfterPartApproval: a Deny of another request for a secret
// of an approved part, after that part's tap, denies the request in parts
// when its last part is approved: the pause covers it.
func TestPartsDenyAfterPartApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 1, ana, audit.AnswerApproveOnce); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		other := e.decide(secretsReq("laptop", "db-password"))
		e.asked(3)
		denyAs(t, e, 3, ana)
		mustResult(t, other)
		if err := on(t, e, 2, bea, audit.AnswerApproveOnce); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		checkDenied(t, r, audit.CauseLimit)
		checkEvents(t, r, "request", "decision:approve_once", "decision:approve_once", "denied:limit")
	})
}

// TestPartsExpireLogsApprovals: the approval of a part is in the log
// also when the request expires.
func TestPartsExpireLogsApprovals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, split)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "db-password", "github-token"))
		e.asked(2)
		if err := on(t, e, 2, bea, audit.AnswerApproveWindow); !errors.Is(err, approval.ErrPartApproved) {
			t.Fatal(err)
		}
		e.clock.Advance(secretsTimeout)
		r := mustResult(t, ch)
		checkEvents(t, r, "request", "decision:approve_window", "denied:expired")
		if d := r.Events()[1].(audit.Decision); d.Part != 2 || d.UserID != bea {
			t.Errorf("decision %+v", d)
		}
	})
}

// TestPartsNotice: a "never ask" use of secrets with different approvers
// sends one notice with every secret, not in parts.
func TestPartsNotice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, func(cfg *config.Broker) {
			split(cfg)
			cfg.Secrets["other-token"] = config.Secret{Name: "other-token", Clients: []string{"ci"},
				Rule: config.Rule{Ask: config.AskNever, Notify: true}}
			approvers(cfg, "backup-token", ana)
			approvers(cfg, "other-token", bea)
		})
		defer e.stop()
		checkAllowed(t, e.now(secretsReq("ci", "backup-token", "other-token")))
		n := e.fake.Notices()
		if len(n) != 1 || n[0].Part != 0 || n[0].Parts != nil || n[0].Approvers != nil || len(n[0].Secrets) != 2 {
			t.Errorf("notices %+v; want one with both secrets", n)
		}
	})
}

// TestBlockRevokeGate: only an approver of a grant's rows may Revoke it.
func TestBlockRevokeGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := preEnv(t, func(cfg *config.Broker) {
			split(cfg)
			s := cfg.Secrets["github-token"]
			s.Access[0].Rule.Preapprove = true
			cfg.Secrets["github-token"] = s
		})
		defer e.stop()
		ch := e.decide(preSecrets("laptop", 2, 0, time.Hour, "github-token"))
		e.asked(1)
		if err := e.answer(1, func(a *approval.Answer) { a.UserID = bea }); err != nil {
			t.Fatal(err)
		}
		r := mustResult(t, ch)
		r.StartGrants()
		synctest.Wait()
		revoke := func(user int64) error {
			return e.answer(1, func(a *approval.Answer) { a.UserID, a.Action = user, audit.AnswerRevoke })
		}
		if err := revoke(ana); !errors.Is(err, approval.ErrNotRowApprover) {
			t.Errorf("Ana's Revoke: %v, want ErrNotRowApprover", err)
		}
		if err := revoke(cem); err != nil {
			t.Errorf("Cem's Revoke: %v", err)
		}
	})
}

// TestPartsQueueMoves: when a request in parts at the head of the queue
// leaves it, a smaller request behind it that fits goes out.
func TestPartsQueueMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, manyParts)
		defer e.stop()
		first := e.decide(secretsReq("laptop", "s1"))
		e.asked(1)
		ctx, cancel := context.WithCancel(context.Background())
		big := e.decideCtx(ctx, secretsReq("laptop", "s1", "s2", "s3", "s4", "s5"))
		mustWait(t, big)
		small := e.decide(secretsReq("laptop", "s6"))
		mustWait(t, small)
		cancel()
		checkDenied(t, mustResult(t, big), audit.CauseCancelled)
		e.asked(2) // s6 went out at once
		if open, q := e.core.Counts("laptop"); open != 2 || q != 0 {
			t.Errorf("open %d, queued %d; want 2, 0", open, q)
		}
		e.stop()
		mustResult(t, first)
		mustResult(t, small)
	})
}

// TestReloadWithoutApproversKeepsWaiting: without approvers, a reload
// that removes a secret of a waiting request leaves the request waiting,
// as before; the broker's check after the tap refuses it.
func TestReloadWithoutApproversKeepsWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, nil)
		defer e.stop()
		ch := e.decide(secretsReq("laptop", "github-token", "db-password"))
		e.asked(1)
		next, _ := testConfig(t)
		delete(next.Secrets, "db-password")
		e.core.Reload(next, nil)
		mustWait(t, ch)
		e.tap(1, audit.AnswerDeny)
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
	})
}
