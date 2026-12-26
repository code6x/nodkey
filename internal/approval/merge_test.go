package approval_test

// Tests of merge_ssh_logins (DESIGN.md section 7, "Merged SSH logins").

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/approval/approvaltest"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

func mergeOn(cfg *config.Broker) { cfg.Telegram.MergeSSHLogins = true }

func login(h ssh.PublicKey, reason string) *approval.Request {
	r := loginReq("laptop", "deploy", h, "deploy")
	r.Claim.Reason = reason
	return r
}

// hostsOf returns the hosts of the message n (from 1).
func (e *env) hostsOf(n int) string {
	e.t.Helper()
	p := e.asked(n)[n-1].Prompt
	if len(p.Merged) == 0 {
		return strings.Join(p.Hosts, ",")
	}
	var hs []string
	for _, l := range p.Merged {
		hs = append(hs, l.Host)
	}
	return strings.Join(hs, ",")
}

// TestMerge: logins that arrive together share one message, which counts
// as one. One tap allows each of them, with entries of its own.
func TestMerge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		h := e.hosts
		a, b := e.decide(login(h.web1, "one")), e.decide(login(h.web2, "two"))
		synctest.Wait()
		e.asked(0)
		e.clock.Advance(approval.MergeWait / 2)
		c := e.decide(login(h.web3, "three"))
		mustWait(t, c)
		e.clock.Advance(approval.MergeWait / 2)
		mustWait(t, a)
		p := e.asked(1)[0].Prompt
		if len(p.Merged) != 3 || p.Key != "deploy" || len(p.Hosts) != 0 {
			t.Fatalf("prompt %+v, want 3 logins", p)
		}
		e.tap(1, audit.AnswerApproveOnce)
		codes := make(map[string]string)
		for _, l := range p.Merged {
			codes[l.ShortCode] = l.Host + l.Claim.Reason
		}
		for i, ch := range []<-chan *approval.Result{a, b, c} {
			r := mustResult(t, ch)
			checkAllowed(t, r)
			checkEvents(t, r, "request", "decision:approve_once")
			if want := []string{"web-1one", "web-2two", "web-3three"}[i]; codes[r.ShortCode] != want || r.Subject.Hosts[0]+r.Subject.Reason != want {
				t.Errorf("the request %s is %q in the message, want %q", r.ShortCode, codes[r.ShortCode], want)
			}
			if r.Message == "" || r.RequestID == p.RequestID {
				t.Errorf("result %+v", r)
			}
			r.StartGrants()
			if r.GrantStarted() {
				t.Error("Approve once made a grant")
			}
		}
		if ended := e.fake.Ended(); len(ended) != 1 || ended[0].Ending.Gone != "" {
			t.Errorf("updates %+v", ended)
		}
	})
}

// TestMergeListIsClosed: a login that comes after the wait makes a new
// message, also while the first list waits for a place in the queue. It is
// never in the message that a tap approves.
func TestMergeListIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		h := e.hosts
		for range approval.MaxOpenMessages {
			mustWait(t, e.decide(secretsReq("laptop", "github-token")))
		}
		a, b := e.decide(login(h.web1, "")), e.decide(login(h.web2, ""))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		late := e.decide(login(h.web3, ""))
		mustWait(t, late)
		e.clock.Advance(approval.MergeWait)
		e.asked(approval.MaxOpenMessages)
		e.tap(1, audit.AnswerApproveOnce)
		n := approval.MaxOpenMessages + 1
		if got := e.hostsOf(n); got != "web-1,web-2" && got != "web-2,web-1" {
			t.Errorf("the message has %s", got)
		}
		e.tap(n, audit.AnswerApproveOnce)
		checkAllowed(t, mustResult(t, a))
		checkAllowed(t, mustResult(t, b))
		mustWait(t, late)
		e.clock.Advance(time.Minute - 2*approval.MergeWait) // the limit of messages in a minute
		if got := e.hostsOf(n + 1); got != "web-3" {
			t.Errorf("the next message has %s, want web-3", got)
		}
	})
}

// TestMergeNever: what never shares a message.
func TestMergeNever(t *testing.T) {
	long := strings.Repeat("x", approval.MaxMergedClaim+1)
	for name, c := range map[string]struct {
		edit   func(*config.Broker)
		second func(h hosts) *approval.Request
	}{
		"not turned on":  {func(cfg *config.Broker) { cfg.Telegram.MergeSSHLogins = false }, func(h hosts) *approval.Request { return login(h.web2, "") }},
		"another key":    {nil, func(h hosts) *approval.Request { return loginReq("laptop", "web", h.web2, "deploy") }},
		"another client": {nil, func(h hosts) *approval.Request { return loginReq("build", "deploy", h.web2, "deploy") }},
		"a long reason":  {nil, func(h hosts) *approval.Request { return login(h.web2, long) }},
		"a long command": {nil, func(h hosts) *approval.Request {
			r := login(h.web2, "")
			r.Claim.Command = long
			return r
		}},
		"a long ssh line with parents": {nil, func(h hosts) *approval.Request {
			r := login(h.web2, "")
			r.Claim.Command, r.Claim.SSH, r.Claim.Parents = long+" ← sh", long, 1
			return r
		}},
		"a grant":  {nil, func(hosts) *approval.Request { return grantReq("laptop", "deploy", "deploy", 15*time.Minute, "web-2") }},
		"a secret": {nil, func(hosts) *approval.Request { return secretsReq("laptop", "github-token") }},
		"a strong key": {func(cfg *config.Broker) { setKeyRule(cfg, "deploy", config.Rule{Ask: config.AskAlways, Strong: "x"}) },
			func(h hosts) *approval.Request { return login(h.web2, "") }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, func(cfg *config.Broker) {
					mergeOn(cfg)
					if c.edit != nil {
						c.edit(cfg)
					}
				})
				defer e.stop()
				e.decide(login(e.hosts.web1, ""))
				e.decide(c.second(e.hosts))
				synctest.Wait()
				e.clock.Advance(approval.MergeWait)
				for _, a := range e.asked(2) {
					if len(a.Prompt.Merged) != 0 {
						t.Errorf("prompt %+v, want one request", a.Prompt)
					}
				}
			})
		})
	}
}

// TestMergeOne: a login that no other joins has a message as before, with
// its own short code.
func TestMergeOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		ch := e.decide(login(e.hosts.web1, "one"))
		mustWait(t, ch)
		e.clock.Advance(approval.MergeWait)
		p := e.asked(1)[0].Prompt
		if len(p.Merged) != 0 || p.Hosts[0] != "web-1" || p.RemoteUser != "deploy" || p.Claim.Reason != "one" || p.HostKey == "" {
			t.Errorf("prompt %+v", p)
		}
		e.tap(1, audit.AnswerApproveOnce)
		if r := mustResult(t, ch); !r.Allowed || r.ShortCode != p.ShortCode {
			t.Errorf("result %+v, message code %s", r, p.ShortCode)
		}
	})
}

// TestMergeFull: the list is closed as soon as it is full, without a wait.
func TestMergeFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		for i := range approval.MaxMerged + 1 {
			e.decide(login(e.hosts.more[i], ""))
		}
		synctest.Wait()
		if n := len(e.asked(1)[0].Prompt.Merged); n != approval.MaxMerged {
			t.Errorf("%d logins, want %d", n, approval.MaxMerged)
		}
		e.clock.Advance(approval.MergeWait)
		if n := len(e.asked(2)[1].Prompt.Merged); n != 0 {
			t.Errorf("the second message has a list of %d", n)
		}
	})
}

// TestMergeDeny: one Deny denies each login, and pauses the key.
func TestMergeDeny(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		a, b := e.decide(login(e.hosts.web1, "")), e.decide(login(e.hosts.web2, ""))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		e.asked(1)
		e.tap(1, audit.AnswerDeny)
		for _, ch := range []<-chan *approval.Result{a, b} {
			r := mustResult(t, ch)
			checkDenied(t, r, audit.CauseApprover)
			checkEvents(t, r, "request", "decision:deny", "denied:approver")
		}
		checkDenied(t, e.now(login(e.hosts.web3, "")), audit.CauseLimit)
	})
}

// TestMergeWindow: "Approve N min" gives each login in the message its own
// grant, and nothing to another host.
func TestMergeWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		a, b := e.decide(login(e.hosts.web1, "")), e.decide(login(e.hosts.web2, ""))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		e.asked(1)
		e.tap(1, audit.AnswerApproveWindow)
		for _, ch := range []<-chan *approval.Result{a, b} {
			r := mustResult(t, ch)
			checkAllowed(t, r)
			checkEvents(t, r, "request", "decision:approve_window")
			r.StartGrants()
		}
		checkAllowed(t, e.now(login(e.hosts.web1, "")))
		checkAllowed(t, e.now(login(e.hosts.web2, "")))
		ch := e.decide(login(e.hosts.web3, ""))
		mustWait(t, ch)
		e.clock.Advance(approval.MergeWait)
		if got := e.hostsOf(2); got != "web-3" {
			t.Errorf("the next message has %s, want web-3", got)
		}
	})
}

// TestMergeClientGone: a login whose client hung up gets nothing from the
// tap, and the message names it. When every client hung up, the message
// says cancelled.
func TestMergeClientGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		ctx, cancel := context.WithCancel(context.Background())
		gone := e.decideCtx(ctx, login(e.hosts.web1, ""))
		ch := e.decide(login(e.hosts.web2, ""))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		e.asked(1)
		cancel()
		r := mustResult(t, gone)
		checkDenied(t, r, audit.CauseCancelled)
		if r.Message == "" {
			t.Error("the entry has no text, but the message showed the request")
		}
		mustWait(t, ch)
		e.tap(1, audit.AnswerApproveOnce)
		checkAllowed(t, mustResult(t, ch))
		if ended := e.fake.Ended(); len(ended) != 1 || ended[0].Ending.Gone != r.ShortCode {
			t.Errorf("updates %+v, want gone %s", ended, r.ShortCode)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		ctx, cancel := context.WithCancel(context.Background())
		a, b := e.decideCtx(ctx, login(e.hosts.web1, "")), e.decideCtx(ctx, login(e.hosts.web2, ""))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		e.asked(1)
		cancel()
		checkDenied(t, mustResult(t, a), audit.CauseCancelled)
		checkDenied(t, mustResult(t, b), audit.CauseCancelled)
		if ended := e.fake.Ended(); len(ended) != 1 || ended[0].Ending.Cause != audit.CauseCancelled {
			t.Errorf("updates %+v", ended)
		}
		if err := e.answer(1, nil); !errors.Is(err, approval.ErrUnknownRequest) {
			t.Errorf("a late tap: %v", err)
		}
	})
}

// TestMergeGoneBeforeTheMessage: a client that hangs up before the message
// goes out is not in it; when all do, there is no message.
func TestMergeGoneBeforeTheMessage(t *testing.T) {
	for _, all := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, mergeOn)
			defer e.stop()
			ctx, cancel := context.WithCancel(context.Background())
			ctx2 := context.Background()
			if all {
				ctx2 = ctx
			}
			gone, ch := e.decideCtx(ctx, login(e.hosts.web1, "")), e.decideCtx(ctx2, login(e.hosts.web2, ""))
			synctest.Wait()
			cancel()
			checkDenied(t, mustResult(t, gone), audit.CauseCancelled)
			if all {
				checkDenied(t, mustResult(t, ch), audit.CauseCancelled)
				e.clock.Advance(approval.MergeWait)
				e.asked(0)
				return
			}
			e.clock.Advance(approval.MergeWait)
			mustWait(t, ch)
			if got := e.hostsOf(1); got != "web-2" {
				t.Errorf("the message has %s, want web-2", got)
			}
		})
	}
}

// TestMergeEnds: the ways that end all logins of a message without a tap.
func TestMergeEnds(t *testing.T) {
	start := func(t *testing.T, e *env) []<-chan *approval.Result {
		chs := []<-chan *approval.Result{e.decide(login(e.hosts.web1, "")), e.decide(login(e.hosts.web2, ""))}
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		synctest.Wait()
		return chs
	}
	t.Run("expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, mergeOn)
			defer e.stop()
			chs := start(t, e)
			e.clock.Advance(sshTimeout - approval.MergeWait)
			for _, ch := range chs {
				checkDenied(t, mustResult(t, ch), audit.CauseExpired)
			}
			if ended := e.fake.Ended(); len(ended) != 1 || ended[0].Ending.Cause != audit.CauseExpired {
				t.Errorf("updates %+v", ended)
			}
		})
	})
	t.Run("the message fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, mergeOn)
			defer e.stop()
			e.fake.FailAsk(errors.New("made-up"))
			for _, ch := range start(t, e) {
				checkDenied(t, mustResult(t, ch), audit.CauseError)
			}
		})
	})
	t.Run("the approver stops", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, mergeOn)
			chs := start(t, e)
			e.stop()
			for _, ch := range chs {
				checkDenied(t, mustResult(t, ch), audit.CauseError)
			}
		})
	})
	t.Run("the approver stops while the list is open", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, mergeOn)
			ch := e.decide(login(e.hosts.web1, ""))
			synctest.Wait()
			e.stop()
			checkDenied(t, mustResult(t, ch), audit.CauseError)
		})
	})
}

// TestMergeTeam: with required_approvals 2, one approver is not enough for
// any login of the message, and each login has both approvals in the log.
func TestMergeTeam(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const second = approverID + 1
		e := newEnv(t, func(cfg *config.Broker) {
			mergeOn(cfg)
			cfg.Telegram.List = &config.ApproverList{UserIDs: []int64{approverID, second}}
			k := cfg.Keys["deploy"]
			k.Access = []config.Access{{Name: "team", Clients: []string{"laptop"}, Rule: k.Rule,
				Approvers: []int64{approverID, second}, RequiredApprovals: 2}}
			k.Clients, k.Rule = nil, config.Rule{}
			cfg.Keys["deploy"] = k
		})
		defer e.stop()
		a, b := e.decide(login(e.hosts.web1, "")), e.decide(login(e.hosts.web2, ""))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		e.asked(1)
		var counted *approval.CountedError
		if err := e.answer(1, nil); !errors.As(err, &counted) {
			t.Fatalf("the first tap: %v", err)
		}
		mustWait(t, a)
		mustWait(t, b)
		if err := e.answer(1, func(ans *approval.Answer) { ans.UserID = second }); err != nil {
			t.Fatal(err)
		}
		for _, ch := range []<-chan *approval.Result{a, b} {
			r := mustResult(t, ch)
			checkAllowed(t, r)
			n := 0
			for _, ev := range r.Events() {
				if _, ok := ev.(audit.Approval); ok {
					n++
				}
				if d, ok := ev.(audit.Decision); ok && !slices.Equal(d.ApprovedBy, []int64{approverID, second}) {
					t.Errorf("approved by %v", d.ApprovedBy)
				}
			}
			if n != 2 {
				t.Errorf("%d approval entries, want 2", n)
			}
		}
	})
}

// TestMergePause: a pause denies each login of a merged request at once, in
// every state of it: with an open list, in the queue and with its message
// out. It counts the logins, and after Resume nothing joins the old list.
func TestMergePause(t *testing.T) {
	for _, state := range []string{"open", "queued", "waiting"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, mergeOn)
				defer e.stop()
				h, full := e.hosts, 0
				var others []<-chan *approval.Result
				if state == "queued" {
					full = approval.MaxOpenMessages
					others = e.fill(full)
				}
				a, b := e.decide(login(h.web1, "")), e.decide(login(h.web2, ""))
				synctest.Wait()
				if state != "open" {
					e.clock.Advance(approval.MergeWait)
					mustWait(t, a)
				}
				if state == "waiting" {
					full = 1
				}
				e.asked(full)
				if n, _ := e.core.Pause(approverID); n != 2+len(others) {
					t.Errorf("Pause denied %d requests, want %d", n, 2+len(others))
				}
				// With no step of the clock: they do not wait for the rest of
				// MergeWait.
				for _, ch := range append([]<-chan *approval.Result{a, b}, others...) {
					checkDenied(t, mustResult(t, ch), audit.CausePaused)
				}
				e.core.Resume()
				if state == "waiting" {
					if err := e.answer(1, func(*approval.Answer) {}); err == nil {
						t.Error("a tap after the pause counted")
					}
				}
				c := e.decide(login(h.web3, ""))
				synctest.Wait()
				e.clock.Advance(time.Minute)
				mustWait(t, c)
				if got := e.hostsOf(full + 1); got != "web-3" {
					t.Errorf("the next message has %q, want web-3 only", got)
				}
			})
		})
	}
}

// TestMergeAfterHangUp: a login that comes just as the last client of an
// open list hangs up never joins that list, so it is not cancelled with it.
func TestMergeAfterHangUp(t *testing.T) {
	for range 200 {
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, mergeOn)
			defer e.stop()
			ctx, cancel := context.WithCancel(context.Background())
			gone := e.decideCtx(ctx, login(e.hosts.web1, ""))
			synctest.Wait()
			go cancel()
			ch := e.decide(login(e.hosts.web2, ""))
			checkDenied(t, mustResult(t, gone), audit.CauseCancelled)
			synctest.Wait()
			e.clock.Advance(approval.MergeWait)
			mustWait(t, ch)
			if got := e.hostsOf(1); got != "web-2" {
				t.Fatalf("the message has %s, want web-2", got)
			}
			e.tap(1, audit.AnswerApproveOnce)
			checkAllowed(t, mustResult(t, ch))
		})
	}
}

// gatedAsk is an approver whose Ask waits for the gate, and then sends.
type gatedAsk struct {
	*approvaltest.Approver
	gate chan struct{}
}

func (a gatedAsk) Ask(ctx context.Context, p approval.Prompt) (approval.Shown, error) {
	<-a.gate
	return a.Approver.Ask(ctx, p)
}

// TestMergeGoneWhileSending: a client hangs up while the message is on its
// way. The phone then shows its login, so its request entry has the text,
// and an approval gives it nothing.
func TestMergeGoneWhileSending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, hosts := testConfig(t)
		mergeOn(cfg)
		clock, a := approvaltest.NewClock(noon), gatedAsk{approvaltest.NewApprover(approverID), make(chan struct{})}
		core, err := approval.New(cfg, a, approval.Options{Clock: clock})
		if err != nil {
			t.Fatal(err)
		}
		e := &env{t: t, core: core, clock: clock, fake: a.Approver, hosts: hosts}
		run, stop := context.WithCancel(context.Background())
		ran := make(chan error, 1)
		go func() { ran <- core.Run(run) }()
		defer func() { stop(); <-ran }()
		ctx, cancel := context.WithCancel(context.Background())
		gone, ch := e.decideCtx(ctx, login(hosts.web1, "")), e.decide(login(hosts.web2, ""))
		synctest.Wait()
		clock.Advance(approval.MergeWait)
		mustWait(t, ch)
		cancel()
		synctest.Wait()
		close(a.gate)
		r := mustResult(t, gone)
		checkDenied(t, r, audit.CauseCancelled)
		checkEvents(t, r, "request", "denied:cancelled")
		if r.Message == "" {
			t.Error("the entry has no text, but the message shows the login")
		}
		mustWait(t, ch)
		e.tap(1, audit.AnswerApproveOnce)
		checkAllowed(t, mustResult(t, ch))
		if ended := e.fake.Ended(); len(ended) != 1 || ended[0].Ending.Gone != r.ShortCode {
			t.Errorf("updates %+v, want gone %s", ended, r.ShortCode)
		}
	})
}

// hangUpAsk hangs up one client just as Ask returns.
type hangUpAsk struct {
	*approvaltest.Approver
	hangUp context.CancelFunc
}

func (a hangUpAsk) Ask(ctx context.Context, p approval.Prompt) (approval.Shown, error) {
	s, err := a.Approver.Ask(ctx, p)
	go a.hangUp()
	return s, err
}

// TestMergeGoneAsSent: a client hangs up just as the send of the message
// returns. Whichever comes first, its request entry has the text.
func TestMergeGoneAsSent(t *testing.T) {
	for range 500 {
		synctest.Test(t, func(t *testing.T) {
			cfg, hosts := testConfig(t)
			mergeOn(cfg)
			ctx, cancel := context.WithCancel(context.Background())
			clock, a := approvaltest.NewClock(noon), hangUpAsk{approvaltest.NewApprover(approverID), cancel}
			core, err := approval.New(cfg, a, approval.Options{Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			e := &env{t: t, core: core, clock: clock, fake: a.Approver, hosts: hosts}
			run, stop := context.WithCancel(context.Background())
			ran := make(chan error, 1)
			go func() { ran <- core.Run(run) }()
			defer func() { stop(); <-ran }()
			gone, ch := e.decideCtx(ctx, login(hosts.web1, "")), e.decide(login(hosts.web2, ""))
			synctest.Wait()
			clock.Advance(approval.MergeWait)
			r := mustResult(t, gone)
			checkDenied(t, r, audit.CauseCancelled)
			if r.Message == "" {
				t.Error("the entry has no text, but the message shows the login")
			}
			mustWait(t, ch)
			e.tap(1, audit.AnswerDeny)
			checkDenied(t, mustResult(t, ch), audit.CauseApprover)
		})
	}
}

// panicEnd is an approver whose End panics.
type panicEnd struct{ *approvaltest.Approver }

func (panicEnd) End(context.Context, approval.MessageID, approval.Prompt, approval.Ending) error {
	panic("boom")
}

// TestMergePanicInEnd: the approver panics after the approval. As without a
// list, no login gets its result, and the log names the place.
func TestMergePanicInEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		cfg, hosts := testConfig(t)
		mergeOn(cfg)
		clock, a := approvaltest.NewClock(noon), panicEnd{approvaltest.NewApprover(approverID)}
		core, err := approval.New(cfg, a, approval.Options{Clock: clock, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
		if err != nil {
			t.Fatal(err)
		}
		e := &env{t: t, core: core, clock: clock, fake: a.Approver, hosts: hosts}
		run, stop := context.WithCancel(context.Background())
		ran := make(chan error, 1)
		go func() { ran <- core.Run(run) }()
		defer func() { stop(); <-ran }()
		got := make(chan *approval.Result, 2)
		for _, rq := range []*approval.Request{login(hosts.web1, ""), login(hosts.web2, "")} {
			go func() {
				var r *approval.Result
				defer func() { _ = recover(); got <- r }()
				r = core.Decide(context.Background(), rq)
			}()
		}
		synctest.Wait()
		clock.Advance(approval.MergeWait)
		synctest.Wait()
		e.tap(1, audit.AnswerApproveOnce)
		for range 2 {
			if r := <-got; r != nil {
				t.Errorf("result %+v, want a panic", r)
			}
		}
		if l := logs.String(); !strings.Contains(l, "panicEnd.End") || strings.Contains(l, "boom") {
			t.Errorf("log %q, want the place of the panic and not its value", l)
		}
	})
}

// TestMergeLongParents: the command lines of the parents do not count for
// the limit. The shared message has the line of ssh alone and the number of
// lines that it leaves out; the audit entry has all of them. A login that
// is alone in its list has them in its message too.
func TestMergeLongParents(t *testing.T) {
	parent := strings.Repeat("p", 500)
	req := func(h ssh.PublicKey) *approval.Request {
		r := login(h, "")
		r.Claim.SSH, r.Claim.Parents = "ssh uptime", 2
		r.Claim.Command = "ssh uptime ← " + parent + " ← sh"
		return r
	}
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, mergeOn)
		defer e.stop()
		a, b := e.decide(req(e.hosts.web1)), e.decide(req(e.hosts.web2))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		p := e.asked(1)[0].Prompt
		if len(p.Merged) != 2 {
			t.Fatalf("prompt %+v, want 2 logins", p)
		}
		for _, l := range p.Merged {
			if l.Claim != (approval.Claim{Command: "ssh uptime"}) || l.LeftOut != 2 {
				t.Errorf("login %+v, want the line of ssh and 2 left out", l)
			}
		}
		e.tap(1, audit.AnswerApproveOnce)
		for _, ch := range []<-chan *approval.Result{a, b} {
			r := mustResult(t, ch)
			checkAllowed(t, r)
			if !strings.Contains(r.Subject.Command, parent) {
				t.Errorf("the audit entry has the command %q, want the parents too", r.Subject.Command)
			}
		}
		e.decide(req(e.hosts.web3))
		synctest.Wait()
		e.clock.Advance(approval.MergeWait)
		if p := e.asked(2)[1].Prompt; len(p.Merged) != 0 || !strings.Contains(p.Claim.Command, parent) {
			t.Errorf("a login alone: %+v, want all its command lines", p)
		}
	})
}
