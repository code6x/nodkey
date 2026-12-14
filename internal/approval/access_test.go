package approval_test

import (
	"maps"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// The [access.*] blocks of issue #264 in the approval core: one desktop
// that gets crm-read with no tap at night, and one laptop that asks each
// time, both under the one name crm-read.
var (
	laptopBlock = config.Access{Name: "laptop", Clients: []string{"laptop"}, Rule: config.Rule{Ask: config.AskAlways}}
	nightBlock  = config.Access{Name: "desktop-nightly", Clients: []string{"desktop"},
		Rule: config.Rule{Ask: config.AskNever, Notify: true, MaxPerDay: 1}}
	windowBlock = config.Access{Name: "laptop-window", Clients: []string{"laptop", "build"},
		Rule: config.Rule{Ask: config.AskWindow, Window: 15 * time.Minute}}
)

// accessConfig adds the client desktop, the blocks and two secrets that
// share them, and a key with a block.
func accessConfig(cfg *config.Broker) {
	cfg.Clients["desktop"] = config.Client{Name: "desktop"}
	cfg.Access = map[string]config.Access{
		laptopBlock.Name: laptopBlock, nightBlock.Name: nightBlock, windowBlock.Name: windowBlock,
	}
	cfg.Secrets["crm-read"] = config.Secret{Name: "crm-read", Access: []config.Access{laptopBlock, nightBlock}}
	cfg.Secrets["crm-write"] = config.Secret{Name: "crm-write", Access: []config.Access{laptopBlock, nightBlock}}
	cfg.Secrets["crm-report"] = config.Secret{Name: "crm-report", Access: []config.Access{windowBlock}}
	cfg.Keys["deploy-blocks"] = config.Key{Name: "deploy-blocks", Access: []config.Access{windowBlock}}
}

// TestAccessTwoMachines is the example of issue #264: both machines ask
// for crm-read, and each gets its own rule. The message and the audit
// entry name the block.
func TestAccessTwoMachines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, accessConfig)
		defer e.stop()

		// The laptop asks each time.
		ch := e.decide(secretsReq("laptop", "crm-read"))
		mustWait(t, ch)
		p := e.asked(1)[0].Prompt
		if !slices.Equal(p.Secrets, []string{"crm-read (access laptop)"}) || p.Access != "" {
			t.Errorf("message secrets %q, access %q; want the secret with its block", p.Secrets, p.Access)
		}
		e.tap(1, audit.AnswerApproveOnce)
		r := mustResult(t, ch)
		checkAllowed(t, r)
		want := []audit.AccessUse{{Name: "crm-read", Access: "laptop"}}
		if !slices.Equal(r.Subject.Access, want) {
			t.Errorf("audit access %+v, want %+v", r.Subject.Access, want)
		}

		// The desktop gets it with no tap, and a notice names the block.
		r = e.now(secretsReq("desktop", "crm-read"))
		checkAllowed(t, r)
		checkEvents(t, r, "request", "grant_used:never_rule")
		e.asked(1)
		notices := e.fake.Notices()
		if len(notices) != 1 || !slices.Equal(notices[0].Secrets, []string{"crm-read (access desktop-nightly)"}) {
			t.Fatalf("notices %+v; want one that names the block", notices)
		}
		if !slices.Equal(r.Subject.Access, []audit.AccessUse{{Name: "crm-read", Access: "desktop-nightly"}}) {
			t.Errorf("audit access %+v; want the block desktop-nightly", r.Subject.Access)
		}

		// The deny path: a client in no block of the secret.
		checkDenied(t, e.now(secretsReq("ci", "crm-read")), audit.CauseNotAllowed)
	})
}

// TestAccessMaxPerDayPerSection: two secrets that share a "never" block
// do not share its max_per_day; each (client, section) counts on its own.
func TestAccessMaxPerDayPerSection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, accessConfig)
		defer e.stop()

		checkAllowed(t, e.now(secretsReq("desktop", "crm-read")))
		checkAllowed(t, e.now(secretsReq("desktop", "crm-write")))
		e.asked(0)
		// The second use of crm-read is over max_per_day = 1: it asks.
		ch := e.decide(secretsReq("desktop", "crm-read"))
		mustWait(t, ch)
		e.asked(1)
		e.tap(1, audit.AnswerDeny)
		checkDenied(t, mustResult(t, ch), audit.CauseApprover)
	})
}

// TestAccessCoreChecksRowAgain: the core checks the row's rule again,
// also when the config check would refuse the config. Each case is
// denied without a message and without a notice.
func TestAccessCoreChecksRowAgain(t *testing.T) {
	two := nightBlock
	two.Clients = []string{"desktop", "laptop"}
	both := config.Secret{Name: "crm-read", Clients: []string{"desktop"}, Rule: nightBlock.Rule,
		Access: []config.Access{nightBlock}}
	twice := config.Secret{Name: "crm-read", Access: []config.Access{nightBlock,
		{Name: "other", Clients: []string{"desktop"}, Rule: config.Rule{Ask: config.AskAlways}}}}
	noName := config.Secret{Name: "crm-read", Access: []config.Access{{Clients: []string{"desktop"},
		Rule: nightBlock.Rule}}}
	badWindow := config.Secret{Name: "crm-read", Access: []config.Access{{Name: "w", Clients: []string{"desktop"},
		Rule: config.Rule{Ask: config.AskWindow, Window: 12 * time.Hour}}}}
	for name, s := range map[string]config.Secret{
		"never block with two clients": {Name: "crm-read", Access: []config.Access{two}},
		"old form and access":          both,
		"client in two blocks":         twice,
		"block without a name":         noName,
		"window out of range":          badWindow,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, func(cfg *config.Broker) {
					accessConfig(cfg)
					cfg.Secrets["crm-read"] = s
				})
				defer e.stop()
				checkDenied(t, e.now(secretsReq("desktop", "crm-read")), audit.CauseNotAllowed)
				e.asked(0)
				if n := e.fake.Notices(); len(n) != 0 {
					t.Errorf("notices %+v, want none", n)
				}
			})
		})
	}
}

// TestAccessKeyNamesBlock: the message of an SSH login and its audit
// entry name the block of the key's row.
func TestAccessKeyNamesBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, accessConfig)
		defer e.stop()
		ch := e.decide(loginReq("laptop", "deploy-blocks", e.hosts.web1, "deploy"))
		mustWait(t, ch)
		if p := e.asked(1)[0].Prompt; p.Access != "laptop-window" || p.WindowMinutes != 15 {
			t.Errorf("message access %q, window %d; want laptop-window and 15", p.Access, p.WindowMinutes)
		}
		e.tap(1, audit.AnswerApproveOnce)
		r := mustResult(t, ch)
		checkAllowed(t, r)
		if !slices.Equal(r.Subject.Access, []audit.AccessUse{{Name: "deploy-blocks", Access: "laptop-window"}}) {
			t.Errorf("audit access %+v; want the block of the key", r.Subject.Access)
		}
		// The deny path: desktop is in no block of the key.
		checkDenied(t, e.now(loginReq("desktop", "deploy-blocks", e.hosts.web1, "deploy")), audit.CauseNotAllowed)
	})
}

// TestAccessReloadKeepsOrEndsGrant: a reload keeps an "Approve N min"
// grant while the new config has its row with the same block and the same
// rule; another client added to the block does not count. A new block
// with the same rule, or a new rule in the block, ends it.
func TestAccessReloadKeepsOrEndsGrant(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(next *config.Broker)
		ended int
	}{
		{"another client in the block", func(next *config.Broker) {
			b := windowBlock
			b.Clients = []string{"laptop", "build", "desktop"}
			next.Secrets["crm-report"] = config.Secret{Name: "crm-report", Access: []config.Access{b}}
		}, 0},
		{"another block with the same rule", func(next *config.Broker) {
			b := windowBlock
			b.Name = "renamed"
			next.Secrets["crm-report"] = config.Secret{Name: "crm-report", Access: []config.Access{b}}
		}, 1},
		{"another rule in the block", func(next *config.Broker) {
			b := windowBlock
			b.Rule.Window = 10 * time.Minute
			next.Secrets["crm-report"] = config.Secret{Name: "crm-report", Access: []config.Access{b}}
		}, 1},
		{"the row is gone", func(next *config.Broker) {
			next.Secrets["crm-report"] = config.Secret{Name: "crm-report", Access: []config.Access{laptopBlock}}
			b := laptopBlock
			b.Clients = []string{"build"}
			next.Secrets["crm-report"] = config.Secret{Name: "crm-report", Access: []config.Access{b}}
		}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEnv(t, accessConfig)
				defer e.stop()
				ch := e.decide(secretsReq("laptop", "crm-report"))
				mustWait(t, ch)
				e.asked(1)
				e.tap(1, audit.AnswerApproveWindow)
				r := mustResult(t, ch)
				checkAllowed(t, r)
				r.StartGrants()
				checkAllowed(t, e.now(secretsReq("laptop", "crm-report"))) // the grant

				next := *e.cfg
				next.Secrets = maps.Clone(e.cfg.Secrets)
				c.edit(&next)
				if n := e.core.Reload(&next, func(string) bool { return true }); n != c.ended {
					t.Fatalf("Reload ended %d grants, want %d", n, c.ended)
				}
				if c.ended == 0 {
					checkAllowed(t, e.now(secretsReq("laptop", "crm-report")))
					return
				}
				if _, ok := next.Secrets["crm-report"].Row("laptop"); !ok {
					checkDenied(t, e.now(secretsReq("laptop", "crm-report")), audit.CauseNotAllowed)
					return
				}
				ch = e.decide(secretsReq("laptop", "crm-report"))
				mustWait(t, ch)
				e.asked(2) // no grant: it asks again
				e.tap(2, audit.AnswerDeny)
				mustResult(t, ch)
			})
		})
	}
}
