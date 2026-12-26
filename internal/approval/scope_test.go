package approval_test

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"sealtap.dev/sealtap/internal/approval"
	"sealtap.dev/sealtap/internal/approval/approvaltest"
	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/config"
)

const (
	scopeProjectID = "11111111-2222-4333-8444-55555555abcd"
	otherID        = "99999999-2222-4333-8444-555555555555"
)

// scopeConfig is a config with each kind of name that a grant can cover.
func scopeConfig(t *testing.T) (*config.Broker, hosts) {
	cfg, h := testConfig(t)
	cfg.Preapprove = config.DefaultPreapprove()
	rule := config.Rule{Ask: config.AskAlways, Preapprove: true, Standing: true}
	cfg.Stores["vault"] = config.Store{Name: "vault", Type: config.StoreOnePassword, Vault: "v1"}
	cfg.Stores["cloud"] = config.Store{Name: "cloud", Type: config.StoreInfisical, Server: "https://example.com"}
	cfg.Secrets["op"] = config.Secret{Name: "op", Store: "vault", ID: "item1", Field: "password", Clients: []string{"laptop"}, Rule: rule}
	cfg.Secrets["inf"] = config.Secret{Name: "inf", Store: "cloud", Project: "p1", Environment: "prod", Path: "/", SecretName: "A",
		Clients: []string{"laptop"}, Rule: rule}
	cfg.Stores["tool"] = config.Store{Name: "tool", Type: config.StoreCommand, Program: "/usr/bin/tool", Args: []string{"show", "{id}"}}
	cfg.Stores["tool2"] = cfg.Stores["tool"]
	cfg.Stores["files"] = config.Store{Name: "files", Type: config.StoreSOPS, Program: "/usr/bin/sops", File: "/etc/s.yaml"}
	cfg.Secrets["cmd"] = config.Secret{Name: "cmd", Store: "tool", CommandID: "a", Clients: []string{"laptop"}, Rule: rule}
	cfg.Secrets["sops"] = config.Secret{Name: "sops", Store: "files", FileKey: "a", Clients: []string{"laptop"}, Rule: rule}
	cfg.Projects = map[string]config.Project{"ci": {Name: "ci", Store: "main", Project: scopeProjectID, Clients: []string{"laptop"}, Rule: rule}}
	setSecretRule(cfg, "github-token", rule)
	setKeyRule(cfg, "web", rule)
	return cfg, h
}

// TestRestoreScope: a grant opens again only when each of its names means
// the same as at the approval, and its decision says so.
func TestRestoreScope(t *testing.T) {
	secret := func(name string, f func(*config.Secret)) func(*config.Broker) {
		return func(c *config.Broker) { s := c.Secrets[name]; f(&s); c.Secrets[name] = s }
	}
	store := func(name string, f func(*config.Store)) func(*config.Broker) {
		return func(c *config.Broker) { s := c.Stores[name]; f(&s); c.Stores[name] = s }
	}
	req := func(name string) *approval.Request { return preSecrets("laptop", 1, 0, 2*time.Hour, name) }
	project := func() *approval.Request {
		r := req("ci/DEPLOY")
		r.Projects = map[string]approval.ProjectSecret{"ci/DEPLOY": {Section: "ci", Key: "DEPLOY", ID: otherID}}
		return r
	}
	key := func() *approval.Request { return preKey("laptop", "web", "deploy", 1, 0, 2*time.Hour, "web-1") }
	digest := func(s string) func(*audit.Decision) { return func(d *audit.Decision) { d.ScopeSHA256 = s } }
	for _, tc := range []struct {
		name   string
		req    *approval.Request
		edit   func(*config.Broker)
		log    func(*audit.Decision)
		key    func(string) string
		reason approval.DropReason // "" means that the grant opens
	}{
		{name: "same secret", req: req("github-token")},
		{name: "same project secret", req: project()},
		{name: "same key", req: key()},
		{name: "another secret changed", req: req("github-token"), edit: secret("op", func(s *config.Secret) { s.ID = "item2" })},
		{name: "the store's token file moved", req: req("github-token"),
			edit: store("main", func(s *config.Store) { s.TokenFile = "/etc/sealtap/new" })},
		{name: "item ID", req: req("github-token"), reason: approval.DropScope,
			edit: secret("github-token", func(s *config.Secret) { s.ID = otherID })},
		{name: "store", req: req("github-token"), reason: approval.DropScope,
			edit: secret("github-token", func(s *config.Secret) { s.Store = "vault" })},
		{name: "totp", req: req("github-token"), reason: approval.DropScope,
			edit: secret("github-token", func(s *config.Secret) { s.TOTP = true })},
		{name: "field", req: req("op"), reason: approval.DropScope,
			edit: secret("op", func(s *config.Secret) { s.Field = "admin" })},
		{name: "vault", req: req("op"), reason: approval.DropScope,
			edit: store("vault", func(s *config.Store) { s.Vault = "v2" })},
		{name: "same command secret", req: req("cmd")},
		{name: "same sops secret", req: req("sops"),
			edit: store("files", func(s *config.Store) { s.Program = "/usr/local/bin/sops" })},
		{name: "command id", req: req("cmd"), reason: approval.DropScope,
			edit: secret("cmd", func(s *config.Secret) { s.CommandID = "b" })},
		{name: "command id with a / at the start", req: req("cmd"), reason: approval.DropScope,
			edit: secret("cmd", func(s *config.Secret) { s.CommandID = "/a" })},
		{name: "command store", req: req("cmd"), reason: approval.DropScope,
			edit: secret("cmd", func(s *config.Secret) { s.Store = "tool2" })},
		{name: "command token file", req: req("cmd"), reason: approval.DropScope,
			edit: store("tool", func(s *config.Store) { s.TokenFile = "/etc/sealtap/new" })},
		{name: "command token variable", req: req("cmd"), reason: approval.DropScope,
			edit: store("tool", func(s *config.Store) { s.TokenEnv = "OTHER" })},
		{name: "command program", req: req("cmd"), reason: approval.DropScope,
			edit: store("tool", func(s *config.Store) { s.Program = "/usr/bin/other" })},
		{name: "command arguments", req: req("cmd"), reason: approval.DropScope,
			edit: store("tool", func(s *config.Store) { s.Args = []string{"print", "{id}"} })},
		{name: "sops key", req: req("sops"), reason: approval.DropScope,
			edit: secret("sops", func(s *config.Secret) { s.FileKey = "b" })},
		{name: "sops file", req: req("sops"), reason: approval.DropScope,
			edit: store("files", func(s *config.Store) { s.File = "/etc/t.yaml" })},
		{name: "server", req: req("inf"), reason: approval.DropScope,
			edit: store("cloud", func(s *config.Store) { s.Server = "https://other.example.com" })},
		{name: "infisical project", req: req("inf"), reason: approval.DropScope,
			edit: secret("inf", func(s *config.Secret) { s.Project = "p2" })},
		{name: "environment", req: req("inf"), reason: approval.DropScope,
			edit: secret("inf", func(s *config.Secret) { s.Environment = "dev" })},
		{name: "path", req: req("inf"), reason: approval.DropScope,
			edit: secret("inf", func(s *config.Secret) { s.Path = "/ci" })},
		{name: "secret name", req: req("inf"), reason: approval.DropScope,
			edit: secret("inf", func(s *config.Secret) { s.SecretName = "B" })},
		{name: "project ID", req: project(), reason: approval.DropScope, edit: func(c *config.Broker) {
			p := c.Projects["ci"]
			p.Project = otherID
			c.Projects["ci"] = p
		}},
		{name: "key file", req: key(), reason: approval.DropScope, key: func(string) string { return "SHA256:other" }},
		{name: "key not known", req: key(), reason: approval.DropScope, key: func(string) string { return "" }},
		{name: "host key", req: key(), reason: approval.DropScope, edit: func(c *config.Broker) {
			other, _ := testConfig(t)
			c.KnownHosts = other.KnownHosts
		}},
		{name: "added host key", req: preKey("laptop", "web", "deploy", 1, 0, 2*time.Hour, "web-2"), reason: approval.DropScope,
			edit: func(c *config.Broker) {
				var b strings.Builder
				for _, name := range []string{"web-1", "web-2", "db-1"} {
					for _, k := range c.KnownHosts.KeysFor(name) {
						b.WriteString(name + " " + string(ssh.MarshalAuthorizedKey(k)))
					}
				}
				b.WriteString("web-2 " + string(ssh.MarshalAuthorizedKey(newECDSAKey(t))))
				kh, err := config.ParseKnownHosts([]byte(b.String()))
				if err != nil {
					t.Fatal(err)
				}
				c.KnownHosts = kh
			}},
		{name: "client pin", req: req("github-token"), reason: approval.DropScope, edit: func(c *config.Broker) {
			c.Clients["laptop"] = config.Client{Name: "laptop", Pin: config.Pin{1}}
		}},
		{name: "no digest in the log", req: req("github-token"), reason: approval.DropScope, log: digest("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, h := scopeConfig(t)
				e := newEnvWith(t, cfg, h, approvaltest.NewClock(noon))
				log := &recordLog{clock: e.clock}
				head := log.addGrant(e.grant(tc.req, 1))
				e.stop()
				if tc.log != nil {
					for i, r := range log.recs {
						if d, ok := r.Event.(audit.Decision); ok {
							tc.log(&d)
							log.recs[i].Event = d
						}
					}
				}
				if tc.edit != nil {
					tc.edit(cfg)
				}
				fp := tc.key
				if fp == nil {
					fp = testKeyFingerprint
				}
				core, err := approval.New(cfg, approvaltest.NewApprover(approverID), approval.Options{Clock: e.clock, KeyFingerprint: fp})
				if err != nil {
					t.Fatal(err)
				}
				open, dropped, err := core.Restore(log.recs, head)
				if err != nil {
					t.Fatal(err)
				}
				if tc.reason == "" {
					if len(open) != 1 || len(dropped) != 0 {
						t.Fatalf("Restore = %+v, %+v; want the grant", open, dropped)
					}
					return
				}
				if len(open) != 0 || len(dropped) != 1 || dropped[0].Reason != tc.reason {
					t.Fatalf("Restore = %+v, %+v; want it dropped with reason %q", open, dropped, tc.reason)
				}
			})
		})
	}
}

// TestRestoreScopeAfterMove: the grant of a command store that was approved
// by nodkey opens after sealtap setup move: the token file is the same
// credential of the unit with its new name. No other change of the path
// counts as the same, also not the way back.
func TestRestoreScopeAfterMove(t *testing.T) {
	const before, now = "/run/credentials/nodkey.service/", "/run/credentials/sealtap.service/"
	for _, tc := range []struct {
		approved, now string
		open          bool
	}{
		{before + "tool-token", now + "tool-token", true},
		{now + "tool-token", now + "tool-token", true},
		{before + "tool-token", now + "other-token", false},
		{now + "tool-token", before + "tool-token", false},
		{"/run/credentials/other.service/tool-token", now + "tool-token", false},
		{"/etc/nodkey/tool-token", "/etc/sealtap/tool-token", false},
	} {
		synctest.Test(t, func(t *testing.T) {
			cfg, h := scopeConfig(t)
			set := func(path string) { s := cfg.Stores["tool"]; s.TokenFile = path; cfg.Stores["tool"] = s }
			set(tc.approved)
			e := newEnvWith(t, cfg, h, approvaltest.NewClock(noon))
			log := &recordLog{clock: e.clock}
			head := log.addGrant(e.grant(preSecrets("laptop", 1, 0, 2*time.Hour, "cmd"), 1))
			e.stop()
			set(tc.now)
			core, err := approval.New(cfg, approvaltest.NewApprover(approverID),
				approval.Options{Clock: e.clock, KeyFingerprint: testKeyFingerprint})
			if err != nil {
				t.Fatal(err)
			}
			open, dropped, err := core.Restore(log.recs, head)
			if err != nil || (len(open) == 1) != tc.open || (len(dropped) == 1 && dropped[0].Reason == approval.DropScope) == tc.open {
				t.Errorf("%q, then %q: Restore = %+v, %+v, %v", tc.approved, tc.now, open, dropped, err)
			}
		})
	}
}

// TestRestoreScopeOfParts: the decision of every part must have the digest.
func TestRestoreScopeOfParts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for part := range 3 { // 0: all have it
			edit := func(cfg *config.Broker) {
				team(cfg)
				rule := config.Rule{Ask: config.AskAlways, Preapprove: true}
				for name, id := range map[string]int64{"github-token": ana, "db-password": bea} {
					s := cfg.Secrets[name]
					s.Clients, s.Rule = nil, config.Rule{}
					s.Access = []config.Access{{Name: "a", Clients: []string{"laptop"}, Rule: rule, Approvers: []int64{id}}}
					cfg.Secrets[name] = s
				}
			}
			e := preEnv(t, edit)
			log, _ := partsLog(t, e, preSecrets("laptop", 1, 0, 2*time.Hour, "github-token", "db-password"))
			head := log.recs[len(log.recs)-1].Seq
			e.stop()
			n := 0
			for i, r := range log.recs {
				d, ok := r.Event.(audit.Decision)
				if !ok {
					continue
				}
				n++
				if d.ScopeSHA256 == "" {
					t.Errorf("the decision of part %d has no digest", d.Part)
				}
				if d.Part == part {
					d.ScopeSHA256 = ""
					log.recs[i].Event = d
				}
			}
			e2 := preEnv(t, edit)
			open, dropped, err := e2.core.Restore(log.recs, head)
			e2.stop()
			if err != nil || n != 2 || (part == 0) != (len(open) == 1) || (part != 0 && (len(dropped) != 1 || dropped[0].Reason != approval.DropScope)) {
				t.Errorf("no digest in part %d: Restore = %+v, %+v, %v", part, open, dropped, err)
			}
		}
	})
}

// TestRestoreScopeOfRenewal: a Renew has the digest too, and without it
// the renewal does not open.
func TestRestoreScopeOfRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, old, rec, _ := renewEnv(t)
		log := &recordLog{clock: e.clock}
		log.addGrant(old)
		e.pass(23*day + time.Minute)
		if err := e.renewTap(e.warning()); err != nil {
			t.Fatalf("Renew: %v", err)
		}
		synctest.Wait()
		renew := rec.all()[0]
		if renew.ScopeSHA256 == "" {
			t.Error("the renew decision has no digest")
		}
		renew.ScopeSHA256 = ""
		head := log.add(renew)
		e.stop()
		e2 := standEnv(t)
		defer e2.stop()
		e2.pass(23*day + time.Hour)
		open, dropped, err := e2.core.Restore(log.recs, head)
		if err != nil || len(open) != 1 || open[0].Subject.GrantID != old.GrantID || len(dropped) != 1 {
			t.Fatalf("Restore = %+v, %+v, %v; want only the old grant", open, dropped, err)
		}
	})
}
