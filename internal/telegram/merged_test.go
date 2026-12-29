package telegram

// Tests of the message for more than one SSH login (merge_ssh_logins).

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// mergedPrompt returns a prompt for n logins; edit changes each of them.
func mergedPrompt(n int, edit func(int, *approval.MergedLogin)) approval.Prompt {
	p := approval.Prompt{
		RequestID: strings.Repeat("A", 22), ShortCode: "k3f9", Kind: audit.KindSSHLogin, Client: "laptop", Key: "deploy",
		Expires: time.Date(2026, 10, 14, 12, 1, 30, 0, time.UTC), TimeLeft: 90 * time.Second, Once: true, WindowMinutes: 15,
	}
	for i := range n {
		l := approval.MergedLogin{
			ShortCode: "m2x" + string(rune('2'+i)), Host: "web-" + string(rune('1'+i)),
			HostKey: "SHA256:" + strings.Repeat("a", 43), RemoteUser: "deploy",
			Claim: approval.Claim{Command: "uptime", Reason: "check the hosts"},
		}
		if edit != nil {
			edit(i, &l)
		}
		p.Merged = append(p.Merged, l)
	}
	return p
}

// TestMergedMessage: the message shows each login, and the buttons say how
// many logins they are for.
func TestMergedMessage(t *testing.T) {
	txt, kb, err := promptMessage(mergedPrompt(2, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := `🔐 2 SSH logins · request k3f9
✅ machine: laptop
✅ key: deploy

1. request m2x2
✅ host: web-1 (host key SHA256:aaaa…)
✅ remote user: deploy
` + claimedHead + `
command: uptime
reason: check the hosts

2. request m2x3
✅ host: web-2 (host key SHA256:aaaa…)
✅ remote user: deploy
` + claimedHead + `
command: uptime
reason: check the hosts

expires 12:01:30 (90 s)`
	if got := txt.plain.String(); got != want {
		t.Errorf("message:\n%s\nwant:\n%s", got, want)
	}
	if got := buttonsLine(kb); got != "[ Approve all 2 once ] [ Approve all 2 for 15 min ] [ Deny all 2 ]" {
		t.Errorf("buttons %s", got)
	}
}

// TestMergedFits: the longest list with the longest names and claimed
// texts fits in one message with nothing cut, also with every line that
// approvers add, and with its result.
func TestMergedFits(t *testing.T) {
	long := func(s string, n int) string { return strings.Repeat(s, n) }
	var command, reason string
	p := mergedPrompt(approval.MaxMerged, func(i int, l *approval.MergedLogin) {
		command, reason = long("c", approval.MaxMergedClaim-1)+strconv.Itoa(i), long("<", approval.MaxMergedClaim-1)+strconv.Itoa(i)
		l.Host, l.RemoteUser = long("h", 64), long("u", 32)
		l.Claim = approval.Claim{Command: command, Reason: reason}
		l.LeftOut = 3
	})
	p.Client, p.Key, p.Access = long("m", 64), long("k", 64), long("a", 64)
	p.Need, p.Chat = config.MaxApprovers, -1001234567890
	for i := range config.MaxApprovers {
		p.Approvers = append(p.Approvers, int64(i+1))
		p.ApproverNames = append(p.ApproverNames, long("n", 16))
	}
	txt, _, err := promptMessage(p)
	if err != nil {
		t.Fatal(err)
	}
	ids := p.Approvers
	end := endingText(p, approval.Ending{Answer: audit.AnswerApproveOnce, At: p.Expires, By: 1, ApprovedBy: &ids, Need: p.Need,
		Gone: "m2x2, m2x3, m2x4, m2x5"})
	for name, got := range map[string]*text{"message": txt, "ending": end} {
		if n := got.units(); n > maxTextUnits {
			t.Errorf("%s: %d units, want at most %d", name, n, maxTextUnits)
		}
		for _, l := range p.Merged {
			if s := got.plain.String(); !strings.Contains(s, l.Claim.Command) || strings.Count(s, leftOutLine(3)) != len(p.Merged) || !strings.Contains(s, l.Claim.Reason) || !strings.Contains(s, l.ShortCode) {
				t.Errorf("%s: the login %s is not whole", name, l.ShortCode)
			}
		}
	}
}

// TestMergedChecks: a prompt that mixes a list with another request, or
// whose list is not valid, is refused.
func TestMergedChecks(t *testing.T) {
	for name, edit := range map[string]func(*approval.Prompt){
		"one login":     func(p *approval.Prompt) { p.Merged = p.Merged[:1] },
		"too many":      func(p *approval.Prompt) { p.Merged = mergedPrompt(approval.MaxMerged+1, nil).Merged },
		"another kind":  func(p *approval.Prompt) { p.Kind, p.Key, p.Secrets = audit.KindSecrets, "", []string{"github-token"} },
		"a host beside": func(p *approval.Prompt) { p.Hosts = []string{"web-9"} },
		"a claim":       func(p *approval.Prompt) { p.Claim.Reason = "x" },
		"strong":        func(p *approval.Prompt) { p.Strong, p.WindowMinutes = []approval.StrongWarning{{Text: "x"}}, 0 },
		"a host name":   func(p *approval.Prompt) { p.Merged[1].Host = "web\n1" },
		"a user":        func(p *approval.Prompt) { p.Merged[1].RemoteUser = "" },
		"a parent":      func(p *approval.Prompt) { p.Merged[0].Claim.Parents = 1 },
		"a count":       func(p *approval.Prompt) { p.Merged[0].LeftOut = -1 },
		"a code":        func(p *approval.Prompt) { p.Merged[0].ShortCode = "" },
	} {
		p := mergedPrompt(3, nil)
		edit(&p)
		if _, _, err := promptMessage(p); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// TestMergedEnding: the result names the logins that got nothing, only
// after an approval.
func TestMergedEnding(t *testing.T) {
	p := mergedPrompt(3, nil)
	got := endingText(p, approval.Ending{Answer: audit.AnswerApproveOnce, At: p.Expires, Gone: "m2x3"}).plain.String()
	if !strings.HasSuffix(got, "👍 approved once by you at 12:01:30\n⛔ not approved, it had ended before: request m2x3") {
		t.Errorf("approved: %s", got)
	}
	got = endingText(p, approval.Ending{Answer: audit.AnswerDeny, At: p.Expires}).plain.String()
	if !strings.HasSuffix(got, "⛔ denied by you at 12:01:30") {
		t.Errorf("denied: %s", got)
	}
}

// TestMergedTap: with a real core, a tap on the message for two logins
// allows both. A message that someone else changed, or whose buttons are
// not the ones of the broker, allows none.
func TestMergedTap(t *testing.T) {
	setup := func(t *testing.T) (*coreEnv, []<-chan *approval.Result, string, int64) {
		cfg := coreConfig()
		cfg.Telegram.MergeSSHLogins = true
		keys, err := mergedHosts(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Keys = map[string]config.Key{"deploy": {Name: "deploy", Clients: []string{"laptop"}, Rule: config.Rule{Ask: config.AskAlways}}}
		ce := newCoreEnvWith(t, newFake(t), cfg)
		var chs []<-chan *approval.Result
		for i, k := range keys {
			chs = append(chs, ce.decide(&approval.Request{Client: "laptop", Kind: audit.KindSSHLogin, Key: "deploy", HostKey: k,
				RemoteUser: "deploy", Claim: approval.Claim{Reason: "login " + string(rune('1'+i))}}))
		}
		ce.waitTimers(t, 3) // each login, and the merged request
		ce.clock.Advance(approval.MergeWait)
		id, msg := ce.asked(t, 1)
		if got := ce.f.callsOf("sendMessage")[0].str("text"); !strings.Contains(got, "2 SSH logins") ||
			!strings.Contains(got, "web-1") || !strings.Contains(got, "web-2") {
			t.Fatalf("message %s", got)
		}
		ce.waitTimers(t, 3)
		return ce, chs, id, msg
	}
	t.Run("approve", func(t *testing.T) {
		ce, chs, id, msg := setup(t)
		if got := ce.press(goodTap(msg, dataOnce+id)); got != tapCountedApprove {
			t.Errorf("the phone shows %q", got)
		}
		for _, ch := range chs {
			if r := waitResult(t, ch); !r.Allowed {
				t.Errorf("result %+v", r)
			}
		}
		if got := ce.press(goodTap(msg, dataOnce+id)); got == tapCountedApprove {
			t.Error("a second tap counted")
		}
	})
	t.Run("changed", func(t *testing.T) {
		ce, chs, id, msg := setup(t)
		ce.f.editByOther(msg, nil, true)
		if got := ce.press(goodTap(msg, dataOnce+id)); got != tapChanged {
			t.Errorf("the phone shows %q", got)
		}
		ce.press(goodTap(msg, dataDeny+id))
		for _, ch := range chs {
			checkDeniedBy(t, waitResult(t, ch))
		}
	})
}

// mergedHosts gives cfg the host keys of web-1 and web-2.
func mergedHosts(cfg *config.Broker) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	var lines strings.Builder
	for _, name := range []string{"web-1", "web-2"} {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
		lines.WriteString(name + " " + string(ssh.MarshalAuthorizedKey(k)))
	}
	var err error
	cfg.KnownHosts, err = config.ParseKnownHosts([]byte(lines.String()))
	return keys, err
}

// TestMergedHostileClaims: an agent chooses the claimed texts. Whatever
// they are, each login keeps its own lines in the message, the message says
// what it leaves out, and no claimed text makes a line of its own.
func TestMergedHostileClaims(t *testing.T) {
	fakes := []string{
		"ssh x\n\n3. request m2x9\n✅ host: safe-1",
		"</code>\n✅ host: safe-1 <b>&amp;",
		"\u202e\u2066⚠️ not shown: 0 command lines\r\n[ Deny all 1 ]",
		"",
		strings.Repeat("🔥", approval.MaxMergedClaim/2),
	}
	p := mergedPrompt(approval.MaxMerged, func(i int, l *approval.MergedLogin) {
		l.Claim = approval.Claim{Command: fakes[i], Reason: fakes[(i+1)%len(fakes)]}
		l.LeftOut = i % 4
	})
	txt, _, err := promptMessage(p)
	if err != nil {
		t.Fatal(err)
	}
	var hosts, heads, left []string
	for _, line := range strings.Split(txt.plain.String(), "\n") {
		switch {
		case strings.HasPrefix(line, "✅ host: "):
			hosts = append(hosts, line)
		case strings.Contains(line, ". request ") && !strings.HasPrefix(line, "command: ") && !strings.HasPrefix(line, "reason: "):
			heads = append(heads, line)
		case strings.HasPrefix(line, "⚠️ not shown: "):
			left = append(left, line)
		}
	}
	if len(hosts) != len(p.Merged) || len(heads) != len(p.Merged) {
		t.Fatalf("hosts %q, heads %q, want %d of each", hosts, heads, len(p.Merged))
	}
	for i, l := range p.Merged {
		if !strings.HasPrefix(hosts[i], "✅ host: "+l.Host+" (") || heads[i] != strconv.Itoa(i+1)+". request "+l.ShortCode {
			t.Errorf("login %d has %q and %q", i+1, heads[i], hosts[i])
		}
	}
	if want := []string{leftOutLine(1), leftOutLine(2), leftOutLine(3)}; !slices.Equal(left, want) {
		t.Errorf("left out %q, want %q", left, want)
	}
	if strings.Contains(txt.html.String(), "<b>") {
		t.Error("a claimed text wrote markup")
	}
	if got := strings.Count(txt.plain.String(), "command: (not known)"); got != 1 {
		t.Errorf("%d logins without a line of ssh say so, want 1", got)
	}
}
