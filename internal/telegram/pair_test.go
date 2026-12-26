package telegram

import (
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

func pairPrompt() approval.Prompt {
	p := secretsPrompt()
	p.Kind, p.Client, p.Secrets, p.Claim = audit.KindPair, "laptop", nil, approval.Claim{}
	p.ClientPin = "sha256:" + strings.Repeat("Yf3c", 10) + "abc"
	p.Once, p.WindowMinutes = true, 0
	return p
}

// TestPairMessage: the message shows the name and the whole pin and what to
// compare, the button says Approve, and the result says what happens.
func TestPairMessage(t *testing.T) {
	p := pairPrompt()
	if err := checkPromptBody(p, false); err != nil {
		t.Fatal(err)
	}
	got := body(p, false, claimedOf(p), fullCaps).plain.String()
	for _, want := range []string{"Pair a new client", "machine: laptop", p.ClientPin, "exactly this pin", "tap Deny"} {
		if !strings.Contains(got, want) {
			t.Errorf("the message does not show %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, claimedHead) {
		t.Error("the message has a claimed part")
	}
	end := approval.Ending{Answer: audit.AnswerApproveOnce, At: time.Now()}
	if s := resultLine(p, end); !strings.Contains(s, "says if the client was added") || strings.Contains(s, "once") {
		t.Errorf("the result: %q", s)
	}
	for name, edit := range map[string]func(*approval.Prompt){
		"no pin":          func(p *approval.Prompt) { p.ClientPin = "" },
		"not a pin":       func(p *approval.Prompt) { p.ClientPin = "sha256:x\nmachine: web-1" },
		"a secret":        func(p *approval.Prompt) { p.Secrets = []string{"a"} },
		"a window button": func(p *approval.Prompt) { p.WindowMinutes = 5 },
		"no button":       func(p *approval.Prompt) { p.Once = false },
	} {
		bad := pairPrompt()
		edit(&bad)
		if checkPromptBody(bad, false) == nil {
			t.Errorf("%s: the prompt passes", name)
		}
	}
	if checkPromptBody(p, true) == nil {
		t.Error("a notice of a pairing passes")
	}
}
