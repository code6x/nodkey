package ntfy

import (
	"strings"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// TestPairMessage: the message shows the name, the whole pin and what to
// compare, and the button says Approve.
func TestPairMessage(t *testing.T) {
	p := secretsPrompt(t)
	p.Kind, p.Client, p.Secrets, p.Claim = audit.KindPair, "laptop", nil, approval.Claim{}
	p.ClientPin = "sha256:" + strings.Repeat("Yf3c", 10) + "abc"
	p.Once, p.WindowMinutes = true, 0
	if err := checkPrompt(p, false); err != nil {
		t.Fatal(err)
	}
	got := title(p, false) + "\n" + body(p, false, fullCaps)
	for _, want := range []string{"Pair a new client", "machine: laptop", p.ClientPin, "exactly this pin", "tap Deny"} {
		if !strings.Contains(got, want) {
			t.Errorf("the message does not show %q:\n%s", want, got)
		}
	}
	if labels, _ := buttonLabels(p); labels[0] != "Approve" {
		t.Errorf("the buttons: %q", labels)
	}
	// The phone knows only the tap, not if the client was added.
	end := approval.Ending{Answer: audit.AnswerApproveOnce, At: time.Now()}
	if s := resultLine(p, end); !strings.Contains(s, "says if the client was added") || strings.Contains(s, "once") {
		t.Errorf("the result: %q", s)
	}
	if checkPrompt(p, true) == nil {
		t.Error("a notice of a pairing passes")
	}
	p.ClientPin = ""
	if checkPrompt(p, false) == nil {
		t.Error("a pairing with no pin passes")
	}
}
