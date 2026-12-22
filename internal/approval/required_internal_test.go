package approval

import "testing"

// TestWholePromptDropsNeed: a notice made from the prompt of a request
// (such as the notice of a scheduled grant that ended with uses left)
// has no request chat, no approver names and no number of approvals, so
// the approver sends it to the notice chat (issue #266).
func TestWholePromptDropsNeed(t *testing.T) {
	for _, part := range []int{0, 1} {
		pr := Prompt{Need: 2, ApproverNames: []string{"Ana", "Bea"}, Chat: -1001234567890, Part: part}
		if part == 1 {
			pr.Parts = []PartInfo{{Secrets: []string{"a"}}, {Secrets: []string{"b"}}}
		}
		n := wholePrompt(pr)
		if n.Need != 0 || n.ApproverNames != nil || n.Chat != 0 || n.Part != 0 {
			t.Errorf("part %d: %+v", part, n)
		}
	}
}
