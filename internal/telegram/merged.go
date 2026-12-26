package telegram

import (
	"errors"
	"strconv"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// The message for more than one SSH login (merge_ssh_logins, DESIGN.md
// section 7, "Merged SSH logins"). It shows every login whole: nothing in
// it is cut, and the buttons say how many logins a tap is for.

// checkMerged checks a prompt with more than one SSH login: each has
// verified fields as a login of its own, and a claimed text that is short
// enough that the message never cuts it.
func checkMerged(p approval.Prompt, notice bool) error {
	bad := errors.New("telegram: the prompt is not valid: the fields of merged SSH logins")
	if notice || len(p.Merged) < 2 || len(p.Merged) > approval.MaxMerged || !namePattern.MatchString(p.Key) ||
		len(p.Secrets) != 0 || len(p.Hosts) != 0 || p.HostKey != "" || p.RemoteUser != "" || !p.GrantEnds.IsZero() ||
		p.Claim != (approval.Claim{}) || len(p.Strong) != 0 || p.Part != 0 {
		return bad
	}
	for _, l := range p.Merged {
		if !shortCodePattern.MatchString(l.ShortCode) || !namePattern.MatchString(l.Host) ||
			!hostKeyPattern.MatchString(l.HostKey) || !remoteUserPattern.MatchString(l.RemoteUser) ||
			l.Claim.Vars != "" || l.Claim.Dir != "" {
			return bad
		}
	}
	return nil
}

// writeMerged writes the logins of a message, one after the other. A
// claimed text is one clean line below its own head, so it cannot look
// like a login of its own.
func writeMerged(t *text, logins []approval.MergedLogin) {
	for i, l := range logins {
		t.write("\n\n" + strconv.Itoa(i+1) + ". request " + l.ShortCode +
			"\n✅ host: " + l.Host + " (host key " + shortHostKey(l.HostKey) + ")\n✅ remote user: " + l.RemoteUser)
		head := false
		for _, f := range []struct{ label, value string }{
			{"command", claimedValue(l.Claim.Command)}, {"reason", claimedValue(l.Claim.Reason)},
		} {
			if f.value == "" {
				continue
			}
			if !head {
				t.write("\n" + claimedHead)
				head = true
			}
			t.write("\n" + f.label + ": ")
			t.code(f.value)
		}
	}
	t.write("\n")
}

// mergedKeyboard returns the buttons of a message for more than one login.
func mergedKeyboard(p approval.Prompt) inlineKeyboard {
	all := "all " + strconv.Itoa(len(p.Merged))
	var rows [][]inlineButton
	if p.Once {
		rows = append(rows, []inlineButton{{Text: "Approve " + all + " once", CallbackData: dataOnce + p.RequestID}})
	}
	if p.WindowMinutes > 0 {
		rows = append(rows, []inlineButton{{Text: "Approve " + all + " for " + strconv.Itoa(p.WindowMinutes) + " min",
			CallbackData: dataWindow + p.RequestID}})
	}
	rows = append(rows, []inlineButton{{Text: "Deny " + all, CallbackData: dataDeny + p.RequestID}})
	return inlineKeyboard{InlineKeyboard: rows}
}

// goneLine names the logins of a message that had ended before the
// approval, so it gave them nothing.
func goneLine(e approval.Ending) string {
	if e.Gone == "" || (e.Answer != audit.AnswerApproveOnce && e.Answer != audit.AnswerApproveWindow) {
		return ""
	}
	return "\n⛔ not approved, it had ended before: request " + e.Gone
}
