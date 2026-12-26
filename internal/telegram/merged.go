package telegram

import (
	"errors"
	"strconv"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
)

// The message for more than one SSH login (merge_ssh_logins, DESIGN.md
// section 7, "Merged SSH logins"). It shows the command line of ssh of every
// login whole, and says how many command lines of its parents it leaves
// out. The buttons say how many logins a tap is for.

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
			l.Claim.Vars != "" || l.Claim.Dir != "" || l.Claim.Parents != 0 || l.Claim.SSH != "" || l.LeftOut < 0 {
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
		command, reason := claimedValue(l.Claim.Command), claimedValue(l.Claim.Reason)
		if command == "" && l.LeftOut > 0 {
			command = "(not known)"
		}
		if command != "" || reason != "" {
			t.write("\n" + claimedHead)
		}
		if command != "" {
			t.write("\ncommand: ")
			t.code(command)
		}
		if l.LeftOut > 0 {
			t.write("\n" + leftOutLine(l.LeftOut))
		}
		if reason != "" {
			t.write("\nreason: ")
			t.code(reason)
		}
	}
	t.write("\n")
}

// leftOutLine says that the message does not show the command lines of n
// parents of ssh.
func leftOutLine(n int) string {
	if n == 1 {
		return "⚠️ not shown: 1 command line of a parent program"
	}
	return "⚠️ not shown: " + strconv.Itoa(n) + " command lines of parent programs"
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
