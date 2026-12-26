package telegram

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/code6x/nodkey/internal/approval"
)

// renewKeyboard returns the one Renew button of the warning before the end
// of the standing grant of the request id.
func renewKeyboard(id string) inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "Renew", CallbackData: dataRenew + id}}}}
}

// warningText returns the text of the warning before the end of a
// standing grant (DESIGN.md section 8). It holds names from the config,
// the windows, the grant ID and the end; no token and no claimed text.
func warningText(w approval.Warning) (*text, error) {
	bad := func(what string) error { return errors.New("telegram: the warning is not valid: " + what) }
	switch {
	case !validRequestID(w.RequestID):
		return nil, bad("the request ID")
	case !shortCodePattern.MatchString(w.ShortCode):
		return nil, bad("the short code")
	case !namePattern.MatchString(w.Client):
		return nil, bad("the client name")
	case (len(w.Secrets) == 0) == (w.Key == "") || (len(w.Secrets) > 0 && !allSecrets(w.Secrets)):
		return nil, bad("the secrets")
	case w.Key != "" && (!namePattern.MatchString(w.Key) || len(w.Hosts) == 0 ||
		len(w.Hosts) > approval.MaxGrantHosts || !allNames(w.Hosts) || !remoteUserPattern.MatchString(w.RemoteUser)):
		return nil, bad("the key")
	case len(w.Windows) == 0 || len(w.Windows) > 7:
		return nil, bad("the windows")
	case !validRequestID(w.GrantID):
		return nil, bad("the grant ID")
	case w.Uses < 1 || w.End.IsZero():
		return nil, bad("the uses or the end")
	}
	for _, x := range w.Windows {
		if !windowPattern.MatchString(x) {
			return nil, bad("the windows")
		}
	}
	t := &text{}
	t.write("⏳ Standing grant ends soon · request " + w.ShortCode)
	t.write("\n✅ machine: " + w.Client)
	if w.Key != "" {
		t.write("\n✅ key: " + w.Key)
		t.write("\n✅ hosts: " + strings.Join(w.Hosts, ", "))
		t.write("\n✅ remote user: " + w.RemoteUser)
	} else {
		t.write("\n✅ secrets: " + strings.Join(w.Secrets, ", "))
	}
	t.write("\n✅ windows: " + strings.Join(w.Windows, ", ") + ", " + strconv.Itoa(w.Uses) + " use(s) in each")
	t.write("\n✅ grant: " + w.GrantID)
	t.write("\n✅ ends: " + w.End.Format(dateTimeFormat))
	if w.Need > 1 {
		// N of M approvals (issue #266).
		t.write("\nRenew needs taps by " + strconv.Itoa(w.Need) + " different approvers. It makes a new grant of the " +
			"same length from the first Renew tap. The next use of the job's token gets a token of the new grant.")
	} else {
		t.write("\nRenew makes a new grant of the same length from now. The next use of the job's token gets a token of the new grant.")
	}
	if w.Last {
		t.write("\nThis is the last warning before the end.")
	} else {
		t.write("\nThis button works for up to 2 days. If nobody renews the grant, a new warning with a new button " +
			"comes 2 days before the end, and this one stops then.")
	}
	return t, nil
}

// Warn sends the warning before the end of a standing grant to the
// private chat of each approver, with a sound and one Renew button, and returns
// the message that the core knows (see sendToAll). A Renew counts only on
// these messages, as Warn sent them.
func (a *Approver) Warn(ctx context.Context, w approval.Warning) (approval.MessageID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t, err := warningText(w)
	if err != nil {
		return "", err
	}
	kb := renewKeyboard(w.RequestID)
	to, err := a.recipients(w.Approvers)
	if err != nil {
		return "", err
	}
	m, _, err := a.sendToAll(ctx, to, t.html.String(), kb)
	if err != nil {
		return "", err
	}
	return m, nil
}

// WarnedEach returns the message of the warning m to each approver, by
// user ID, with more than one approver; else nil (approval.EachWarner).
func (a *Approver) WarnedEach(m approval.MessageID) map[int64]approval.MessageID {
	if len(a.approvers) < 2 {
		return nil
	}
	return a.eachOf(a.membersOf(m))
}
