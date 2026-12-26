package config

import (
	"fmt"
	"html"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"

	"github.com/code6x/nodkey/internal/claim"
)

// The diff of two broker configs by meaning (nodkey broker config-diff,
// issue #174, DESIGN.md section 15). It compares two configs that
// LoadBroker's parser read, not their text: comments, order and spaces do
// not count. A change that widens access or weakens a control is marked.
// So is every change that this code does not know as narrowing: a new
// part of the config is marked until someone decides otherwise here.

// Change is one change from an old config to a new one.
type Change struct {
	// Group sorts the changes: "broker", "client", "store", "secret",
	// "key" or "known_hosts".
	Group string
	// Name is the name of the section in the group, or "" for the top.
	Name string
	// Text says what changed, in plain words. Text from the config in it
	// is quoted with strconv.Quote.
	Text string
	// Widens is true when the change widens access or weakens a control,
	// or is of a kind that Diff does not know as narrowing.
	Widens bool
}

// String is the line of the change: "⚠ " before a change that widens,
// two spaces before one that narrows.
func (c Change) String() string {
	if c.Widens {
		return "⚠ " + c.Text
	}
	return "  " + c.Text
}

// groups is the order of the groups in the output.
var groups = []string{"broker", "client", "store", "secret", "logins", "project", "key", "known_hosts"}

// Diff returns the changes from old to next, by group and then by name,
// in a fixed order. No change means the two configs mean the same.
func Diff(old, next *Broker) []Change {
	d := &differ{oldTG: old.Telegram, newTG: next.Telegram}
	d.top(old, next)
	d.clients(old, next)
	d.stores(old, next)
	d.secrets(old, next)
	d.logins(old, next)
	d.projects(old, next)
	d.keys(old, next)
	d.knownHosts(old.KnownHosts, next.KnownHosts)
	d.unknown(old, next)
	order := func(g string) int { return slices.Index(groups, g) }
	slices.SortStableFunc(d.out, func(a, b Change) int {
		if x, y := order(a.Group), order(b.Group); x != y {
			return x - y
		}
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	return d.out
}

type differ struct {
	out []Change
	// oldTG and newTG name the approvers of a row in each config.
	oldTG, newTG Telegram
}

// approverText is the approvers of a row, each as "NAME" (USER ID), or
// only the user ID without a name: "every approver" for nil. The ID is
// what counts; a name can go to another ID.
func approverText(t Telegram, ids []int64) string {
	if ids == nil {
		return "every approver"
	}
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		s := strconv.FormatInt(id, 10)
		if name := t.ApproverName(id); name != s {
			s = q(name) + " (" + s + ")"
		}
		names = append(names, s)
	}
	return strings.Join(names, ", ")
}

func (d *differ) add(group, name string, widens bool, format string, args ...any) {
	d.out = append(d.out, Change{Group: group, Name: name, Text: fmt.Sprintf(format, args...), Widens: widens})
}

func q(s string) string { return strconv.Quote(s) }

func dur(t time.Duration) string { return formatDuration(t) }

// top compares the top keys and the sections that are not named:
// [telegram], [ntfy], [updates], [preapprove] and [standing].
func (d *differ) top(old, next *Broker) {
	if old.Listen != next.Listen {
		d.add("broker", "", true, "listen: changed from %s to %s", q(old.Listen.String()), q(next.Listen.String()))
	}
	for _, p := range []struct{ key, old, new string }{
		{"tls_key", old.TLSKey, next.TLSKey},
		{"audit_log", old.AuditLog, next.AuditLog},
		{"known_hosts", old.KnownHostsFile, next.KnownHostsFile},
	} {
		if p.old != p.new {
			d.add("broker", "", true, "%s: changed from %s to %s", p.key, fieldText(p.old), fieldText(p.new))
		}
	}
	d.channel(old, next)
	if old.Updates.Check != next.Updates.Check {
		// The check for a newer release tells the owner about security
		// fixes: off weakens a control.
		d.add("broker", "", !next.Updates.Check, "[updates] check: changed from %t to %t",
			old.Updates.Check, next.Updates.Check)
	}
	o, n := old.Preapprove, next.Preapprove
	d.durLimit("[preapprove] max_ahead", o.MaxAhead, n.MaxAhead)
	d.durLimit("[preapprove] max_open", o.MaxOpen, n.MaxOpen)
	d.intLimit("[preapprove] max_uses", o.MaxUses, n.MaxUses)
	d.intLimit("[preapprove] max_grants", o.MaxGrants, n.MaxGrants)
	os, ns := old.Standing, next.Standing
	switch {
	case !os.Enabled && ns.Enabled:
		d.add("broker", "", true, "[standing]: new: standing grants are allowed, max_days %d, max_window %s, max_uses %d, "+
			"max_grants %d, warn_days %d, summary %s", ns.MaxDays, dur(ns.MaxWindow), ns.MaxUses, ns.MaxGrants, ns.WarnDays,
			summaryText(ns.SummaryDay, ns.SummaryMinute))
	case os.Enabled && !ns.Enabled:
		d.add("broker", "", false, "[standing]: removed: no standing grants")
	case os.Enabled:
		d.intLimit("[standing] max_days", os.MaxDays, ns.MaxDays)
		d.durLimit("[standing] max_window", os.MaxWindow, ns.MaxWindow)
		d.intLimit("[standing] max_uses", os.MaxUses, ns.MaxUses)
		d.intLimit("[standing] max_grants", os.MaxGrants, ns.MaxGrants)
		if os.WarnDays != ns.WarnDays {
			// Fewer days of warning weaken a control.
			d.add("broker", "", ns.WarnDays < os.WarnDays, "[standing] warn_days: changed from %d to %d",
				os.WarnDays, ns.WarnDays)
		}
		if os.SummaryDay != ns.SummaryDay || os.SummaryMinute != ns.SummaryMinute {
			d.add("broker", "", true, "[standing] summary: changed from %s to %s",
				summaryText(os.SummaryDay, os.SummaryMinute), summaryText(ns.SummaryDay, ns.SummaryMinute))
		}
	}
}

func summaryText(day time.Weekday, minute int) string {
	return fmt.Sprintf("%q", fmt.Sprintf("%.3s %02d:%02d", day.String(), minute/60, minute%60))
}

// durLimit and intLimit add a change of a limit: a higher limit widens.
func (d *differ) durLimit(key string, old, next time.Duration) {
	if old != next {
		d.add("broker", "", next > old, "%s: changed from %s to %s", key, dur(old), dur(next))
	}
}

func (d *differ) intLimit(key string, old, next int) {
	if old != next {
		d.add("broker", "", next > old, "%s: changed from %d to %d", key, old, next)
	}
}

// channel compares the approval channel. Every change of the approver or
// of where the notices go widens, but a shorter timeout.
func (d *differ) channel(old, next *Broker) {
	switch {
	case old.Ntfy == nil && next.Ntfy != nil:
		d.add("broker", "", true, "the approval channel: changed from [telegram] to [ntfy] (server %s)", q(next.Ntfy.Server))
		return
	case old.Ntfy != nil && next.Ntfy == nil:
		d.add("broker", "", true, "the approval channel: changed from [ntfy] to [telegram] (approvers %s)",
			strings.Trim(fmt.Sprint(next.Telegram.Approvers()), "[]"))
		return
	}
	timeouts := func(sec string, ot, os, nt, ns time.Duration) {
		if ot != nt {
			d.add("broker", "", nt > ot, "%s timeout: changed from %s to %s", sec, dur(ot), dur(nt))
		}
		if os != ns {
			d.add("broker", "", ns > os, "%s ssh_timeout: changed from %s to %s", sec, dur(os), dur(ns))
		}
	}
	if old.Ntfy != nil {
		o, n := *old.Ntfy, *next.Ntfy
		for _, p := range []struct{ key, old, new string }{
			{"server", o.Server, n.Server},
			{"request_topic", o.RequestTopic, n.RequestTopic},
			{"answer_topic", o.AnswerTopic, n.AnswerTopic},
			{"token_file", o.TokenFile, n.TokenFile},
		} {
			if p.old != p.new {
				d.add("broker", "", true, "[ntfy] %s: changed from %s to %s", p.key, fieldText(p.old), fieldText(p.new))
			}
		}
		timeouts("[ntfy]", o.Timeout, o.SSHTimeout, n.Timeout, n.SSHTimeout)
		return
	}
	o, n := old.Telegram, next.Telegram
	if o.TokenFile != n.TokenFile {
		d.add("broker", "", true, "[telegram] token_file: changed from %s to %s", fieldText(o.TokenFile), fieldText(n.TokenFile))
	}
	d.approvers(o, n, next)
	if o.NoticeChatID != n.NoticeChatID {
		d.add("broker", "", true, "[telegram] notice_chat_id: the notices go to %d, not %d", n.NoticeChatID, o.NoticeChatID)
	}
	timeouts("[telegram]", o.Timeout, o.SSHTimeout, n.Timeout, n.SSHTimeout)
	switch {
	case !o.MergeSSHLogins && n.MergeSSHLogins:
		d.add("broker", "", true, "[telegram] merge_ssh_logins: turned on: one tap can approve up to %d SSH logins with one key",
			MaxMergedLogins)
	case o.MergeSSHLogins && !n.MergeSSHLogins:
		d.add("broker", "", false, "[telegram] merge_ssh_logins: turned off: each SSH login has its own message")
	}
}

// approvers compares the approvers of [telegram]. With one approver in
// both configs, it is the user_id line as before. An added approver
// widens: that person can approve every request of the broker, but those
// of a block of access that names other approvers. A removed one is marked
// too: that person no longer sees the requests, and can no longer deny
// one. A new name changes only what a message shows, but the pullgate
// recipe refuses it (contrib/pullgate/lib.sh): a block can name its
// approvers by these names. Its list of lines must fit the texts here. The
// texts of a new approver and of another order differ from those of 0.14.0
// and older, whose lines say less: so the recipe refuses them when the
// nodkey of the host is older than the recipe.
func (d *differ) approvers(o, n Telegram, next *Broker) {
	oa, na := o.Approvers(), n.Approvers()
	if len(oa) == 1 && len(na) == 1 {
		key := "user_id"
		if o.List != nil || n.List != nil {
			key = "user_ids"
		}
		switch {
		case oa[0] != na[0]:
			line := fmt.Sprintf("[telegram] %s: the approver changed from %s to %s; this person can approve every request",
				key, approverText(o, oa), approverText(n, na))
			d.add("broker", "", true, "%s%s", line, butNotOf(next, na[0], line))
		case (o.List == nil) != (n.List == nil):
			d.add("broker", "", false, "[telegram] user_ids: the same approver, written as user_id or user_ids")
		}
	} else {
		for i, id := range na {
			if !slices.Contains(oa, id) {
				line := fmt.Sprintf("[telegram] user_ids: new approver %s; this person can approve every request",
					approverText(n, na[i:i+1]))
				d.add("broker", "", true, "%s%s", line, butNotOf(next, id, line))
			}
		}
		for i, id := range oa {
			if !slices.Contains(na, id) {
				d.add("broker", "", true, "[telegram] user_ids: approver %s removed", approverText(o, oa[i:i+1]))
			}
		}
		if len(oa) > 0 && len(na) > 0 && oa[0] != na[0] {
			// Only the first approver has the Revoke all button (DESIGN.md
			// section 7).
			d.add("broker", "", true, "[telegram] user_ids: the first approver is now %s, not %s; only the first can end "+
				"all grants with one tap", approverText(n, na[:1]), approverText(o, oa[:1]))
		} else if len(oa) == len(na) && !slices.Equal(oa, na) && !slices.ContainsFunc(na, func(id int64) bool {
			return !slices.Contains(oa, id)
		}) {
			d.add("broker", "", false, "[telegram] user_ids: the same approvers in another order; the first one stays")
		}
	}
	if id := o.NoticeChatID; id == n.NoticeChatID && slices.Contains(oa, id) && !slices.Contains(na, id) {
		// The notices go to the private chat of a person who left.
		d.add("broker", "", true, "[telegram] notice_chat_id: the notices still go to %s, who is no approver now",
			approverText(o, []int64{id}))
	}
	d.approverNames(o, n)
}

// approverNames compares the names of [telegram] names. A name for each
// approver, where there was none, and no names any more are lines of their
// own: they give the name of one person to nobody else. The name of a
// person who left, on a new person, is marked: messages and blocks would
// go on with the same name for somebody else. So is a name that a message
// does not show as it is written, when the approvers change: it could look
// like the name of another one, old or new. Letters that only look alike
// pass; the user ID in each line tells.
func (d *differ) approverNames(o, n Telegram) {
	oa, na := o.Approvers(), n.Approvers()
	named := func(t Telegram) bool { return t.List != nil && t.List.Names != nil }
	shown := func(t Telegram, id int64) string { return claim.Line(t.ApproverName(id), 100) }
	for _, id := range na {
		was, now := q(o.ApproverName(id)), q(n.ApproverName(id))
		if (was != now || !slices.Equal(oa, na)) && shown(n, id) != n.ApproverName(id) {
			d.add("broker", "", true, "[telegram] names: the name of approver %d has spaces or letters that do not show", id)
		}
		switch {
		case !slices.Contains(oa, id):
			if !named(n) {
				continue
			}
			for _, left := range oa {
				if named(o) && strings.EqualFold(shown(o, left), shown(n, id)) && !slices.Contains(na, left) {
					d.add("broker", "", true, "[telegram] names: %s is now approver %d, not %d", now, id, left)
				}
			}
		case was == now:
		case !named(o):
			d.add("broker", "", true, "[telegram] names: approver %d gets the name %s", id, now)
		case !named(n):
			d.add("broker", "", true, "[telegram] names: approver %d has no name now (was %s)", id, was)
		default:
			d.add("broker", "", false, "[telegram] names: approver %d is shown as %s, not %s", id, now, was)
		}
	}
}

// maxButNotOf is the most blocks that butNotOf names, and maxShownLine the
// most room of its whole line: pullgate cuts a line in the head of its
// question at 220 UTF-16 units, after the escape for HTML and with about
// 15 of its own (contrib/pullgate/lib.sh, nkp_approver_lines).
const (
	maxButNotOf  = 3
	maxShownLine = 200
)

// butNotOf names the blocks of b whose approvers are others than id: the
// requests that this approver cannot approve. A block that no section
// lists keeps nobody out, so it is not named. The text goes after line,
// with as many names as fit there, and the number of the others.
func butNotOf(b *Broker, id int64, line string) string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(b.usedAccess())) {
		if a := b.Access[name].Approvers; a != nil && !slices.Contains(a, id) {
			out = append(out, q(name))
		}
	}
	for n := min(len(out), maxButNotOf); n > 0; n-- {
		s := ", but not of access " + strings.Join(out[:n], ", ")
		if len(out) > n {
			s += fmt.Sprintf(" and %d more", len(out)-n)
		}
		if len(utf16.Encode([]rune(html.EscapeString(line+s)))) <= maxShownLine {
			return s
		}
	}
	switch len(out) {
	case 0:
		return ""
	case 1:
		return ", but not of 1 access block"
	}
	return fmt.Sprintf(", but not of %d access blocks", len(out))
}

func (d *differ) clients(old, next *Broker) {
	for _, name := range sortedUnion(old.Clients, next.Clients) {
		o, inOld := old.Clients[name]
		n, inNew := next.Clients[name]
		sec := q(sectionName("client", name))
		switch {
		case !inOld:
			d.add("client", name, true, "client %s: new client, pin %s", q(name), n.Pin)
		case !inNew:
			d.add("client", name, false, "client %s: removed", q(name))
		case o.Pin != n.Pin:
			d.add("client", name, true, "client %s: new pin %s (in %s)", q(name), n.Pin, sec)
		}
	}
}

func (d *differ) stores(old, next *Broker) {
	for _, name := range sortedUnion(old.Stores, next.Stores) {
		o, inOld := old.Stores[name]
		n, inNew := next.Stores[name]
		switch {
		case !inOld:
			d.add("store", name, true, "store %s: new store of type %s%s", q(name), q(string(n.Type)), toolText(n))
			continue
		case !inNew:
			d.add("store", name, false, "store %s: removed", q(name))
			continue
		}
		for _, p := range []struct{ key, old, new string }{
			{"type", string(o.Type), string(n.Type)},
			{"program", o.Program, n.Program},
			{"token_file", o.TokenFile, n.TokenFile},
			{"password_file", o.PasswordFile, n.PasswordFile},
			{"vault", o.Vault, n.Vault},
			{"server", o.Server, n.Server},
			{"client_id", o.ClientID, n.ClientID},
			{"client_secret_file", o.ClientSecretFile, n.ClientSecretFile},
			{"file", o.File, n.File},
			{"age_key_file", o.AgeKeyFile, n.AgeKeyFile},
			{"token_env", o.TokenEnv, n.TokenEnv},
		} {
			if p.old != p.new {
				d.add("store", name, true, "store %s: %s changed from %s to %s", q(name), p.key, fieldText(p.old), fieldText(p.new))
			}
		}
		if !slices.Equal(o.Args, n.Args) {
			d.add("store", name, true, "store %s: args changed from %s to %s", q(name), argsText(o.Args), argsText(n.Args))
		}
	}
}

func (d *differ) secrets(old, next *Broker) {
	for _, name := range sortedUnion(old.Secrets, next.Secrets) {
		o, inOld := old.Secrets[name]
		n, inNew := next.Secrets[name]
		what := "secret " + q(name)
		switch {
		case !inOld:
			if len(n.Access) > 0 {
				d.add("secret", name, true, "%s: new secret in store %s, %s", what, q(n.Store), secretRef(n))
				d.rows("secret", name, what, "ask for it", nil, n.Rows())
				continue
			}
			d.add("secret", name, true, "%s: new secret in store %s, %s, %s", what, q(n.Store), secretRef(n), ruleText(n.Rule))
			for _, c := range n.Clients {
				d.add("secret", name, true, "%s: client %s may now ask for it", what, q(c))
			}
			continue
		case !inNew:
			if old.projectRuleNext(next, o) {
				d.add("secret", name, true, "%s: removed; when its item is in a [project.*], the project's rule, or the rule of its one other entry, applies to it now", what)
				continue
			}
			d.add("secret", name, false, "%s: removed", what)
			continue
		}
		if o.Store != n.Store {
			d.add("secret", name, true, "%s: now another item: store changed from %s to %s, %s",
				what, q(o.Store), q(n.Store), secretRef(n))
		}
		if o.ID != n.ID {
			a, b := idPair(o.ID, n.ID)
			d.add("secret", name, true, "%s: item changed from %s to %s", what, a, b)
		}
		if o.Store != n.Store || !strings.EqualFold(o.ID, n.ID) {
			if old.projectRuleNext(next, o) {
				d.add("secret", name, true, "%s: when the old item is in a [project.*], the project's rule applies to it now", what)
			}
		}
		if o.Project != n.Project {
			a, b := idPair(o.Project, n.Project)
			d.add("secret", name, true, "%s: now another item: project changed from %s to %s", what, a, b)
		}
		if o.Field != n.Field {
			d.add("secret", name, true, "%s: now another item: field changed from %s to %s, %s", what,
				fieldText(o.Field), fieldText(n.Field), secretRef(n))
		}
		// ReadBrokerFiles lets only letters, digits and a few signs into
		// these, so q shows each difference.
		for _, p := range []struct{ key, old, new string }{
			{"environment", o.Environment, n.Environment},
			{"path", o.Path, n.Path},
			{"name", o.SecretName, n.SecretName},
			{"key", o.FileKey, n.FileKey},
			{"id", o.CommandID, n.CommandID},
		} {
			if p.old != p.new {
				d.add("secret", name, true, "%s: now another item: %s changed from %s to %s, %s", what, p.key,
					q(p.old), q(p.new), secretRef(n))
			}
		}
		if o.TOTP != n.TOTP {
			d.add("secret", name, true, "%s: now another value: totp changed from %t to %t, %s", what,
				o.TOTP, n.TOTP, secretRef(n))
		}
		if len(o.Access) > 0 || len(n.Access) > 0 {
			d.rows("secret", name, what, "ask for it", o.Rows(), n.Rows())
			continue
		}
		d.clientList("secret", name, what, "ask for it", o.Clients, n.Clients, n.Rule)
		d.rule("secret", name, what, o.Rule, n.Rule)
	}
}

// projects compares the [project.*] sections. A [secret.*] entry with the
// ID of a project secret wins over the project's rule; secrets lists
// those changes.
func (d *differ) projects(old, next *Broker) {
	for _, name := range sortedUnion(old.Projects, next.Projects) {
		o, inOld := old.Projects[name]
		n, inNew := next.Projects[name]
		what := "project " + q(name)
		switch {
		case !inOld:
			if len(n.Access) > 0 {
				d.add("project", name, true, "%s: new: every secret of project %s in store %s",
					what, idText(n.Project), q(n.Store))
				d.rows("project", name, what, "ask for its secrets", nil, n.Rows())
				continue
			}
			d.add("project", name, true, "%s: new: every secret of project %s in store %s, %s",
				what, idText(n.Project), q(n.Store), ruleText(n.Rule))
			for _, c := range n.Clients {
				d.add("project", name, true, "%s: client %s may now ask for its secrets", what, q(c))
			}
			continue
		case !inNew:
			d.add("project", name, false, "%s: removed", what)
			continue
		}
		if o.Store != n.Store {
			d.add("project", name, true, "%s: now other secrets: store changed from %s to %s, project %s",
				what, q(o.Store), q(n.Store), idText(n.Project))
		}
		if o.Project != n.Project {
			a, b := idPair(o.Project, n.Project)
			d.add("project", name, true, "%s: now other secrets: project changed from %s to %s", what, a, b)
		}
		if len(o.Access) > 0 || len(n.Access) > 0 {
			d.rows("project", name, what, "ask for its secrets", o.Rows(), n.Rows())
			continue
		}
		d.clientList("project", name, what, "ask for its secrets", o.Clients, n.Clients, n.Rule)
		d.rule("project", name, what, o.Rule, n.Rule)
	}
}

// logins compares the [logins.*] sections. A new or removed rule of an
// item is marked as widening: the item's rule replaces the collection's,
// and either one can be the looser (DESIGN.md section 21.2).
func (d *differ) logins(old, next *Broker) {
	for _, name := range sortedUnion(old.Logins, next.Logins) {
		o, inOld := old.Logins[name]
		n, inNew := next.Logins[name]
		what := "logins " + q(name)
		switch {
		case !inOld:
			items := slices.Sorted(maps.Keys(n.Items))
			if len(n.Access) > 0 || n.anyItemAccess() {
				d.add("logins", name, true, "%s: new website logins of collection %s in store %s",
					what, idText(n.Collection), q(n.Store))
				d.rows("logins", name, what, "ask for a login", nil, n.Rows())
				for _, id := range items {
					d.rows("logins", name, what+" item "+itemText(id, items), "ask for it", nil, n.Items[id].Rows())
				}
				continue
			}
			d.add("logins", name, true, "%s: new website logins of collection %s in store %s, %s",
				what, idText(n.Collection), q(n.Store), ruleText(n.Rule))
			for _, c := range n.Clients {
				d.add("logins", name, true, "%s: client %s may now ask for a login", what, q(c))
			}
			for _, id := range items {
				d.add("logins", name, true, "%s: item %s has its own rule: %s, for %s", what, itemText(id, items),
					ruleText(n.Items[id].Rule), clientsText(n.Items[id].Clients))
			}
			continue
		case !inNew:
			if len(next.Logins) > 0 {
				// An item in two collections of the config is denied, so
				// without this section the other one can open it.
				d.add("logins", name, true, "%s: removed; an item that is also in the collection of another [logins.*] can get the rule of that one now", what)
				continue
			}
			d.add("logins", name, false, "%s: removed", what)
			continue
		}
		// What happens to an item that another section has too
		// (checkLoginItem in internal/broker): the broker looks only at
		// the collections and the item rules, so another store alone does
		// not let the other section open it. With three sections, two can
		// still have it, so it only "can" get the rule of another one.
		conflict := func(text string) string {
			if len(next.Logins) < 2 {
				return ""
			}
			return "; " + text
		}
		if o.Store != n.Store {
			more := ""
			if o.Collection == n.Collection {
				more = conflict("an item that another [logins.*] has too is denied")
			}
			d.add("logins", name, true, "%s: now other logins: store changed from %s to %s, collection %s%s",
				what, q(o.Store), q(n.Store), idText(n.Collection), more)
		}
		if o.Collection != n.Collection {
			a, b := idPair(o.Collection, n.Collection)
			d.add("logins", name, true, "%s: now other logins: collection changed from %s to %s%s", what, a, b,
				conflict("an item of the old one that another [logins.*] has too can get the rule of that one now, "+
					"unless this section still has it or a rule for it; an item of the new one that another has too is denied"))
		}
		d.strongLogins(name, what, o, n)
		items := sortedUnion(o.Items, n.Items)
		if len(o.Access) > 0 || len(n.Access) > 0 || o.anyItemAccess() || n.anyItemAccess() {
			d.rows("logins", name, what, "ask for a login", o.Rows(), n.Rows())
			for _, id := range items {
				// An item without its own rule has the rows of the section.
				orows, nrows := strongRows(o.Rows(), o.StrongItems[id]), strongRows(n.Rows(), n.StrongItems[id])
				if it, ok := o.Items[id]; ok {
					orows = it.Rows()
				}
				if it, ok := n.Items[id]; ok {
					nrows = it.Rows()
				}
				iw := what + " item " + itemText(id, items)
				// The rows can be the same, but an item's rule also denies
				// the item in the collection of another [logins.*].
				_, inO := o.Items[id]
				_, inN := n.Items[id]
				switch {
				case inO && !inN:
					d.add("logins", name, true, "%s: its own rule is removed; the rule of its collection, also of another [logins.*], applies now", iw)
				case !inO && inN:
					d.add("logins", name, true, "%s: has its own rule now, in place of the collection's", iw)
				}
				d.rows("logins", name, iw, "ask for it", orows, nrows)
			}
			continue
		}
		d.clientList("logins", name, what, "ask for a login", o.Clients, n.Clients, n.Rule)
		d.rule("logins", name, what, o.Rule, n.Rule)
		for _, id := range items {
			oi, inO := o.Items[id]
			ni, inN := n.Items[id]
			iw := what + " item " + itemText(id, items)
			switch {
			case !inO:
				d.add("logins", name, true, "%s: has its own rule now, in place of the collection's: %s", iw, ruleText(ni.Rule))
				for _, c := range ni.Clients {
					d.add("logins", name, !slices.Contains(o.Clients, c), "%s: client %s may ask for it", iw, q(c))
				}
			case !inN:
				d.add("logins", name, true, "%s: its own rule is removed; the collection's rule applies now: %s, for %s%s",
					iw, ruleText(n.Rule.asStrong(n.StrongItems[id])), clientsText(n.Clients),
					conflict("when only another [logins.*] has the item in its collection, the rule of that one applies"))
			default:
				d.clientList("logins", name, iw, "ask for it", oi.Clients, ni.Clients, ni.Rule)
				d.rule("logins", name, iw, oi.Rule, ni.Rule)
			}
		}
	}
}

func (d *differ) keys(old, next *Broker) {
	for _, name := range sortedUnion(old.Keys, next.Keys) {
		o, inOld := old.Keys[name]
		n, inNew := next.Keys[name]
		what := "SSH key " + q(name)
		switch {
		case !inOld:
			if len(n.Access) > 0 {
				d.add("key", name, true, "%s: new key, file %s, %s", what, fieldText(n.File), hostsText(n.Hosts))
				d.rows("key", name, what, "use it", nil, n.Rows())
				continue
			}
			d.add("key", name, true, "%s: new key, file %s, %s, %s", what, fieldText(n.File), hostsText(n.Hosts), ruleText(n.Rule))
			for _, c := range n.Clients {
				d.add("key", name, true, "%s: client %s may now use it", what, q(c))
			}
			continue
		case !inNew:
			d.add("key", name, false, "%s: removed", what)
			continue
		}
		if o.File != n.File {
			d.add("key", name, true, "%s: file changed from %s to %s", what, fieldText(o.File), fieldText(n.File))
		}
		blocks := len(o.Access) > 0 || len(n.Access) > 0
		if !blocks {
			d.clientList("key", name, what, "use it", o.Clients, n.Clients, n.Rule)
		}
		switch {
		case len(o.Hosts) > 0 && len(n.Hosts) == 0:
			d.add("key", name, true, "%s: may now log in to every host in known_hosts", what)
		case len(o.Hosts) == 0 && len(n.Hosts) > 0:
			d.add("key", name, false, "%s: may now log in only to %s", what, hostsText(n.Hosts))
		default:
			for _, h := range n.Hosts {
				if !slices.Contains(o.Hosts, h) {
					d.add("key", name, true, "%s: new host %s", what, q(h))
				}
			}
			for _, h := range o.Hosts {
				if !slices.Contains(n.Hosts, h) {
					d.add("key", name, false, "%s: host %s removed", what, q(h))
				}
			}
		}
		if blocks {
			d.rows("key", name, what, "use it", o.Rows(), n.Rows())
			continue
		}
		d.rule("key", name, what, o.Rule, n.Rule)
	}
}

// anyItemAccess reports whether an item of l has access = [...].
func (l Logins) anyItemAccess() bool {
	for _, it := range l.Items {
		if len(it.Access) > 0 {
			return true
		}
	}
	return false
}

// chatText names the request chat of a row: the group chat ID, or the
// private chats.
func chatText(id int64) string {
	if id == 0 {
		return "private chats"
	}
	return "group chat " + strconv.FormatInt(id, 10)
}

// blockText names the block of a row for config-diff: access "NAME", or
// the old form.
func blockText(r Row) string {
	if r.Access == "" {
		return "the old form"
	}
	return "access " + q(r.Access)
}

// rows compares the rows of one section, or of one logins item, by
// client (DESIGN.md section 15, "config-diff"). It is used when one of
// the two sides lists [access.*] blocks: one change of a block can change
// many rows, and each is listed. A row that goes to "never" gets its own
// line with NO tap.
func (d *differ) rows(group, name, what, verb string, old, next map[string]Row) {
	for _, c := range sortedUnion(old, next) {
		o, inOld := old[c]
		n, inNew := next[c]
		switch {
		case !inOld:
			who := ""
			if n.Approvers != nil || n.Need() > 1 {
				// Who approves the new row: one approver of a block can be
				// another person than the one who reads this list. A "never"
				// rule asks them too, outside its hours. Without this part,
				// every approver can, with one tap.
				taps := "1 tap"
				if n.Need() > 1 {
					taps = strconv.Itoa(n.Need()) + " taps"
				}
				if n.Rule.Strong != "" {
					taps = "2 taps"
					if n.Need() > 1 {
						taps += " by each of " + strconv.Itoa(n.Need())
					}
				}
				who = fmt.Sprintf(", by %s, %s", approverText(d.newTG, n.Approvers), taps)
			}
			rule := "ask = " + q(string(n.Rule.Ask)) // the next line has the rest of a "never" rule
			if n.Rule.Ask != AskNever {
				rule = ruleText(n.Rule)
			}
			d.add(group, name, true, "%s: client %s may now %s (%s), %s%s", what, q(c), verb, blockText(n), rule, who)
			if n.Rule.Ask == AskNever {
				d.add(group, name, true, "%s: client %s gets it with NO tap (%s)%s", what, q(c), blockText(n),
					neverText(n.Rule))
			}
			if n.RequestChatID != 0 {
				d.add(group, name, true, "%s: client %s: requests go to the group chat %d; every member sees them (%s)",
					what, q(c), n.RequestChatID, blockText(n))
			}
			continue
		case !inNew:
			d.add(group, name, false, "%s: client %s may no longer %s (was %s)", what, q(c), verb, blockText(o))
			continue
		}
		cw := what + " client " + q(c)
		if o.Access != n.Access {
			d.add(group, name, false, "%s: now through %s (was %s)", cw, blockText(n), blockText(o))
		}
		if !slices.Equal(o.Approvers, n.Approvers) {
			// Who decides changes: the grants of the row end, and its
			// waiting requests are denied (DESIGN.md section 7).
			d.add(group, name, true, "%s: approvers changed from %s to %s (%s)", cw,
				approverText(d.oldTG, o.Approvers), approverText(d.newTG, n.Approvers), blockText(n))
		}
		if o.RequestChatID != n.RequestChatID {
			// Who sees the requests changes: the grants of the row end,
			// and its waiting requests are denied (DESIGN.md section 7).
			// A new or other group is marked: its members see them.
			d.add(group, name, n.RequestChatID != 0, "%s: request chat changed from %s to %s (%s)", cw,
				chatText(o.RequestChatID), chatText(n.RequestChatID), blockText(n))
		}
		if o.Need() != n.Need() {
			// How many taps a request needs changes: the grants of the
			// row end, and its waiting requests are denied (DESIGN.md
			// section 7). Fewer taps is marked: one account can do more.
			d.add(group, name, n.Need() < o.Need(), "%s: required approvals changed from %d to %d (%s)", cw,
				o.Need(), n.Need(), blockText(n))
		}
		if n.Rule.Ask == AskNever && o.Rule.Ask != AskNever {
			d.add(group, name, true, "%s: client %s gets it with NO tap (%s)", what, q(c), blockText(n))
		}
		if o.Rule.Ask == AskNever && n.Rule.Ask != AskNever {
			d.add(group, name, false, "%s: client %s no longer gets it without a tap (%s)", what, q(c), blockText(n))
		}
		d.rule(group, name, cw, o.Rule, n.Rule)
	}
}

// idText is the ID of an item, a project or a collection in a store,
// shortened to its last 8 characters, such as "…3f9a1c2e" (issue #196).
// That is enough for the owner to match it with the item in the store,
// and too little to be of use alone. An ID of 8 characters or less, or
// with a character that IDs do not have, is quoted in full.
func idText(id string) string {
	r := []rune(id)
	idChar := func(c rune) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	}
	if len(r) <= idChars || strings.ContainsFunc(id, func(c rune) bool { return !idChar(c) }) {
		return q(id)
	}
	return "…" + string(r[len(r)-idChars:])
}

// idChars is the number of characters of an ID that idText shows.
const idChars = 8

// idPair is idText of two IDs that differ. When their short forms are
// the same, also in another case, it gives both IDs in full, so that a
// change always shows.
func idPair(old, next string) (string, string) {
	a, b := idText(old), idText(next)
	if strings.EqualFold(a, b) {
		return q(old), q(next)
	}
	return a, b
}

// itemText is idText of id, one of ids. When another ID in ids has the
// same short form, also in another case, it gives id in full, so that two
// items never look like one.
func itemText(id string, ids []string) string {
	for _, other := range ids {
		if other != id && strings.EqualFold(idText(other), idText(id)) {
			return q(id)
		}
	}
	return idText(id)
}

// fieldText is a text that can hold almost any character: the field of a
// 1Password item, or a path. A line is cleaned with claim.Line, which makes
// one space of many, and letters of two alphabets can look alike. So a space
// after a space is shown as \x20, and a text with a character that shows and
// is not ASCII is followed by its form with only ASCII: two texts that differ
// never look the same.
func fieldText(s string) string {
	double := func(t string) string {
		for strings.Contains(t, "  ") {
			t = strings.Replace(t, "  ", ` \x20`, 1)
		}
		return t
	}
	text, ascii := double(q(s)), double(strconv.QuoteToASCII(s))
	if text == ascii {
		return text
	}
	return text + " (" + ascii + ")"
}

// secretRef names the item that a [secret.*] section reads: the item's
// ID shortened, and the field for 1password when it is not "password";
// for infisical, the project's ID shortened, the environment, the path
// and the secret's name; for sops, the key in the file; for command, the
// whole id.
func secretRef(s Secret) string {
	if s.ID == "" && s.Project != "" {
		return fmt.Sprintf("project %s, environment %s, path %s, name %s",
			idText(s.Project), q(s.Environment), q(s.Path), q(s.SecretName))
	}
	switch {
	case s.FileKey != "":
		return "key " + q(s.FileKey)
	case s.CommandID != "":
		return "id " + q(s.CommandID)
	}
	ref := "item " + idText(s.ID)
	if s.Field != "" && s.Field != "password" {
		ref += ", field " + fieldText(s.Field)
	}
	if s.TOTP {
		ref += ", its TOTP code"
	}
	return ref
}

func hostsText(hosts []string) string {
	if len(hosts) == 0 {
		return "every host in known_hosts"
	}
	s := "hosts"
	for _, h := range hosts {
		s += " " + q(h)
	}
	return s
}

// clientList compares the clients of a secret or a key. verb is "ask
// for it" or "use it", and r is the new rule: with "never", a new client
// does not ask, it gets it.
func (d *differ) clientList(group, name, what, verb string, old, next []string, r Rule) {
	for _, c := range next {
		if !slices.Contains(old, c) {
			noTap := ""
			if r.Ask == AskNever {
				noTap = ", with NO tap"
			}
			d.add(group, name, true, "%s: client %s may now %s%s", what, q(c), verb, noTap)
		}
	}
	for _, c := range old {
		if !slices.Contains(next, c) {
			d.add(group, name, false, "%s: client %s may no longer %s", what, q(c), verb)
		}
	}
}

// askLevel orders the ask values from the strictest: always, window,
// never. An ask that is none of them is the most open, so a change to it
// widens.
func askLevel(a Ask) int {
	switch a {
	case AskAlways:
		return 0
	case AskWindow:
		return 1
	case AskNever:
		return 2
	}
	return 3
}

func ruleText(r Rule) string {
	s := "ask = " + q(string(r.Ask))
	if r.Ask == AskWindow {
		s += ", window = " + q(dur(r.Window))
	}
	if r.Preapprove {
		s += ", preapprove = true"
	}
	if r.Standing {
		s += ", standing = true"
	}
	if r.Strong != "" {
		s += ", strong = " + q(r.Strong)
	}
	if r.Ask == AskNever {
		s += neverText(r)
	}
	return s
}

// clientsText names clients: "client \"a\", client \"b\"".
func clientsText(names []string) string {
	if len(names) == 0 {
		return "no client"
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, "client "+q(n))
	}
	return strings.Join(out, ", ")
}

// projectRuleNext reports whether the item of the entry s of b, which
// next no longer has under this name, may fall back to the rule of a
// project in next, or to another entry (RuleFor). The config does not say
// which items a project holds, so any [project.*] counts. It is false when
// the item only has its one entry under a new name: Diff lists that entry.
// With two entries for the item, RuleFor denied it before.
func (b *Broker) projectRuleNext(next *Broker, s Secret) bool {
	if len(next.Projects) == 0 || b.Stores[s.Store].Type != StoreBWS {
		return false
	}
	entries := func(c *Broker) (n int) {
		for _, o := range c.Secrets {
			if c.Stores[o.Store].Type == StoreBWS && strings.EqualFold(o.ID, s.ID) {
				n++
			}
		}
		return n
	}
	return entries(next) == 0 || entries(b) > 1
}

// rule compares the rules of a secret or a key.
func (d *differ) rule(group, name, what string, o, n Rule) {
	if o.Ask != n.Ask {
		widens := askLevel(n.Ask) > askLevel(o.Ask)
		text := "ask changed from %s to %s"
		if n.Ask == AskNever {
			text = "new rule: never ask (ask changed from %s to %s)"
		}
		extra := ""
		if n.Ask == AskNever {
			extra = neverText(n)
		}
		d.add(group, name, widens, "%s: "+text+"%s", what, q(string(o.Ask)), q(string(n.Ask)), extra)
	}
	if o.Window != n.Window && (o.Ask == AskWindow || n.Ask == AskWindow) {
		d.add(group, name, n.Window > o.Window, "%s: window changed from %s to %s", what, dur(o.Window), dur(n.Window))
	}
	if o.Preapprove != n.Preapprove {
		d.add(group, name, n.Preapprove, "%s: preapprove changed from %t to %t", what, o.Preapprove, n.Preapprove)
	}
	if o.Standing != n.Standing {
		d.add(group, name, n.Standing, "%s: standing changed from %t to %t", what, o.Standing, n.Standing)
	}
	switch {
	case o.Strong == n.Strong:
	case o.Strong == "":
		d.add(group, name, false, "%s: is now a strong key: warning %s, and each approver taps twice for each request", what, q(n.Strong))
	case n.Strong == "":
		d.add(group, name, true, "%s: is NO LONGER a strong key (warning was %s): no warning, no second tap", what, q(o.Strong))
	default:
		d.add(group, name, true, "%s: the warning of the strong key changed from %s to %s", what, q(o.Strong), q(n.Strong))
	}
	// notify, max_per_day and hours apply only to a "never" rule. When
	// only one side is "never", the ask line above says it.
	if o.Ask != AskNever || n.Ask != AskNever {
		return
	}
	if o.Notify != n.Notify {
		d.add(group, name, !n.Notify, "%s: notify changed from %t to %t", what, o.Notify, n.Notify)
	}
	if o.MaxPerDay != n.MaxPerDay {
		// 0 is no limit.
		widens := n.MaxPerDay == 0 || (o.MaxPerDay != 0 && n.MaxPerDay > o.MaxPerDay)
		d.add(group, name, widens, "%s: max_per_day changed from %s to %s", what, perDay(o.MaxPerDay), perDay(n.MaxPerDay))
	}
	if !reflect.DeepEqual(o.Hours, n.Hours) {
		d.add(group, name, wider(o.Hours, n.Hours), "%s: hours changed from %s to %s", what, hoursText(o.Hours), hoursText(n.Hours))
	}
}

// neverText is the part of a "never" rule after the ask line.
func neverText(r Rule) string {
	return fmt.Sprintf(", with notify %t, max_per_day %s, hours %s", r.Notify, perDay(r.MaxPerDay), hoursText(r.Hours))
}

func perDay(n int) string {
	if n == 0 {
		return "no limit"
	}
	return strconv.Itoa(n)
}

func hoursText(h *Hours) string {
	if h == nil {
		return "any time"
	}
	clock := func(t time.Duration) string {
		return fmt.Sprintf("%02d:%02d", int(t/time.Hour), int(t%time.Hour/time.Minute))
	}
	return q(clock(h.From) + "-" + clock(h.To))
}

// wider reports whether the hours next allow a minute that old does not.
// nil is any time.
func wider(old, next *Hours) bool {
	if old == nil {
		return false
	}
	if next == nil {
		return true
	}
	day := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	for m := range 24 * 60 {
		t := day.Add(time.Duration(m) * time.Minute)
		if next.Contains(t) && !old.Contains(t) {
			return true
		}
	}
	return false
}

func (d *differ) knownHosts(old, next *KnownHosts) {
	names := func(k *KnownHosts) map[string][]ssh.PublicKey {
		if k == nil {
			return nil
		}
		return k.byName
	}
	o, n := names(old), names(next)
	// before names the other host that had the key k in the old file.
	before := func(host, k string) string {
		for _, other := range slices.Sorted(maps.Keys(o)) {
			if other != host && keySet(o[other])[k] {
				return ", the host key of " + q(other) + " before"
			}
		}
		return ""
	}
	for _, host := range sortedUnion(o, n) {
		ok := keySet(o[host])
		nk := keySet(n[host])
		switch {
		case len(ok) == 0:
			// The name is what a message shows as verified, so say which
			// key it stands for, and whose name that key had before.
			for _, k := range slices.Sorted(maps.Keys(nk)) {
				d.add("known_hosts", host, true, "known_hosts: new host %s, host key %s%s", q(host), k, before(host, k))
			}
			continue
		case len(nk) == 0:
			d.add("known_hosts", host, false, "known_hosts: host %s removed", q(host))
			continue
		}
		for _, k := range slices.Sorted(maps.Keys(nk)) {
			if !ok[k] {
				d.add("known_hosts", host, true, "known_hosts: host %s has a new host key %s%s", q(host), k, before(host, k))
			}
		}
		for _, k := range slices.Sorted(maps.Keys(ok)) {
			if !nk[k] {
				d.add("known_hosts", host, false, "known_hosts: host %s: host key %s removed", q(host), k)
			}
		}
	}
}

// keySet returns the SHA-256 fingerprints of keys.
func keySet(keys []ssh.PublicKey) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[ssh.FingerprintSHA256(k)] = true
	}
	return m
}

func sortedUnion[V any](a, b map[string]V) []string {
	names := slices.Collect(maps.Keys(a))
	for name := range b {
		if _, ok := a[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// unknown marks a change that the code above does not compare. In copies
// of the two configs, it zeros every field that the code above compares
// (compared), keeps only the names that both configs have, and compares
// the rest. So a field that is added to one of these types later is
// marked as a change that widens, until it is added above and to
// compared.
func (d *differ) unknown(old, next *Broker) {
	x, y := *old, *next
	x.Clients, y.Clients = common(old.Clients, next.Clients)
	x.Stores, y.Stores = common(old.Stores, next.Stores)
	x.Secrets, y.Secrets = common(old.Secrets, next.Secrets)
	x.Keys, y.Keys = common(old.Keys, next.Keys)
	x.Logins, y.Logins = common(old.Logins, next.Logins)
	x.Projects, y.Projects = common(old.Projects, next.Projects)
	for name, l := range x.Logins {
		// Item rules that only one side has are compared in logins.
		m := y.Logins[name]
		l.Items, m.Items = common(l.Items, m.Items)
		x.Logins[name], y.Logins[name] = l, m
	}
	if (x.Ntfy == nil) != (y.Ntfy == nil) {
		x.Ntfy, y.Ntfy = nil, nil // a change of the channel is compared above
	}
	// user_id and user_ids can name the same approver: no list is the same
	// as an empty one, so only a field that approvers does not compare
	// counts. The same for a change between [telegram] and [ntfy].
	for _, c := range []*Broker{&x, &y} {
		if c.Telegram.List == nil {
			c.Telegram.List = &ApproverList{}
		}
	}
	zeroCompared(reflect.ValueOf(&x).Elem())
	zeroCompared(reflect.ValueOf(&y).Elem())
	if !reflect.DeepEqual(x, y) {
		d.add("broker", "", true, "a change that config-diff does not know; read the two configs")
	}
}

// compared names the fields of each type that Diff compares, or that are
// not part of the meaning (Path, Sum, Name). A field of these types that
// is not here is compared by unknown.
var compared = map[reflect.Type][]string{
	// Broker.Access: each section holds a copy of its blocks, compared
	// by rows. A block that no section lists gives no access.
	reflect.TypeFor[Broker](): {"Path", "Sum", "Listen", "TLSKey", "AuditLog", "KnownHostsFile", "KnownHosts",
		"Access"},
	reflect.TypeFor[Telegram](): {"TokenFile", "UserID", "NoticeChatID", "Timeout", "SSHTimeout",
		"MergeSSHLogins"},
	reflect.TypeFor[ApproverList]():     {"UserIDs", "Names"},
	reflect.TypeFor[Ntfy]():             {"Server", "RequestTopic", "AnswerTopic", "TokenFile", "Timeout", "SSHTimeout"},
	reflect.TypeFor[Updates]():          {"Check"},
	reflect.TypeFor[PreapproveLimits](): {"MaxAhead", "MaxOpen", "MaxUses", "MaxGrants"},
	reflect.TypeFor[StandingLimits](): {"Enabled", "MaxDays", "MaxWindow", "MaxUses", "MaxGrants", "WarnDays",
		"SummaryDay", "SummaryMinute"},
	reflect.TypeFor[Client](): {"Name", "Pin"},
	reflect.TypeFor[Store](): {"Name", "Type", "Program", "TokenFile", "PasswordFile", "Vault", "Server", "ClientID",
		"ClientSecretFile", "File", "AgeKeyFile", "Args", "TokenEnv"},
	reflect.TypeFor[Secret](): {"Name", "Store", "ID", "Field", "TOTP", "Project", "Environment", "Path", "SecretName", "FileKey", "CommandID",
		"Clients", "Access", "Rule"},
	reflect.TypeFor[Key](): {"Name", "File", "Clients", "Hosts", "Access", "Rule"},
	// StrongItems follows from strong on other sections, compared there.
	reflect.TypeFor[Logins]():        {"Name", "Store", "Collection", "Clients", "Access", "Rule", "StrongItems"},
	reflect.TypeFor[LoginItemRule](): {"ID", "Clients", "Access", "Rule"},
	reflect.TypeFor[Project]():       {"Name", "Store", "Project", "Clients", "Access", "Rule"},
	reflect.TypeFor[Rule](): {"Ask", "Window", "Preapprove", "Standing", "Notify", "MaxPerDay", "Hours",
		"Strong"},
}

// zeroCompared zeros the fields in compared, in v and in each struct,
// pointer and map below it. v must be settable. Pointers and maps are
// copied first, so the configs themselves do not change.
func zeroCompared(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		names := compared[v.Type()]
		for i := range v.NumField() {
			f := v.Field(i)
			if !f.CanSet() {
				continue // an unexported field: DeepEqual compares it
			}
			if slices.Contains(names, v.Type().Field(i).Name) {
				f.SetZero()
			} else {
				zeroCompared(f)
			}
		}
	case reflect.Pointer:
		if !v.IsNil() {
			c := reflect.New(v.Type().Elem())
			c.Elem().Set(v.Elem())
			zeroCompared(c.Elem())
			v.Set(c)
		}
	case reflect.Map:
		if !v.IsNil() {
			m := reflect.MakeMapWithSize(v.Type(), v.Len())
			for it := v.MapRange(); it.Next(); {
				c := reflect.New(v.Type().Elem()).Elem()
				c.Set(it.Value())
				zeroCompared(c)
				m.SetMapIndex(it.Key(), c)
			}
			v.Set(m)
		}
	}
}

// common returns copies of a and b with only the names that both have.
// A name that only one has is a new or a removed section, compared above.
func common[V any](a, b map[string]V) (map[string]V, map[string]V) {
	x, y := make(map[string]V), make(map[string]V)
	for name, v := range a {
		if w, ok := b[name]; ok {
			x[name], y[name] = v, w
		}
	}
	return x, y
}

// strongRows returns the rows with the warning text (strongRow).
func strongRows(rows map[string]Row, text string) map[string]Row {
	for c, r := range rows {
		rows[c] = strongRow(r, text)
	}
	return rows
}

// strongLogins compares the logins that are strong only because another
// section with their item is: a change there changes them, with no line of
// their own section. An item that has its own rule now has its line already.
func (d *differ) strongLogins(name, what string, o, n Logins) {
	for _, id := range sortedUnion(o.StrongItems, n.StrongItems) {
		_, own := n.Items[id]
		was, is := o.StrongItems[id], n.StrongItems[id]
		if was == is || own || strongText(n.Rule, n.Access) != "" {
			continue
		}
		login := what + ": login " + idText(id) + ", if its collection has it,"
		switch {
		case was == "":
			d.add("logins", name, false, "%s is now a strong key, as another section with this item is: warning %s, "+
				"and each approver taps twice for each request", login, q(is))
		case is == "":
			d.add("logins", name, true, "%s is NO LONGER a strong key (warning was %s): it has the rule of these logins again",
				login, q(was))
		default:
			d.add("logins", name, true, "%s has another warning of a strong key: changed from %s to %s", login, q(was), q(is))
		}
	}
}
