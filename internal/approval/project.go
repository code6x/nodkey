package approval

import (
	"slices"
	"strings"

	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// ProjectSecret is a secret of a [project.*] section that the broker has
// found for a name SECTION/KEY (DESIGN.md section 14, "Projects"): the
// broker read the key and the ID from "bws secret list". The core keeps
// grants per ID, not per name.
type ProjectSecret struct {
	Section string
	Key     string // the part KEY of the name: a key, or the secret's ID
	ID      string // a UUID in lower case
	// Shown is the secret's key in Bitwarden when the client asked by the
	// ID and the key follows the name rule; else "". The message shows
	// SECTION/Shown then.
	Shown string
}

// Name returns SECTION/KEY.
func (s ProjectSecret) Name() string { return s.Section + "/" + s.Key }

// projectRef returns the ref of the secret id of the project section.
func projectRef(section, id string) ref {
	return ref{project: true, name: section + "/" + strings.ToLower(id)}
}

// splitProjectRef returns the section and the ID of a project ref.
func splitProjectRef(r ref) (section, id string) {
	section, id, _ = strings.Cut(r.name, "/")
	return section, id
}

// idEnd returns the last 8 characters of a secret ID, which the message
// shows.
func idEnd(id string) string { return id[len(id)-8:] }

// text returns how a message shows r in a list of grants: the name of a
// [secret.*] section, or for a project secret the section and the end of
// the ID, such as "ci (project rule, ID …1a2b3c4d)".
func (r ref) text() string {
	if !r.project {
		return r.name
	}
	section, id := splitProjectRef(r)
	return section + " (project rule, ID …" + idEnd(id) + ")"
}

// secretItem returns the item, the row of the client of p and the text of
// the message for the secret name of a request of p. A name SECTION/KEY
// must be in projects, with the ID that the broker found. Its rule is the
// one of config.Broker.RuleFor: a [secret.*] entry with the same ID wins
// completely, and its grants are the entry's. ok is false when the name
// is not in the config, or not in projects, or has no clear rule, or the
// client has no row for it. The caller must check the row (validRow).
// A row from an [access.*] block is named in the text (DESIGN.md section
// 8, "Access blocks"); a row of the old form keeps the text of before.
func secretItem(p *pending, name string, projects map[string]ProjectSecret) (it item, row config.Row, label string, ok bool) {
	pn, isProject, valid := config.ParseSecretName(name)
	if !valid {
		return item{}, config.Row{}, "", false
	}
	if !isProject {
		s, known := p.cfg.Secrets[name]
		if !known {
			return item{}, config.Row{}, "", false
		}
		row, found := s.Row(p.client)
		if !found {
			return item{}, config.Row{}, "", false
		}
		label := name
		if row.FromBlock() {
			label += " (access " + row.Access + ")"
		}
		return item{ref: ref{name: name}, rule: row.Rule, access: row.Access, approvers: row.Approvers, chat: row.RequestChatID, need: row.Need()}, row, label, true
	}
	ps, found := projects[name]
	if !found || ps.Section != pn.Section || ps.Key != pn.Key || !loginItemPattern.MatchString(ps.ID) {
		return item{}, config.Row{}, "", false
	}
	pr, ok := p.cfg.RuleFor(ps.Section, ps.ID)
	if !ok {
		return item{}, config.Row{}, "", false
	}
	row, found = pr.Row(p.client)
	if !found {
		return item{}, config.Row{}, "", false
	}
	shown := name
	if ps.Shown != "" && config.ValidKey(ps.Shown) && !config.IsUUID(ps.Shown) {
		shown = ps.Section + "/" + ps.Shown
	}
	block := ""
	if row.FromBlock() {
		block = ", access " + row.Access
	}
	if pr.Entry != "" {
		return item{ref: ref{name: pr.Entry}, through: projectRef(ps.Section, ps.ID), rule: row.Rule, access: row.Access, approvers: row.Approvers, chat: row.RequestChatID, need: row.Need()}, row, shown + " (rule of secret " +
			pr.Entry + block + ", ID …" + idEnd(ps.ID) + ")", true
	}
	if row.Rule.Ask == config.AskNever {
		return item{}, config.Row{}, "", false // the config never allows it; check again
	}
	text := " (project rule, ID …"
	if row.FromBlock() {
		text = " (project " + ps.Section + block + ", ID …"
	}
	return item{ref: projectRef(ps.Section, ps.ID), rule: row.Rule, access: row.Access, approvers: row.Approvers, chat: row.RequestChatID, need: row.Need()}, row,
		shown + text + idEnd(ps.ID) + ")", true
}

// addSecret adds the secret of name, with its label, to p, and to the
// subject. A project secret adds its ID to the subject too. It reports
// false, and adds nothing, when another name of the request is the same
// secret already, such as an entry and SECTION/KEY with its ID: the
// request is denied.
func (p *pending) addSecret(name, label string, it item, projects map[string]ProjectSecret) bool {
	if slices.ContainsFunc(p.items, func(o item) bool { return o.ref == it.ref }) {
		return false
	}
	p.items = append(p.items, it)
	p.subject.Secrets = append(p.subject.Secrets, name)
	p.labels = append(p.labels, label)
	p.noteAccess(name, it.access)
	if ps, ok := projects[name]; ok && strings.Contains(name, "/") {
		p.subject.ProjectSecrets = append(p.subject.ProjectSecrets, audit.ProjectSecret{Name: name, ID: ps.ID})
	}
	return true
}

// keepsProject reports whether the config next still gives the project
// secret of r to client with the same rule as old.
func keepsProject(old, next *config.Broker, r ref, client string) bool {
	section, id := splitProjectRef(r)
	pr, ok := next.RuleFor(section, id)
	if !ok || pr.Entry != "" || !old.SameProjectSecret(next, section, id, client) {
		return false
	}
	_, found := pr.Row(client)
	return found
}
