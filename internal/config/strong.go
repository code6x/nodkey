package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/code6x/nodkey/internal/claim"
)

// The key strong marks a secret, an SSH key, a project or a set of logins
// that can do much harm (DESIGN.md section 8, "Strong keys"): its text is
// the first line of each request, and each approver taps twice. It is part
// of the Rule: so a change of it ends grants at a reload, and config-diff
// shows it, as for the rest of the rule.

// MaxStrongText is the most characters of the text of strong.
const MaxStrongText = 100

// parseStrong checks the key strong of the section, for a section or a
// block with the rule r. It returns r with the text.
func parseStrong(section string, r Rule, text *string) (Rule, error) {
	if text == nil {
		return r, nil
	}
	if *text == "" || claim.Line(*text, MaxStrongText) != *text {
		return Rule{}, fmt.Errorf("%s: must be a text of 1 to %d characters on one line, with no control character; it is "+
			"the warning that the phone shows, such as \"Can change access for the whole account\"",
			place(section, "strong"), MaxStrongText)
	}
	r.Strong = *text
	if err := checkStrong(r); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", place(section, "strong"), err)
	}
	return r, nil
}

// checkStrong reports what in the rule r cannot go with strong: anything
// that gives the secret without two taps for each request.
func checkStrong(r Rule) error {
	key := ""
	switch {
	case r.Strong == "":
		return nil
	case r.Ask != AskAlways:
		return fmt.Errorf(`a strong key needs ask = "always", and here ask is %q; change ask, or remove strong `+
			`(DESIGN.md section 8, "Strong keys")`, r.Ask)
	case r.Preapprove:
		key = "preapprove"
	case r.Standing:
		key = "standing"
	default:
		return nil
	}
	return fmt.Errorf(`a strong key is approved for each request, never ahead of time; remove %s = true, or remove strong `+
		`(DESIGN.md section 8, "Strong keys")`, key)
}

// asStrong returns the rule for a secret with the rule r that another part
// of the config marks as strong with text: ask each time, nothing ahead of
// time. A rule that is strong already keeps its own text.
func (r Rule) asStrong(text string) Rule {
	if text == "" || r.Strong != "" {
		return r
	}
	return Rule{Ask: AskAlways, Strong: text}
}

// strongText returns the text of the first strong rule of a section: of
// the section itself, or of a block that it lists.
func strongText(rule Rule, blocks []Access) string {
	if rule.Strong != "" {
		return rule.Strong
	}
	for _, a := range blocks {
		if a.Rule.Strong != "" {
			return a.Rule.Strong
		}
	}
	return ""
}

// itemOf names the item of the secret s in its store. Two sections with
// one item reach the same secret. The store does not count, as for "never"
// rules: an ID is unique, and two [store.*] sections can reach one account.
// Another field of the item counts as the same.
func (b *Broker) itemOf(s Secret) string {
	if b.Stores[s.Store].Type == StoreInfisical {
		return infisicalKey(s)
	}
	if st := b.Stores[s.Store]; st.Type == StoreSOPS || st.Type == StoreCommand {
		return toolItem(s, st)
	}
	return strings.ToLower(s.ID)
}

// spreadStrong gives each section that reaches the item of a strong
// section the same warning: a second [secret.*] section, a [logins.*] item
// with its own rule, and any login that is found with that ID. A section
// whose rule does not go with strong is an error. RuleFor does it for a
// project. It runs once, after every section is read.
func (b *Broker) spreadStrong() error {
	type source struct{ section, text string }
	strong := make(map[string][]source) // by item
	logins := make(map[string]string)   // the strong items that a collection can hold, by ID
	add := func(item, section, text string) {
		if text != "" {
			strong[item] = append(strong[item], source{section, text})
		}
	}
	any := false
	for _, r := range b.Table() {
		any = any || r.Rule.Strong != ""
	}
	for _, a := range b.Access {
		any = any || a.Rule.Strong != ""
	}
	if !any {
		return nil
	}
	if b.Ntfy != nil {
		// ntfy cannot change the buttons of a message that is out, so it
		// has no second tap.
		return errors.New("strong and [ntfy]: a strong key needs a second tap, which only the [telegram] channel has; " +
			`use [telegram], or remove strong (DESIGN.md section 8, "Strong keys")`)
	}
	if err := b.spreadBlocks(); err != nil {
		return err
	}
	for _, n := range slices.Sorted(maps.Keys(b.Secrets)) {
		s := b.Secrets[n]
		if text := strongText(s.Rule, s.Access); text != "" && b.Stores[s.Store].Type == StoreBW {
			logins[strings.ToLower(s.ID)] = text
		}
		add(b.itemOf(s), sectionName("secret", n), strongText(s.Rule, s.Access))
	}
	for _, n := range slices.Sorted(maps.Keys(b.Logins)) {
		for _, id := range slices.Sorted(maps.Keys(b.Logins[n].Items)) {
			it := b.Logins[n].Items[id]
			text := strongText(it.Rule, it.Access)
			if text == "" {
				// The item gets the text of its section (below), so it is
				// as strong for another section with its ID.
				text = strongText(b.Logins[n].Rule, b.Logins[n].Access)
			}
			add(id, sectionName("logins", n)+" item "+id, text)
			if text != "" {
				logins[id] = text
			}
		}
	}
	// from returns the first other section that marks the item as strong.
	from := func(item, section string) (source, bool) {
		for _, s := range strong[item] {
			if s.section != section {
				return s, true
			}
		}
		return source{}, false
	}
	for _, n := range slices.Sorted(maps.Keys(b.Secrets)) {
		s, sec := b.Secrets[n], sectionName("secret", n)
		src, ok := from(b.itemOf(s), sec)
		if !ok {
			continue
		}
		var err error
		if s.Rule, s.Access, err = spreadTo(sec, s.Rule, s.Access, src.section, src.text); err != nil {
			return err
		}
		b.Secrets[n] = s
	}
	for _, n := range slices.Sorted(maps.Keys(b.Logins)) {
		l, sec := b.Logins[n], sectionName("logins", n)
		for _, id := range slices.Sorted(maps.Keys(l.Items)) {
			it, isec := l.Items[id], sec+" item "+id
			src, ok := from(id, isec)
			if text := strongText(l.Rule, l.Access); !ok && text != "" {
				src, ok = source{sec, text}, true
			}
			if !ok {
				continue
			}
			var err error
			if it.Rule, it.Access, err = spreadTo(isec, it.Rule, it.Access, src.section, src.text); err != nil {
				return err
			}
			l.Items[id] = it
		}
		if len(logins) > 0 {
			l.StrongItems = logins
		}
		b.Logins[n] = l
	}
	return nil
}

// spreadTo gives the rules of the section the warning text of the section
// from, when they have none. Each rule must allow it.
func spreadTo(section string, rule Rule, blocks []Access, from, text string) (Rule, []Access, error) {
	set := func(r Rule, where string) (Rule, error) {
		if r.Strong != "" {
			return r, nil
		}
		r.Strong = text
		if err := checkStrong(r); err != nil {
			return Rule{}, fmt.Errorf("%s: %s is marked as strong, and this rule gives the same secret: %w", where, from, err)
		}
		return r, nil
	}
	var err error
	if len(blocks) == 0 {
		rule, err = set(rule, section)
		return rule, nil, err
	}
	blocks = slices.Clone(blocks)
	for i := range blocks {
		if blocks[i].Rule, err = set(blocks[i].Rule, section+" (access "+blocks[i].Name+")"); err != nil {
			return Rule{}, nil, err
		}
	}
	return rule, blocks, nil
}

// spreadBlocks gives each block of a section the warning when one of its
// blocks has it: the key is as strong for each client.
func (b *Broker) spreadBlocks() error {
	blocks := func(section string, access []Access) ([]Access, error) {
		i := slices.IndexFunc(access, func(a Access) bool { return a.Rule.Strong != "" })
		if i < 0 {
			return access, nil
		}
		_, access, err := spreadTo(section, Rule{}, access, sectionName("access", access[i].Name), access[i].Rule.Strong)
		return access, err
	}
	var err error
	for _, n := range slices.Sorted(maps.Keys(b.Secrets)) {
		s := b.Secrets[n]
		if s.Access, err = blocks(sectionName("secret", n), s.Access); err != nil {
			return err
		}
		b.Secrets[n] = s
	}
	for _, n := range slices.Sorted(maps.Keys(b.Keys)) {
		k := b.Keys[n]
		if k.Access, err = blocks(sectionName("key", n), k.Access); err != nil {
			return err
		}
		b.Keys[n] = k
	}
	for _, n := range slices.Sorted(maps.Keys(b.Projects)) {
		p := b.Projects[n]
		if p.Access, err = blocks(sectionName("project", n), p.Access); err != nil {
			return err
		}
		b.Projects[n] = p
	}
	for _, n := range slices.Sorted(maps.Keys(b.Logins)) {
		l := b.Logins[n]
		if l.Access, err = blocks(sectionName("logins", n), l.Access); err != nil {
			return err
		}
		for _, id := range slices.Sorted(maps.Keys(l.Items)) {
			it := l.Items[id]
			if it.Access, err = blocks(sectionName("logins", n)+" item "+id, it.Access); err != nil {
				return err
			}
			l.Items[id] = it
		}
		b.Logins[n] = l
	}
	return nil
}

// strongRow returns the row r with the warning text, when it is not "" and
// r has none.
func strongRow(r Row, text string) Row {
	r.Rule = r.Rule.asStrong(text)
	return r
}

// strongLogins returns the warnings of the logins that another section marks
// as strong, by item ID. Every [logins.*] section has the same ones.
func (b *Broker) strongLogins() map[string]string {
	for _, l := range b.Logins {
		return l.StrongItems
	}
	return nil
}
