package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// MigrateHeader is the first lines of the output of Migrate.
const MigrateHeader = `# The broker config with [access.*] blocks, made by "sealtap broker config-migrate".
# It gives the same rows (client, section, rule) as the old config. Check it with
# "sealtap broker config-diff OLD NEW": it must list no line with a warning sign;
# each row only moves to a block ("now through access ...").
# The comments and the order of the old file are not kept.
`

// Migrate returns the broker config at path in the form with [access.*]
// blocks (DESIGN.md section 8, "Access blocks"): each section in the old
// form gets access = [...] in place of its clients and its rule keys, and
// one block is made for each (clients, rule) pair that is the same in
// several sections. It changes no file. The config must pass ReadBroker
// first, so the output gives the same rows; block names are made from the
// clients and the ask, such as "laptop-always".
func Migrate(path string) ([]byte, error) {
	cfg, err := ReadBroker(path)
	if err != nil {
		return nil, err
	}
	data, err := ReadConfigFile(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, tomlError(err))
	}
	m := &migrator{cfg: cfg, names: make(map[string]bool), blocks: make(map[string]map[string]any)}
	for n := range cfg.Access {
		m.names[n] = true
	}
	access, _ := raw["access"].(map[string]any)
	if access == nil {
		access = make(map[string]any)
	}
	for _, kind := range []string{"secret", "key", "project", "logins"} {
		secs, _ := raw[kind].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(secs)) {
			sec, ok := secs[name].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("config %s: %s: is not a table", path, sectionName(kind, name))
			}
			clients, rule, err := m.oldForm(kind, name, "")
			if err != nil {
				return nil, fmt.Errorf("config %s: %w", path, err)
			}
			if clients != nil {
				m.move(sec, clients, rule)
			}
			if kind != "logins" {
				continue
			}
			items, err := tableArray(sec["items"])
			if err != nil {
				return nil, fmt.Errorf("config %s: %s items: %w", path, sectionName(kind, name), err)
			}
			for _, it := range items {
				id, _ := it["id"].(string)
				clients, rule, err := m.oldForm(kind, name, strings.ToLower(id))
				if err != nil {
					return nil, fmt.Errorf("config %s: %w", path, err)
				}
				if clients != nil {
					m.move(it, clients, rule)
				}
			}
		}
	}
	for n, b := range m.blocks {
		access[n] = b
	}
	if len(access) > 0 {
		raw["access"] = access
	}
	var out bytes.Buffer
	out.WriteString(MigrateHeader)
	enc := toml.NewEncoder(&out)
	enc.Indent = ""
	if err := enc.Encode(raw); err != nil {
		return nil, fmt.Errorf("config %s: the new config cannot be written: %w", path, err)
	}
	return out.Bytes(), nil
}

// tableArray returns the tables of an array of tables, in both forms that
// the TOML decoder gives: [[x.items]] and items = [{...}]. The maps are
// the ones in v, so a change of them changes v. nil is no array.
func tableArray(v any) ([]map[string]any, error) {
	switch a := v.(type) {
	case nil:
		return nil, nil
	case []map[string]any:
		return a, nil
	case []any:
		out := make([]map[string]any, 0, len(a))
		for _, e := range a {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, errors.New("must be tables, one for each item")
			}
			out = append(out, m)
		}
		return out, nil
	}
	return nil, errors.New("must be tables, one for each item")
}

type migrator struct {
	cfg    *Broker
	names  map[string]bool           // block names in use
	blocks map[string]map[string]any // the new blocks, as they are written
	made   []Access                  // the new blocks, to find a block again
}

// oldForm returns the clients and the rule of a section in the old form,
// or nil clients for a section with access = [...].
func (m *migrator) oldForm(kind, name, item string) ([]string, Rule, error) {
	var clients []string
	var rule Rule
	var blocks []Access
	found := true
	switch kind {
	case "secret":
		s, ok := m.cfg.Secrets[name]
		clients, rule, blocks, found = s.Clients, s.Rule, s.Access, ok
	case "key":
		k, ok := m.cfg.Keys[name]
		clients, rule, blocks, found = k.Clients, k.Rule, k.Access, ok
	case "project":
		p, ok := m.cfg.Projects[name]
		clients, rule, blocks, found = p.Clients, p.Rule, p.Access, ok
	case "logins":
		l, ok := m.cfg.Logins[name]
		clients, rule, blocks, found = l.Clients, l.Rule, l.Access, ok
		if ok && item != "" {
			it, has := l.Items[item]
			clients, rule, blocks, found = it.Clients, it.Rule, it.Access, has
		}
	}
	if !found {
		return nil, Rule{}, errors.New(sectionName(kind, name) + ": is not in the checked config; " +
			"run sealtap broker check, and report a bug if it passes")
	}
	if len(blocks) > 0 {
		return nil, Rule{}, nil
	}
	return clients, rule, nil
}

// move replaces the clients and the rule keys of sec by access = [NAME],
// with the block of the same clients and rule, made once.
func (m *migrator) move(sec map[string]any, clients []string, rule Rule) {
	for _, k := range []string{"clients", "ask", "window", "preapprove", "standing", "strong", "notify", "max_per_day", "hours"} {
		delete(sec, k)
	}
	sorted := slices.Sorted(slices.Values(clients))
	for _, a := range m.made {
		if slices.Equal(a.Clients, sorted) && reflect.DeepEqual(a.Rule, rule) {
			sec["access"] = []string{a.Name}
			return
		}
	}
	name := m.newName(sorted, rule.Ask)
	m.names[name] = true
	m.made = append(m.made, Access{Name: name, Clients: sorted, Rule: rule})
	block := ruleTable(rule)
	block["clients"] = sorted
	m.blocks[name] = block
	sec["access"] = []string{name}
}

// newName makes a block name from the clients and the ask, such as
// "laptop-always", that no other block has and that follows the name rule.
func (m *migrator) newName(clients []string, ask Ask) string {
	base := strings.Join(clients, "-") + "-" + string(ask)
	if len(base) > MaxNameLen-4 || !namePattern.MatchString(base) {
		base = "access-" + string(ask)
	}
	name := base
	for i := 2; m.names[name]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

// ruleTable returns the rule keys of r as parseRule reads them.
func ruleTable(r Rule) map[string]any {
	t := map[string]any{"ask": string(r.Ask)}
	if r.Ask == AskWindow {
		t["window"] = formatDuration(r.Window)
	}
	if r.Preapprove {
		t["preapprove"] = true
	}
	if r.Standing {
		t["standing"] = true
	}
	if r.Strong != "" {
		t["strong"] = r.Strong
	}
	if r.Ask != AskNever {
		return t
	}
	if !r.Notify {
		t["notify"] = false
	}
	if r.MaxPerDay > 0 {
		t["max_per_day"] = r.MaxPerDay
	}
	if r.Hours != nil {
		clock := func(d time.Duration) string {
			return fmt.Sprintf("%02d:%02d", int(d/time.Hour), int(d%time.Hour/time.Minute))
		}
		t["hours"] = clock(r.Hours.From) + "-" + clock(r.Hours.To)
	}
	return t
}
