package config

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// Access is an [access.NAME] section: a set of clients and one rule
// (DESIGN.md section 8, "Access blocks"). A [secret.*], [key.*],
// [project.*] or [logins.*] section, or a logins item, lists the blocks
// it allows with access = [...]. A Row carries the block, so its
// approvers reach the approval core with it.
type Access struct {
	Name    string
	Clients []string // the names in Broker.Clients, at least one
	Rule    Rule
	// Approvers are the user IDs of the approvers of the block, from
	// approvers = [...], in the order of [telegram] user_ids. nil means
	// every approver of the broker (DESIGN.md section 7, "Approvers of a
	// block").
	Approvers []int64
	// RequestChatID is the Telegram supergroup of request_chat_id: the
	// part of a request for this block goes there as one message, in
	// place of private chats (DESIGN.md section 7, "A group chat for a
	// block"). 0 means private chats.
	RequestChatID int64
	// RequiredApprovals is required_approvals: the block's part of a
	// request needs taps by this many different approvers (DESIGN.md
	// section 7, "N of M approvals"). 0 means the key is not set: one tap.
	RequiredApprovals int
}

type accessSection struct {
	Clients           []string `toml:"clients"`
	Approvers         *[]any   `toml:"approvers"`
	RequestChatID     *int64   `toml:"request_chat_id"`
	RequiredApprovals *int64   `toml:"required_approvals"`
	ruleKeys
}

// Row is one row of the access table: what one client may do with one
// section, or with one item of a [logins.*] section. The approval core
// decides with the row, and checks its rule again.
type Row struct {
	Client string
	// Access is the name of the [access.*] block of the row, or "" for a
	// section in the old form (clients and the rule keys on the section).
	Access string
	// Clients are the clients of the block, or of the section in the old
	// form. A "never" rule must have exactly one, the row's client.
	Clients []string
	Rule    Rule
	// Approvers are the user IDs of the block's approvers, in the order
	// of [telegram] user_ids, or nil for every approver of the broker:
	// the old form, or a block without approvers.
	Approvers []int64
	// RequestChatID is the block's request_chat_id, or 0.
	RequestChatID int64
	// RequiredApprovals is the block's required_approvals, or 0 when it
	// is not set. Use Need.
	RequiredApprovals int
}

// Need returns the number of different approvers whose taps the row's
// part of a request needs: required_approvals, and 1 without it.
func (r Row) Need() int { return max(r.RequiredApprovals, 1) }

// FromBlock reports whether the row comes from an [access.*] block.
func (r Row) FromBlock() bool { return r.Access != "" }

// rowOf returns the row of client for a section with the clients and the
// rule of the old form, or the blocks of access = [...]. A section has
// one form only; one with both, a client in two blocks, or a block with
// no name gives no row: LoadBroker refuses such a config, so the request
// is denied (fail closed).
func rowOf(clients []string, rule Rule, blocks []Access, client string) (Row, bool) {
	if client == "" {
		return Row{}, false
	}
	if len(blocks) == 0 {
		if !slices.Contains(clients, client) {
			return Row{}, false
		}
		return Row{Client: client, Clients: clients, Rule: rule}, true
	}
	if len(clients) > 0 {
		return Row{}, false
	}
	var row Row
	found := false
	for _, a := range blocks {
		if a.Name == "" {
			return Row{}, false
		}
		if !slices.Contains(a.Clients, client) {
			continue
		}
		if found {
			return Row{}, false // one block per client per section
		}
		row, found = Row{Client: client, Access: a.Name, Clients: a.Clients, Rule: a.Rule,
			Approvers: a.Approvers, RequestChatID: a.RequestChatID, RequiredApprovals: a.RequiredApprovals}, true
	}
	return row, found
}

// rowsOf returns every row of a section, by client.
func rowsOf(clients []string, rule Rule, blocks []Access) map[string]Row {
	rows := make(map[string]Row)
	all := slices.Clone(clients)
	for _, a := range blocks {
		all = append(all, a.Clients...)
	}
	for _, c := range all {
		if r, ok := rowOf(clients, rule, blocks, c); ok {
			rows[c] = r
		}
	}
	return rows
}

// Row returns the row of client for the secret.
func (s Secret) Row(client string) (Row, bool) { return rowOf(s.Clients, s.Rule, s.Access, client) }

// Rows returns the rows of the secret, by client.
func (s Secret) Rows() map[string]Row { return rowsOf(s.Clients, s.Rule, s.Access) }

// Row returns the row of client for the SSH key.
func (k Key) Row(client string) (Row, bool) { return rowOf(k.Clients, k.Rule, k.Access, client) }

// Rows returns the rows of the key, by client.
func (k Key) Rows() map[string]Row { return rowsOf(k.Clients, k.Rule, k.Access) }

// Row returns the row of client for the project's own rule.
func (p Project) Row(client string) (Row, bool) { return rowOf(p.Clients, p.Rule, p.Access, client) }

// Rows returns the rows of the project's own rule, by client.
func (p Project) Rows() map[string]Row { return rowsOf(p.Clients, p.Rule, p.Access) }

// Row returns the row of client for one secret of a project: the row of
// the [secret.*] entry when one wins, or else the project's.
func (r ProjectRule) Row(client string) (Row, bool) {
	row, ok := rowOf(r.Clients, r.Rule, r.Access, client)
	// The client gets the warning of its own block of the project. A client
	// with no row there gets the first one.
	text := strongText(r.project.Rule, r.project.Access)
	if pr, found := rowOf(r.project.Clients, r.project.Rule, r.project.Access, client); found && pr.Rule.Strong != "" {
		text = pr.Rule.Strong
	}
	return strongRow(row, text), ok
}

// Row returns the row of client for the logins section's own rule.
func (l Logins) Row(client string) (Row, bool) { return rowOf(l.Clients, l.Rule, l.Access, client) }

// Rows returns the rows of the logins section's own rule, by client.
func (l Logins) Rows() map[string]Row { return rowsOf(l.Clients, l.Rule, l.Access) }

// Row returns the row of client for the logins item.
func (it LoginItemRule) Row(client string) (Row, bool) {
	return rowOf(it.Clients, it.Rule, it.Access, client)
}

// Rows returns the rows of the logins item, by client.
func (it LoginItemRule) Rows() map[string]Row { return rowsOf(it.Clients, it.Rule, it.Access) }

// RowFor returns the row of client for the login item id: the item's own
// rows when it has its own rule or access, else the section's. Nothing
// is merged (DESIGN.md section 21.2). An id that is not a UUID gives no
// row, as in RuleFor.
func (l Logins) RowFor(id, client string) (Row, bool) {
	if !uuidPattern.MatchString(id) {
		return Row{}, false
	}
	if it, found := l.Items[strings.ToLower(id)]; found {
		return it.Row(client)
	}
	row, ok := l.Row(client)
	return strongRow(row, l.StrongItems[strings.ToLower(id)]), ok
}

// SameRow reports whether two rows allow the same: the same client, the
// same block, the same rule, the same approvers, the same request chat
// and the same number of approvals (Need). Other clients of the
// block do not count; for "never", each row must have exactly one client,
// which is checked where the row is used.
func SameRow(a, b Row) bool {
	return a.Client == b.Client && a.Access == b.Access && reflect.DeepEqual(a.Rule, b.Rule) &&
		slices.Equal(a.Approvers, b.Approvers) && a.RequestChatID == b.RequestChatID && a.Need() == b.Need()
}

// TableRow is a Row with the section it belongs to.
type TableRow struct {
	// Section is the section as it is written, such as "[secret.crm-read]",
	// or for a logins item "[logins.NAME] item ID".
	Section string
	Row
}

// Table returns the access table of the config: one row per (client,
// section), and per (client, logins item) for an item with its own rule,
// sorted by section and client. config-diff and the migrate command
// compare it; the approval core finds each row with the Row methods.
func (b *Broker) Table() []TableRow {
	var t []TableRow
	add := func(section string, rows map[string]Row) {
		for _, c := range slices.Sorted(maps.Keys(rows)) {
			t = append(t, TableRow{Section: section, Row: rows[c]})
		}
	}
	for _, n := range slices.Sorted(maps.Keys(b.Secrets)) {
		add(sectionName("secret", n), b.Secrets[n].Rows())
	}
	for _, n := range slices.Sorted(maps.Keys(b.Keys)) {
		add(sectionName("key", n), b.Keys[n].Rows())
	}
	for _, n := range slices.Sorted(maps.Keys(b.Projects)) {
		add(sectionName("project", n), b.Projects[n].Rows())
	}
	for _, n := range slices.Sorted(maps.Keys(b.Logins)) {
		l := b.Logins[n]
		add(sectionName("logins", n), l.Rows())
		for _, id := range slices.Sorted(maps.Keys(l.Items)) {
			add(sectionName("logins", n)+" item "+id, l.Items[id].Rows())
		}
	}
	return t
}

// Warnings returns the warnings of the config, one line each: each
// section in the old form, which is deprecated (DESIGN.md section 8,
// "Access blocks"), and each [access.*] block that no section lists. The
// broker logs them at start and at reload; sealtap doctor shows them.
func (b *Broker) Warnings() []string {
	var w []string
	used := b.usedAccess()
	old := func(section string, blocks []Access) {
		if len(blocks) == 0 {
			w = append(w, section+": clients and the rule keys on the section are deprecated; "+
				`move them to an [access.*] block, and list it with access = [...]; "sealtap broker config-migrate" `+
				`prints the config with blocks (docs/setup.md, "Move to access blocks")`)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(b.Secrets)) {
		old(sectionName("secret", n), b.Secrets[n].Access)
	}
	for _, n := range slices.Sorted(maps.Keys(b.Keys)) {
		old(sectionName("key", n), b.Keys[n].Access)
	}
	for _, n := range slices.Sorted(maps.Keys(b.Projects)) {
		old(sectionName("project", n), b.Projects[n].Access)
	}
	for _, n := range slices.Sorted(maps.Keys(b.Logins)) {
		l := b.Logins[n]
		old(sectionName("logins", n), l.Access)
		for _, id := range slices.Sorted(maps.Keys(l.Items)) {
			old(sectionName("logins", n)+" item "+id, l.Items[id].Access)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(b.Access)) {
		if !used[n] {
			w = append(w, sectionName("access", n)+": no section lists this block in access = [...]; "+
				"list it, or remove the block")
		}
	}
	return w
}

// usedAccess returns the names of the [access.*] blocks that a section or
// an item of [logins.*] lists. Another block gives and limits nothing.
func (b *Broker) usedAccess() map[string]bool {
	used := make(map[string]bool)
	add := func(blocks []Access) {
		for _, a := range blocks {
			used[a.Name] = true
		}
	}
	for _, s := range b.Secrets {
		add(s.Access)
	}
	for _, k := range b.Keys {
		add(k.Access)
	}
	for _, p := range b.Projects {
		add(p.Access)
	}
	for _, l := range b.Logins {
		add(l.Access)
		for _, it := range l.Items {
			add(it.Access)
		}
	}
	return used
}

// addAccess checks the [access.*] sections and adds them to b.Access.
func (b *Broker) addAccess(m map[string]accessSection) error {
	for _, name := range slices.Sorted(maps.Keys(m)) {
		if err := checkName("access", name); err != nil {
			return err
		}
		sec := sectionName("access", name)
		s := m[name]
		clients, err := b.clientList(sec, s.Clients)
		if err != nil {
			return err
		}
		rule, err := parseRule(sec, s.ruleKeys)
		if err != nil {
			return err
		}
		if rule.Ask == AskNever && len(clients) != 1 {
			return fmt.Errorf(`%s: ask = "never" needs exactly one client (DESIGN.md section 12)`, place(sec, "clients"))
		}
		approvers, err := b.blockApprovers(sec, s.Approvers)
		if err != nil {
			return err
		}
		chat, err := b.requestChat(sec, s.RequestChatID)
		if err != nil {
			return err
		}
		need, err := b.requiredApprovals(sec, s.RequiredApprovals, approvers)
		if err != nil {
			return err
		}
		b.Access[name] = Access{Name: name, Clients: clients, Rule: rule, Approvers: approvers, RequestChatID: chat,
			RequiredApprovals: need}
	}
	return nil
}

// requiredApprovals checks the required_approvals key of an [access.*]
// block: the channel is Telegram, and N is at least 1 and at most the
// number of the block's approvers (every approver of the broker when the
// block has no approvers). It returns 0 when the key is not in the file.
// A reload whose [telegram] user_ids leave fewer approvers than N fails
// here, so the broker keeps its config.
func (b *Broker) requiredApprovals(sec string, n *int64, approvers []int64) (int, error) {
	if n == nil {
		return 0, nil
	}
	at := place(sec, "required_approvals")
	if b.Ntfy != nil {
		return 0, fmt.Errorf("%s: needs [telegram]; ntfy cannot tell who tapped, so it cannot count different "+
			"approvers; remove required_approvals (docs/setup.md, \"N of M approvals\")", at)
	}
	if *n < 1 {
		return 0, fmt.Errorf("%s: is %d; it must be at least 1, the number of different approvers whose taps "+
			"a request needs (docs/setup.md, \"N of M approvals\")", at, *n)
	}
	count := len(approvers)
	who := "the block's approvers"
	if approvers == nil {
		count = len(b.Telegram.Approvers())
		who = "the approvers in [telegram] user_ids"
	}
	if *n > int64(count) {
		return 0, fmt.Errorf("%s: is %d, but %s are only %d, so no request could pass; "+
			"make it %d or less, or add approvers (docs/setup.md, \"N of M approvals\")", at, *n, who, count, count)
	}
	if *n == 1 {
		return 0, nil // the same as no key, so the two compare equal everywhere
	}
	return int(*n), nil
}

// Supergroup IDs: Telegram gives a supergroup the chat ID -100 followed
// by its own number, so every such ID is below minSupergroup. maxChatID
// bounds IDs to the 52 bits that Telegram promises.
const (
	minSupergroup = -1_000_000_000_000
	maxChatID     = 1<<52 - 1
)

// IsSupergroupID reports whether id has the form of the chat ID of a
// Telegram supergroup.
func IsSupergroupID(id int64) bool { return id < minSupergroup && id >= -maxChatID }

// requestChat checks the request_chat_id key of an [access.*] block: the
// channel is Telegram, and the ID has the form of a supergroup. The
// broker also asks Telegram (getChat) at start and at reload. It returns
// 0 when the key is not in the file.
func (b *Broker) requestChat(sec string, id *int64) (int64, error) {
	if id == nil {
		return 0, nil
	}
	at := place(sec, "request_chat_id")
	if b.Ntfy != nil {
		return 0, fmt.Errorf("%s: needs [telegram]; ntfy cannot tell who tapped, so remove request_chat_id "+
			"(docs/setup.md, \"A group chat for a block\")", at)
	}
	if !IsSupergroupID(*id) {
		return 0, fmt.Errorf("%s: %d is not the chat ID of a supergroup; a supergroup ID starts with -100, "+
			"such as -1001234567890 (docs/setup.md, \"A group chat for a block\")", at, *id)
	}
	return *id, nil
}

// RequestChats returns the request_chat_id of each [access.*] block that
// has one, by block name. The broker checks each with Telegram (getChat)
// at start and at reload.
func (b *Broker) RequestChats() map[string]int64 {
	out := make(map[string]int64)
	for n, a := range b.Access {
		if a.RequestChatID != 0 {
			out[n] = a.RequestChatID
		}
	}
	return out
}

// blockApprovers checks the approvers key of an [access.*] block: each
// item is a name from [telegram] names or a user ID from user_ids, the
// list is not empty, no person is listed twice, and the channel is
// Telegram. It returns the user IDs in the order of user_ids, so two
// lists of the same people are equal; nil when the key is not in the
// file.
func (b *Broker) blockApprovers(sec string, list *[]any) ([]int64, error) {
	if list == nil {
		return nil, nil
	}
	at := place(sec, "approvers")
	if b.Ntfy != nil {
		return nil, fmt.Errorf("%s: needs [telegram]; ntfy has one topic for every approver, so remove approvers "+
			"(docs/setup.md, \"Approvers of a block\")", at)
	}
	if len(*list) == 0 {
		return nil, fmt.Errorf("%s: is empty; list the names from [telegram] names, or the user IDs from "+
			"[telegram] user_ids, of the people who approve this block, or remove approvers for every approver", at)
	}
	all := b.Telegram.Approvers()
	chosen := make(map[int64]bool, len(*list))
	for i, v := range *list {
		id, ok := b.approverOf(v)
		if !ok {
			return nil, fmt.Errorf("%s: item %d is not a name from [telegram] names or a user ID from "+
				"[telegram] user_ids; use one of them", at, i+1)
		}
		if chosen[id] {
			return nil, fmt.Errorf("%s: item %d names approver %s again; list each person once", at, i+1,
				b.Telegram.ApproverName(id))
		}
		chosen[id] = true
	}
	ids := make([]int64, 0, len(chosen))
	for _, id := range all {
		if chosen[id] {
			ids = append(ids, id)
		}
	}
	if len(ids) == len(all) {
		// Every approver of the broker: the same as no approvers key, so
		// such a block and one without the key never split a request.
		return nil, nil
	}
	return ids, nil
}

// approverOf returns the user ID of one item of approvers = [...]: a
// name from [telegram] names, or a user ID from user_ids.
func (b *Broker) approverOf(v any) (int64, bool) {
	all := b.Telegram.Approvers()
	switch x := v.(type) {
	case int64:
		return x, x > 0 && slices.Contains(all, x)
	case string:
		if b.Telegram.List == nil {
			return 0, false
		}
		for _, id := range all {
			if n, ok := b.Telegram.List.Names[id]; ok && n == x {
				return id, true
			}
		}
	}
	return 0, false
}

// firstRuleKey returns the first rule key that is in the file, or "".
func (k ruleKeys) firstRuleKey() string {
	switch {
	case k.Ask != "":
		return "ask"
	case k.Window != nil:
		return "window"
	case k.Preapprove != nil:
		return "preapprove"
	case k.Standing != nil:
		return "standing"
	case k.Notify != nil:
		return "notify"
	case k.MaxPerDay != nil:
		return "max_per_day"
	case k.Hours != nil:
		return "hours"
	}
	return ""
}

// accessList checks the access key of a section: the section has no
// clients and no rule keys, the list is not empty, each name is an
// [access.*] block, none is listed twice, and no client is in two of the
// blocks. It returns copies of the blocks, in the order of the list.
func (b *Broker) accessList(sec string, names []string, clients []string, k ruleKeys) ([]Access, error) {
	if clients != nil {
		return nil, fmt.Errorf("%s: a section has either access or clients and the rule keys, never both; "+
			"remove clients and list a block that has them", place(sec, "clients"))
	}
	if key := k.firstRuleKey(); key != "" {
		return nil, fmt.Errorf("%s: a section with access takes its rule from the blocks; "+
			"move %s to an [access.*] block", place(sec, key), key)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%s: is empty; list the [access.*] blocks that may use it", place(sec, "access"))
	}
	if err := checkList(sec, "access", names, "is not an [access.*] section", func(n string) bool {
		_, ok := b.Access[n]
		return ok
	}); err != nil {
		return nil, err
	}
	blocks := make([]Access, 0, len(names))
	in := make(map[string]string) // client -> block
	for i, n := range names {
		a := b.Access[n]
		for _, c := range a.Clients {
			if other, ok := in[c]; ok {
				return nil, fmt.Errorf("%s: item %d: client %s is also in %s; a client may be in one block "+
					"of a section only: remove it from one block, or list another block", place(sec, "access"), i+1,
					c, sectionName("access", other))
			}
			in[c] = n
		}
		blocks = append(blocks, Access{Name: a.Name, Clients: slices.Clone(a.Clients), Rule: a.Rule,
			Approvers: slices.Clone(a.Approvers), RequestChatID: a.RequestChatID, RequiredApprovals: a.RequiredApprovals})
	}
	return blocks, nil
}

// sectionRows reads the clients and the rule of a section in either form.
// access is nil when the file has no access key. In the old form it
// returns the clients and the rule; with access, the blocks.
func (b *Broker) sectionRows(sec string, clients []string, k ruleKeys, access *[]string) ([]string, Rule, []Access, error) {
	if access != nil {
		blocks, err := b.accessList(sec, *access, clients, k)
		if err != nil {
			return nil, Rule{}, nil, err
		}
		// strong may be on the section too: it marks the secret for every
		// block, and its text comes before that of a block.
		for i := range blocks {
			if blocks[i].Rule, err = parseStrong(sec, blocks[i].Rule, k.Strong); err != nil {
				return nil, Rule{}, nil, fmt.Errorf("%w; the rule is from %s", err, sectionName("access", blocks[i].Name))
			}
		}
		return nil, Rule{}, blocks, nil
	}
	// The old form keeps the errors of before, also for a missing clients.
	c, err := b.clientList(sec, clients)
	if err != nil {
		return nil, Rule{}, nil, err
	}
	rule, err := parseRule(sec, k)
	if err != nil {
		return nil, Rule{}, nil, err
	}
	return c, rule, nil, nil
}

// neverBlock returns the first block with ask = "never", or false.
func neverBlock(blocks []Access) (Access, bool) {
	for _, a := range blocks {
		if a.Rule.Ask == AskNever {
			return a, true
		}
	}
	return Access{}, false
}
