package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"sealtap.dev/sealtap/internal/audit"
	"sealtap.dev/sealtap/internal/claim"
	"sealtap.dev/sealtap/internal/doctor"
)

// sealtap setup move moves an installed nodkey, the name of sealtap up to
// 0.15.x, to sealtap (DESIGN.md section 15, "The move from nodkey"). This
// file has the names, the mark file, the unit with the new names, and what
// sealtap setup broker, sealtap doctor broker and sealtap update need to
// know about a move. The move itself is in move_linux.go.

// The names of nodkey.
const (
	oldName      = "nodkey"
	oldBinary    = "/usr/local/bin/nodkey"
	oldEtc       = "/etc/nodkey"
	oldState     = "/var/lib/nodkey"
	oldUnit      = "nodkey.service"
	oldUnitPath  = "/etc/systemd/system/" + oldUnit
	oldUserUnit  = "nodkey-ssh-agent.service"
	newUserUnit  = "sealtap-ssh-agent.service"
	userUnitDir  = "/etc/systemd/user"
	userWantsDir = userUnitDir + "/default.target.wants"
	oldConfig    = oldEtc + "/broker.toml"
)

// moveDir is the folder of the move: the mark file and the copies of what
// it replaces.
const (
	moveDir  = "/var/lib/sealtap-move"
	moveMark = moveDir + "/state.json"
	keptDir  = moveDir + "/kept"
)

// docsMove is the section of the guide.
const docsMove = "docs/setup.md section 13, \"From nodkey to sealtap\""

// MoveEnv is what the move needs from the system, besides the other
// functions of Host.
type MoveEnv struct {
	// Journal returns the lines of the audit log in the journal of the
	// units, in the order of the journal. It fails when it cannot read all
	// of them.
	Journal func(units []string) ([]audit.JournalLine, error)
	// Processes returns every process of the machine.
	Processes func() ([]Process, error)
	// Installed returns what the program at path, which RootProgram
	// returned, prints with the argument version.
	Installed func(path string) (string, error)
	// Sleep waits between two looks at a unit.
	Sleep func(d time.Duration)
}

// Process is what the move needs to know about a process.
type Process struct {
	PID    int
	UID    uint32
	Start  uint64 // field 22 of /proc/PID/stat
	Exe    string // where /proc/PID/exe leads to
	Cgroup string // the content of /proc/PID/cgroup
}

// MoveOptions are the choices of the person who runs the move.
type MoveOptions struct {
	// Back undoes the move.
	Back bool
	// Accept are the heads of open lines of the journal that the person
	// accepts as known gaps (audit.VerifyJournal).
	Accept []audit.Anchor
}

// Refusal is one thing that stands in the way of a move.
type Refusal struct{ What, Fix string }

func (r Refusal) String() string { return r.What + "; fix: " + r.Fix }

// MoveRefused is the error of a move that changed nothing.
type MoveRefused []Refusal

func (r MoveRefused) Error() string {
	texts := make([]string, len(r))
	for i, x := range r {
		texts[i] = x.String()
	}
	return strings.Join(texts, "\n")
}

// MoveReport is what sealtap setup move --check found.
type MoveReport struct {
	State    string    // what this machine is, in one or more sentences
	Plan     []string  // what the move would do
	Refusals []Refusal // what stands in its way
	Notes    []string  // what the person must know, or do
	Next     string    // the next command
}

// Write writes the report. Control characters never reach w.
func (r MoveReport) Write(w io.Writer) error {
	var b strings.Builder
	line := func(format, text string) { fmt.Fprintf(&b, format+"\n", claim.Line(text, 2*maxText)) }
	line("%s", r.State)
	for i, p := range r.Plan {
		line(fmt.Sprintf("  %d. ", i+1)+"%s", p)
	}
	for _, x := range r.Refusals {
		line("refused: %s", x.What)
		line("    fix: %s", x.Fix)
	}
	for _, n := range r.Notes {
		line("note: %s", n)
	}
	line("%s", r.Next)
	_, err := io.WriteString(w, b.String())
	return err
}

// The kinds of a move: which machine it is.
const (
	kindBroker = "broker"
	kindClient = "client"
)

// The phases of a move.
const (
	phaseMove  = "move"  // it began, and stopped at Step
	phaseMoved = "moved" // it is done
	phaseBack  = "back"  // --back began, and stopped at Step
)

// moveFormat is the format of the mark file. A sealtap that does not know
// the format of a file does nothing.
const moveFormat = 1

// tempName is the start of the name of a file of the move that is half
// written.
const tempName = ".sealtap-move-"

// moveState is the content of the mark file. It holds no line of a unit: a
// unit can hold a proxy with a password.
//
// Step says where every change is: the steps before it are done, and the
// steps after it did not begin. Only what Step itself changes can be in
// between. This is the same on both ways.
type moveState struct {
	Format  int    `json:"format"`
	Kind    string `json:"kind"`
	Phase   string `json:"phase"`
	Step    string `json:"step,omitempty"`
	From    string `json:"from,omitempty"` // the version of nodkey
	Version string `json:"version"`        // the version of the sealtap that began
	// Temp is a random name for the files that are half written. Only a file
	// with this name is one of the move.
	Temp string `json:"temp"`

	// The unit before the move. Active is also true when a person started the
	// broker in the middle of the move.
	Enabled bool `json:"enabled,omitempty"`
	Active  bool `json:"active,omitempty"`
	// The user before the move.
	UID  uint32 `json:"uid,omitempty"`
	GID  uint32 `json:"gid,omitempty"`
	Home string `json:"home,omitempty"`
	// AuditLog is the path of the audit log in the config.
	AuditLog string `json:"audit_log,omitempty"`
	// Accept are the heads of --accept-open.
	Accept []string `json:"accept_open,omitempty"`
	// Settings has the SHA-256 of each setting of the unit that the move
	// compares, as the systemd of the version Systemd shows it. DropIns has
	// the SHA-256 of the drop-ins that it reads (see dropIns).
	Settings map[string][]string `json:"settings,omitempty"`
	Systemd  string              `json:"systemd,omitempty"`
	DropIns  map[string]string   `json:"drop_ins,omitempty"`
	// Changes are the files, the links and the folders of units that the move
	// changes, in its order.
	Changes []change `json:"changes,omitempty"`

	texts map[string]string // the new files, by the name of their copy
}

// change is one name in the file system that a step changes: what is there
// before the step, and after it.
type change struct {
	Step   string  `json:"step"`
	Path   string  `json:"path"`
	Before content `json:"before"`
	After  content `json:"after"`
}

// The kinds of a content.
const (
	isNothing = ""
	isFile    = "file"
	isLink    = "link"
	isFolder  = "folder"
)

// content is what is at a path. A file and a folder belong to root.
type content struct {
	Kind   string      `json:"kind,omitempty"`
	Target string      `json:"target,omitempty"` // of a link
	Mode   fs.FileMode `json:"mode,omitempty"`   // of a file or a folder
	GID    uint32      `json:"gid,omitempty"`    // of a file
	SHA256 string      `json:"sha256,omitempty"` // of a file
	Kept   string      `json:"kept,omitempty"`   // the name of the copy of a file in keptDir
}

// The errors of readMove.
var (
	// errNoMove: there is no mark file.
	errNoMove = errors.New("there is no move on this machine")
	// errMarkRead: there is one, and this user cannot read it.
	errMarkRead = errors.New("cannot read " + moveMark + ", which says whether the move from nodkey is finished; run this as root")
	// errMarkFormat: this sealtap does not know what it says.
	errMarkFormat = errors.New(moveMark + " is not a mark file of this version of sealtap; use the sealtap that began the move, " +
		"or a newer one, and see " + docsMove)
)

// readMove reads the mark file.
func (h *Host) readMove() (*moveState, error) {
	f, err := os.Open(h.Root + moveMark)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, errNoMove
	}
	if err != nil {
		return nil, errMarkRead
	}
	defer func() { _ = f.Close() }()
	st := new(moveState)
	dec := json.NewDecoder(io.LimitReader(f, maxConfig))
	dec.DisallowUnknownFields()
	if err := dec.Decode(st); err != nil || st.Format != moveFormat ||
		!slices.Contains([]string{kindBroker, kindClient}, st.Kind) ||
		!slices.Contains([]string{phaseMove, phaseMoved, phaseBack}, st.Phase) ||
		!strings.HasPrefix(st.Temp, tempName) || strings.Contains(st.Temp, "/") {
		return nil, errMarkFormat
	}
	return st, nil
}

// MoveUnfinished reports whether a move, or a way back, stopped in the
// middle on this machine, and says where. When it cannot tell, it says
// so, and reports true.
func (h *Host) MoveUnfinished() (string, bool) {
	st, err := h.readMove()
	switch {
	case errors.Is(err, errNoMove):
		return "", false
	case err != nil:
		return err.Error(), true
	case st.Phase == phaseMove:
		return "the move from nodkey stopped at the step " + st.Step, true
	case st.Phase == phaseBack:
		return "the way back to nodkey stopped at the step " + st.Step, true
	}
	return "", false
}

// nodkeyTraces returns what is there of a nodkey broker that was not
// moved: its unit, and its folders.
func (h *Host) nodkeyTraces() []string {
	var found []string
	if fi, err := os.Lstat(h.Root + oldUnitPath); err == nil && fi.Mode().IsRegular() {
		found = append(found, oldUnitPath)
	}
	for _, dir := range []string{oldEtc, oldState} {
		if fi, err := os.Lstat(h.Root + dir); err == nil && fi.IsDir() {
			found = append(found, dir)
		}
	}
	return found
}

// MoveStep returns the step "nodkey" of a machine with a nodkey broker that
// was not moved, or whose move is not finished. It returns nil on any other
// machine. A second broker must never be set up there.
func (h *Host) MoveStep() *Step {
	s := &Step{Name: "nodkey", State: Different, Docs: docsMove}
	st, err := h.readMove()
	switch {
	case errors.Is(err, errNoMove):
	case err != nil:
		// The folder of a finished move is only for root too, so without root
		// nothing is known here.
		s.Detail, s.Fix, _ = strings.Cut(err.Error(), "; ")
		return s
	case st.Phase == phaseMove:
		s.Detail = "the move from nodkey stopped at the step " + st.Step + ", and must be finished or undone first"
		s.Fix = "as root: sealtap setup move to go on, or sealtap setup move --back to undo it"
		return s
	case st.Phase == phaseBack:
		s.Detail = "the way back to nodkey stopped at the step " + st.Step + ", and must be finished first"
		s.Fix = "as root: sealtap setup move --back to go on, or sealtap setup move to go to sealtap again"
		return s
	}
	found := h.nodkeyTraces()
	if len(found) == 0 {
		return nil
	}
	if st != nil || h.hasMoved() {
		s.Detail = "this machine was moved to sealtap, and " + strings.Join(found, ", ") + " of nodkey is there again. " +
			"The live folders are " + etcDir + " and " + stateDir + ": keep them"
		s.Fix = strings.Join(h.oldIsBackFix(found), "; ")
		return s
	}
	s.Detail = "this machine has a broker of nodkey, the old name of sealtap (" + strings.Join(found, ", ") +
		"), and must not get a second one"
	s.Fix = "as root: sealtap setup move --check, which changes nothing; then sealtap setup move"
	return s
}

// hasMoved reports whether the folders of the broker were moved: an old
// name is the link that the move leaves. It stays when the person has
// removed the folder of the move.
func (h *Host) hasMoved() bool {
	return h.isLink(oldEtc, userName) || h.isLink(oldState, userName)
}

// guardPath is a drop-in of nodkey.service that stays with its mask. Something
// can put the unit back, such as an old Ansible role. systemd 255 would then
// start it on the live files of sealtap, for a new user nodkey, and give them
// to this user: it follows the link /var/lib/nodkey, where other versions
// refuse it. With the guard, no version starts it.
const (
	guardPath = oldUnitPath + ".d/sealtap-move.conf"
	guardText = `# sealtap setup move made this file, and sealtap setup move --back removes it.
# /var/lib/nodkey leads to the live files of sealtap. A unit of nodkey that
# something puts back here must not start with them.
[Unit]
ConditionPathIsSymbolicLink=!/var/lib/nodkey
`
)

// maskAgain is the fix for a unit of nodkey that is there after the move.
const maskAgain = "as root: systemctl disable --now " + oldUnit + "; move " + oldUnitPath + " away, and each file in " + oldUnitPath +
	".d but sealtap-move.conf; systemctl mask " + oldUnit

// oldIsBackFix says what to do on a moved machine where found of nodkey is
// there again.
func (h *Host) oldIsBackFix(found []string) []string {
	fix := []string{"find out what put it back, such as an old Ansible role or pullgate recipe, and stop that"}
	if slices.Contains(found, oldUnitPath) {
		fix = append(fix, maskAgain)
	}
	for _, p := range [][2]string{{oldEtc, etcDir}, {oldState, stateDir}} {
		old, now := p[0], p[1]
		if !slices.Contains(found, old) {
			continue
		}
		if fi, err := os.Lstat(h.Root + now); err != nil || !fi.IsDir() {
			return []string{now + " is not there, so " + old + " can have the live files: find out where they are before you change anything"}
		}
		fix = append(fix, "move "+old+" to another place as root, look at what is in it, and make the link again: ln -s "+userName+" "+old)
	}
	return append(fix, "systemctl start "+doctor.Unit)
}

func (h *Host) isLink(path, target string) bool {
	got, err := os.Readlink(h.Root + path)
	return err == nil && got == target
}

// MoveProblem is MoveStep for sealtap doctor broker.
func (h *Host) MoveProblem() *doctor.Problem {
	s := h.MoveStep()
	if s == nil {
		return nil
	}
	return &doctor.Problem{What: s.Detail, Fix: s.Fix, Docs: s.Docs,
		Why: "the checks of the broker are for sealtap; what they would say here is wrong"}
}

// The lines that the unit of sealtap has and the one of nodkey does not, as
// in the example unit.
//
// The last one keeps the order that nodkey's firewall unit has with
// Before=nodkey.service: at boot, the broker starts after its rules are loaded.
// For systemd, After= here is the same order as Before= there, from the other
// side. It counts when both starts are in one transaction, and at boot they
// are: sysinit.target wants the firewall unit, and multi-user.target the
// broker. sysinit.target itself does not wait for that unit, because the unit
// has DefaultDependencies=no (systemd.target(5)). As before, the broker waits
// for the end of that start, also of one that fails, and does not need it. On
// a host without that unit, the line does nothing.
const oldUnitLines = `# Up to 0.15.x, sealtap was nodkey. On a host that was moved with "sealtap
# setup move", the old broker never runs next to this one.
Conflicts=nodkey.service
After=nodkey.service
# There, the unit of nodkey can still load the firewall rules of the port. Its
# Before= names nodkey.service, so this broker must wait for it here.
After=nodkey-firewall.service
`

// oldPaths finds the paths of nodkey in a setting of a unit. The path is a
// whole argument, or a part of one that ends there, as in
// BindPaths=/etc/nodkey:/x: /srv/etc/nodkey, /etc/nodkey2 and
// /etc/nodkey+proxy are other files. The marks of systemd.exec(5) and
// systemd.service(5) can come before it, as in EnvironmentFile=-/etc/nodkey/x.
// %E is /etc and %S is /var/lib, in a system unit.
var oldPaths = regexp.MustCompile(`((?:^|[\s"'=:,])[-+!@:|]*(?:/usr/local/bin|/etc|/var/lib|%E|%S)/)` + oldName + `($|[/\s"':,])`)

// unitLine is a line of a unit with a setting: the spaces, the key and
// "=", and the value.
var unitLine = regexp.MustCompile(`^(\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*)(.*)$`)

// rename changes the names in a line of a unit, and nothing else of it.
func rename(line string) string {
	if t := strings.TrimSpace(line); t != "" && (t[0] == '#' || t[0] == ';') {
		return strings.ReplaceAll(line, oldName, userName)
	}
	line = renamePaths(line)
	m := unitLine.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	value := m[3]
	switch m[2] {
	case "User", "Group", "SupplementaryGroups", "StateDirectory", "ConfigurationDirectory":
		words := strings.Split(value, " ")
		for i, w := range words {
			// NAME, and for a folder NAME/BELOW, and NAME:LINK of a newer systemd.
			if rest, ok := strings.CutPrefix(w, oldName); ok && (rest == "" || rest[0] == '/' || rest[0] == ':') {
				words[i] = userName + rest
			}
		}
		value = strings.Join(words, " ")
	case "Description", "Documentation":
		value = strings.ReplaceAll(value, oldName, userName)
	}
	return m[1] + value
}

func renamePaths(s string) string {
	// Two paths can share the character between them, so one pass can miss
	// the second one.
	for {
		out := oldPaths.ReplaceAllString(s, "${1}"+userName+"${2}")
		if out == s {
			return s
		}
		s = out
	}
}

// renameUnit returns the text of a unit, or of a drop-in, with the new
// names. Every other byte stays.
func renameUnit(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		body := strings.TrimRight(line, "\r\n")
		b.WriteString(rename(body) + line[len(body):])
	}
	return b.String()
}

// newUnitText returns the text of nodkey.service as sealtap.service: with
// the new names, and with the lines that keep the old broker away.
func newUnitText(old string) string {
	text := renameUnit(old)
	lines := slices.Collect(strings.Lines(text))
	// The lines go to the end of the section [Unit], before the empty lines
	// and the comments of the next section.
	in, at := false, -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		switch {
		case t == "[Unit]":
			in = true
			at = i + 1
		case t != "" && t[0] == '[':
			in = false
		case in && t != "" && t[0] != '#' && t[0] != ';':
			at = i + 1
			// A line that goes on in the next one ends there.
			for at < len(lines) && strings.HasSuffix(strings.TrimRight(lines[at-1], "\r\n"), "\\") {
				at++
			}
		}
	}
	if at < 0 {
		return "[Unit]\n" + oldUnitLines + "\n" + text
	}
	if !strings.HasSuffix(lines[at-1], "\n") {
		lines[at-1] += "\n"
	}
	return strings.Join(lines[:at], "") + oldUnitLines + strings.Join(lines[at:], "")
}

// namesLeft returns the keys of the settings of a unit of nodkey in which
// rename misses the bare name of the user or of a folder, or takes a line
// that goes on for a setting of its own: such as StateDirectory= with a
// value of two lines, a tab or quotes. The unit would get half of its names
// changed.
func namesLeft(text string) []string {
	bare := []string{"User", "Group", "SupplementaryGroups", "StateDirectory", "ConfigurationDirectory"}
	var keys []string
	add := func(key string) {
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	for _, s := range unitSettings(renameUnit(text)) {
		_, key, _ := strings.Cut(s.key, "] ")
		if !slices.Contains(bare, key) {
			continue
		}
		for word := range strings.FieldsSeq(s.value) {
			word = strings.Trim(word, `"'`)
			if rest, ok := strings.CutPrefix(word, oldName); ok && (rest == "" || rest[0] == '/' || rest[0] == ':') {
				add(key)
			}
		}
	}
	goesOn := false
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if m := unitLine.FindStringSubmatch(line); goesOn && m != nil && rename(line) != renamePaths(line) {
			add(m[2])
		}
		if t := strings.TrimSpace(line); t == "" || t[0] != '#' && t[0] != ';' {
			goesOn = strings.HasSuffix(line, "\\")
		}
	}
	return keys
}

// oldNamesLeft returns the keys of the settings in the unit text that still
// have the old name, without their values.
func oldNamesLeft(text string) []string {
	var keys []string
	for _, s := range unitSettings(text) {
		_, key, _ := strings.Cut(s.key, "] ")
		if strings.Contains(s.value, oldName) && !strings.Contains(oldUnitLines, key+"="+s.value+"\n") &&
			!slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}
