package setup

import (
	"errors"
	"os"
	"strings"
	"testing"

	"sealtap.dev/sealtap/internal/config"
)

// operator does by hand what the check and docs/setup.md say, on a host where
// the service of the broker listens on a port. Each command that starts the
// broker or loads rules fails the test when it leaves the port of the broker
// open, and so does a start that the config does not survive.
type operator struct {
	*fakeHost
	listens uint16 // the port of the running broker, 0 when none runs
	fault   bool   // the broker refuses the saved config, at a reload and at a start
}

var (
	errFault   = errors.New("the config has a fault")
	errRestart = errors.New("the change needs a restart")
	errOther   = errors.New("the status file is not one of a broker that runs")
)

// advised is a host whose service runs with the config for port 7743, and with
// the rules for it.
func advised(t *testing.T) *operator {
	t.Helper()
	f := firewallHost(t, "192.0.2.10:7743", "192.0.2.21", "", "y")
	if _, err := f.make(Options{}); err != nil {
		t.Fatal(err)
	}
	f.state, f.sum = "active", "saved"
	o := &operator{fakeHost: f, listens: 7743}
	if s := o.look(); s.State != Done {
		t.Fatalf("the host is not ready: %+v", s)
	}
	return o
}

func (o *operator) look() Step {
	o.t.Helper()
	return step(o.t, o.Check(), "firewall")
}

// do runs one command.
func (o *operator) do(command string) error {
	o.t.Helper()
	switch command {
	case "sealtap broker reload":
		switch saved := o.saved(); {
		case o.sum == "" || o.sumErr != nil:
			return errOther
		case saved.Listen.Port() != o.listens:
			return errRestart // the broker looks at this first
		case o.fault:
			return errFault
		default:
			o.sum = saved.Sum
		}
		return nil
	case "systemctl stop sealtap":
		o.state, o.sum, o.mainPID, o.listens = "inactive", "", "0", 0
		return nil
	case "systemctl start sealtap", "systemctl restart sealtap":
		if o.fault {
			o.t.Fatalf("%s: the broker does not start with the saved config, and it worked before", command)
		}
		o.state, o.sum, o.sumErr = "active", o.saved().Sum, nil
		o.statusPID, o.mainPID, o.listens = 4343, "4343", o.saved().Listen.Port()
	default:
		name, args, _ := strings.Cut(command, " ")
		if name != "nft" {
			o.t.Fatalf("no such command here: %s", command)
		}
		if _, err := o.Run(name, strings.Fields(args), nil); err != nil {
			return err
		}
	}
	if r, ok := parseTable(o.table); o.listens != 0 && (!ok || r.port != o.listens) {
		o.t.Fatalf("%s: port %d of the broker is open", command, o.listens)
	}
	return nil
}

// part returns the text of a part of docs/setup.md, up to the next part.
func (o *operator) part(title string) string {
	o.t.Helper()
	data, err := os.ReadFile("../../docs/setup.md")
	if err != nil {
		o.t.Fatal(err)
	}
	_, text, ok := strings.Cut(string(data), "\n**"+title+".**")
	text, _, ok2 := strings.Cut(text, "\n**")
	if !ok || !ok2 {
		o.t.Fatalf("docs/setup.md has no part %q", title)
	}
	return text
}

const beforeRestart = "Before you restart the broker"

// ask does "Before you restart the broker" up to its last step: an error is a
// fault to correct first.
func (o *operator) ask() error {
	o.t.Helper()
	text := strings.Join(strings.Fields(o.part(beforeRestart)), " ")
	for _, want := range []string{"ask the broker first, as root: run `sealtap broker reload`", "names a fault in the config: correct that, and run it again",
		"put the old value of this part back, or take out the new part and all that names it, and run it again until it loads the config", "Do not restart the broker yet, also when the answer says so"} {
		if !strings.Contains(text, want) {
			o.t.Fatalf("docs/setup.md does not say %q", want)
		}
	}
	err := o.do("sealtap broker reload")
	if errors.Is(err, errRestart) {
		next := o.saved().Listen.Port()
		o.port(o.listens)
		err = o.do("sealtap broker reload")
		o.port(next)
	}
	if errors.Is(err, errOther) {
		return nil
	}
	return err
}

// guide does "Change the port or the address": what its text names first, and
// then its commands, which stop at the first error.
func (o *operator) guide() error {
	o.t.Helper()
	before, rest, ok := strings.Cut(o.part("Change the port or the address"), "```sh\n")
	block, _, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		o.t.Fatal("the part has no commands")
	}
	if strings.Contains(before, "first do \""+beforeRestart+"\"") {
		if err := o.ask(); err != nil {
			return err
		}
	}
	for command := range strings.SplitSeq(block, "&&") {
		if err := o.do(strings.Join(strings.Fields(command), " ")); err != nil {
			return err
		}
	}
	return nil
}

// restart does the advice for a host whose rules are right.
func (o *operator) restart(fix string) error {
	o.t.Helper()
	if strings.Contains(fix, "\""+beforeRestart+"\" in "+firewallDocs) {
		if err := o.ask(); err != nil || o.sum == o.saved().Sum {
			return err
		}
	} else if !strings.Contains(fix, "systemctl restart sealtap") {
		o.t.Fatalf("the fix is no restart: %s", fix)
	}
	return o.do("systemctl restart sealtap")
}

// newPort puts port 7744 into the saved config and the file with the rules.
func (o *operator) newPort() {
	o.t.Helper()
	o.port(7744)
	o.write(firewallPath, strings.ReplaceAll(o.read(firewallPath), "7743", "7744"), 0o644)
}

func (o *operator) done() {
	o.t.Helper()
	if s := o.look(); s.State != Done || o.listens != o.saved().Listen.Port() {
		o.t.Fatalf("the advice does not end: port %d, %+v", o.listens, s)
	}
}

// TestAdviceOtherProcess: the status file next to the saved audit_log can be of
// a broker that is not the one of the service. Then it says nothing about the
// port of the service.
func TestAdviceOtherProcess(t *testing.T) {
	o := advised(t)
	o.newPort()
	o.sum, o.mainPID = o.saved().Sum, "4141"
	if _, err := o.Run("nft", []string{"-f", firewallPath}, nil); err != nil {
		t.Fatal(err)
	}
	s := o.look()
	if s.State != Different || !strings.Contains(s.Detail, "process 4242 wrote the status file of the broker, and it is not the main process of sealtap.service") || s.Fix != otherFix {
		t.Fatalf("port 7743 of the service is open: %+v", s)
	}
	before := o.snapshot()
	o.answers, o.calls, o.questions = []string{"192.0.2.21", "", "y"}, nil, nil
	if said, err := o.make(Options{}); err != nil || len(o.questions) != 0 || o.snapshot() != before || o.changes() != "" {
		t.Fatalf("%v, asked %q, changed %q\n%s", err, o.questions, o.changes(), said)
	}
	o.sum = "" // the other broker is stopped, and its file stays
	if s = o.look(); s.State != Different || s.Fix != waitFirst+stepsFirst+restartFix {
		t.Fatalf("got %+v", s)
	}
	if err := o.restart(s.Fix); err != nil {
		t.Fatal(err)
	}
	o.done()
}

// TestAdviceOtherProcessOpen: the step still says that the port is open when
// the status file is of another process.
func TestAdviceOtherProcessOpen(t *testing.T) {
	o := advised(t)
	o.mainPID, o.table = "4141", ""
	if s := o.look(); s.State != Different || !strings.HasPrefix(s.Detail, "process 4242 wrote") || !strings.Contains(s.Detail, notLoaded) || s.Fix != otherFix {
		t.Errorf("got %+v", s)
	}
}

// TestAdviceNoMainPID: when systemd does not say which process is the broker,
// nobody knows whose status it is.
func TestAdviceNoMainPID(t *testing.T) {
	for _, pid := range []string{"", "0", "marker", "-4242"} {
		o := advised(t)
		o.mainPID = pid
		if s := o.look(); s.State != Different || !strings.HasPrefix(s.Detail, "cannot see which config the running broker uses, so it can listen") ||
			s.Fix != waitFirst+stepsFirst+restartFix || strings.Contains(s.Detail, "marker") {
			t.Errorf("MainPID %q: got %+v", pid, s)
		}
	}
}

// TestAdviceRefusedReload: the broker runs, and a start with the saved config
// fails, such as with a chat that Telegram cannot open. The checks before this
// step do not see that, and a change of listen hides it from the first reload.
// The advice must not stop the broker.
func TestAdviceRefusedReload(t *testing.T) {
	const right, wrong, loaded = "the rules are right", "the rules are not right", "another port, and its rules are loaded"
	for _, name := range []string{right, wrong, loaded, "another port"} {
		t.Run(name, func(t *testing.T) {
			o := advised(t)
			switch name {
			case right, wrong:
				c := o.saved()
				c.Sum = "another one"
				o.Doctor.ReadConfig = func(string) (*config.Broker, error) { return c, nil }
				if name == wrong {
					o.write(firewallPath, strings.ReplaceAll(o.read(firewallPath), "192.0.2.21", "192.0.2.22"), 0o644)
				}
			default:
				o.newPort()
				if name == loaded {
					if _, err := o.Run("nft", []string{"-f", firewallPath}, nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			fix, follow := stepsFirst+changeRules, o.guide
			if name == right || name == loaded {
				fix, follow = stepsFirst+restartFix, func() error { return o.restart(o.look().Fix) }
			}
			if s := o.look(); s.Fix != fix {
				t.Fatalf("got %+v", s)
			}
			o.fault = true
			if err := follow(); !errors.Is(err, errFault) || o.listens != 7743 {
				t.Fatalf("%v, port %d", err, o.listens)
			}
			o.fault = false
			if err := follow(); err != nil {
				t.Fatal(err)
			}
			o.done()
		})
	}
}

// TestAdviceBadStatus: nobody can ask the broker, because its status file is
// damaged. The way still loads the rules before the broker starts.
func TestAdviceBadStatus(t *testing.T) {
	o := advised(t)
	o.newPort()
	o.sumErr = errors.New(badStatus)
	if s := o.look(); s.Fix != waitFirst+stepsFirst+changeRules {
		t.Fatalf("got %+v", s)
	}
	if err := o.guide(); err != nil {
		t.Fatal(err)
	}
	o.done()
}

// TestAdviceOpenFile: the file has the rules for the new port, others can
// change it, and the rules for the old port are loaded. The advice loads the
// file before the broker starts on the new port.
func TestAdviceOpenFile(t *testing.T) {
	const own = "only root may own " + firewallPath + " and write to it: correct that as root (chown root:root, chmod 0644), then look at its rules, because others could change them; then " + checkAgain
	open := func(o *operator) {
		o.newPort()
		if err := os.Chmod(o.Root+firewallPath, 0o666); err != nil { //nolint:gosec // G302: the fault of this test.
			t.Fatal(err)
		}
	}
	shut := func(o *operator) {
		if err := os.Chmod(o.Root+firewallPath, 0o644); err != nil { //nolint:gosec // G302: as the setup makes it.
			t.Fatal(err)
		}
	}
	t.Run("the broker runs", func(t *testing.T) {
		o := advised(t)
		open(o)
		if s := o.look(); s.Fix != stepsFirst+changeRules || !strings.Contains(s.Detail, "has mode 0666") {
			t.Fatalf("got %+v", s)
		}
		if err := o.guide(); err != nil {
			t.Fatal(err)
		}
		if s := o.look(); s.Fix != own {
			t.Fatalf("got %+v", s)
		}
		shut(o)
		o.done()
	})
	t.Run("the broker is stopped", func(t *testing.T) {
		o := advised(t)
		open(o)
		if err := o.do("systemctl stop sealtap"); err != nil {
			t.Fatal(err)
		}
		if s := o.look(); s.Fix != own {
			t.Fatalf("got %+v", s)
		}
		shut(o)
		if s := o.look(); s.Fix != loadRulesFix {
			t.Fatalf("got %+v", s)
		}
		if err := o.do("nft -f " + firewallPath); err != nil {
			t.Fatal(err)
		}
		if s := o.look(); s.State != Done {
			t.Fatalf("got %+v", s)
		}
		if err := o.do("systemctl start sealtap"); err != nil {
			t.Fatal(err)
		}
		o.done()
	})
}

// TestAdviceWhileItStops: the service stops, and the rules are for the old
// port. The advice to start it comes after the step of the firewall, never
// before it.
func TestAdviceWhileItStops(t *testing.T) {
	for _, state := range []string{"deactivating", "inactive", "failed", "activating", "reloading", "active"} {
		o := advised(t)
		o.port(7744)
		o.state = state
		firewall := false
		for _, s := range o.Check() {
			starts := strings.Contains(s.Fix, "start sealtap")
			switch s.Name {
			case "firewall":
				firewall = true
				if s.State != Different || starts {
					t.Errorf("%s: got %+v", state, s)
				}
			case "service":
				if state != "active" && !starts {
					t.Errorf("%s: the test looks for other words than those of the step: %+v", state, s)
				}
			}
			if starts && !firewall {
				t.Errorf("%s: a start before the step of the firewall: %+v", state, s)
			}
		}
	}
}

// TestAdviceBadRules: nft refuses the new rules. The broker goes on with the
// old port until they are right.
func TestAdviceBadRules(t *testing.T) {
	o := advised(t)
	o.newPort()
	good := o.read(firewallPath)
	o.write(firewallPath, strings.Replace(good, "delete", "delet", 1), 0o644)
	s := o.look()
	if s.Fix != stepsFirst+changeRules || !strings.Contains(s.Detail, "nft refuses "+firewallPath) {
		t.Fatalf("got %+v", s)
	}
	if err := o.guide(); err == nil || o.listens != 7743 {
		t.Fatalf("%v, port %d: the broker stopped for rules that nft refuses", err, o.listens)
	}
	o.write(firewallPath, good, 0o644)
	if err := o.guide(); err != nil {
		t.Fatal(err)
	}
	o.done()
}
