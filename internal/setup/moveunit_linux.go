package setup

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"sealtap.dev/sealtap/internal/config"
	"sealtap.dev/sealtap/internal/doctor"
)

// The units, and what the move looks at right before it starts one.

// How long the move waits, in looks of pollEvery.
const (
	pollEvery = 500 * time.Millisecond
	offPolls  = 300  // 150 seconds: the unit has TimeoutStopSec=90s
	upPolls   = 240  // 120 seconds: a start of the broker starts its stores first, at most 70 seconds
	slowPolls = 1200 // 10 minutes: for a broker that did not end since its start
	endPolls  = 20   // 10 seconds: the last processes of the user end
)

// side is one of the two brokers.
type side struct {
	unit, program string
	step          int // the step that changes its files
	old           bool
}

var (
	oldSide = side{oldUnit, oldBinary, stepMask, true}
	newSide = side{doctor.Unit, binaryPath, stepUnit, false}
)

func (s side) path() string { return filepath.Dir(unitPath) + "/" + s.unit }

// want returns what c.Path is when the broker of this side runs.
func (s side) want(c change) content {
	if s.old {
		return c.Before
	}
	return c.After
}

// unitProps are properties of a unit, as systemctl show prints them. A
// property can have several lines.
type unitProps map[string][]string

func (p unitProps) first(key string) string {
	if v := p[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (h *Host) show(unit string, properties ...string) (unitProps, error) {
	out, err := h.Run("systemctl", []string{"show", "--property=" + strings.Join(properties, ","), "--", unit}, nil)
	if err != nil {
		return nil, errors.New("systemctl show " + unit + " failed; run it as root, and see what it says")
	}
	p := unitProps{}
	for line := range strings.Lines(string(out)) {
		if key, value, ok := strings.Cut(strings.TrimRight(line, "\n"), "="); ok {
			p[key] = append(p[key], value)
		}
	}
	return p, nil
}

// hasUnit reports whether systemd finds a unit with this name in any folder.
func (h *Host) hasUnit(unit string, r *refusals) bool {
	p, err := h.show(unit, "LoadState")
	if err != nil {
		r.err(err, "check systemd as root")
	}
	return err == nil && p.first("LoadState") != "not-found"
}

// off reports whether a unit in this ActiveState has no process.
func off(state string) bool { return state == "inactive" || state == "failed" }

func (h *Host) runs(unit string) bool {
	p, err := h.show(unit, "ActiveState")
	return err == nil && !off(p.first("ActiveState"))
}

func (h *Host) hasBroker(unit string) bool {
	p, err := h.show(unit, "MainPID")
	return err == nil && !slices.Contains([]string{"", "0"}, p.first("MainPID"))
}

// stopUnit stops a unit, and waits until it is off.
func (h *Host) stopUnit(unit string) error {
	for i := range offPolls {
		p, err := h.show(unit, "ActiveState")
		if err != nil {
			return err
		}
		if off(p.first("ActiveState")) {
			return nil
		}
		if i == 0 {
			// --no-block: the stop can take longer than one run of a program
			// may take.
			if err := h.systemctl("stop", "--no-block", "--", unit); err != nil {
				return err
			}
			h.did("stopping " + unit)
		}
		h.MoveEnv.Sleep(pollEvery)
	}
	return errors.New(unit + " did not stop; see systemctl status " + unit)
}

// disable disables a unit that is enabled.
func (h *Host) disable(unit string) error {
	p, err := h.show(unit, "UnitFileState")
	if err != nil || p.first("UnitFileState") != "enabled" {
		return err
	}
	if err := h.systemctl("disable", "--", unit); err != nil {
		return err
	}
	h.did("disabled " + unit)
	return nil
}

func (h *Host) systemctl(args ...string) error {
	if _, err := h.Run("systemctl", args, nil); err != nil {
		return errors.New("systemctl " + strings.Join(args, " ") + " failed; run it as root, and see what it says")
	}
	return nil
}

// changedUnit returns what of the unit of a side and of its drop-ins is not
// as the move wrote it, or as it found it.
func (m *mover) changedUnit(s side) (changed refusals) {
	known := []string{m.st.Temp}
	for _, c := range m.changesOf(s.step) {
		if known = append(known, filepath.Base(c.Path)); !m.h.is(c.Path, s.want(c)) {
			changed = append(changed, m.notAsLeft(c.Path, s.want(c)))
		}
	}
	names, err := m.h.dirNames(s.path() + ".d")
	for _, name := range names {
		if !slices.Contains(known, name) {
			changed = append(changed, m.notAsLeft(s.path()+".d/"+name, content{}))
		}
	}
	if err != nil {
		changed.err(err, "run this as root")
	}
	return changed
}

// strict reports whether this run wrote the unit of a side itself.
func (m *mover) strict(s side) bool {
	if s.old {
		return m.began > stepStop
	}
	return m.began < stepStart
}

// mayStart checks that the broker of a side can start, and returns the
// SHA-256 of the config that it will read. It runs right before each start,
// and once more after the unit was enabled: from then on, a restart of the
// machine starts it.
//
// In a run that wrote the unit itself, every file must be as it wrote it, and
// every setting as before the move. A run that begins with the start is
// there because the last start failed, and a person can have repaired the
// unit. So there a file can differ when only root can change it, and when no
// setting that protects the broker is weaker.
func (m *mover) mayStart(s side) (string, refusals) {
	h := m.h
	var r refusals
	other, stop := oldUnit, maskAgain
	if s.old {
		other, stop = doctor.Unit, "as root: systemctl disable --now "+doctor.Unit
	}
	if p, err := h.show(other, "LoadState", "ActiveState"); err != nil {
		r.err(err, "check systemd as root")
	} else if !off(p.first("ActiveState")) || !s.old && p.first("LoadState") != "masked" {
		r.add(other+" runs, or something can start it, and two brokers must never run", stop)
	}

	var unit, config refusals
	if m.strict(s) {
		unit = m.changedUnit(s)
	}
	unit = append(unit, m.refuseSettings(s, !m.strict(s))...)
	if !s.old {
		h.refuseBootOrder(&unit)
	}
	cfg := h.refuseConfig(m.st, s, &config)
	h.refuseOpenPort(&config)
	if n := len(unit); s.old && n > 0 && len(r)+len(config) == 0 {
		unit[n-1].Fix += ". All but this start is undone. So you can also start it yourself, as root: systemctl enable --now " + oldUnit +
			". When it runs well, remove " + moveDir + ", and the way back is done"
	}
	if r = slices.Concat(r, unit, config); len(r) > 0 {
		return "", r
	}
	return cfg.Sum, nil
}

// refuseSettings compares what systemd has loaded for the unit of a side with
// what it had for nodkey.service before the move. After a repair, only
// something weaker is refused.
func (m *mover) refuseSettings(s side, repaired bool) (r refusals) {
	h := m.h
	p, err := h.show(s.unit, "LoadState", "FragmentPath", "NeedDaemonReload", "DropInPaths")
	if err != nil {
		r.err(err, "check systemd as root")
		return r
	}
	if p.first("NeedDaemonReload") == "yes" {
		r.add("systemd did not read the newest text of "+s.unit, "as root: systemctl daemon-reload")
		return r
	}
	if p.first("LoadState") != "loaded" || p.first("FragmentPath") != s.path() {
		r.add("systemd has not loaded "+s.path(), "as root, see systemctl status "+s.unit+" and systemctl cat "+s.unit)
		return r
	}
	version, err := h.systemdVersion()
	if err != nil {
		r.err(err, "check systemd as root")
		return r
	}
	// Another systemd has other settings and other defaults, and shows a
	// setting in another way. The files say the same to it as before.
	same := version == m.st.Systemd
	if !same && len(m.changedUnit(s)) > 0 {
		r.add("systemd was updated since the move began, and the files of "+s.unit+" changed too: so nothing shows whether its sandbox is as before",
			"put the copies of its files in "+keptDir+" back, as root, and run systemctl daemon-reload")
		return r
	}
	paths := strings.Fields(p.first("DropInPaths"))
	if repaired && same {
		for _, path := range append([]string{s.path()}, paths...) {
			if state, detail := h.rootFile(path); state != Done || !h.isPlain(path) {
				r.add("systemd reads "+path+" for "+s.unit+", and it is not a plain file that only root can change ("+detail+")",
					"as root, put a plain file of root with mode 0644 there, or move it away; then run systemctl daemon-reload")
			}
		}
	} else if other, err := m.otherDropIns(paths, same); err != nil {
		r.err(err, "check it as root")
	} else if len(other) > 0 {
		r.add("systemd reads other drop-ins for "+s.unit+" than before the move: new, gone or changed is "+someOf(other),
			"as root, see systemctl cat "+s.unit+"; move away what is new, put back what is gone or changed, and run systemctl daemon-reload. You can change it again after this")
	}
	if !same {
		return r
	}
	now, err := h.settings(s.unit)
	if err != nil {
		r.err(err, "check systemd as root")
		return r
	}
	var other []string
	for _, key := range sandboxSettings {
		was, is := m.st.Settings[key], now[key]
		less := slices.Contains(mayShrink, key) && !slices.ContainsFunc(is, func(sum string) bool { return !slices.Contains(was, sum) })
		if !slices.Equal(was, is) && (!repaired || !less && !slices.Contains(mayDiffer, key)) {
			other = append(other, key)
		}
	}
	if len(other) > 0 {
		r.add("systemd shows other values for these settings of "+s.unit+" than "+oldUnit+" had before the move: "+strings.Join(other, ", "),
			"as root, see systemctl cat "+s.unit+". Take back what changes them: a file of the unit (the move has copies in "+keptDir+"), or a drop-in for all services. "+
				"If no file changed, it is a package: a new libseccomp can change SystemCallFilter. Then install its version from before the move again, "+
				"run systemctl daemon-reexec, and update it after this")
	}
	return r
}

func (h *Host) systemdVersion() (string, error) {
	out, err := h.Doctor.SystemdVersion()
	if line, _, _ := strings.Cut(out, "\n"); err == nil && line != "" {
		return line, nil
	}
	return "", errors.New("systemctl --version does not say the version")
}

// dropIns returns the SHA-256 of drop-ins that systemd reads, by their paths,
// with the name of the new unit in place of the old one. Those in the folder
// of a unit have none: changedUnit compares them.
func (h *Host) dropIns(paths []string) (map[string]string, error) {
	out := map[string]string{}
	for _, path := range paths {
		switch dir := filepath.Dir(path); dir {
		case oldUnitPath + ".d", unitPath + ".d":
			out[unitPath+".d/"+filepath.Base(path)] = ""
		default:
			data, err := readCapped(h.Root + path)
			if err != nil {
				return nil, errors.New("cannot read the drop-in " + path)
			}
			out[path] = sumOf(data)
		}
	}
	return out, nil
}

// otherDropIns returns the drop-ins that are not as before the move. With the
// same systemd, refuseSettings compares what those outside of the unit's
// folder say; with another one, their content counts. Those that come with
// systemd, for all services, are not looked at here.
func (m *mover) otherDropIns(paths []string, same bool) ([]string, error) {
	now, err := m.h.dropIns(paths)
	if err != nil {
		return nil, err
	}
	all := maps.Clone(now)
	maps.Copy(all, m.st.DropIns)
	maps.DeleteFunc(all, func(path, _ string) bool {
		was, before := m.st.DropIns[path]
		is, after := now[path]
		return before == after && (same || was == is) || filepath.Dir(path) == "/usr/lib/systemd/system/service.d"
	})
	return slices.Sorted(maps.Keys(all)), nil
}

// start enables the unit of a side, and starts it, if nodkey.service was so
// before the move, and waits until it is ready.
func (m *mover) start(s side) error {
	h := m.h
	if !m.strict(s) && len(m.changedUnit(s)) > 0 {
		m.say("Note: the files of " + s.unit + " are not as the move wrote them or found them. They stay as they are now")
	}
	if _, no := m.mayStart(s); len(no) > 0 {
		return no.first()
	}
	if h.runs(s.unit) {
		// Nothing shows which files and which program it began with.
		m.say(s.unit + " runs already. It starts again, so that it has the files that the move has checked")
		// A person can have started it: a run after a stop between here and the
		// start must do it too.
		m.st.Active = true
		if err := m.save(); err != nil {
			return err
		}
	}
	if err := h.stopUnit(s.unit); err != nil {
		return err
	}
	if m.st.Enabled {
		if err := h.systemctl("enable", "--", s.unit); err != nil {
			return err
		}
		h.did("enabled " + s.unit)
	}
	// The stop took time, and enable made systemd read every unit again.
	sum, no := m.mayStart(s)
	if len(no) > 0 {
		return errors.Join(no.first(), h.disable(s.unit))
	}
	if !m.st.Active {
		m.say(oldUnit + " did not run before the move, so " + s.unit + " was not started")
		return nil
	}
	m.say("Starting " + s.unit)
	if err := m.startUnit(s, sum); err != nil {
		return err
	}
	m.say(s.unit + " runs and is ready: requests are answered again")
	return nil
}

// startUnit starts a broker, and waits until it is ready: the status file
// next to its audit log is of the process of the unit, which runs its
// program, and it has the config with this SHA-256. A broker that does not
// get there is off at the end.
func (m *mover) startUnit(s side, sum string) error {
	h := m.h
	program, err := h.RootProgram(h.Root + s.program)
	if err != nil {
		return err
	}
	program = strings.TrimPrefix(program, h.Root)
	if err := h.systemctl("start", "--no-block", "--", s.unit); err != nil {
		return err
	}
	h.did("started " + s.unit)
	why := " did not get ready"
	for i := range slowPolls {
		h.MoveEnv.Sleep(pollEvery)
		p, err := h.show(s.unit, "ActiveState", "MainPID", "NRestarts")
		if err != nil {
			return err
		}
		state, has, ready := p.first("ActiveState"), "", false
		if pid, _ := strconv.Atoi(p.first("MainPID")); state == "active" && pid > 1 {
			has, ready = h.brokerConfig(pid, program, m.st.AuditLog)
		}
		switch {
		case ready && has == sum:
			return nil
		case ready:
			why = " started with another config than " + h.configNow() + " had right before the start"
		case state == "failed":
			why = " does not start"
		case i < upPolls || state == "active" && p.first("NRestarts") == "0":
			if i == upPolls {
				m.say(s.unit + " runs, and is not ready after 2 minutes. The move waits at most 8 minutes more; as root, journalctl -u " + s.unit + " -b shows what it does")
			}
			continue
		}
		break
	}
	// systemd would start it again and again, also with files that nobody
	// has looked at since.
	return errors.Join(errors.New(s.unit+why+"; as root, read journalctl -u "+s.unit+" -b, and fix what it says"), h.stopUnit(s.unit), h.disable(s.unit))
}

// brokerConfig returns the SHA-256 of the config that a broker has loaded. It
// is false until the process pid runs program and wrote the status file
// (DESIGN.md section 14, "Reload").
func (h *Host) brokerConfig(pid int, program, auditLog string) (string, bool) {
	f, _, err := h.openPlain(filepath.Dir(auditLog) + "/reload-status.json")
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	var st struct {
		PID          int    `json:"pid"`
		Start        uint64 `json:"start"`
		ConfigSHA256 string `json:"config_sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxConfig)).Decode(&st); err != nil || st.PID != pid {
		return "", false
	}
	all, err := h.MoveEnv.Processes()
	return st.ConfigSHA256, err == nil && slices.ContainsFunc(all, func(p Process) bool {
		return p.PID == pid && p.Start == st.Start && p.Exe == program
	})
}

// noProcesses waits until no process of the user is left.
func (h *Host) noProcesses(uid uint32) error {
	var left []string
	for range endPolls {
		all, err := h.MoveEnv.Processes()
		if err != nil {
			return errors.New("cannot read the processes in /proc; run this as root")
		}
		left = nil
		for _, p := range all {
			if p.UID == uid {
				left = append(left, strconv.Itoa(p.PID))
			}
		}
		if len(left) == 0 {
			return nil
		}
		h.MoveEnv.Sleep(pollEvery)
	}
	return errors.New("processes of the broker's user still run: " + strings.Join(left, ", ") + "; see what they are with ps -fp PID, and stop them as root")
}

// configNow returns the path of the config, whether the folders were moved
// or not.
func (h *Host) configNow() string {
	if h.isDir(oldEtc) {
		return oldConfig
	}
	return etcDir + "/broker.toml"
}

// refuseConfig reads the config as the broker of a side would, and checks what
// it names.
func (h *Host) refuseConfig(st *moveState, s side, r *refusals) *config.Broker {
	path := h.configNow()
	data, err := readCapped(h.Root + path)
	if err != nil {
		r.add("cannot read the config "+path, "check it as root")
		return nil
	}
	if s.old {
		if lines := linesWith(string(data), newPaths); len(lines) > 0 {
			r.add("the config names "+etcDir+" or "+stateDir+", in line "+strings.Join(lines, ", ")+", and nodkey would not find them",
				"put the old paths into these lines of "+path+": "+oldEtc+" and "+oldState+"; both work now")
		}
	} else if lines := linesWith(string(data), oldCredentials); len(lines) > 0 {
		r.add("the config names the folder of the credentials of "+oldUnit+" in line "+strings.Join(lines, ", ")+", and the new unit has another one",
			"write ${CREDENTIALS_DIRECTORY}/NAME there as root, then restart "+oldUnit)
	}
	// "~/" is the home directory of the broker's user, and the move gives this
	// user another one. The reader of this program would take that of root.
	if _, keys := config.PeekBroker(data); len(keys) > 0 {
		home := oldState
		if !s.old && st.Home != "" {
			home = st.Home
		}
		r.add("the config names a file with ~/, in "+strings.Join(keys, ", ")+": this is the home directory of the broker's user, which the move changes",
			"as root, write the whole path into these settings of "+path+": ~ is "+home+" on this machine. It is the same file, so the broker needs no restart")
		return nil
	}
	cfg, err := h.Doctor.ReadConfig(h.Root + path)
	if err != nil {
		r.add("the config does not load, so no broker would start with it: "+err.Error(), "fix "+path+" as root")
		return nil
	}
	if st.AuditLog != "" && cfg.AuditLog != st.AuditLog {
		r.add("the config names another audit log than before the move: "+strconv.Quote(cfg.AuditLog),
			"as root, write audit_log = "+strconv.Quote(st.AuditLog)+" in "+path+": the grants are in this one, and the move has checked it")
	}
	creds := func(p string) bool { return strings.HasPrefix(p, h.Doctor.CredDir+"/") }
	if err := h.Doctor.CheckFiles(cfg, st.UID, creds); err != nil {
		r.add("a file of the config does not pass the checks of the broker, so no broker would start: "+err.Error(), "change the owner or the mode as the error says")
	}
	return cfg
}

// sandboxSettings are the properties that protect the broker, its files and
// its memory. Not here are the encrypted credentials, and the limits, which
// depend on the memory of the machine: the files of the unit, which are
// compared byte by byte, have them.
var sandboxSettings = []string{
	"User", "Group", "DynamicUser", "SupplementaryGroups", "UMask", "Delegate",
	"NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities", "SecureBits",
	"ProtectSystem", "ProtectHome", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
	"ProtectControlGroups", "ProtectClock", "ProtectHostname", "ProtectProc", "ProcSubset",
	"PrivateTmp", "PrivateDevices", "PrivateNetwork", "PrivateUsers", "PrivateMounts", "PrivateIPC", "PrivatePIDs",
	"PrivateTmpEx", "PrivateUsersEx", "PrivateBPF", "ProtectHostnameEx", "ProtectControlGroupsEx",
	"JoinsNamespaceOf", "NetworkNamespacePath", "IPCNamespacePath", "UserNamespacePath", "DelegateNamespaces", "PAMName", "OpenFile",
	"DevicePolicy", "DeviceAllow", "RootDirectory", "RootImage", "ExtensionImages", "ExtensionDirectories", "MountImages", "MountAPIVFS", "MountFlags", "BindLogSockets",
	"ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "ExecPaths", "NoExecPaths", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem",
	"RestrictAddressFamilies", "RestrictNamespaces", "RestrictRealtime", "RestrictSUIDSGID", "RestrictFileSystems", "RestrictNetworkInterfaces",
	"IPAddressAllow", "IPAddressDeny", "SocketBindAllow", "SocketBindDeny",
	"IPIngressFilterPath", "IPEgressFilterPath",
	"LockPersonality", "MemoryDenyWriteExecute", "RemoveIPC", "KeyringMode",
	"SystemCallArchitectures", "SystemCallFilter", "SystemCallErrorNumber", "SystemCallLog",
	"StateDirectory", "StateDirectoryMode", "RuntimeDirectory", "RuntimeDirectoryMode", "CacheDirectory", "CacheDirectoryMode",
	"LogsDirectory", "LogsDirectoryMode", "ConfigurationDirectory", "ConfigurationDirectoryMode",
	"LimitCORE", "LimitCORESoft", "MemorySwapMax", "MemoryZSwapMax", "CoredumpFilter",
	"Environment", "EnvironmentFiles", "PassEnvironment", "UnsetEnvironment",
	"StandardInput", "StandardOutput", "StandardError", "LogRateLimitIntervalUSec", "LogRateLimitBurst", "LogNamespace",
	"Type", "RestartPreventExitStatus", "KillMode",
	"SELinuxContext", "AppArmorProfile", "SmackProcessLabel",
	// The commands: a line in a drop-in can add a program of root. Only the
	// names with Ex have what stands before the path, such as + for root.
	"ExecConditionEx", "ExecStartPreEx", "ExecStartEx", "ExecStartPostEx", "ExecReloadEx", "ExecStopEx", "ExecStopPostEx", "RootDirectoryStartOnly", "PermissionsStartOnly",
	// The credentials that are not encrypted.
	"LoadCredential", "SetCredential", "ImportCredential",
	// What journald gets of the anchors.
	"LogLevelMax", "LogFilterPatterns",
}

// What a person can change in the unit after a start that failed: mayDiffer
// can have other values, and mayShrink can have less of them. Each other
// setting must be as before.
var (
	mayDiffer = []string{"Environment", "EnvironmentFiles", "PassEnvironment", "UnsetEnvironment"}
	mayShrink = []string{"SupplementaryGroups", "CapabilityBoundingSet", "AmbientCapabilities", "ReadWritePaths", "DeviceAllow",
		"ExecStartPreEx", "ExecStartPostEx", "ExecReloadEx", "ExecStopEx", "ExecStopPostEx", "JoinsNamespaceOf", "LoadCredential", "SetCredential", "ImportCredential"}
	// systemctl show does not print these, or prints a secret, or what the
	// file of another unit says. They come from the files of the unit, and of
	// a credential only the name.
	fromFiles = []string{"JoinsNamespaceOf", "PermissionsStartOnly", "LoadCredential", "SetCredential", "ImportCredential"}
)

// settings returns the SHA-256 of each of the sandboxSettings of a unit, with
// the old name as the new one: for mayShrink, of each of its values. No
// value is kept: Environment= can hold a proxy with a password.
func (h *Host) settings(unit string) (map[string][]string, error) {
	shown := slices.DeleteFunc(slices.Clone(sandboxSettings), func(key string) bool { return slices.Contains(fromFiles, key) })
	p, err := h.show(unit, append(shown, "FragmentPath", "DropInPaths")...)
	if err != nil {
		return nil, err
	}
	for _, path := range append(p["FragmentPath"], strings.Fields(p.first("DropInPaths"))...) {
		data, err := readCapped(h.Root + path)
		if err != nil {
			return nil, errors.New("cannot read " + path)
		}
		for _, s := range unitSettings(string(data)) {
			if _, key, _ := strings.Cut(s.key, "] "); slices.Contains(fromFiles, key) {
				if s.credential() {
					s.value, _, _ = strings.Cut(s.value, ":")
				}
				p[key] = append(p[key], s.value)
			}
		}
	}
	if p.first("User") == "" || p.first("ProtectSystem") == "" {
		return nil, errors.New("systemctl show does not show the settings of " + unit)
	}
	out := map[string][]string{}
	for _, key := range sandboxSettings {
		var items []string
		command := strings.HasPrefix(key, "Exec") && strings.HasSuffix(key, "Ex")
		for _, line := range p[key] {
			line = strings.ReplaceAll(line, oldName, userName)
			if command || key == "DeviceAllow" {
				// What follows in a command is about the process that ran.
				if line, _, _ = strings.Cut(line, " ; start_time="); line != "" {
					items = append(items, line)
				}
			} else {
				items = append(items, strings.Fields(line)...)
			}
		}
		// Some of them are sets, which systemd shows in any order.
		if !command {
			slices.Sort(items)
		}
		if len(items) == 0 {
			continue
		}
		if !slices.Contains(mayShrink, key) {
			items = []string{strings.Join(items, " ")}
		}
		for i, item := range items {
			items[i] = sumOf([]byte(item))
		}
		out[key] = items
	}
	return out, nil
}
