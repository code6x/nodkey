"""host-unit.py: the unit of the broker and the data keys sealtap_credentials,
sealtap_memory_max and sealtap_ssh_keys, for the host instance of the pullgate recipe of
sealtap (docs/setup.md, "The host instance"). host-summary.sh and setup.sh
run it with python3 -I. It only reads files.

    host-unit.py setup LIVE_UNIT STOCK_UNIT
    host-unit.py summary NEW_YML OLD_YML|- LIVE_UNIT STOCK_UNIT|-
    host-unit.py check NEW_YML LIVE_UNIT STOCK_UNIT|-

check fails (exit 1) when the Apply of NEW_YML would stop before any
change, or would replace a unit changed by hand and lose credentials.

It reads the unit file and the drop-ins in LIVE_UNIT.d/*.conf, as systemd
does for these settings, as the check user can (the role checks
systemd's own view, as root, before it changes anything). It prints only
the names of settings, of credentials and of drop-ins, and sizes; never
another value of a unit, which may hold a secret. A setting is named only
when it is a setting of the stock unit or of KNOWN; any other line is "a
line that is not a known setting", so the part of a value before a "="
(such as a line that goes on from the line before) is never shown.

A file that it cannot read counts as missing: the role checks systemd's
own view again, as root, before any change. But for the SSH keys, the
summary says when it cannot read ssh-keys.conf or list the drop-ins.
"""

import hashlib

import os
import re
import stat
import sys

import yaml

MANAGED_RE = re.compile(r"(LoadCredentialEncrypted|MemoryMax)\s*=")
# Any setting that loads a credential: another drop-in may not set one
# when the data sets sealtap_credentials.
CRED_SETTING_RE = re.compile(r"(LoadCredential|LoadCredentialEncrypted|SetCredential|SetCredentialEncrypted|ImportCredential)\s*=")
# Settings that a hand edit adds often, named in an error.
KNOWN = {
    "Environment", "EnvironmentFile", "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload",
    "LoadCredential", "SetCredential", "SetCredentialEncrypted", "ImportCredential", "ReadWritePaths",
    "ReadOnlyPaths", "BindPaths", "BindReadOnlyPaths", "MemoryHigh", "CPUQuota", "Nice", "Requires",
    "After", "Before", "Wants", "User", "Group", "PassEnvironment",
}
SETTING_RE = re.compile(r"([A-Za-z][A-Za-z0-9]*)\s*=")
PLAIN_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
SIZE_RE = re.compile(r"[A-Za-z0-9.%]{1,24}")
OWN_DROPINS = ("credentials.conf", "ssh-keys.conf")
# The drop-in ssh-keys.conf, byte for byte as the role writes it
# (templates/sealtap-ssh-keys.conf.j2; a test compares the two).
SSH_HEAD = """# Written by the sealtap role: one line for each key of sealtap_ssh_keys.
# The role writes this file again at each run; put your own changes in
# another drop-in, such as local.conf (contrib/ansible/README.md).
[Service]
"""
CRED_FILE = "/etc/sealtap/credentials/ssh-%s.cred"
SSH_LINE = "LoadCredentialEncrypted=ssh-%s:" + CRED_FILE


def plain(name):
    return name if PLAIN_RE.fullmatch(name) else "(a name that is not plain)"


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def lines(text):
    """The lines as systemd reads them, with no comments: a line that ends
    in a backslash goes on in the next line that is no comment. A comment
    never goes on."""
    out, start = [], ""
    for ln in re.split(r"\r?\n", text or ""):
        if ln.lstrip()[:1] in ("#", ";"):
            continue
        if ln.endswith("\\"):
            start += ln[:-1] + " "
            continue
        out.append((start + ln).strip())
        start = ""
    if start:
        out.append(start.strip())
    return out


def others(text):
    """The lines that count, but the two settings of the data."""
    return [ln for ln in lines(text) if ln and ln[0] not in "#;" and not MANAGED_RE.match(ln)]


def settings_of(text):
    """(credential IDs in order, MemoryMax or None) of one file."""
    creds, mem, reset = [], None, False
    for ln in lines(text):
        m = re.match(r"LoadCredentialEncrypted\s*=\s*(.*)$", ln)
        if m:
            value = m.group(1)
            if value == "":
                creds, reset = [], True
            else:
                creds.append(value.split(":", 1)[0])
            continue
        m = re.match(r"MemoryMax\s*=\s*(.*)$", ln)
        if m:
            mem = m.group(1) or None
    return creds, mem, reset


def loads(text):
    """The credentials that one file loads: ID to path, "" for no path."""
    out = {}
    for ln in lines(text):
        m = re.match(r"LoadCredentialEncrypted\s*=\s*(.*)$", ln)
        if m and m.group(1) == "":
            out = {}
        elif m:
            cred, _, path = m.group(1).partition(":")
            out[cred] = path
    return out


def dropins(unit):
    d = unit + ".d"
    try:
        names = sorted(n for n in os.listdir(d) if n.endswith(".conf"))
    except OSError:
        return []
    return [(n, read(os.path.join(d, n))) for n in names]


def hidden(unit):
    """The directory of the drop-ins is there, but this user cannot list
    it, or not read the files in it."""
    try:
        os.listdir(unit + ".d")
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return not os.access(unit + ".d", os.X_OK)


def held():
    """An apply after the last applied commit failed (pullgate says so)."""
    return bool(os.environ.get("PULLGATE_FAILED_SHA"))


def view(unit_text, drops):
    """What systemd loads: the credentials and MemoryMax of the unit and
    its drop-ins, in their order."""
    creds, mem, _ = settings_of(unit_text)
    for _, text in drops:
        c, m, reset = settings_of(text)
        if reset:
            creds = []
        creds += c
        if m is not None:
            mem = m
    seen = []
    for c in creds:
        if c not in seen:
            seen.append(c)
    return seen, mem


def differ(live, stock):
    """The names of the settings in which two units differ, but the two."""
    a, b = others(live), others(stock)
    if a == b:
        return []
    known = KNOWN | {m.group(1) for m in map(SETTING_RE.match, b) if m}
    names = []
    for ln in sorted(set(a) ^ set(b)) or [""]:
        m = SETTING_RE.match(ln)
        n = m.group(1) if m and m.group(1) in known else "(a line that is not a known setting)"
        if n not in names:
            names.append(n)
    if not names:
        names = ["(the order or the number of the lines)"]
    return names


def few(names):
    """At most 8 names, for one line."""
    if len(names) <= 8:
        return ", ".join(names)
    return "%s and %d more" % (", ".join(names[:8]), len(names) - 8)


def size(v):
    return v if v and SIZE_RE.fullmatch(v) else "(not plain)"


def stock_sums(stock):
    """The SHA-256 of the stock units of the releases, from the vars of
    the role next to the unit of the recipe."""
    p = os.path.join(os.path.dirname(stock), "..", "vars", "main.yml")
    try:
        with open(p, encoding="utf-8") as f:
            v = yaml.safe_load(f)
    except (OSError, yaml.YAMLError):
        return set()
    sums = v.get("sealtap_stock_unit_sha256s") if isinstance(v, dict) else None
    return {x for x in sums if isinstance(x, str)} if isinstance(sums, list) else set()


def is_stock(live, stock, want):
    if live == want:
        return True
    return hashlib.sha256(live.encode("utf-8", "surrogateescape")).hexdigest() in stock_sums(stock)


def read_raw(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "surrogateescape")
    except OSError:
        return None


def setup(unit, stock):
    live, want = read_raw(unit), read(stock)
    if live is None or want is None:
        print("cannot read %s or %s" % (unit, stock))
        return 1
    if is_stock(live, stock, want):
        print("stock")
        return 0
    names = differ(live, want)
    if names:
        print(few(names))
        return 1
    creds, _ = view(live, dropins(unit))
    mem = settings_of(live)[1]
    print("data")
    print(" ".join(plain(c) for c in creds) or "(none)")
    print(size(mem) if mem else "(none)")
    return 0


def load(path):
    """The data file, with the names of today: as NKH_LOAD of host-lib.sh,
    but no key that is used here has a path."""
    if path == "-":
        return None
    with open(path, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    if not isinstance(d, dict):
        return {}
    return {"sealtap_" + k[7:] if isinstance(k, str) and k.startswith("nodkey_") else k: v for k, v in d.items()}


def summary(new_yml, old_yml, unit, stock):
    changed, warn, info, _ = analyze(new_yml, old_yml, unit, stock)
    print("changed" if changed else "same")
    for ln in warn + info:
        print(ln)
    return 0


def check(new_yml, unit, stock):
    _, _, _, stops = analyze(new_yml, "-", unit, stock)
    for ln in stops:
        print(ln)
    return 1 if stops else 0


def ssh_names(data):
    keys = (data or {}).get("sealtap_ssh_keys") or []
    return [k.get("name", "") for k in keys if isinstance(k, dict)]


def role_mode(path):
    """The file is a plain file of root with mode 0644, as the role writes
    it: else the role changes it, and restarts the broker."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o644:
        return False
    # Only the tests, which do not run as root, set NKH_ROOT_UID.
    root = os.environ.get("NKH_ROOT_UID", "0")
    return st.st_uid == st.st_gid == 0 or (root != "0" and str(st.st_uid) == root)


def ssh_dropin(new, old, unit, drops):
    """The drop-in ssh-keys.conf: (changed, warn, info). The role writes or
    removes this file, and then restarts the broker, when it is not the one
    of the data. So the file on the host counts here, not the last commit:
    it may hold keys that no commit ever listed. The last commit counts
    only when the drop-ins cannot be read. While a commit is held, the
    first line of the question says that a restart may be due."""
    names, before = ssh_names(new), ssh_names(old)
    d = unit + ".d"
    there = any(n == "ssh-keys.conf" for n, _ in drops)
    path = os.path.join(d, "ssh-keys.conf")
    live = read_raw(path) if there else None
    want = SSH_HEAD + "".join(SSH_LINE % (n, n) + "\n" for n in names)
    changed = differs = live != want or not role_mode(path) if names else there
    warn, info = [], []
    if hidden(unit):
        changed, differs = names != before, False
        warn.append(
            "⚠ cannot read the drop-ins in %s: Apply may restart the broker, which then may lose SSH keys that this"
            " question cannot name. Fix: as root, look at its files (ls -la %s), then run chmod 0755 %s" % (d, d, d)
        )
    elif there and live is None:
        warn.append(
            "⚠ cannot read %s: the broker may lose SSH keys at the restart that this question cannot name."
            " Fix: as root, look at it (ls -l); it must be a plain file of root with mode 0644" % path
        )
    have = loads(live)
    fresh = [n for n in names if n not in before]
    kept = [n for n in fresh if have.get("ssh-" + n) == CRED_FILE % n]
    # A drop-in changed by hand can load a listed key from another file.
    moved = [n for n in names if have.get("ssh-" + n, CRED_FILE % n) != CRED_FILE % n]
    made = [n for n in fresh if n not in kept and n not in moved]
    if made:
        warn.append("⚠ new SSH keys for the broker: %s (made now, unless their file is on the host)" % " ".join(made))
    if moved:
        warn.append(
            "⚠ SSH keys that ssh-keys.conf, changed by hand, loads from another file now: %s."
            " Apply goes back to the file of the role, or stops part way when that file is not there" % " ".join(moved)
        )
    if kept:
        info.append(
            "SSH keys that the drop-in ssh-keys.conf has already: %s. Apply makes a new key only when the file of"
            " a key is gone, and that needs a broker restart too." % " ".join(kept)
        )
    if not changed and (names != before or (old is None and there)):
        # The host has the drop-in of the data, but no applied commit made
        # it so: the role ran by hand. Only root can see its restart mark.
        info.append(
            "This question cannot tell whether an earlier run of the role stopped before its broker restart:"
            " if so, the restart is still due, and Apply does it unless sealtap_restart is false."
        )
    if differs:
        info.append("Apply %s the drop-in ssh-keys.conf." % ("writes" if names else "removes"))
    return changed, warn, info


def analyze(new_yml, old_yml, unit, stock):
    new, old = load(new_yml), load(old_yml)
    nc = list(new.get("sealtap_credentials") or [])
    nm = new.get("sealtap_memory_max") or ""
    if old is None:
        changed = bool(nc or nm)
    else:
        changed = nc != list(old.get("sealtap_credentials") or []) or nm != (old.get("sealtap_memory_max") or "")
    ssh = ["ssh-" + n for n in ssh_names(new)]
    live_text = read_raw(unit)
    stock_text = read(stock) if stock != "-" else None
    drops = dropins(unit)
    ssh_changed, ssh_warn, ssh_info = ssh_dropin(new, old, unit, drops)
    warn, info, stops = [], [], []
    own_ssh = []
    for n, text in drops:
        if n == "ssh-keys.conf":
            own_ssh = [c for c in settings_of(text)[0] if re.fullmatch(r"ssh-[a-z0-9-]+", c)]
    live_creds, _ = view(live_text, drops)
    # What systemd loads after the Apply: the unit of the recipe, the
    # drop-ins of the host, and the two drop-ins of the role as the
    # data writes them.
    gen = ""
    if nc:
        gen += "LoadCredentialEncrypted=\n" + "".join(
            "LoadCredentialEncrypted=%s:/etc/sealtap/credentials/%s.cred\n" % (c, c) for c in nc
        )
    if nm:
        gen += "MemoryMax=%s\n" % nm
    after_drops = [(n, t) for n, t in drops if n not in OWN_DROPINS]
    if gen:
        after_drops.append(("credentials.conf", gen))
    if ssh:
        after_drops.append(("ssh-keys.conf", "".join("LoadCredentialEncrypted=%s:x\n" % c for c in ssh)))
    after_drops.sort()
    after, _ = view(stock_text if stock_text is not None else live_text, after_drops)
    ssh_lost = [c for c in dict.fromkeys(own_ssh) if c in live_creds and c not in after]
    if ssh_lost:
        warn.append(
            "⚠ SSH keys that the broker loses at the restart: %s (their files stay on the host)"
            % " ".join(plain(c[len("ssh-"):]) for c in ssh_lost)
        )
    # The host does not say here what the broker loads now. The last
    # applied commit does, but the failed apply may have restarted it.
    if held() or hidden(unit) or any(n == "ssh-keys.conf" and t is None for n, t in drops):
        maybe = [n for n in ssh_names(old) if "ssh-" + n not in after and "ssh-" + n not in ssh_lost]
        if maybe:
            warn.append(
                "⚠ SSH keys of the last applied commit that the broker does not load after the next restart: %s"
                " (their files stay on the host)" % " ".join(maybe)
            )
    if live_text is not None:
        # The drop-in of the role on the host: the Apply changes it, and
        # restarts the broker, only when it differs from the data.
        # The setting lines that the template of the role writes; a file
        # that differs in any of them, or cannot be read, is written again.
        want_lines = []
        if nc:
            want_lines += ["LoadCredentialEncrypted="] + [
                "LoadCredentialEncrypted=%s:/etc/sealtap/credentials/%s.cred" % (c, c) for c in nc
            ]
        if nm:
            want_lines.append("MemoryMax=%s" % nm)
        names = [n for n, _ in drops]
        if "credentials.conf" not in names:
            changed = bool(nc or nm)
        else:
            cc = dict(drops)["credentials.conf"]
            have = [ln for ln in lines(cc) if ln and ln[0] not in "#;" and ln != "[Service]"] if cc is not None else None
            changed = not (nc or nm) or have != want_lines
        hand = stock_text is not None and not is_stock(live_text, stock, stock_text)
        if nc or nm:
            for n, text in drops:
                if n in OWN_DROPINS:
                    continue
                c, m, reset = settings_of(text)
                if nc and any(CRED_SETTING_RE.match(ln) for ln in lines(text)):
                    stops.append(
                        "⚠ the drop-in %s loads credentials: Apply stops before any change."
                        " As root, move its credentials into sealtap_credentials" % plain(n)
                    )
                if nm and m is not None:
                    stops.append(
                        "⚠ the drop-in %s sets MemoryMax=: Apply stops before any change."
                        " As root, remove that line; sealtap_memory_max sets it" % plain(n)
                    )
        if hand:
            names = differ(live_text, stock_text)
            if names:
                stops.append(
                    "⚠ %s was changed by hand in %s: Apply stops before any change."
                    " As root, keep that change in a drop-in such as local.conf" % (unit, few(names))
                )
        if hand:
            # The rule of the role: a unit changed by hand is replaced only
            # when the data lists every credential that it loads. Without
            # sealtap_credentials, the stock lines would come back, with
            # files that may not be there.
            unlisted = [c for c in live_creds if c not in nc and c not in ssh and c not in own_ssh]
            if unlisted:
                stops.append(
                    "⚠ %s was changed by hand and loads %s, which sealtap_credentials does not list:"
                    " the Apply would replace it, and the broker could lose them or fail to start."
                    " List each credential in sealtap_credentials" % (unit, " ".join(plain(c) for c in unlisted))
                )
        else:
            lost = [c for c in live_creds if c not in after and c not in own_ssh]
            if lost:
                warn.append("⚠ credentials that the broker loses at the restart: %s" % " ".join(plain(c) for c in lost))
        stock_mem = settings_of(stock_text)[1] if stock_text is not None else None
        unit_mem = settings_of(live_text)[1]
        if not nm and hand and stock_mem and unit_mem != stock_mem:
            warn.append(
                "⚠ MemoryMax goes back to %s of the unit: the live unit has %s. Set sealtap_memory_max to keep it"
                % (size(stock_mem), size(unit_mem) if unit_mem else "(none)")
            )
        if changed:
            what = []
            if nc:
                what.append("loads only the credentials %s" % " ".join(nc))
            if nm:
                what.append("sets MemoryMax=%s" % nm)
            if what:
                info.append("Apply writes the drop-in credentials.conf: it %s." % ", and ".join(what))
            else:
                info.append("Apply removes the drop-in credentials.conf: the lines of the unit count again.")
    return changed or ssh_changed, stops + warn + ssh_warn, info + ssh_info, stops


def main(argv):
    if len(argv) == 3 and argv[0] == "setup":
        return setup(argv[1], argv[2])
    if len(argv) == 4 and argv[0] == "check":
        return check(*argv[1:])
    if len(argv) == 5 and argv[0] == "summary":
        return summary(*argv[1:])
    print("host-unit.py: give setup LIVE STOCK, or summary NEW OLD|- LIVE STOCK|- (exit 64)", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
