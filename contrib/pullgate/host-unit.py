"""host-unit.py: the unit of the broker and the data keys nodkey_credentials
and nodkey_memory_max, for the host instance of the pullgate recipe of
nodkey (docs/setup.md, "The host instance"). host-summary.sh and setup.sh
run it with python3 -I. It only reads files.

    host-unit.py setup LIVE_UNIT STOCK_UNIT
    host-unit.py summary NEW_YML OLD_YML|- LIVE_UNIT STOCK_UNIT|-
    host-unit.py check NEW_YML LIVE_UNIT STOCK_UNIT|-

check fails (exit 1) when the Apply of NEW_YML would stop before any
change, or would replace a unit changed by hand and lose credentials.

It reads the unit file and the drop-ins in LIVE_UNIT.d/*.conf, as systemd
does for these two settings, as the check user can (the role checks
systemd's own view, as root, before it changes anything). It prints only
the names of settings, of credentials and of drop-ins, and sizes; never
another value of a unit, which may hold a secret. A setting is named only
when it is a setting of the stock unit or of KNOWN; any other line is "a
line that is not a known setting", so the part of a value before a "="
(such as a line that goes on from the line before) is never shown.

A file that it cannot read counts as missing: the role checks systemd's
own view again, as root, before any change.
"""

import hashlib

import os
import re
import sys

import yaml

MANAGED_RE = re.compile(r"(LoadCredentialEncrypted|MemoryMax)\s*=")
# Any setting that loads a credential: another drop-in may not set one
# when the data sets nodkey_credentials.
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


def plain(name):
    return name if PLAIN_RE.fullmatch(name) else "(a name that is not plain)"


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def lines(text):
    """The lines as systemd reads them: a line that ends in a backslash
    goes on in the next one."""
    return [ln.strip() for ln in (text or "").replace("\\\r\n", " ").replace("\\\n", " ").splitlines()]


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


def dropins(unit):
    d = unit + ".d"
    try:
        names = sorted(n for n in os.listdir(d) if n.endswith(".conf"))
    except OSError:
        return []
    return [(n, read(os.path.join(d, n))) for n in names]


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
    sums = v.get("nodkey_stock_unit_sha256s") if isinstance(v, dict) else None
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
    if path == "-":
        return None
    with open(path, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    return d if isinstance(d, dict) else {}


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


def analyze(new_yml, old_yml, unit, stock):
    new, old = load(new_yml), load(old_yml)
    nc = list(new.get("nodkey_credentials") or [])
    nm = new.get("nodkey_memory_max") or ""
    if old is None:
        changed = bool(nc or nm)
    else:
        changed = nc != list(old.get("nodkey_credentials") or []) or nm != (old.get("nodkey_memory_max") or "")
    ssh = ["ssh-" + k.get("name", "") for k in (new.get("nodkey_ssh_keys") or []) if isinstance(k, dict)]
    live_text = read_raw(unit)
    stock_text = read(stock) if stock != "-" else None
    drops = dropins(unit)
    warn, info, stops = [], [], []
    if live_text is not None:
        live_creds, _ = view(live_text, drops)
        # The drop-in of the role on the host: the Apply changes it, and
        # restarts the broker, only when it differs from the data.
        # The setting lines that the template of the role writes; a file
        # that differs in any of them, or cannot be read, is written again.
        want_lines = []
        if nc:
            want_lines += ["LoadCredentialEncrypted="] + [
                "LoadCredentialEncrypted=%s:/etc/nodkey/credentials/%s.cred" % (c, c) for c in nc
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
        own_ssh = []
        for n, text in drops:
            if n == "ssh-keys.conf":
                own_ssh = [c for c in settings_of(text)[0] if re.fullmatch(r"ssh-[a-z0-9-]+", c)]
        hand = stock_text is not None and not is_stock(live_text, stock, stock_text)
        if nc or nm:
            for n, text in drops:
                if n in OWN_DROPINS:
                    continue
                c, m, reset = settings_of(text)
                if nc and any(CRED_SETTING_RE.match(ln) for ln in lines(text)):
                    stops.append(
                        "⚠ the drop-in %s loads credentials: Apply stops before any change."
                        " As root, move its credentials into nodkey_credentials" % plain(n)
                    )
                if nm and m is not None:
                    stops.append(
                        "⚠ the drop-in %s sets MemoryMax=: Apply stops before any change."
                        " As root, remove that line; nodkey_memory_max sets it" % plain(n)
                    )
        if hand:
            names = differ(live_text, stock_text)
            if names:
                stops.append(
                    "⚠ %s was changed by hand in %s: Apply stops before any change."
                    " As root, keep that change in a drop-in such as local.conf" % (unit, few(names))
                )
        # What systemd loads after the Apply: the unit of the recipe, the
        # drop-ins of the host, and the two drop-ins of the role as the
        # data writes them.
        gen = ""
        if nc:
            gen += "LoadCredentialEncrypted=\n" + "".join(
                "LoadCredentialEncrypted=%s:/etc/nodkey/credentials/%s.cred\n" % (c, c) for c in nc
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
        if hand:
            # The rule of the role: a unit changed by hand is replaced only
            # when the data lists every credential that it loads. Without
            # nodkey_credentials, the stock lines would come back, with
            # files that may not be there.
            unlisted = [c for c in live_creds if c not in nc and c not in ssh and c not in own_ssh]
            if unlisted:
                stops.append(
                    "⚠ %s was changed by hand and loads %s, which nodkey_credentials does not list:"
                    " the Apply would replace it, and the broker could lose them or fail to start."
                    " List each credential in nodkey_credentials" % (unit, " ".join(plain(c) for c in unlisted))
                )
        else:
            lost = [c for c in live_creds if c not in after and c not in own_ssh]
            if lost:
                warn.append("⚠ credentials that the broker loses at the restart: %s" % " ".join(plain(c) for c in lost))
        stock_mem = settings_of(stock_text)[1] if stock_text is not None else None
        unit_mem = settings_of(live_text)[1]
        if not nm and hand and stock_mem and unit_mem != stock_mem:
            warn.append(
                "⚠ MemoryMax goes back to %s of the unit: the live unit has %s. Set nodkey_memory_max to keep it"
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
    return changed, stops + warn, info, stops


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
