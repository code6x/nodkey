#!/bin/sh
# The summary of the host instance of the pullgate recipe of nodkey
# (docs/setup.md, "The host instance"). pullgate runs it as the check
# user, after the check passed, and puts its output into the question.
# The lines with ⚠ come first: read them before you tap. pullgate puts the
# commits and the files before this output, and cuts a long question:
# never tap a question that says that lines are left out.
set -u
. "${0%/*}/host-lib.sh"

new=${PULLGATE_TREE:?PULLGATE_TREE is not set; pullgate sets it}
old=${PULLGATE_OLD_TREE:-}
data=$new/host.yml
oldfile=
if [ -n "$old" ] && [ -f "$old/host.yml" ] && [ ! -L "$old/host.yml" ]; then
	oldfile=$old/host.yml
fi

inst=$(nkh_installed) || {
	echo "$inst"
	exit 1
}
want=$(nkh_version "$data") || {
	echo "$want"
	exit 1
}
restart=$(nkh_value "$data" nodkey_restart) || exit 1
# A takeover: nodkey A is installed, older than this recipe B, and the
# check passed only with nodkey_version B.
takeover=$(nkh_takeover "$inst") || takeover=
# The broker started before the installed file changed (nodkey update or
# install.sh by hand, with no restart): it may run an older binary, and
# the role restarts it. Only for the same version: a new one restarts
# anyway.
stale=
unsure=
if [ "$want" = "$inst" ]; then
	nkh_started_before_binary
	case $? in
	0) stale=1 ;;
	2) unsure=1 ;;
	esac
fi
# The version of the last applied commit. It differs from the installed
# one when an apply with a new version failed after nodkey update: then
# the role still has a restart due.
prev=$inst
if [ -n "$oldfile" ]; then
	prev=$(nkh_version "$oldfile" 2>/dev/null) || prev=$inst
fi
# The unit of the Ansible recipe of this version; a different one on the
# host is replaced, and that restarts the broker too. Only known when the
# recipe is here already.
unit=same
unitnote=
recunit=-
if rec=$(nkh_recipe "$want" 2>/dev/null); then
	recunit=$rec/roles/nodkey/files/nodkey.service
	cmp -s "$recunit" "$NKH_UNIT_FILE" || unit=new
elif rec=$(nkh_recipe "$inst" 2>/dev/null); then
	# Only for the lines of the data: the recipe of the new version is
	# not here yet.
	recunit=$rec/roles/nodkey/files/nodkey.service
	if ! cmp -s "$recunit" "$NKH_UNIT_FILE"; then
		unitnote="$NKH_UNIT_FILE was checked against the unit of nodkey $inst; the role of nodkey $want checks it again before any change."
	fi
fi

# The SSH keys of the broker: a change of nodkey_ssh_keys or
# nodkey_ssh_key_with_key rewrites the drop-in of the unit, so the role
# restarts the broker; a new name also makes a new key on the broker.
# On the first apply, a list that is not empty counts as a change. The
# names are safe to show: check-data allows only [a-z0-9-].
# It prints "same" or "changed", then the new names, if any.
keys=$("$NKH_PYTHON" -I -c '
import sys, yaml
def load(p):
    with open(p, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    return d if isinstance(d, dict) else {}
new = load(sys.argv[1])
old = load(sys.argv[2]) if sys.argv[2] else None
nk = new.get("nodkey_ssh_keys") or []
if old is None:
    print("changed" if nk else "same")
    ok = set()
else:
    ok = {k.get("name") for k in (old.get("nodkey_ssh_keys") or [])}
    same = (old.get("nodkey_ssh_keys") or []) == nk and old.get("nodkey_ssh_key_with_key") == new.get("nodkey_ssh_key_with_key")
    print("same" if same else "changed")
print(" ".join(k.get("name", "") for k in nk if k.get("name") not in ok))
' "$data" "$oldfile") || exit 1
keys_changed=${keys%%
*}

# The credentials and MemoryMax of the data: a change rewrites the
# drop-in credentials.conf, so the role restarts the broker. host-unit.py
# prints "same" or "changed", then its ⚠ lines, then its other lines.
unitdata=$("$NKH_PYTHON" -I "${0%/*}/host-unit.py" summary "$data" "${oldfile:--}" "$NKH_UNIT_FILE" "$recunit") || exit 1
unitdata_changed=${unitdata%%
*}
keys_new=$(printf '%s\n' "$keys" | sed -n 2p)

# A new host: the owner wrote credentials.conf by hand. The role writes it
# again, with its comment lines, also when its settings are the same: that
# restarts the broker too.
dropin=$NKH_UNIT_FILE.d/credentials.conf
if [ -e "$dropin" ] && nkh_new_host_mark "$inst" >/dev/null &&
	! grep -q '^# Written by the nodkey role' "$dropin" 2>/dev/null; then
	unitdata_changed=changed
fi
# A new host whose broker state cannot be seen here: host-apply.sh stops
# when the broker does not run.
if nkh_new_host_mark "$inst" >/dev/null && ! nkh_broker_state >/dev/null; then
	echo "⚠ a new host: Apply stops with no change if you did not start the broker yet"
fi
# A held commit: its apply stopped part way. The role may have a restart
# due, and the next apply does it. So this line comes first, on every
# commit while a commit is held.
if [ -n "${PULLGATE_FAILED_SHA:-}" ]; then
	echo "⚠ the last apply failed part way: a broker restart may be due"
fi
if [ -n "$takeover" ]; then
	if [ "$restart" = false ]; then
		echo "⚠ nodkey $inst → $want: Apply updates nodkey"
		echo "⚠ a broker restart is due, but nodkey_restart is false: the broker runs as before until you restart it by hand (all grants end then)"
	else
		echo "⚠ nodkey $inst → $want: Apply updates nodkey and restarts the broker; all grants end"
	fi
elif [ "$want" != "$inst" ] || [ "$prev" != "$inst" ] || [ "$unit" = new ] || [ "$keys_changed" = changed ] || [ "$unitdata_changed" = changed ] || [ -n "$stale" ]; then
	if [ "$restart" = false ]; then
		echo "⚠ a broker restart is due, but nodkey_restart is false: the broker runs as before until you restart it by hand (short grants end then)"
	else
		echo "⚠ broker restart: short grants end"
	fi
fi
printf '%s\n' "$unitdata" | sed -n '2,$p' | grep '^⚠' || :
if [ -n "$keys_new" ]; then
	echo "⚠ new SSH keys made on the broker: $keys_new"
fi
if [ "$unit" = new ] && [ "$want" = "$inst" ]; then
	echo "$NKH_UNIT_FILE is not the unit of nodkey $want: Apply installs it."
fi
[ -z "$unitnote" ] || echo "$unitnote"
if [ "$prev" != "$inst" ]; then
	echo "The last apply did not finish after nodkey $inst was installed: a broker restart may be due."
fi
if [ -n "$stale" ]; then
	echo "The broker started before $NKH_NODKEY changed: it may run an older binary, so the restart is due."
elif [ -n "$unsure" ]; then
	if [ "$restart" = false ]; then
		echo "This question cannot tell whether the broker runs $NKH_NODKEY: if it does not, a restart is due, but nodkey_restart is false: restart it by hand (short grants end then)."
	else
		echo "This question cannot tell whether the broker runs $NKH_NODKEY: if it does not, Apply restarts it (short grants end)."
	fi
fi
printf '%s\n' "$unitdata" | sed -n '2,$p' | grep -v '^⚠' || :
if [ -n "$takeover" ]; then
	echo "nodkey $inst → $want: this instance runs the recipe of $want already. Its playbook runs"
	echo "nodkey update --version $want with the installed nodkey $inst, and installs the unit of $want;"
	echo "then any other pullgate instance of this recipe moves to the recipe of $want."
elif [ "$want" != "$inst" ]; then
	echo "nodkey $inst → $want: Apply gets the recipes of $want and checks them (SHA-256, build attestation),"
	echo "then its playbook runs nodkey update --version $want with the installed nodkey,"
	echo "and only then both pullgate instances move to the recipe of $want."
fi

# The changed keys and values. check-data allows only the characters of a
# version, a path, a bool, a size or a name, so a value is safe to show.
# A list of credentials shows the names that come and go.
"$NKH_PYTHON" -I -c '
import sys, yaml
with open(sys.argv[1], encoding="utf-8") as f:
    new = yaml.safe_load(f)
old = None
if sys.argv[2]:
    with open(sys.argv[2], encoding="utf-8") as f:
        old = yaml.safe_load(f)
def show(v):
    if v is None:
        return "(not set)"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v) if v != "" else "\"\""
if old is None or not isinstance(old, dict):
    print("First apply: the values in host.yml.")
    for k in sorted(new):
        if k == "nodkey_credentials" and isinstance(new[k], list):
            print("  %s: %s" % (k, " ".join(new[k])))
            continue
        print("  %s: %s" % (k, show(new[k])))
    sys.exit(0)
changed = [k for k in sorted(set(old) | set(new)) if old.get(k) != new.get(k)]
if not changed:
    print("host.yml: no key changed.")
for k in changed:
    if k == "nodkey_credentials":
        o, n = old.get(k) or [], new.get(k) or []
        add = [c for c in n if c not in o]
        gone = [c for c in o if c not in n]
        print("  %s: added %s; removed %s" % (k, " ".join(add) or "none", " ".join(gone) or "none"))
        continue
    print("  %s: %s → %s" % (k, show(old.get(k)), show(new.get(k))))
' "$data" "$oldfile" || exit 1

echo "Apply runs broker-host.yml of the nodkey $want Ansible recipe as root, with --connection local."
