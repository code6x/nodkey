#!/bin/sh
# The apply of the host instance of the pullgate recipe of sealtap
# (docs/setup.md, "The host instance"). pullgate runs it as root after the
# owner tapped Apply, under the lock that the two instances of the recipe
# share (flock in their configs). It runs only checked code: the playbook
# broker-host.yml of the Ansible recipe of a release, with --connection
# local and host.yml as data. Forward only: check-data and the role refuse
# an older sealtap_version, and the instance has on_failure = "pause".
#
# For a new sealtap_version it first gets the recipes of that release and
# checks them (host-get-recipe.sh: the Ansible recipe into /opt, and
# pullgate recipe fetch for this recipe). The pullgate instances move to
# the new recipe (pullgate recipe use) only after the playbook passed: a
# script of a new version never runs with an older sealtap.
set -u
umask 022
. "${0%/*}/host-lib.sh"
. "${0%/*}/moved-lib.sh"

new=${PULLGATE_TREE:?PULLGATE_TREE is not set; pullgate sets it}
self=${PULLGATE_INSTANCE:?PULLGATE_INSTANCE is not set; pullgate sets it}
report() {
	[ -z "${PULLGATE_REPORT_FILE:-}" ] || printf '%s\n' "$*" >>"$PULLGATE_REPORT_FILE" 2>/dev/null || :
}
fail() {
	echo "sealtap host apply: $*"
	report "sealtap host apply failed: $*"
	exit 1
}

[ "$(id -u)" = 0 ] || [ "$NKH_ROOT_UID" != 0 ] || fail "run it as root (pullgate runs it so)"
# The role refuses such a host too, and nothing here ever moves one.
why=$(nkm_moved) || fail "$why. Nothing was changed"
work=$(mktemp -d /tmp/sealtap-host-apply.XXXXXX) || fail "cannot make a temporary directory in /tmp"
trap 'rm -rf "$work"' EXIT

# A private copy: the playbook copies it again, and checks that copy.
nkh_plain "$new/host.yml" || fail "fix the data repo"
cp "$new/host.yml" "$work/host.yml" || fail "cannot copy host.yml"
data=$work/host.yml

inst=$(nkh_installed) || fail "$inst"
# On a takeover (the installed sealtap is older than this recipe, from
# NKH_OLDEST on), this instance runs the recipe of version B already:
# check-data of B, and sealtap_version must be B.
takeover=$(nkh_takeover "$inst") || takeover=
cur=$(nkh_recipe "${takeover:-$inst}") || fail "$cur"
nkh_check_data "$cur" "$inst" "$data" || fail "host.yml did not pass check-data of sealtap ${takeover:-$inst}; fix it with a new commit"
why=$(nkh_rules "$data") || fail "$why"
want=$(nkh_version "$data") || fail "$want"
if [ -n "$takeover" ] && [ "$want" != "$takeover" ]; then
	fail "sealtap $inst is installed, and this instance runs the recipe of sealtap $takeover: until its first Apply, sealtap_version must be \"$takeover\"; fix host.yml with a new commit. Nothing was changed"
fi

# A new host, where setup.sh installed sealtap: the owner starts the broker
# first. Else the playbook could pass, and only the health check fail.
if nkh_new_host_mark "$inst" >/dev/null; then
	[ "$(nkh_broker_state)" = running ] ||
		fail "this is a new host, and $NKH_UNIT does not run yet (or systemd cannot be asked). Fix: as root, set up the broker and start it (docs/setup.md, \"Set up a new host\"), then run: pullgate status $self --resume --ask-again. Nothing was changed"
	why=$(nkh_new_host_creds "$data") || fail "$why Nothing was changed"
fi

# The pullgate instances of this recipe, and those of them that do not
# run the recipe of $want yet: they move to it after the playbook. Also
# when the version stays: an apply of a new version that failed after
# sealtap update left them on the recipe before.
ours=$(nkh_our_instances) || fail "$ours"
move=$(printf '%s\n' "$ours" | awk -v w="$want" 'NF == 2 && $2 != w { print $1 }')
if [ "$want" != "$inst" ]; then
	# This instance must move too: else it would keep running the scripts
	# of the old version. Checked before any change. Not on a takeover:
	# it runs the recipe of $want already.
	[ -n "$takeover" ] || printf '%s\n' "$move" | grep -Fqx "$self" ||
		fail "the pullgate instance $self does not run the recipe of sealtap (no $NKH_PGETC/$self.recipe that names it), so it cannot move to the recipe of $want; set it up with pullgate bootstrap --recipe (docs/setup.md, \"The host instance\"). Nothing was changed"
	echo "sealtap host apply: sealtap $inst → $want"
fi
if [ -n "$move" ]; then
	echo "sealtap host apply: getting the recipes of sealtap $want"
	"${0%/*}/host-get-recipe.sh" "$want" --with-pullgate ||
		fail "the recipes of sealtap $want did not pass their checks; nothing was changed"
fi
recipe=$(nkh_recipe "$want") || fail "$recipe"

echo "sealtap host apply: ansible-playbook -i localhost, --connection local --diff $recipe/playbooks/broker-host.yml"
nkh_playbook "$recipe" "$data" "$work" ||
	fail "the playbook failed; the instance pauses at this commit, and the pullgate instances stay on the recipe they had. Read the lines above (journalctl -t pullgate), then fix it with a new commit"

# The recipe of the pullgate instances goes with the binary. Only after
# the playbook passed, so the scripts never run ahead of it. pullgate
# checks the folder again, and the new configs count from the next run.
if [ -n "$move" ]; then
	for name in $move; do
		"$NKH_PULLGATE" recipe use "$name" "$want" ||
			fail "sealtap $want is installed, but pullgate recipe use $name $want failed; as root, run it again (journalctl -t pullgate)"
		echo "sealtap host apply: the pullgate instance $name now runs the recipe of sealtap $want"
	done
fi
# Also a mark of another version: a new version that failed part way.
rm -f "$NKH_NEW_HOST" || fail "sealtap $want is installed, but $NKH_NEW_HOST cannot be removed; remove it as root"
echo "sealtap host apply: done, sealtap $want"
report "sealtap host apply: done, sealtap $want"
