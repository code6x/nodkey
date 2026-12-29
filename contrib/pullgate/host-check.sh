#!/bin/sh
# The check of the host instance of the pullgate recipe of sealtap
# (docs/setup.md, "The host instance"). pullgate runs it as the check user
# on each new commit, before it asks. It reads host.yml only as data, with
# check-data of the Ansible recipe of the installed sealtap (on a takeover
# of an older sealtap: of the recipe's version). A failure means
# no question: the owner gets the end of this output.
set -u
. "${0%/*}/host-lib.sh"
. "${0%/*}/moved-lib.sh"

nkm_moved || exit 1
new=${PULLGATE_TREE:?PULLGATE_TREE is not set; pullgate sets it}
old=${PULLGATE_OLD_TREE:-}
data=$new/host.yml
fix_files() {
	echo "Fix: remove it from the data repo. The data repo holds only these files:"
	echo "$NKH_ALLOWED_FILES"
	exit 1
}

nkh_plain "$data" || {
	echo "Fix: put host.yml at the root of the data repo, as a plain file."
	exit 1
}
# Only the known files: a long list of files would push the summary out
# of the question.
nkh_only_allowed "$new" || fix_files
# The same for the changed paths that pullgate lists: a submodule is not
# in the tree, but it is in this list, and in the question.
changed=${PULLGATE_CHANGED_FILES:?PULLGATE_CHANGED_FILES is not set; pullgate sets it}
first=0
[ -n "$old" ] || first=1
nkh_changed_allowed "$changed" "$first" || fix_files
inst=$(nkh_installed) || {
	echo "$inst"
	exit 1
}
# A new host, where setup.sh installed sealtap: until its broker is set up,
# an Apply can only fail, so there is no question. When systemd cannot be
# asked (pullgate's check sandbox), only the config counts here, and the
# question says what Apply needs. Only the tests set NKH_NEW_CONFIG.
newhost=
if nkh_new_host_mark "$inst" >/dev/null; then
	newhost=1
	why=
	cfg=${NKH_NEW_CONFIG:-$NKH_BROKER_CONFIG}
	if ! [ -f "$cfg" ]; then
		why="there is no $cfg yet"
	elif state=$(nkh_broker_state) && [ "$state" != running ]; then
		why="the broker does not run yet"
	fi
	if [ -n "$why" ]; then
		echo "This is a new host: sealtap $inst is installed, but $why."
		echo "Fix: as root, set up the broker and start it (docs/setup.md, \"Set up a new host\"),"
		echo "then run: pullgate status ${PULLGATE_INSTANCE:-sealtap-host} --ask-again"
		exit 1
	fi
fi
# On a takeover (the installed sealtap is older than this recipe, from
# NKH_OLDEST on), the Ansible recipe of this recipe's version: the first
# Apply runs it.
takeover=$(nkh_takeover "$inst") || takeover=
recv=${takeover:-$inst}
recipe=$(nkh_recipe "$recv") || {
	echo "$recipe"
	exit 1
}

# check-data of the installed release (on a takeover: of the recipe's
# version, with --installed of the installed one): only its keys, each
# with its type, and no sealtap_version older than the installed one.
if ! nkh_check_data "$recipe" "$inst" "$data"; then
	echo "Fix host.yml in the data repo. Only the keys of sealtap $recv are allowed;"
	echo "change sealtap_version alone, never to an older version than $inst."
	exit 1
fi
# The rules of the host: the config path of the broker, and a new version
# alone. Against the last applied commit, when there is one.
if [ -n "$old" ] && [ -f "$old/host.yml" ] && [ ! -L "$old/host.yml" ]; then
	nkh_rules "$data" "$inst" "$old/host.yml" || {
		echo "Fix host.yml in the data repo."
		exit 1
	}
else
	nkh_rules "$data" || {
		echo "Fix host.yml in the data repo."
		exit 1
	}
fi
want=$(nkh_version "$data") || {
	echo "$want"
	exit 1
}
if [ -n "$takeover" ] && [ "$want" != "$takeover" ]; then
	echo "sealtap $inst is installed, and the host instance runs the recipe of sealtap $takeover: until its first Apply"
	echo "updates sealtap to $takeover, sealtap_version must be \"$takeover\" (a newer version comes in a later commit)."
	echo "Fix host.yml in the data repo: set sealtap_version: \"$takeover\"."
	exit 1
fi
[ -z "$newhost" ] || nkh_new_host_creds "$data" || exit 1
# The unit and the data keys sealtap_credentials and sealtap_memory_max:
# an Apply that the role would stop, or that would replace a unit changed
# by hand and lose credentials, gets no question.
# The unit of the recipe of the new version, or, before that recipe is
# here, of the installed one. The role of the new version checks the
# unit again against its own unit, before any change.
recunit=-
if rec=$(nkh_recipe "$want" 2>/dev/null) || rec=$(nkh_recipe "$inst" 2>/dev/null); then
	recunit=$rec/roles/sealtap/files/sealtap.service
fi
if ! out=$("$NKH_PYTHON" -I "${0%/*}/host-unit.py" check "$data" "$NKH_UNIT_FILE" "$recunit"); then
	printf '%s\n' "$out"
	echo "Fix host.yml in the data repo, or the unit as root (docs/setup.md, \"The host instance\")."
	exit 1
fi
echo "host.yml passed check-data of sealtap $recv (sealtap_version $want)."
