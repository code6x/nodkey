#!/bin/sh
# The check of the pullgate recipe of sealtap. pullgate runs it as the
# check user, on the new commit, before it asks the owner. It reads the
# tree only as data and runs nothing from it. A failure means no question:
# the owner gets the end of this output instead.
set -u
. "${0%/*}/lib.sh"

new=${PULLGATE_TREE:?PULLGATE_TREE is not set; pullgate sets it}

if ! nkp_files_ok "$new"; then
	echo "Fix: put broker.toml and known_hosts at the root of the config repo, as plain files."
	exit 1
fi

# The checks of a start, without the files of the host.
if ! sealtap broker check --files "$new"; then
	echo "Fix the config in the repo; run sealtap broker check --files DIR on a copy of it first."
	exit 1
fi

kh=$(nkp_top_key "$NKP_ETC/broker.toml" known_hosts)
if [ "$kh" != "$NKP_ETC/known_hosts" ]; then
	echo "The live config in $NKP_ETC/broker.toml needs known_hosts = \"$NKP_ETC/known_hosts\" on one plain line for this recipe."
	echo "Fix: change it on the host, as root (docs/setup.md, \"The config repo\")."
	exit 1
fi

nkp_paths_plain "$new" || exit 1

# A commit may not change the parts of the gate itself (lib.sh,
# nkp_host_parts), such as the approval channel or a store, or the paths
# of known_hosts and the audit log: apply.sh installs known_hosts in
# $NKP_ETC, and health.sh reads the status file next to the audit log. A
# change that is not in the list of nkp_host_parts is refused too.
if ! nkp_host_parts "$NKP_ETC" "$new"; then
	echo "Refused: a commit may not change listen, tls_key, the paths of known_hosts or audit_log,"
	echo "[telegram] or [ntfy] (but for timeout and ssh_timeout), or a [store.*], or make a change that this check does not know"
	echo "or that is too long to show (or the compare with $NKP_ETC failed)."
	echo "Fix: for a line above that says [hidden: too long] or ends with …, shorten the value or split the commit."
	echo "For user_ids and names of [telegram]: root can let commits add and remove approvers, with approvers_from_repo = true"
	echo "in $NKP_SETTINGS (docs/setup.md, \"Approvers from the config repo\"); a name never goes to another person."
	echo "Make any other such change on the host, as root (docs/setup.md, \"What stays a step on the host\"),"
	echo "then commit the same files. The check user must be able to read $NKP_ETC/broker.toml and known_hosts."
	exit 1
fi
# The owner must see each change of the approvers: with approvers_from_repo,
# the question is the only thing that stops a wrong person.
if ! nkp_approvers_fit "$NKP_ETC" "$new"; then
	echo "Refused: the question cannot show every change of the approvers: more than 10, or the list failed."
	echo "Fix: split the commit, so that each one adds or removes fewer people."
	exit 1
fi
echo "The config passed sealtap broker check."

# The credentials of credentials/ (lib.sh, nkp_creds_check): checked as
# data. Nothing is decrypted here: the check user has no key.
if [ -e "$new/credentials" ] || [ -L "$new/credentials" ]; then
	if ! nkp_creds_check "$new"; then
		echo "Refused: credentials/ fails the checks above (docs/setup.md, \"Credentials from the config repo\")."
		exit 1
	fi
	echo "The credentials in credentials/ passed the checks."
fi
