#!/bin/sh
# The summary of the pullgate recipe of sealtap. pullgate runs it as the
# check user and puts its output into the question. The lines with ⚠ come
# first; read each one before you tap Apply.
#
# The list is from the live config in $NKP_ETC, never from the last applied
# commit: apply.sh replaces the live files, so only this list also shows
# what the commit takes back of a change by hand.
set -u
. "${0%/*}/lib.sh"

new=${PULLGATE_TREE:?PULLGATE_TREE is not set; pullgate sets it}
old=${PULLGATE_OLD_TREE:-}

# The changes of the approvers, for the head of the question: the list
# below can be cut. They are from the last applied commit: apply.sh takes a
# commit only when the live approvers are the ones of that commit or of the
# new one. So these lines are right for both, also when root changes the
# approvers by hand while the question is open.
nkp_approver_lines "${old:-$NKP_ETC}" "$new" ||
	echo "WARN: cannot list the changes of the approvers since the last applied commit; read [telegram] in the commit"

# The credentials, by name only (lib.sh, nkp_creds_summary). A new
# value needs a restart: systemd loads a credential only at the start.
creds=
credrestart=
if nkp_creds_used "$new"; then
	# A failure here could leave a change out of the question: so no
	# question.
	if ! creds=$(nkp_creds_summary "$new") || ! changed=$(nkp_creds_changed "$new"); then
		echo "⚠ cannot list the changes of credentials/; the list would not be complete. Read $NKP_RECORD and credentials/ on the host"
		exit 1
	fi
	[ -z "$changed" ] || credrestart=1
fi
if [ -n "$credrestart" ] || [ "$(nkp_action "$NKP_ETC" "$new")" = restart ]; then
	echo "⚠ needs a broker restart: short grants end"
	echo "All grants end if the broker still runs nodkey 0.14.0 or older."
fi
[ -z "$creds" ] || printf '%s\n' "$creds"
if [ -z "$old" ]; then
	echo "First apply: the changes from the live config in $NKP_ETC."
elif ! sealtap broker config-diff "$NKP_ETC" "$old" >/dev/null 2>&1; then
	echo "⚠ the live config in $NKP_ETC is not the applied commit (a change by hand?); Apply replaces it, and the list is from the live config"
fi
sealtap broker config-diff --short --max-chars 1200 "$NKP_ETC" "$new" 2>&1
# config-diff exits 1 when the configs differ: that is not a failure.
[ $? -le 1 ]
