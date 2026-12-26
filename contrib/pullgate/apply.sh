#!/bin/sh
# The apply of the pullgate recipe of sealtap. pullgate runs it as root
# after the owner tapped Apply, and again with the last good commit in a
# rollback. It is safe to run again: it installs two files and reloads or
# restarts the broker. With credentials/ in the commit, it also installs
# each NAME.age that is not the one in use as NAME.cred, and restarts
# (lib.sh, "Credentials from the config repo").
#
# On a failure it puts the old files back, reloads or restarts the broker
# again, and exits with 1. Then pullgate rolls back, or pauses. The old
# .cred files stay in $NKP_CRED_OLD until health.sh passes; a failed
# health.sh puts them back. On the first apply the old config files stay
# too, in $NKP_ETC/pullgate-old.
set -u
umask 077
. "${0%/*}/lib.sh"
. "${0%/*}/moved-lib.sh"

# Before anything changes, also a note or a copy of an earlier apply.
why=$(nkm_moved) || {
	echo "sealtap apply: $why. Nothing was changed"
	exit 1
}
new=${PULLGATE_TREE:?PULLGATE_TREE is not set; pullgate sets it}
stage=$NKP_ETC/pullgate-new
keep=$NKP_ETC/pullgate-old

# moved is set once the new files are in $NKP_ETC. Before that, a failure
# removes the stage and the copy: the live files did not change. The notes
# of this apply go too: it installed nothing that a rollback could take back.
moved=
fail() {
	echo "sealtap apply: $*"
	if [ -z "$moved" ]; then
		rm -rf "$stage" "$keep" "$NKP_CRED_NEW"
		[ "${PULLGATE_ROLLBACK:-}" = 1 ] || empty_notes
	fi
	exit 1
}

# pullgate asks about a held commit again only after --ask-again.
again="pullgate status ${PULLGATE_INSTANCE:-sealtap-broker} --resume --ask-again"

# The rollback of this apply may change the approvers, or bring back a
# store, only with a note of this apply (lib.sh, nkp_may_change_approvers
# and nkp_goes_back): never with an older one.
empty_notes() {
	for note in "$NKP_GO_BACK" "$NKP_FILES_BACK"; do
		[ ! -e "$note" ] || printf '' >"$note" || {
			echo "sealtap apply: cannot empty $note; read the error above, and check the space in $NKP_ETC"
			return 1
		}
	done
}
no_go_back() {
	empty_notes || {
		moved=1
		fail "stopped, because a rollback must not use an old note"
	}
}
[ "${PULLGATE_ROLLBACK:-}" = 1 ] || no_go_back

# Even an invalid retry must preserve an earlier backup.
if [ -e "$keep" ]; then
	moved=1
	fail "$keep is left from an earlier apply; compare it with $NKP_ETC as root, put back what is right, run systemctl restart $NKP_UNIT, remove the copy, then run $again"
fi

nkp_files_ok "$new" || fail "fix the config repo"
nkp_files_ok "$NKP_ETC" || fail "set up $NKP_ETC by hand first (docs/setup.md section 7)"
# known_hosts goes to $NKP_ETC/known_hosts. check.sh refuses a commit that
# moves it, so the live config must name that path.
nkp_known_hosts_ok ||
	fail "the live config $NKP_ETC/broker.toml needs known_hosts = \"$NKP_ETC/known_hosts\" at its top, on one plain line. Fix: change it as root (docs/setup.md, \"The config repo\")"

# The same for the old credentials: only health.sh, or root, removes them.
[ ! -e "$NKP_CRED_OLD" ] || {
	moved=1
	fail "$NKP_CRED_OLD is left from an earlier apply whose health check did not end, or whose restore failed; compare it with $NKP_CREDENTIALS, put back what is right, remove it, then run $again"
}
rm -rf "$stage" || fail "cannot remove $stage; remove it by hand, as root"
mkdir -m 0700 "$stage" "$keep" || fail "cannot make $stage and $keep"
for f in $NKP_FILES; do
	cur=$NKP_ETC/$f
	install -m "$(stat -c %a "$cur")" -o "$(stat -c %u "$cur")" -g "$(stat -c %g "$cur")" "$new/$f" "$stage/$f" ||
		fail "cannot install $stage/$f; read the error above, and check the space and the modes in $NKP_ETC"
	cp -p "$cur" "$keep/$f" || fail "cannot copy $cur to $keep; read the error above, and check the space in $NKP_ETC"
done

# The checks of a start again, as root, with the names of the credentials.
if [ -d "$NKP_CREDENTIALS" ]; then
	sealtap broker check --files "$stage" --credentials "$NKP_CREDENTIALS" || fail "sealtap broker check refused the new config"
else
	sealtap broker check --files "$stage" || fail "sealtap broker check refused the new config"
fi

why=$(nkp_paths_plain "$stage") || fail "$why"

# The same rule as check.sh, again as root: also a rollback, which runs no
# check, must not change the gate.
nkp_host_parts "$NKP_ETC" "$stage" ||
	fail "refused: the commit changes a part that only root on the host may change, or has a change that this check does not know or that is too long to show (docs/setup.md, \"What stays a step on the host\")"

# The owner must have seen each change of the approvers (check.sh).
if [ "${PULLGATE_ROLLBACK:-}" != 1 ]; then
	nkp_approvers_fit "$NKP_ETC" "$stage" ||
		fail "refused: the question cannot show every change of the approvers (more than 10, or the list failed); split the commit"
fi

# The credentials (lib.sh): the rules of check.sh again, as root, also in
# a rollback, and credentials/recipient.txt against the identity itself.
# Then each NAME.age that is not the one in use is decrypted, in memory,
# into a staged NAME.cred. A file that this host cannot decrypt stops the
# apply here, before any change.
changed=
removed=
if nkp_creds_used "$new"; then
	why=$(nkp_creds_check "$new" root) || fail "refused credentials/: $why"
	nkp_settings_load >/dev/null || fail "cannot read the host settings $NKP_SETTINGS"
	changed=$(nkp_creds_changed "$new") || fail "cannot read the files of credentials/"
	removed=$(nkp_creds_removed "$new")
	# A stage that a cut-off run left holds no plain value: remove it.
	[ -n "$changed" ] || rm -rf "$NKP_CRED_NEW" || fail "cannot remove $NKP_CRED_NEW; remove it as root"
	if [ -n "$changed" ]; then
		nkp_creds_stage "$new" "$changed" ||
			fail "cannot make the new credentials (above); nothing changed. Fix credentials/ in the repo"
	fi
fi

action=$(nkp_action "$NKP_ETC" "$stage")
# systemd loads a credential only at the start.
[ -z "$changed" ] || action=restart
# A broker that does not run cannot reload. So apply.sh also starts a
# broker that was stopped: pause the instance first to keep it stopped.
systemctl is-active --quiet "$NKP_UNIT" || action=restart
echo "sealtap apply: the change needs a $action"

# The sums of the stage, not of the live files: root may edit those at any
# time after the move.
# shellcheck disable=SC2086 # NKP_FILES is a list of names.
sums=$(cd "$stage" && sha256sum -- $NKP_FILES) || fail "cannot read the files in $stage; read the error above"

# The notes for a rollback of this apply: which files it installs over which
# ones, and that the approvers that go away now are those of the last
# applied commit. Each note starts with the commit of this apply.
if [ "${PULLGATE_ROLLBACK:-}" != 1 ]; then
	was=$(nkp_files_sum "$keep") || fail "cannot read the files in $keep; read the error above"
	now=$(nkp_files_sum "$stage") || fail "cannot read the files in $stage; read the error above"
	printf '%s %s %s\n' "${PULLGATE_SHA:-}" "$was" "$now" >"$NKP_FILES_BACK" ||
		fail "cannot write $NKP_FILES_BACK; read the error above, and check the space in $NKP_ETC"
fi
if [ "${PULLGATE_ROLLBACK:-}" != 1 ] && [ -n "${PULLGATE_OLD_TREE:-}" ] &&
	nkp_approvers_same "$NKP_ETC" "$PULLGATE_OLD_TREE"; then
	go=$(nkp_sha "$stage/broker.toml") || fail "cannot read $stage/broker.toml; read the error above"
	printf '%s %s\n' "${PULLGATE_SHA:-}" "$go" >"$NKP_GO_BACK" ||
		fail "cannot write $NKP_GO_BACK; read the error above, and check the space in $NKP_ETC"
fi

# Root can change the live files while this script runs, such as to remove
# an approver. The checks above did not see that, and the move would undo it.
for f in $NKP_FILES; do
	cmp -s "$NKP_ETC/$f" "$keep/$f" ||
		fail "$NKP_ETC/$f changed while this apply ran; nothing was installed, but a rollback may replace the change. Read the live files, commit the change, then try again"
done

moved=1
for f in $NKP_FILES; do
	mv -f "$stage/$f" "$NKP_ETC/$f" || fail "cannot move $stage/$f to $NKP_ETC; the old files are in $keep"
done
# The rollback is done with the note. A later one needs its own.
[ "${PULLGATE_ROLLBACK:-}" != 1 ] || no_go_back
rmdir "$stage"
credok=1
if [ -n "$changed$removed" ] && ! nkp_creds_install "$new" "$changed" "$removed"; then
	credok=
	echo "sealtap apply: cannot install the new credentials (above)"
fi

# Only the first apply has no rollback commit: its copy stays until
# health.sh passes. "pending" says that the copy is complete, and holds the
# sums of the new files: health.sh restores only over these.
keep_or_remove() {
	if [ -n "${PULLGATE_OLD_SHA:-}${PULLGATE_OLD_TREE:-}" ] || [ "${PULLGATE_ROLLBACK:-}" = 1 ]; then
		rm -rf "$keep"
		return 0
	fi
	sync -- "$keep"/* "$keep" && printf '%s\n' "$sums" >"$keep/pending" && return 0
	rm -f "$keep/pending"
	echo "sealtap apply: cannot mark the copy in $keep; read the error above, and check the space in $NKP_ETC"
	return 1
}

if [ -n "$credok" ] && nkp_run "$action" && keep_or_remove; then
	# The names only, never a value.
	for n in $changed; do
		echo "sealtap apply: credential $n: the new value is in $NKP_CREDENTIALS/$n.cred"
	done
	for n in $removed; do
		echo "sealtap apply: credential $n: removed from the repo; the host keeps $NKP_CREDENTIALS/$n.cred"
	done
	echo "sealtap apply: done, with a $action"
	exit 0
fi

if [ "${PULLGATE_ROLLBACK:-}" = 1 ] && [ -n "$credok" ]; then
	# The files that are live now are of the commit that failed: keep the
	# last good ones in place, and try a restart.
	rm -rf "$keep" "$NKP_CRED_OLD"
	if [ "$action" = reload ] && nkp_run restart; then
		echo "sealtap apply: the rollback reload failed, the restart worked"
		exit 0
	fi
	echo "sealtap apply: the rollback failed; the last good files are in $NKP_ETC; read journalctl -u $NKP_UNIT"
	exit 1
fi

echo "sealtap apply: the $action failed; the old files go back"
# But not over a change by hand that came after the move.
# shellcheck disable=SC2086 # NKP_FILES is a list of names.
[ "$(cd "$NKP_ETC" && sha256sum -- $NKP_FILES)" = "$sums" ] ||
	fail "the files in $NKP_ETC changed after this apply installed them, so they stay; the old files are in $keep. Put right what is wrong as root, remove the copy, then run $again"
no_go_back
for f in $NKP_FILES; do
	mv -f "$keep/$f" "$NKP_ETC/$f" || fail "cannot put $keep/$f back; put it in $NKP_ETC by hand, as root"
done
rmdir "$keep"
# With no "pending", the install stopped before it changed a live file:
# the copy may be cut off (a full disk), so it is removed, never put back.
if [ -d "$NKP_CRED_OLD" ] && [ ! -f "$NKP_CRED_OLD/pending" ]; then
	rm -rf "$NKP_CRED_OLD" "$NKP_CRED_NEW" "$NKP_RECORD.new" ||
		fail "cannot remove $NKP_CRED_OLD; remove it as root, the live credentials did not change"
fi
nkp_creds_restore ||
	fail "cannot put the old credentials back from $NKP_CRED_OLD; put them in $NKP_CREDENTIALS by hand, as root, then run systemctl restart $NKP_UNIT"
if nkp_run "$action"; then
	echo "sealtap apply: the old config runs again"
else
	echo "sealtap apply: the $action with the old config failed too; read journalctl -u $NKP_UNIT"
fi
exit 1
