#!/bin/sh
# The health check of the pullgate recipe of sealtap. pullgate runs it as
# root after apply.sh. It waits until the broker itself says that it runs
# the config in $NKP_ETC/broker.toml, or until the time is up. A failure
# starts the rollback.
#
# The answer is the broker's status file, reload-status.json next to the
# audit log (DESIGN.md section 14, "Reload"). The broker writes it when it
# is ready and listens, and after each reload. It must name the process
# that systemd runs now, a result of "started" or "loaded", and the
# SHA-256 of the config file.
#
# With --binary (the host instance), the process must also run the
# installed sealtap file: not a file that was replaced or removed since it
# started (/proc/PID/exe ends in " (deleted)", or is another file than
# NKH_SEALTAP). Only when sealtap_restart in the applied host.yml is false,
# a broker that runs an older binary passes, with a note: the owner
# restarts it by hand.
#
# When apply.sh installed new credentials, it kept the old .cred files in
# $NKP_CRED_OLD. A pass removes that copy; a failure puts the old files
# back (also no file for a name that was new) and restarts the broker.
# After the first apply, which has no commit to roll back to, it does the
# same with the old config files in $NKP_ETC/pullgate-old, but not when root
# changed the live ones after the apply.
set -u
. "${0%/*}/lib.sh"

binary=
case ${1:-} in
"") ;;
--binary)
	binary=1
	. "${0%/*}/host-lib.sh"
	# The restart is by hand only when the applied host.yml says so.
	# Else, or when it cannot be read, the check counts.
	# Only a real YAML false counts, not the text "false".
	norestart=
	if [ -n "${PULLGATE_TREE:-}" ] && nkh_plain "$PULLGATE_TREE/host.yml" >/dev/null &&
		"$NKH_PYTHON" -I -c '
import sys, yaml
with open(sys.argv[1], encoding="utf-8") as f:
    d = yaml.safe_load(f)
sys.exit(0 if isinstance(d, dict) and d.get("sealtap_restart") is False else 1)
' "$PULLGATE_TREE/host.yml" 2>/dev/null; then
		norestart=1
	fi
	;;
*)
	echo "health.sh: unknown option '$1'; the only option is --binary (exit 64)"
	exit 64
	;;
esac

# runs_installed PID: the process PID runs the file NKH_SEALTAP. It prints
# what it found when not.
runs_installed() {
	exe=$(readlink "/proc/$1/exe" 2>/dev/null) || {
		echo "cannot read /proc/$1/exe of the broker"
		return 1
	}
	case $exe in
	*" (deleted)")
		echo "the broker (process $1) runs a sealtap file that was replaced or removed since it started, not $NKH_SEALTAP"
		return 1
		;;
	esac
	a=$(stat -L -c %d:%i "/proc/$1/exe" 2>/dev/null) || a=
	b=$(stat -L -c %d:%i "$NKH_SEALTAP" 2>/dev/null) || b=
	if [ -z "$a" ] || [ "$a" != "$b" ]; then
		echo "the broker (process $1) does not run $NKH_SEALTAP"
		return 1
	fi
}

keep=$NKP_ETC/pullgate-old
pending=
if [ -z "$binary" ] && [ -f "$keep/pending" ]; then
	pending=1
	trap 'if [ -f "$keep/pending" ]; then echo "sealtap health: as root, compare $keep with $NKP_ETC, put back only what is right, then run systemctl restart $NKP_UNIT"; fi' EXIT
fi

audit=$(nkp_top_key "$NKP_ETC/broker.toml" audit_log) || {
	echo "sealtap health: cannot read audit_log = \"...\" at the top of $NKP_ETC/broker.toml; write it as one plain line"
	exit 1
}
status=${audit%/*}/reload-status.json

# once checks the broker one time. It prints what it found.
once() {
	if ! systemctl is-active --quiet "$NKP_UNIT"; then
		echo "$NKP_UNIT does not run"
		return 1
	fi
	pid=$(systemctl show -P MainPID "$NKP_UNIT")
	want=$(sha256sum <"$NKP_ETC/broker.toml") || return 1
	want=${want%% *}
	if [ ! -f "$status" ]; then
		echo "$status is missing"
		return 1
	fi
	line=$(head -c 65536 "$status" | sed -n -E \
		's/^\{"pid":([0-9]+),"start":[0-9]+,"reloads":[0-9]+,"result":"(started|loaded)","config_sha256":"([0-9a-f]{64})".*/\1 \3/p')
	if [ -z "$line" ]; then
		echo "$status says no good start or reload"
		return 1
	fi
	got_pid=${line% *}
	got_sha=${line#* }
	if [ "$got_pid" != "$pid" ]; then
		echo "$status is from process $got_pid, but $NKP_UNIT runs process $pid"
		return 1
	fi
	if [ "$got_sha" != "$want" ]; then
		echo "the broker runs another config (sha256 $got_sha), not $NKP_ETC/broker.toml (sha256 $want)"
		return 1
	fi
	if [ -n "$binary" ] && ! why=$(runs_installed "$pid"); then
		if [ -z "$norestart" ]; then
			echo "$why. Fix: as root, run systemctl restart $NKP_UNIT (short grants end; all grants if it runs nodkey 0.14.0 or older), then pullgate status ${PULLGATE_INSTANCE:-sealtap-host} --resume"
			return 1
		fi
		echo "the broker (process $pid) runs $NKP_ETC/broker.toml (sha256 $want). Note: $why, and sealtap_restart is false: restart it as root when it suits you, systemctl restart $NKP_UNIT (short grants end; all grants if it runs nodkey 0.14.0 or older)"
		return 0
	fi
	echo "the broker (process $pid) runs $NKP_ETC/broker.toml (sha256 $want)"
}

# A copy with no "pending" is left from a restore that failed, or from an
# apply that was cut off: it may hold the only copy of a good credential,
# so only root removes it.
if [ -d "$NKP_CRED_OLD" ] && [ ! -f "$NKP_CRED_OLD/pending" ]; then
	echo "sealtap health: $NKP_CRED_OLD is left from a restore that failed, or from an apply that was cut off; compare it with $NKP_CREDENTIALS as root, put back what is right, remove it, then run systemctl restart $NKP_UNIT"
	exit 1
fi

end=$(($(date +%s) + NKP_HEALTH_TIMEOUT))
while :; do
	if why=$(once); then
		echo "sealtap health: $why"
		# The new config runs: do not advise to restore the old one.
		trap - EXIT
		if [ -n "$pending" ] && ! rm -f "$keep/pending"; then
			echo "sealtap health: cannot remove $keep/pending; remove $keep as root after checking the live files"
			exit 1
		fi
		if [ -d "$NKP_CRED_OLD" ]; then
			rm -rf "$NKP_CRED_OLD" || {
				echo "sealtap health: cannot remove $NKP_CRED_OLD; remove it as root"
				exit 1
			}
			echo "sealtap health: the new credentials stay"
		fi
		if [ -n "$pending" ] && ! rm -rf "$keep"; then
			echo "sealtap health: cannot remove $keep; remove it as root after checking the live files"
			exit 1
		fi
		exit 0
	fi
	if [ "$(date +%s)" -ge "$end" ]; then
		echo "sealtap health: no good answer in ${NKP_HEALTH_TIMEOUT}s: $why; read journalctl -u $NKP_UNIT"
		restored=
		if [ -n "$pending" ]; then
			# Never overwrite a change that root made after the apply.
			(cd "$NKP_ETC" && sha256sum --status -c "$keep/pending") || {
				echo "sealtap health: the files in $NKP_ETC changed after the apply, so the old ones do not go back"
				[ ! -d "$NKP_CRED_OLD" ] || echo "sealtap health: the new credentials stay live too; the old ones are in $NKP_CRED_OLD: compare them with $NKP_CREDENTIALS as root"
				exit 1
			}
			# Consume the marker before moving either file.
			rm "$keep/pending" || exit 1
			for f in $NKP_FILES; do
				mv -f "$keep/$f" "$NKP_ETC/$f" || {
					echo "sealtap health: restore the remaining files from $keep to $NKP_ETC as root, then run systemctl restart $NKP_UNIT"
					exit 1
				}
			done
			rmdir "$keep"
			restored="the old config files"
		fi
		if [ -d "$NKP_CRED_OLD" ]; then
			if ! nkp_creds_restore; then
				[ -z "$restored" ] || echo "sealtap health: $restored are back"
				echo "sealtap health: cannot put the old credentials back from $NKP_CRED_OLD; put them in $NKP_CREDENTIALS by hand, as root, then run systemctl restart $NKP_UNIT"
				exit 1
			fi
			restored="${restored:+$restored and }the old credentials"
		fi
		if [ -n "$restored" ]; then
			if systemctl restart "$NKP_UNIT"; then
				echo "sealtap health: $restored are back, and the broker restarted"
			else
				echo "sealtap health: $restored are back, but the restart failed; read journalctl -u $NKP_UNIT"
			fi
		fi
		exit 1
	fi
	sleep 1
done
