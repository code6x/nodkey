#!/bin/sh
# setup.sh broker|host: the setup of an instance of the pullgate recipe of
# sealtap (docs/setup.md, "Change the config from git with pullgate").
# pullgate bootstrap --recipe runs it once, as root, in the folder of the
# recipe, before it writes the config of the instance. It runs the checks
# that were steps by hand before. On a failure it says how to fix it, and
# bootstrap writes no config and enables no unit; run bootstrap again
# after the fix.
#
#   broker  the broker config instance (sealtap-broker)
#   host    the host instance (sealtap-host); it also gets the Ansible
#           recipe of the installed sealtap into /opt. It also takes over
#           a host with an older sealtap, from NKH_OLDEST on: then it gets
#           the Ansible recipe of this recipe's version, and the first
#           Apply updates sealtap to it. On a new host, with no sealtap,
#           it installs sealtap of this recipe's version with that Ansible
#           recipe. It does not start the broker: there is no config yet.
#
# On a host with sealtap, it changes nothing but the Ansible recipe in
# /opt, and for broker: the host settings (if there are none), the age
# identity of the host (if there is none) and its recipient (docs/setup.md,
# "Credentials from the config repo").
set -u
dir=${0%/*}
. "$dir/lib.sh"
. "$dir/host-lib.sh"
. "$dir/moved-lib.sh"

role=${1:-}
case $role in
broker | host) ;;
*)
	echo "setup.sh: give broker or host, such as: setup.sh host (exit 64)"
	exit 64
	;;
esac
name=${PULLGATE_INSTANCE:?PULLGATE_INSTANCE is not set; pullgate bootstrap sets it}
failed=0
ok() { echo "sealtap setup ($name): ok: $*"; }
bad() {
	echo "sealtap setup ($name): PROBLEM: $*"
	failed=1
}

# stop_failed ends the setup after a PROBLEM.
stop_failed() {
	echo "sealtap setup ($name): a check failed; pullgate wrote no config and enabled no unit. Fix each PROBLEM above, then run the same pullgate bootstrap again."
	exit 1
}

if [ "$(id -u)" != 0 ] && [ "$NKH_ROOT_UID" = 0 ]; then
	echo "sealtap setup: run it as root (pullgate bootstrap runs it so)"
	exit 1
fi

# The version of this recipe, from its manifest (pullgate checked that it
# is the version of the release).
recipe_v=$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' "$dir/pullgate-recipe.toml" | head -n 1)

# A host with a broker of nodkey is not a new host, and not one of this
# recipe yet: it must be moved first.
why=$(nkm_moved) || {
	bad "$why. This run changed nothing"
	stop_failed
}

# old_broker_file prints a file of an earlier broker that is there: its
# config, its known_hosts or its state. It fails when there is none.
old_broker_file() {
	for f in "$NKP_ETC/broker.toml" "$NKP_ETC/known_hosts" "$NKH_STATE_DIR"; do
		if [ -e "$f" ] || [ -L "$f" ]; then
			printf '%s\n' "$f"
			return 0
		fi
	done
	return 1
}
lost_binary() {
	bad "$1 is there, but $NKH_SEALTAP is not, so this is not a new host. This run installed nothing. Fix: install sealtap as root with install.sh, not older than the version that this host had (docs/setup.md section 2)"
}

# install_new installs sealtap $recipe_v on a new host, with the Ansible
# recipe of that version (host-get-recipe.sh checks it first), as the
# first Apply does, but with no broker config. It is for a host that never
# had a broker: before it installs anything, it stops when a broker runs,
# when its config or its state is there, or when a unit or a drop-in is
# there that the role would replace or remove.
install_new() {
	# shellcheck disable=SC2046 # the paths have no spaces: they are ours
	why=$(nkh_root_only $(nkh_dirs_of "${NKH_SEALTAP%/*}")) || {
		bad "$why. This run installed nothing. Fix: as root, make it a folder of root that no group and no others can write"
		return 1
	}
	state=$(nkh_broker_state) || {
		bad "cannot ask systemd whether $NKH_UNIT runs. This run installed nothing. Fix: check it as root with systemctl status $NKH_UNIT"
		return 1
	}
	[ "$state" = stopped ] || {
		bad "$NKH_UNIT runs, or systemd tries to start it, so this is not a new host. This run installed nothing. Fix: check it as root with systemctl status $NKH_UNIT, and install sealtap with install.sh (docs/setup.md section 2)"
		return 1
	}
	# A broker host that lost its sealtap file: a person installs the
	# version that it had, or a newer one.
	if nkh_absent && f=$(old_broker_file); then
		lost_binary "$f"
		return 1
	fi
	for f in credentials.conf ssh-keys.conf; do
		if [ -e "$NKH_UNIT_FILE.d/$f" ] || [ -L "$NKH_UNIT_FILE.d/$f" ]; then
			# An install that was cut off: only this setup can finish it.
			if nkh_new_host_mark "$recipe_v" >/dev/null; then
				bad "the install of sealtap $recipe_v was cut off, and $NKH_UNIT_FILE.d/$f is there: the install would remove it. This run changed nothing. Fix: as root, move the file out of that folder, run the same pullgate bootstrap again, then put it back"
				return 1
			fi
			bad "$NKH_UNIT_FILE.d/$f is there, a drop-in of an earlier setup, so this is not a new host. This run installed nothing. Fix: as root, move it away, or install sealtap with install.sh (docs/setup.md section 2)"
			return 1
		fi
	done
	if ! out=$("$dir/host-get-recipe.sh" "$recipe_v" 2>&1) || ! rec=$(nkh_recipe "$recipe_v"); then
		printf '%s\n' "$out"
		bad "host-get-recipe.sh $recipe_v failed (above). This run installed nothing. Fix what it says, then run pullgate bootstrap again"
		return 1
	fi
	unit=$rec/roles/sealtap/files/sealtap.service
	if [ -L "$NKH_UNIT_FILE" ] || { [ -e "$NKH_UNIT_FILE" ] && ! cmp -s "$unit" "$NKH_UNIT_FILE"; }; then
		if nkh_new_host_mark "$recipe_v" >/dev/null; then
			bad "the install of sealtap $recipe_v was cut off, and $NKH_UNIT_FILE is not the unit of sealtap $recipe_v. This run changed nothing. Fix: as root, move it away (keep your changes in a drop-in, docs/setup.md section 8), then run the same pullgate bootstrap again"
			return 1
		fi
		bad "$NKH_UNIT_FILE is there, but it is not the unit of sealtap $recipe_v, so this is not a new host. This run installed nothing. Fix: as root, move it away (keep your changes in a drop-in, docs/setup.md section 8), or install sealtap with install.sh (docs/setup.md section 2)"
		return 1
	fi
	work=$(mktemp -d /tmp/sealtap-host-setup.XXXXXX) || {
		bad "cannot make a temporary directory in /tmp. Fix: check /tmp as root"
		return 1
	}
	trap 'rm -rf "$work"' EXIT
	# From here on, a run that was cut off goes on at the next bootstrap.
	if ! nkh_new_host_write installing "$recipe_v" ||
		! printf 'sealtap_version: "%s"\nsealtap_broker_config: ""\n' "$recipe_v" >"$work/host.yml"; then
		bad "cannot write $NKH_NEW_HOST or $work/host.yml. This run installed nothing. Fix: check the disk as root"
		return 1
	fi
	echo "sealtap setup ($name): installing sealtap $recipe_v with $rec/playbooks/broker-host.yml"
	if ! nkh_playbook "$rec" "$work/host.yml" "$work" >"$work/out" 2>&1; then
		cat "$work/out"
		bad "the playbook that installs sealtap $recipe_v failed (above). Fix what it says, then run the same pullgate bootstrap again: it goes on with the install"
		return 1
	fi
	if ! got=$(nkh_installed) || [ "$got" != "$recipe_v" ]; then
		bad "the playbook passed, but sealtap $recipe_v is not installed: $got. Fix: check $NKH_SEALTAP as root, then run pullgate bootstrap again"
		return 1
	fi
	if [ -L "$NKH_UNIT_FILE" ] || ! cmp -s "$unit" "$NKH_UNIT_FILE"; then
		bad "the playbook passed, but $NKH_UNIT_FILE is not the unit of sealtap $recipe_v. Fix: check it as root, then run pullgate bootstrap again"
		return 1
	fi
	nkh_new_host_write installed "$recipe_v" || {
		bad "cannot write $NKH_NEW_HOST. Fix: check the disk as root, then run pullgate bootstrap again"
		return 1
	}
	ok "sealtap $recipe_v and its unit are installed; the broker was not started"
}

# 0. A new host. newhost is set while sealtap comes from this setup and its
# broker does not run yet: then the config may be missing (step 2), and
# there is no broker to check (step 6). The mark in NKH_NEW_HOST says so
# at the next bootstrap too; a host with sealtap and no mark goes through
# every check below.
newhost=
if nkh_absent; then
	if [ "$role" = broker ]; then
		if f=$(old_broker_file); then
			lost_binary "$f"
			stop_failed
		fi
		bad "sealtap is not installed. Fix: set up the host instance first, with only the line --instance sealtap-host: its setup installs sealtap $recipe_v (or install sealtap as root with install.sh, docs/setup.md section 2). Then set up the broker and start it, and add this instance (docs/setup.md, \"Set up a new host\")"
		stop_failed
	fi
	nkh_recipe_version >/dev/null || {
		bad "$(nkh_recipe_version)"
		stop_failed
	}
	install_new || stop_failed
	newhost=1
elif [ "$role" = host ] && mark=$(nkh_new_host_mark "$recipe_v") && [ "$(nkh_installed)" = "$recipe_v" ] && [ "$(nkh_broker_state)" = stopped ]; then
	if [ "$mark" = installing ]; then
		install_new || stop_failed
	fi
	newhost=1
elif [ "$role" = host ] && got=$(nkh_installed) && [ "$got" != "$recipe_v" ] && nkh_new_host_mark "$got" >/dev/null && [ "$(nkh_broker_state)" = stopped ]; then
	# The setup of another version began here, and the broker was never
	# started: that version goes on.
	bad "the setup of this new host began with sealtap $got, and its broker does not run yet, but this is the recipe of sealtap $recipe_v. Fix: give the recipe of $got, https://github.com/code6x/sealtap/releases/download/v$got/sealtap_${got}_pullgate.tar.gz; a newer version comes later, in a commit of host.yml"
	stop_failed
fi

# 1. The installed sealtap is the version of this recipe: a script of a
# new version never runs with an older sealtap. Only the host instance
# takes over an older sealtap (from NKH_OLDEST on): its scripts run the
# Ansible recipe of this version, and its first Apply updates sealtap to
# it. Never a newer one: the role never goes back.
# target is the version of the Ansible recipe that the host instance runs.
takeover=
target=
if inst=$(nkh_installed); then
	target=$inst
	if [ "$inst" = "$recipe_v" ]; then
		ok "sealtap $inst is installed, the version of this recipe"
	elif [ "$role" = host ] && nkh_older "$inst" "$recipe_v" && ! nkh_older "$inst" "$NKH_OLDEST"; then
		takeover=1
		target=$recipe_v
		ok "sealtap $inst is installed; the first Apply updates it to $recipe_v (the broker restarts, $(nkh_restart_ends "$inst"))"
	elif [ "$role" = host ] && nkh_older "$inst" "$recipe_v"; then
		bad "sealtap $inst is installed, older than $NKH_OLDEST, the oldest sealtap that the host instance takes over. Fix: as root, update sealtap to $NKH_OLDEST or newer first (docs/setup.md section 13, \"Upgrades and key changes\")"
	elif [ "$role" = host ]; then
		bad "this is the recipe of sealtap $recipe_v, but sealtap $inst is installed, which is newer: the host instance never goes back. Fix: give the recipe of the installed version, https://github.com/code6x/sealtap/releases/download/v$inst/sealtap_${inst}_pullgate.tar.gz"
	else
		bad "this is the recipe of sealtap $recipe_v, but sealtap $inst is installed. Fix: give the recipe of the installed version, https://github.com/code6x/sealtap/releases/download/v$inst/sealtap_${inst}_pullgate.tar.gz (or set up the host instance first: its first Apply updates sealtap, docs/setup.md \"Take over a host with an older sealtap\")"
	fi
else
	bad "$inst"
	inst=
fi

# 2. The live config: both files, and the two lines at its top that the
# scripts read.
noconfig=
if [ -n "$newhost" ]; then
	noconfig=1
	for f in $NKP_FILES; do
		if [ -e "$NKP_ETC/$f" ] || [ -L "$NKP_ETC/$f" ]; then noconfig=; fi
	done
fi
if [ -n "$noconfig" ]; then
	echo "sealtap setup ($name): note: a new host: there is no broker config in $NKP_ETC yet"
elif why=$(nkp_files_ok "$NKP_ETC"); then
	ok "$NKP_ETC/broker.toml and $NKP_ETC/known_hosts are plain files"
	if nkp_known_hosts_ok; then
		ok "broker.toml has known_hosts = \"$(nkp_top_key "$NKP_ETC/broker.toml" known_hosts)\" at its top"
	else
		bad "broker.toml needs the line known_hosts = \"$NKP_ETC/known_hosts\" before its first [section], once, as one plain line. Fix: change it as root (docs/setup.md, \"The config repo\")"
	fi
	if nkp_top_key "$NKP_ETC/broker.toml" audit_log >/dev/null; then
		ok "broker.toml has one audit_log line at its top"
	else
		bad "broker.toml needs one line audit_log = \"...\" before its first [section], as one plain line: health.sh reads the status file next to the audit log. Fix: change it as root (docs/setup.md section 7)"
	fi
else
	bad "$why. Fix: set up the broker config first (docs/setup.md section 7)"
fi

# 3. The check user: pullgate runs check and summary as it, with no
# other groups. It is in the config, or pullgate-check-NAME for a new one.
user=
if [ -f "$NKH_PGETC/$name.toml" ]; then
	user=$(sed -n 's/^[[:space:]]*check_user[[:space:]]*=[[:space:]]*"\([a-z_][a-z0-9_-]*\)".*/\1/p' "$NKH_PGETC/$name.toml" | head -n 1)
fi
[ -n "$user" ] || user=pullgate-check-$name
# as_user CMD...: run CMD as the check user, as pullgate does: its own
# group only.
as_user() {
	if [ "$NKH_ROOT_UID" != 0 ]; then
		"$@"
	else
		setpriv --reuid="$user" --regid="$(id -g "$user")" --clear-groups -- "$@"
	fi
}
if ! id -u "$user" >/dev/null 2>&1; then
	bad "the check user $user does not exist. Fix: run pullgate bootstrap again; it makes the user"
elif [ "$role" = broker ]; then
	# check.sh compares the commit with the live config.
	if as_user test -r "$NKP_ETC/broker.toml" && as_user test -r "$NKP_ETC/known_hosts"; then
		ok "the check user $user can read $NKP_ETC/broker.toml and known_hosts"
	else
		bad "the check user $user cannot read $NKP_ETC/broker.toml and known_hosts (it has no other group). Fix: as root, chmod 0644 $NKP_ETC/broker.toml $NKP_ETC/known_hosts and check each folder above them (docs/setup.md section 7)"
	fi
else
	# host-check.sh runs the installed sealtap as the check user.
	if [ -n "$inst" ] && as_user "$NKH_SEALTAP" version --offline >/dev/null 2>&1; then
		ok "the check user $user can run $NKH_SEALTAP"
	else
		bad "the check user $user cannot run $NKH_SEALTAP version --offline. Fix: install sealtap as root with install.sh (docs/setup.md section 2)"
	fi
fi

# 4. The host instance: the Ansible recipe of the installed sealtap (on a
# takeover: of this recipe's version, which the first Apply runs), and
# the unit of its role. The role of that version takes a stock unit of
# any release from NKH_OLDEST on (sealtap_stock_unit_sha256s).
if [ "$role" = host ] && [ -n "$inst" ] && [ -n "$target" ] && { [ "$inst" = "$recipe_v" ] || [ -n "$takeover" ]; }; then
	# From here on, inst is the version of the Ansible recipe.
	inst=$target
	if out=$("$dir/host-get-recipe.sh" "$inst" 2>&1); then
		ok "the Ansible recipe of sealtap $inst is checked and in $NKH_OPT/sealtap-ansible-$inst"
		rec=$NKH_OPT/sealtap-ansible-$inst
		# A unit that differs only in LoadCredentialEncrypted= and
		# MemoryMax= lines moves to the data: sealtap_credentials and
		# sealtap_memory_max. The names and the size are safe to show.
		if u=$("$NKH_PYTHON" -I "$dir/host-unit.py" setup "$NKH_UNIT_FILE" "$rec/roles/sealtap/files/sealtap.service" 2>&1); then
			case $u in
			stock)
				if [ -n "$takeover" ]; then
					ok "$NKH_UNIT_FILE is the stock unit of a release; the first Apply replaces it with the unit of sealtap $inst"
				else
					ok "$NKH_UNIT_FILE is the unit of the role of sealtap $inst"
				fi
				;;
			*)
				ok "$NKH_UNIT_FILE differs from the unit of sealtap $inst only in LoadCredentialEncrypted= and MemoryMax= lines"
				echo "  It loads the credentials: $(printf '%s\n' "$u" | sed -n 2p); MemoryMax: $(printf '%s\n' "$u" | sed -n 3p)."
				echo "  The first Apply replaces the unit only when host.yml lists each of these credentials in"
				echo "  sealtap_credentials (or an SSH key ssh-NAME as NAME in sealtap_ssh_keys), with sealtap_memory_max"
				echo "  for the size; else it stops before any change (docs/setup.md, \"The host instance\")."
				;;
			esac
		else
			bad "$NKH_UNIT_FILE is not the unit of sealtap $inst: it differs in other lines than LoadCredentialEncrypted= and MemoryMax= ($u). Fix: as root, keep that change in a drop-in, such as /etc/systemd/system/sealtap.service.d/local.conf, install $rec/roles/sealtap/files/sealtap.service as $NKH_UNIT_FILE, run systemctl daemon-reload and systemctl restart sealtap (docs/setup.md section 9)"
		fi
	else
		printf '%s\n' "$out"
		bad "host-get-recipe.sh $inst failed (above). Fix what it says, then run pullgate bootstrap again"
	fi
fi

# 5. The broker config instance: credentials from the config repo. The
# host settings with the defaults, and the age identity of the host, once.
if [ "$role" = broker ]; then
	if [ ! -e "$NKP_SETTINGS" ] && [ ! -L "$NKP_SETTINGS" ]; then
		# With a TPM2 chip, the credentials are bound to it too.
		wk=host
		! systemd-creds has-tpm2 >/dev/null 2>&1 || wk=host+tpm2
		if (umask 022 && mkdir -p "${NKP_SETTINGS%/*}" &&
			sed "s/^credential_with_key = \"host\"\$/credential_with_key = \"$wk\"/" "$dir/settings.default.toml" >"$NKP_SETTINGS.new" &&
			chmod 0644 "$NKP_SETTINGS.new" && mv -f "$NKP_SETTINGS.new" "$NKP_SETTINGS"); then
			ok "wrote the default host settings to $NKP_SETTINGS, with credential_with_key = \"$wk\""
		else
			bad "cannot write $NKP_SETTINGS. Fix: as root, copy $dir/settings.default.toml there (mode 0644)"
		fi
	fi
	if ! [ -e "$NKP_SETTINGS" ]; then
		:
	elif why=$(nkp_settings_load); then
		ok "the host settings $NKP_SETTINGS are good"
	else
		bad "$why. Fix: change $NKP_SETTINGS as root (docs/setup.md, \"Credentials from the config repo\")"
	fi
	nkp_settings_load >/dev/null 2>&1 || NKP_WITH_KEY=
	if [ ! -d "$NKP_CREDENTIALS" ]; then
		echo "sealtap setup ($name): note: there is no folder $NKP_CREDENTIALS, so no age identity was made. To take credentials from the config repo, make it as root (docs/setup.md, \"Encrypted credentials\"), and run the bootstrap again"
	elif [ -z "$NKP_WITH_KEY" ]; then
		bad "no age identity was made: $NKP_SETTINGS has no good credential_with_key. Fix: set it as root"
	elif ! out=$(sealtap broker age-keygen --with-key "$NKP_WITH_KEY" --identity "$NKP_IDENTITY" 2>&1) ||
		! rec=$(printf '%s\n' "$out" | grep -x 'age1pq1[a-z0-9]*'); then
		printf '%s\n' "$out"
		bad "sealtap broker age-keygen failed (above). Fix what it says"
	elif ! (umask 022 && printf '%s\n' "$rec" >"$NKP_RECIPIENT.new" && chmod 0644 "$NKP_RECIPIENT.new" &&
		mv -f "$NKP_RECIPIENT.new" "$NKP_RECIPIENT"); then
		bad "cannot write $NKP_RECIPIENT. Fix: check $NKP_ETC as root"
	else
		ok "the age identity of this host is $NKP_IDENTITY. Its recipient (the public key) is:"
		echo "    $rec"
		echo "  Put this line into credentials/recipient.txt of the config repo; encrypt each credential to it."
	fi
fi

# 6. The broker runs the live config: the health check of both instances.
if [ "$failed" = 0 ] && [ -n "$newhost" ]; then
	echo "sealtap setup ($name): note: the broker does not run yet, so it was not checked. As root, do these steps next"
	echo "  (docs/setup.md, \"Set up a new host\"):"
	echo "  1. Put the credentials into $NKP_CREDENTIALS. Write a drop-in $NKH_UNIT_FILE.d/credentials.conf"
	echo "     that loads only these, and list them in sealtap_credentials of host.yml: the broker does not start"
	echo "     when a credential that its unit names is missing."
	echo "  2. Write $NKP_ETC/broker.toml, with at least one [client.NAME], and $NKP_ETC/known_hosts."
	echo "  3. Start the broker: systemctl daemon-reload, then systemctl enable --now $NKH_UNIT"
	echo "  4. Ask for the first commit: pullgate status $name --ask-again"
	echo "  Before that, a commit of the data repo gets a notice, or a question whose Apply changes nothing."
elif [ "$failed" = 0 ]; then
	if out=$("$dir/health.sh" 2>&1); then
		ok "health.sh: ${out#sealtap health: }"
	else
		bad "health.sh: ${out#sealtap health: }. Fix: start the broker with the live config (systemctl restart sealtap, as root), and read journalctl -u sealtap"
	fi
fi

[ "$failed" = 0 ] || stop_failed
echo "sealtap setup ($name): every check passed"
