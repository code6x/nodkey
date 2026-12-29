# shellcheck shell=sh
# The shared part of the pullgate recipe of sealtap (docs/setup.md, "Change
# the config from git with pullgate"). The four scripts source it from
# their own directory. It is never run alone.
#
# The scripts are installed on the broker host from a release of sealtap,
# never run from the tree of a config repo. pullgate runs each one with an
# empty environment, so the NKP_ values below are the defaults on a host.
# Tests set them.

NKP_ETC=${NKP_ETC:-/etc/sealtap}
# The folder of nodkey, the name of sealtap up to 0.15.x: on a host that
# "sealtap setup move" moved, a link to NKP_ETC.
NKP_OLD_ETC=${NKP_OLD_ETC:-/etc/nodkey}
NKP_UNIT=${NKP_UNIT:-sealtap.service}
NKP_CREDENTIALS=${NKP_CREDENTIALS:-/etc/sealtap/credentials}
NKP_HEALTH_TIMEOUT=${NKP_HEALTH_TIMEOUT:-60}

# The two files of the config, in the repo and in NKP_ETC.
NKP_FILES="broker.toml known_hosts"

# nkp_files_ok DIR: both files are in DIR, as plain files. A symlink is
# refused, even one to a plain file.
nkp_files_ok() {
	for f in $NKP_FILES; do
		if [ -L "$1/$f" ] || [ ! -f "$1/$f" ]; then
			echo "$1/$f is missing, or is not a plain file (a symlink is refused)"
			return 1
		fi
	done
}

# nkp_action OLD NEW prints "reload" when the broker can take every change
# from the config in the directory OLD to the one in NEW with a reload,
# and "restart" when it cannot. This is the one place that decides it.
#
# sealtap broker config-diff --reload answers with the check that the broker
# itself runs on a reload (DESIGN.md section 14, "Reload"): also for a
# change that the list of config-diff does not show, such as a new order of
# a list in [logins.*]. It takes OLD for the config that the broker runs.
# Any other answer than a yes means a restart: also a failed compare, and a
# sealtap that is too old to know --reload. A new SSH key, or a key with
# another file, needs a restart too: systemd loads the credentials only at
# the start. So does a line that config-diff hides: it could be such a key.
nkp_action() {
	nkp_diff=$(sealtap broker config-diff "$1" "$2" 2>/dev/null)
	if [ $? -le 1 ]; then
		printf '%s\n' "$nkp_diff" |
			LC_ALL=C grep -Eq '^(⚠ |  )(SSH key ".*": (new key|file changed)|\[hidden: )'
		# grep exits with 1 only when there is no such line.
		if [ $? -eq 1 ] && sealtap broker config-diff --reload "$1" "$2" >/dev/null 2>&1; then
			echo reload
			return 0
		fi
	fi
	echo restart
}

# nkp_host_parts LIVE NEW prints the changes from the live config in the
# directory LIVE to the one in NEW that only a person on the host may make,
# and fails when there is one, or when the compare fails. These parts are
# the gate itself: the approval channel and its token, the TLS key, the
# listen address, the paths of known_hosts and the audit log, and the
# stores with their programs and credentials. A commit that changes them
# could send a credential to another server, or approve its own requests.
# Two keys of the channel are not the gate: timeout and ssh_timeout say how
# long a request waits, never who may approve it or where it goes.
#
# The approvers of [telegram] (user_ids and names) are the gate too, but
# root may let commits change them: approvers_from_repo = true in the host
# settings (docs/setup.md, "Approvers from the config repo"). Then a commit
# may add and remove a person. It may never change the name of a person
# who stays, or give a name to another person: a block can name its
# approvers by these names. Only a rollback may take all names away: the
# commit that it takes back gave them. No file, a file that is not good and
# no such key all mean false. The setting is not enough when somebody
# changed the approvers by hand on the host (nkp_may_change_approvers).
#
# A new store is refused too, but a rollback may bring back one that the
# failed commit removed (nkp_goes_back).
#
# This is a list of the lines of config-diff that a commit may cause, never
# of the ones that it may not: any other line is refused, with or without
# ⚠. So a new part of the config is refused until it is added here, and so
# is a line that config-diff hides ("[hidden: too long]") or cuts (it ends
# with "…"): nobody can read what it changes.
nkp_host_parts() {
	nkp_diff=$(sealtap broker config-diff "$1" "$2" 2>&1)
	case $? in
	0) return 0 ;;
	1) ;;
	*)
		printf '%s\n' "$nkp_diff"
		return 1
		;;
	esac
	nkp_n='"[^"\\]+"'
	nkp_ok="^(⚠ |  )(client $nkp_n: "
	nkp_ok="$nkp_ok|(secret|project|logins|SSH key) $nkp_n( item (…[A-Za-z0-9_-]+|$nkp_n))?( client $nkp_n)?: "
	nkp_ok="$nkp_ok|known_hosts: (new )?host $nkp_n( |: |, |\$)"
	nkp_ok="$nkp_ok|\\[(telegram|ntfy)\\] (ssh_)?timeout: changed from [0-9hms.]+ to [0-9hms.]+\$"
	nkp_ok="$nkp_ok|\\[updates\\] check: changed "
	nkp_ok="$nkp_ok|\\[preapprove\\] (max_ahead|max_open|max_uses|max_grants): changed "
	nkp_ok="$nkp_ok|\\[standing\\]: (new|removed): "
	nkp_ok="$nkp_ok|\\[standing\\] (max_days|max_window|max_uses|max_grants|warn_days|summary): changed )"
	nkp_ok="$nkp_ok|^  store $nkp_n: removed\$"
	if printf '%s\n' "$nkp_diff" | LC_ALL=C grep -Eq '^(⚠ |  )\[telegram\] (user_ids?|names): ' &&
		nkp_settings_load && [ "$NKP_APPROVERS" = true ] && nkp_may_change_approvers; then
		nkp_who="($nkp_n \\([0-9]+\\)|[0-9]+)"
		nkp_can="this person can approve every request(, but not of (access $nkp_n(, $nkp_n){0,2}( and [1-9][0-9]* more)?|[1-9][0-9]* access blocks?))?"
		nkp_ok="$nkp_ok|^⚠ \\[telegram\\] user_ids?: the approver changed from $nkp_who to $nkp_who; $nkp_can\$"
		nkp_ok="$nkp_ok|^⚠ \\[telegram\\] user_ids: (new approver $nkp_who; $nkp_can|approver $nkp_who removed)\$"
		nkp_ok="$nkp_ok|^⚠ \\[telegram\\] user_ids: the first approver is now $nkp_who, not $nkp_who; only the first can end all grants with one tap\$"
		nkp_ok="$nkp_ok|^  \\[telegram\\] user_ids: the same (approvers in another order; the first one stays|approver, written as user_id or user_ids)\$"
		nkp_ok="$nkp_ok|^⚠ \\[telegram\\] notice_chat_id: the notices still go to $nkp_who, who is no approver now\$"
		nkp_ok="$nkp_ok|^⚠ \\[telegram\\] names: approver [0-9]+ gets the name $nkp_n\$"
		[ "${PULLGATE_ROLLBACK:-}" != 1 ] ||
			nkp_ok="$nkp_ok|^⚠ \\[telegram\\] names: (approver [0-9]+ has no name now \\(was $nkp_n\\)|the name of approver [0-9]+ has spaces or letters that do not show)\$"
	fi
	if printf '%s\n' "$nkp_diff" | LC_ALL=C grep -Eq '^⚠ store ".*": new store ' && nkp_goes_back "$2"; then
		nkp_ok="$nkp_ok|^⚠ store $nkp_n: new store of type $nkp_n(, (file|program) \".*)?\$"
	fi
	# grep -v exits with 1 only when every line is in the list, and grep
	# with 1 only when no line is cut. Any other exit is a refusal.
	printf '%s\n' "$nkp_diff" | LC_ALL=C grep -Ev "$nkp_ok"
	[ $? -eq 1 ] || return 1
	printf '%s\n' "$nkp_diff" | LC_ALL=C grep '…$'
	[ $? -eq 1 ]
}

# nkp_goes_back NEW: this is the rollback of the last apply, the live files
# are the very ones that it installed, and those in the directory NEW are
# the very ones that were live before it. So the rollback brings back only
# what the host had. NKP_FILES_BACK holds the commit of that apply
# (pullgate gives the failed commit of a rollback in PULLGATE_OLD_SHA), and
# the sums of the files before and after it. apply.sh writes and empties it.
NKP_FILES_BACK=$NKP_ETC/pullgate-files-go-back
nkp_goes_back() {
	[ "${PULLGATE_ROLLBACK:-}" = 1 ] && [ -n "${PULLGATE_OLD_SHA:-}" ] && [ -f "$NKP_FILES_BACK" ] &&
		nkp_was=$(nkp_files_sum "$1") && nkp_live=$(nkp_files_sum "$NKP_ETC") &&
		[ "$(cat "$NKP_FILES_BACK")" = "$PULLGATE_OLD_SHA $nkp_was $nkp_live" ]
}

# nkp_files_sum DIR prints one SHA-256 for the two files of the config.
nkp_files_sum() {
	# shellcheck disable=SC2086 # NKP_FILES is a list of names.
	nkp_sums=$(cd "$1" && sha256sum -- $NKP_FILES) || return 1
	nkp_sums=$(printf '%s\n' "$nkp_sums" | sha256sum) && [ -n "$nkp_sums" ] || return 1
	echo "${nkp_sums%% *}"
}

# nkp_may_change_approvers: a commit may change the approvers only when the
# live ones are those of the last applied commit. Otherwise somebody
# changed them by hand, such as to remove a person whose account was
# stolen, and a commit without that change would undo it: also one whose
# question was sent before the change, and so says nothing about it.
#
# A rollback goes to the last applied commit, so it needs a proof that the
# live approvers come from the apply that it takes back: NKP_GO_BACK holds
# the commit of that apply (pullgate gives the failed commit of a rollback
# in PULLGATE_OLD_SHA), and the SHA-256 of the broker.toml that apply.sh
# installed over the approvers of the last applied commit. No note, an empty
# one, such as after an apply that stopped early, a note of another commit or
# of none, and a live file that somebody changed after the apply all mean no.
NKP_GO_BACK=$NKP_ETC/pullgate-approvers-go-back
nkp_may_change_approvers() {
	if [ "${PULLGATE_ROLLBACK:-}" = 1 ]; then
		[ -n "${PULLGATE_OLD_SHA:-}" ] && [ -f "$NKP_GO_BACK" ] &&
			nkp_live=$(nkp_sha "$NKP_ETC/broker.toml") && [ -n "$nkp_live" ] &&
			[ "$(cat "$NKP_GO_BACK")" = "$PULLGATE_OLD_SHA $nkp_live" ] && return 0
		echo "A rollback may not change the approvers here: they were changed by hand, or the apply of the failed commit did not change them."
		echo "Push a new commit that has the approvers of the host."
		return 1
	fi
	[ -n "${PULLGATE_OLD_TREE:-}" ] && nkp_approvers_same "$NKP_ETC" "$PULLGATE_OLD_TREE" && return 0
	echo "The approvers in $NKP_ETC are not those of the last applied commit (a change by hand, or no commit yet)."
	echo "Commit the approvers of the host first. The next commit can change them."
	return 1
}

# nkp_approvers_same A B: the configs in the directories A and B have the
# same approvers, names and notice chat. A compare that fails is a no.
nkp_approvers_same() {
	nkp_same=$(sealtap broker config-diff "$1" "$2" 2>&1)
	[ $? -le 1 ] || return 1
	# grep exits with 1 only when there is no such line.
	printf '%s\n' "$nkp_same" |
		LC_ALL=C grep -Eq '^(⚠ |  )(\[telegram\] (user_ids?|names|notice_chat_id): |the approval channel: )'
	[ $? -eq 1 ]
}

# nkp_approver_lines LIVE NEW prints the lines of config-diff about the
# approvers of [telegram], each with "WARN: " in place of the mark:
# pullgate shows such a line in the head of the question, which it never
# cuts, but at most 10 of them (nkp_approvers_fit).
nkp_approver_lines() {
	nkp_all=$(sealtap broker config-diff "$1" "$2" 2>&1)
	[ $? -le 1 ] || return 1
	printf '%s\n' "$nkp_all" |
		LC_ALL=C sed -n -E 's/^(⚠ |  )(\[telegram\] (user_ids?|names|notice_chat_id): )/WARN: \2/p'
}

# nkp_approvers_fit LIVE NEW: the question can show every change of the
# approvers. A list that cannot be made is a no.
nkp_approvers_fit() {
	nkp_lines=$(nkp_approver_lines "$1" "$2") || return 1
	nkp_count=$(printf '%s\n' "$nkp_lines" | wc -l) && [ "$nkp_count" -le 10 ]
}

# nkp_top_key FILE KEY prints the string value of the top-level KEY of the
# TOML file FILE, such as audit_log. It reads only a plain line,
# KEY = "VALUE" or KEY = 'VALUE' with an optional comment, before the
# first section. Anything else, or the key twice, is a failure.
nkp_top_key() {
	awk -v key="$2" '
		/^[ \t]*\[/ { exit }
		{
			line = $0
			sub(/^[ \t]+/, "", line)
			if (index(line, key) != 1) next
			rest = substr(line, length(key) + 1)
			if (rest !~ /^[ \t]*=/) next
			sub(/^[ \t]*=[ \t]*/, "", rest)
			if (match(rest, /^"[^"\\]*"/) || match(rest, /^\047[^\047]*\047/)) {
				val = substr(rest, 2, RLENGTH - 2)
				if (substr(rest, RLENGTH + 1) ~ /^[ \t]*(#.*)?$/) { n++; next }
			}
			bad = 1
		}
		END { if (bad || n != 1) exit 1; print val }
	' "$1"
}

# nkp_paths_plain DIR: broker.toml in DIR names known_hosts and audit_log
# at its top, each on one plain line. The scripts read these lines, and a
# config that hides them (such as an escape in the string) would mean the
# same to sealtap, and stop health.sh, the rollback and each later commit.
nkp_paths_plain() {
	for k in known_hosts audit_log; do
		nkp_top_key "$1/broker.toml" "$k" >/dev/null || {
			echo "broker.toml needs $k = \"...\" before its first [section], once, as one plain line with no escapes. Fix: write it as in the live config"
			return 1
		}
	done
}

# nkp_known_hosts_ok: the live config names the known_hosts that apply.sh
# installs. That is NKP_ETC/known_hosts, or the same file by its old path,
# through the link of the move. The move leaves broker.toml as it was, and a
# commit may not change this line (nkp_host_parts), so the old path is good
# for as long as the link is there. Any other path fails.
nkp_known_hosts_ok() {
	nkp_kh=$(nkp_top_key "$NKP_ETC/broker.toml" known_hosts) || return 1
	[ "$nkp_kh" != "$NKP_ETC/known_hosts" ] || return 0
	[ "$nkp_kh" = "$NKP_OLD_ETC/known_hosts" ] && nkp_link=$(readlink "$NKP_OLD_ETC") &&
		[ "${NKP_OLD_ETC%/*}/$nkp_link" = "$NKP_ETC" ]
}

# nkp_run ACTION reloads or restarts the broker.
nkp_run() {
	case $1 in
	reload) sealtap broker reload --config "$NKP_ETC/broker.toml" ;;
	restart) systemctl restart "$NKP_UNIT" ;;
	*) return 1 ;;
	esac
}

# ---------------------------------------------------------------------
# Credentials from the config repo (docs/setup.md, "Credentials from the
# config repo"; DESIGN.md section 18). credentials/NAME.age is a broker
# credential, encrypted with age to the identity of this host. Only
# apply.sh decrypts it, with sealtap broker age-to-cred: the value goes
# from memory to systemd-creds encrypt on a pipe, never into a file, an
# argument, the environment or the output. A tree with no credentials/
# folder, on a host with no record, changes nothing here.

# The host's age identity, itself a systemd credential (root, 0600), and
# its recipient (the public key, 0644, for check.sh). setup.sh makes both
# once.
NKP_IDENTITY=${NKP_IDENTITY:-$NKP_CREDENTIALS/age-identity.cred}
NKP_RECIPIENT=${NKP_RECIPIENT:-$NKP_ETC/age-recipient}
# The record of the applied files: one line "NAME SHA256" for each
# NAME.age that apply.sh installed; the last line of a NAME is the one in
# use, and "NAME -" means removed from the repo. It holds no secret: the
# check user reads it.
NKP_RECORD=${NKP_RECORD:-$NKP_ETC/pullgate-credentials}
# The host settings of the instance (pullgate's README, "Host settings").
# Only root may write them; the repo never can.
NKP_SETTINGS=${NKP_SETTINGS:-/etc/pullgate-recipes/${PULLGATE_INSTANCE:-sealtap-broker}/settings.toml}
# The unit file; its drop-ins are in $NKP_UNIT_FILE.d/*.conf.
NKP_UNIT_FILE=${NKP_UNIT_FILE:-/etc/systemd/system/$NKP_UNIT}
# The owner of the settings must be root. Only the tests, which do not
# run as root, set NKP_ROOT_UID: then their own user counts as root.
NKP_ROOT_UID=${NKP_ROOT_UID:-0}
# apply.sh stages the new .cred files in NKP_CRED_NEW, and keeps the old
# ones in NKP_CRED_OLD until health.sh passes, or puts them back. The file
# "pending" in NKP_CRED_OLD says that the copy is whole; a restore removes
# it first, so a copy that a failed restore left is never removed by a
# script, only by root.
NKP_CRED_NEW=$NKP_CREDENTIALS/pullgate-new
NKP_CRED_OLD=$NKP_CREDENTIALS/pullgate-old
# The signers' namespace: "nodkey-credential:NAME", so a signature holds
# only for the one name.
NKP_SIG_NS=nodkey-credential

# nkp_creds_used TREE: true when credentials/ is in TREE, or the host has
# a record (so a removed folder is still listed).
nkp_creds_used() {
	[ -e "$1/credentials" ] || [ -L "$1/credentials" ] || [ -e "$NKP_RECORD" ]
}

# nkp_root_file PATH: PATH is a plain file, owned by root, that no group
# or other can write, in a folder of the same kind.
nkp_root_file() {
	for p in "$1" "${1%/*}"; do
		if [ -L "$p" ]; then
			echo "$p is a symlink"
			return 1
		fi
		o=$(stat -c %u "$p") || return 1
		[ "$o" = 0 ] || [ "$o" = "$NKP_ROOT_UID" ] || {
			echo "$p is not owned by root"
			return 1
		}
		m=$(stat -c %a "$p") || return 1
		case $m in
		'' | *[!0-7]*)
			echo "cannot read the mode of $p"
			return 1
			;;
		esac
		[ $((0$m & 022)) -eq 0 ] || {
			echo "$p can be written by a group or others"
			return 1
		}
	done
	[ -f "$1" ] || {
		echo "$1 is not a plain file"
		return 1
	}
}

# nkp_settings_load reads the host settings into NKP_SIGNERS (one
# "TYPE KEY" per line), NKP_WITH_KEY and NKP_APPROVERS ("true" when a
# commit may change the approvers). No file means the defaults: no
# signers, the --with-key that systemd-creds chooses, and no approvers
# from a commit. All three stay empty when the file is not good.
nkp_settings_load() {
	NKP_SIGNERS=
	NKP_WITH_KEY=
	NKP_APPROVERS=
	[ -e "$NKP_SETTINGS" ] || [ -L "$NKP_SETTINGS" ] || return 0
	nkp_root_file "$NKP_SETTINGS" || return 1
	nkp_set=$(awk '
		function bad(why) { printf "%s line %d: %s\n", FILENAME, NR, why; err = 1 }
		{
			line = $0
			sub(/^[ \t]+/, "", line)
			sub(/[ \t]+$/, "", line)
		}
		line == "" || line ~ /^#/ { next }
		{
			if (!match(line, /^[a-z_]+[ \t]*=[ \t]*/)) { bad("not KEY = VALUE"); next }
			key = substr(line, 1, RLENGTH)
			sub(/[ \t]*=.*/, "", key)
			val = substr(line, RLENGTH + 1)
			if (seen[key]++) { bad("the key " key " is there twice"); next }
			if (key == "credential_with_key") {
				if (!match(val, /^"[a-z0-9+-]*"/)) { bad("credential_with_key must be a string, such as \"host+tpm2\""); next }
				w = substr(val, 2, RLENGTH - 2)
				if (substr(val, RLENGTH + 1) !~ /^[ \t]*(#.*)?$/) { bad("text after the value"); next }
				if (w !~ /^(host|tpm2|host\+tpm2)$/) { bad("credential_with_key must be \"host+tpm2\", \"host\" or \"tpm2\""); next }
				out = out "with_key " w "\n"
			} else if (key == "approvers_from_repo") {
				if (!match(val, /^(true|false)/) || substr(val, RLENGTH + 1) !~ /^[ \t]*(#.*)?$/) { bad("approvers_from_repo must be true or false"); next }
				out = out "approvers " substr(val, 1, 4) "\n"
			} else if (key == "credential_signers") {
				if (substr(val, 1, 1) != "[") { bad("credential_signers must be a list on one line: [\"ssh-ed25519 AAAA...\"]"); next }
				rest = substr(val, 2)
				ok = 0
				for (;;) {
					sub(/^[ \t]+/, "", rest)
					if (substr(rest, 1, 1) == "]") { rest = substr(rest, 2); ok = 1; break }
					if (!match(rest, /^"[^"\\]*"/)) { bad("credential_signers: each key is a string in \"\", and the list ends with ]"); break }
					k = substr(rest, 2, RLENGTH - 2)
					rest = substr(rest, RLENGTH + 1)
					if (k !~ /^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-rsa) [A-Za-z0-9+\/]+=*( [^ ]+)*$/) {
						bad("credential_signers: not a public SSH key, as in a .pub file"); break
					}
					split(k, part, " ")
					keys = keys "signer " part[1] " " part[2] "\n"
					sub(/^[ \t]+/, "", rest)
					if (substr(rest, 1, 1) == ",") rest = substr(rest, 2)
					else if (substr(rest, 1, 1) != "]") { bad("credential_signers: a \",\" or \"]\" is missing"); break }
				}
				if (!ok) next
				if (rest !~ /^[ \t]*(#.*)?$/) { bad("text after the list"); next }
				out = out keys
			} else {
				bad("unknown key " key "; the keys are approvers_from_repo, credential_signers and credential_with_key")
			}
		}
		END { if (err) exit 1; printf "%s", out }
	' "$NKP_SETTINGS") || {
		printf '%s\n' "$nkp_set"
		return 1
	}
	NKP_SIGNERS=$(printf '%s\n' "$nkp_set" | sed -n 's/^signer //p')
	NKP_WITH_KEY=$(printf '%s\n' "$nkp_set" | sed -n 's/^with_key //p')
	NKP_APPROVERS=$(printf '%s\n' "$nkp_set" | sed -n 's/^approvers true$/true/p')
}

# nkp_unit_creds prints the names of the credentials that the unit loads
# from $NKP_CREDENTIALS/NAME.cred, one per line: the
# LoadCredentialEncrypted=NAME:PATH lines of the unit file and its
# drop-ins, in the order systemd reads them. An empty assignment resets
# the list. Keep this the one place of the list (issue #255 may take it
# from the role's data).
nkp_unit_creds() {
	if [ ! -f "$NKP_UNIT_FILE" ] || [ ! -r "$NKP_UNIT_FILE" ]; then
		echo "cannot read the unit file $NKP_UNIT_FILE"
		return 1
	fi
	set -- "$NKP_UNIT_FILE"
	for f in "$NKP_UNIT_FILE.d"/*.conf; do
		[ ! -f "$f" ] || set -- "$@" "$f"
	done
	awk -v dir="$NKP_CREDENTIALS" '
		/^[ \t]*LoadCredentialEncrypted[ \t]*=/ {
			v = $0
			sub(/^[^=]*=[ \t]*/, "", v)
			sub(/[ \t]+$/, "", v)
			if (v == "") { split("", want); next }
			i = index(v, ":")
			if (!i) next
			n = substr(v, 1, i - 1)
			if (substr(v, i + 1) == dir "/" n ".cred") want[n] = 1
			else delete want[n]
		}
		END { for (k in want) print k }
	' "$@" | LC_ALL=C sort
}

# nkp_name_ok NAME: the rule of a credential name. age-identity is the
# host's own identity: never from the repo.
nkp_name_ok() {
	case $1 in
	'' | [!A-Za-z0-9]* | *[!A-Za-z0-9_-]* | age-identity) return 1 ;;
	esac
	[ "${#1}" -le 64 ]
}

# nkp_sha FILE prints the SHA-256 of FILE.
nkp_sha() {
	nkp_s=$(sha256sum <"$1") || return 1
	echo "${nkp_s%% *}"
}

# nkp_record_cur NAME prints the SHA-256 in use for NAME, "-" when it was
# removed from the repo, or nothing.
nkp_record_cur() {
	[ -f "$NKP_RECORD" ] || return 0
	awk -v n="$1" '$1 == n { v = $2 } END { print v }' "$NKP_RECORD"
}

# nkp_record_seen NAME SHA: true when NAME had the file SHA before.
nkp_record_seen() {
	[ -f "$NKP_RECORD" ] && awk -v n="$1" -v s="$2" '$1 == n && $2 == s { f = 1 } END { exit !f }' "$NKP_RECORD"
}

# nkp_creds_check TREE [root]: the rules of credentials/ in TREE. It
# prints each problem with its fix, and fails when there is one. With
# root (apply.sh), recipient.txt is compared with the identity itself;
# else with $NKP_RECIPIENT. It never decrypts.
nkp_creds_check() {
	d=$1/credentials
	[ -e "$d" ] || [ -L "$d" ] || return 0
	if [ -L "$d" ] || [ ! -d "$d" ]; then
		echo "credentials/ is not a folder (a symlink is refused). Fix: make credentials/ a folder in the repo"
		return 1
	fi
	nkp_settings_load || {
		echo "Fix the host settings $NKP_SETTINGS as root (docs/setup.md, \"Credentials from the config repo\")."
		return 1
	}
	if ! units=$(nkp_unit_creds); then
		printf '%s\n' "$units"
		echo "Fix: the unit must be readable (docs/setup.md section 8)."
		return 1
	fi
	nkp_bad=0
	nkp_allowed=
	if [ -n "$NKP_SIGNERS" ]; then
		if ! command -v ssh-keygen >/dev/null 2>&1; then
			echo "credential_signers is set, but there is no ssh-keygen. Fix: install the OpenSSH client as root."
			return 1
		fi
		nkp_allowed=$(mktemp) || return 1
		printf '%s\n' "$NKP_SIGNERS" | sed "s/^/$NKP_SIG_NS namespaces=\"$NKP_SIG_NS:*\" /" >"$nkp_allowed"
	fi
	for p in "$d"/* "$d"/.[!.]* "$d"/..?*; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		b=${p##*/}
		if [ -L "$p" ] || [ ! -f "$p" ]; then
			echo "credentials/$b: not a plain file (a symlink or a folder is refused). Fix: put each file itself into credentials/"
			nkp_bad=1
			continue
		fi
		case $b in
		recipient.txt)
			# The whole file: a second recipient could stand after the part
			# that is compared, and age would encrypt to it too.
			if [ "$(wc -c <"$p")" -gt 8192 ]; then
				echo "credentials/recipient.txt is larger than 8192 bytes. Fix: put only the line that sealtap broker age-recipient prints on the host into it"
				nkp_bad=1
				continue
			fi
			got=$(head -c 8192 "$p" | tr -d ' \t\r\n')
			if [ "${2:-}" = root ]; then
				want=$(sealtap broker age-recipient --identity "$NKP_IDENTITY" 2>&1) || {
					printf '%s\n' "$want"
					nkp_bad=1
					continue
				}
			elif ! want=$(head -c 8192 "$NKP_RECIPIENT" 2>/dev/null | tr -d ' \t\r\n') || [ -z "$want" ]; then
				echo "credentials/recipient.txt: this host has no $NKP_RECIPIENT to compare it with. Fix: as root, run sealtap broker age-recipient > $NKP_RECIPIENT (mode 0644)"
				nkp_bad=1
				continue
			fi
			if [ "$got" != "$want" ]; then
				echo "credentials/recipient.txt is not the recipient of this host. A value encrypted to it could be read by someone else. Fix: put the line that sealtap broker age-recipient prints on the host into it"
				nkp_bad=1
			fi
			;;
		README.md) ;;
		*.age.sig)
			if [ ! -f "$d/${b%.sig}" ] || [ -L "$d/${b%.sig}" ]; then
				echo "credentials/$b: there is no credentials/${b%.sig}. Fix: remove the signature, or add its file"
				nkp_bad=1
			fi
			;;
		*.age)
			n=${b%.age}
			if ! nkp_name_ok "$n"; then
				echo "credentials/$b: a NAME has 1 to 64 letters, digits, \"-\" or \"_\", starts with a letter or digit, and is not age-identity. Fix: rename it to the name of its LoadCredentialEncrypted= line"
				nkp_bad=1
				continue
			fi
			if ! printf '%s\n' "$units" | grep -qxF -- "$n"; then
				echo "credentials/$b: the unit loads no credential $n from $NKP_CREDENTIALS/$n.cred. Fix: use a name of a LoadCredentialEncrypted= line of $NKP_UNIT_FILE, or add the line as root first"
				nkp_bad=1
				continue
			fi
			if ! out=$(sealtap broker age-check "$p" 2>&1); then
				printf '%s\n' "$out" | sed -n 's|^sealtap broker age-check: .*/credentials/|credentials/|p'
				echo "Fix: encrypt the value again: age -a -R credentials/recipient.txt -o credentials/$b"
				nkp_bad=1
				continue
			fi
			if [ -n "$nkp_allowed" ]; then
				if [ ! -f "$p.sig" ] || [ -L "$p.sig" ]; then
					echo "credentials/$b: no signature credentials/$b.sig, and this host needs one (credential_signers). Fix: ssh-keygen -Y sign -f KEY -n $NKP_SIG_NS:$n credentials/$b"
					nkp_bad=1
				elif ! ssh-keygen -Y verify -f "$nkp_allowed" -I "$NKP_SIG_NS" -n "$NKP_SIG_NS:$n" -s "$p.sig" <"$p" >/dev/null 2>&1; then
					echo "credentials/$b.sig: not a good signature of credentials/$b by a key of credential_signers, for the name $n. Fix: sign it again with ssh-keygen -Y sign -f KEY -n $NKP_SIG_NS:$n credentials/$b"
					nkp_bad=1
				fi
			fi
			;;
		*)
			echo "credentials/$b: only NAME.age, NAME.age.sig, recipient.txt and README.md may be in credentials/. A plain value never goes into the repo. Fix: encrypt it with age -a, and remove the plain file from the git history too"
			nkp_bad=1
			;;
		esac
	done
	[ -z "$nkp_allowed" ] || rm -f -- "$nkp_allowed"
	return "$nkp_bad"
}

# nkp_creds_names TREE prints the NAME of each credentials/NAME.age in
# TREE whose name passes the rule, sorted.
nkp_creds_names() {
	for p in "$1/credentials"/*.age; do
		[ -f "$p" ] || continue
		n=${p##*/}
		n=${n%.age}
		! nkp_name_ok "$n" || echo "$n"
	done | LC_ALL=C sort
}

# nkp_creds_changed TREE prints the names whose file in TREE is not the
# one in use (the record).
nkp_creds_changed() {
	for n in $(nkp_creds_names "$1"); do
		s=$(nkp_sha "$1/credentials/$n.age") || return 1
		[ "$(nkp_record_cur "$n")" = "$s" ] || echo "$n"
	done
}

# nkp_creds_removed TREE prints the names in use from the record that
# have no file in TREE.
nkp_creds_removed() {
	[ -f "$NKP_RECORD" ] || return 0
	# Each name passes nkp_name_ok below: no space, no line break.
	# shellcheck disable=SC2013
	for n in $(awk '{ v[$1] = $2 } END { for (n in v) if (v[n] != "-") print n }' "$NKP_RECORD" | LC_ALL=C sort); do
		nkp_name_ok "$n" || continue
		[ -f "$1/credentials/$n.age" ] || echo "$n"
	done
}

# nkp_cred_role NAME prints what the credential NAME is to the live
# config, such as " (the approval bot)", or that the role
# is unknown. It reads
# $NKP_ETC/broker.toml, whose parts of the gate a commit cannot change.
nkp_cred_role() {
	r=$(awk -v p="\${CREDENTIALS_DIRECTORY}/$1" '
		/^[ \t]*\[/ {
			s = $0
			sub(/^[ \t]*\[[ \t]*/, "", s)
			sub(/[ \t]*\].*/, "", s)
			next
		}
		{
			line = $0
			if (!match(line, /^[ \t]*[a-z_]+[ \t]*=[ \t]*"/)) next
			k = line
			sub(/^[ \t]+/, "", k)
			sub(/[ \t]*=.*/, "", k)
			v = substr(line, RLENGTH + 1)
			sub(/".*/, "", v)
			if (v != p) next
			if (s == "" && k == "tls_key") { print "the TLS key of the broker: its pin changes"; exit }
			if (s == "telegram") { print "the approval bot"; exit }
			if (s == "ntfy") { print "the ntfy approval channel"; exit }
			if (s ~ /^store\.[A-Za-z0-9_-]+$/) { print "the access of store \"" substr(s, 7) "\""; exit }
			if (s ~ /^key\.[A-Za-z0-9_-]+$/) { print "SSH key \"" substr(s, 5) "\""; exit }
		}
	' "$NKP_ETC/broker.toml" 2>/dev/null)
	if [ -z "$r" ]; then
		case $1 in
		telegram-token) r="the approval bot" ;;
		broker-tls-key) r="the TLS key of the broker: its pin changes" ;;
		esac
	fi
	# The config names it in a form that this does not read, or not at all.
	[ -n "$r" ] || r="role unknown: look for $1 in $NKP_ETC/broker.toml"
	printf ' (%s)' "$r"
}

# nkp_creds_summary TREE prints one ⚠ line per change of a credential,
# by name only.
nkp_creds_summary() {
	if [ -e "$NKP_RECORD" ] && [ ! -r "$NKP_RECORD" ]; then
		echo "⚠ cannot read $NKP_RECORD: each credential is listed as new"
	fi
	for n in $(nkp_creds_names "$1"); do
		s=$(nkp_sha "$1/credentials/$n.age") || return 1
		cur=$(nkp_record_cur "$n" 2>/dev/null)
		[ "$cur" != "$s" ] || continue
		if nkp_record_seen "$n" "$s" 2>/dev/null; then
			what="changed back to a value that was in use before (an old value from the git history?)"
		elif [ -z "$cur" ] || [ "$cur" = - ]; then
			what="new in the repo (it replaces the value on the host, if there is one)"
		else
			what="changed"
		fi
		echo "⚠ credential \"$n\"$(nkp_cred_role "$n"): $what"
	done
	for n in $(nkp_creds_removed "$1" 2>/dev/null); do
		echo "⚠ credential \"$n\": removed from the repo (the host keeps it)"
	done
}

# nkp_creds_stage TREE NAMES: decrypt each name into $NKP_CRED_NEW, with
# the owner and mode of the live .cred (0600 for a new one).
nkp_creds_stage() {
	if [ -z "$NKP_WITH_KEY" ]; then
		echo "there is no credential_with_key in $NKP_SETTINGS. Fix: set it as root to \"host+tpm2\" or \"host\" (docs/setup.md, \"Encrypted credentials\")"
		return 1
	fi
	if ! rm -rf -- "${NKP_CRED_NEW:?}" || ! mkdir -m 0700 "$NKP_CRED_NEW"; then
		echo "cannot make $NKP_CRED_NEW"
		return 1
	fi
	for n in $2; do
		sealtap broker age-to-cred --identity "$NKP_IDENTITY" --name "$n" --with-key "$NKP_WITH_KEY" \
			"$1/credentials/$n.age" "$NKP_CRED_NEW/$n.cred" || return 1
		cur=$NKP_CREDENTIALS/$n.cred
		if [ -f "$cur" ]; then
			chmod "$(stat -c %a "$cur")" "$NKP_CRED_NEW/$n.cred" &&
				chown "$(stat -c %u:%g "$cur")" "$NKP_CRED_NEW/$n.cred" || return 1
		else
			chmod 0600 "$NKP_CRED_NEW/$n.cred" || return 1
		fi
	done
}

# nkp_creds_install TREE CHANGED REMOVED: keep a copy of each .cred that
# changes (or a NAME.none mark for a new one) and of the record in
# $NKP_CRED_OLD, then move the staged files into place and write the new
# record. health.sh removes the copy when it passes, or puts it back.
nkp_creds_install() {
	mkdir -m 0700 "$NKP_CRED_OLD" || return 1
	if [ -f "$NKP_RECORD" ]; then
		cp -p "$NKP_RECORD" "$NKP_CRED_OLD/pullgate-credentials" || return 1
	else
		: >"$NKP_CRED_OLD/pullgate-credentials.missing" || return 1
	fi
	for n in $2; do
		if [ -f "$NKP_CREDENTIALS/$n.cred" ]; then
			cp -p "$NKP_CREDENTIALS/$n.cred" "$NKP_CRED_OLD/$n.cred" || return 1
		else
			: >"$NKP_CRED_OLD/$n.none" || return 1
		fi
	done
	nkp_lines=
	for n in $2; do
		s=$(nkp_sha "$1/credentials/$n.age") || return 1
		nkp_lines="$nkp_lines$n $s
"
	done
	{
		[ ! -f "$NKP_RECORD" ] || cat "$NKP_RECORD"
		printf '%s' "$nkp_lines"
		for n in $3; do
			echo "$n -"
		done
	} >"$NKP_RECORD.new" && chmod 0644 "$NKP_RECORD.new" || return 1
	# The copy is whole: from here on, health.sh may put it back.
	sync -- "$NKP_CRED_OLD"/* "$NKP_CRED_OLD" && : >"$NKP_CRED_OLD/pending" || return 1
	for n in $2; do
		mv -f "$NKP_CRED_NEW/$n.cred" "$NKP_CREDENTIALS/$n.cred" || return 1
	done
	if [ -d "$NKP_CRED_NEW" ]; then
		rmdir "$NKP_CRED_NEW" || return 1
	fi
	mv -f "$NKP_RECORD.new" "$NKP_RECORD" || return 1
	# On the disk before the restart, and before health.sh removes the
	# copy.
	for n in $2; do
		sync -- "$NKP_CREDENTIALS/$n.cred" || return 1
	done
	sync -- "$NKP_RECORD" "$NKP_CREDENTIALS" "$NKP_ETC"
}

# nkp_creds_restore puts back what $NKP_CRED_OLD holds: the old .cred
# files, no file for a name that was new, and then the old record. It
# fails when a step fails, and then keeps $NKP_CRED_OLD (with no
# "pending") and the new record, so the next apply stops.
nkp_creds_restore() {
	[ -d "$NKP_CRED_OLD" ] || return 0
	rm -f -- "$NKP_CRED_OLD/pending" || return 1
	nkp_ok=0
	for f in "$NKP_CRED_OLD"/*.cred; do
		[ -f "$f" ] || continue
		mv -f "$f" "$NKP_CREDENTIALS/${f##*/}" || nkp_ok=1
	done
	for f in "$NKP_CRED_OLD"/*.none; do
		[ -f "$f" ] || continue
		n=${f##*/}
		rm -f -- "${NKP_CREDENTIALS:?}/${n%.none}.cred" && rm -f -- "$f" || nkp_ok=1
	done
	[ "$nkp_ok" = 0 ] || return 1
	if [ -f "$NKP_CRED_OLD/pullgate-credentials" ]; then
		mv -f "$NKP_CRED_OLD/pullgate-credentials" "$NKP_RECORD" || return 1
	elif [ -f "$NKP_CRED_OLD/pullgate-credentials.missing" ]; then
		rm -f -- "$NKP_RECORD" "$NKP_CRED_OLD/pullgate-credentials.missing" || return 1
	fi
	rm -f -- "$NKP_RECORD.new" "$NKP_CRED_NEW"/*.cred
	[ ! -d "$NKP_CRED_NEW" ] || rmdir "$NKP_CRED_NEW"
	sync -- "$NKP_CREDENTIALS" "$NKP_ETC" && rmdir "$NKP_CRED_OLD"
}
