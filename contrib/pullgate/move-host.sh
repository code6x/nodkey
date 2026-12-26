#!/bin/sh
# move-host.sh moves a broker host that pullgate manages from nodkey, the
# old name of sealtap, to sealtap, and gives its pullgate instances this
# recipe (docs/setup.md section 13, "A broker host with pullgate"). A
# person runs it as root, once:
#
#   move-host.sh --check [NAME...]   look, and change nothing
#   move-host.sh [NAME...]           move the host
#
# It runs only in the folder that "pullgate recipe fetch" made: pullgate
# checked the SHA-256 and the build attestation of this file before it
# was there. Its version is the one of the folder.
#
# It finds the instances by itself. NAME gives one by hand, also with its
# kind: NAME=broker or NAME=host.
#
# The move runs as a unit of systemd, so it goes on when the connection of
# the person ends. The same command shows the rest then, and goes on after
# a stop. It has no copy of the steps of the move: it checks pullgate,
# installs the checked sealtap, pauses the instances, runs "sealtap setup
# move", and gives the instances the new recipe.
#
# The last line begins with DONE, READY (--check) or STOPPED.
# Exit codes: 0 DONE or READY, 1 STOPPED, 64 wrong usage.
#
# All the work is in functions, and only the last line starts it.
set -u
umask 022

# Only the tests set these: the root folder of the host that they make, the
# user that counts as root there, and the folders of their programs. NKH_GH
# is a fake gh, as in host-get-recipe.sh. The real root gets none of the first
# three from its environment.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
if [ "$(id -u)" = 0 ]; then unset NKM_ROOT NKM_PATH NKH_ROOT_UID; fi
PATH=${NKM_PATH:-$PATH}
ROOT=${NKM_ROOT:-}
ROOT_UID=${NKH_ROOT_UID:-0}

recipes=$ROOT/usr/local/lib/pullgate/recipes/code6x/sealtap
releases=https://github.com/code6x/sealtap/releases/download
etc=$ROOT/etc/pullgate
mark=$ROOT/var/lib/sealtap-move/state.json
# The mark that this script paused the instances, and not the owner.
ours=$ROOT/root/sealtap-move-host.paused
log=$ROOT/root/sealtap-move-host.log
unit=sealtap-move-host
docs='docs/setup.md section 13, "A broker host with pullgate"'

usage() {
	cat <<EOF
Usage: move-host.sh [--check] [NAME[=broker|=host] ...]

Move this broker host from nodkey to sealtap, and give its pullgate
instances the recipe of sealtap. Run it as root. Run it with --check first.

  --check   look, and change nothing
  NAME      a pullgate instance, as ls /etc/pullgate/*.toml shows it
            (default: the instances that have the recipe of nodkey or of
            sealtap)
  --help    print this help

See $docs.
Exit codes: 0 done or ready, 1 stopped, 64 wrong usage.
EOF
}
usage_error() {
	printf 'move-host.sh: %s; see "move-host.sh --help" (exit 64)\n' "$1" >&2
	exit 64
}
stop() {
	echo "STOPPED: $1"
	exit 1
}

# folder_ok: this folder is what pullgate unpacked, and nobody changed it
# since: each file, against the record that pullgate wrote. Else it says
# what is wrong, and fails.
folder_ok() {
	python3 -I - "$dir" "$url" "$ROOT_UID" <<'EOF'
import hashlib, json, os, stat, sys

d, url, uid = sys.argv[1], sys.argv[2], int(sys.argv[3])
RECORD = ".pullgate-recipe.json"


def bad(why):
    print(why)
    sys.exit(1)


try:
    with open(os.path.join(d, RECORD), "rb") as f:
        record = json.load(f)
    want = dict(record["files"])
except (OSError, ValueError, KeyError, TypeError):
    bad("it has no record of pullgate that can be read")
if record.get("url") != url:
    bad("its record does not name " + url)
paths = [d]
for base, dirs, files in os.walk(d):
    paths += [os.path.join(base, n) for n in dirs + files]
for p in paths:
    rel = os.path.relpath(p, d)
    try:
        st = os.lstat(p)
        if st.st_uid != uid or (stat.S_IMODE(st.st_mode) & 0o022 and not stat.S_ISLNK(st.st_mode)):
            bad("not only root can change " + rel)
        if stat.S_ISDIR(st.st_mode) or rel == RECORD:
            continue
        if not stat.S_ISREG(st.st_mode) or rel not in want:
            bad(rel + " is not a file of the recipe")
        with open(p, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != want.pop(rel):
                bad(rel + " changed after pullgate unpacked it")
    except OSError:
        bad("cannot read " + rel)
if want:
    bad(sorted(want)[0] + " is missing")
EOF
}

# field FILE KEY: a text value at the top of a record that pullgate wrote.
field() { sed -n 's/^'"$2"' = "\([^"\\]*\)"$/\1/p' "$1" 2>/dev/null | head -n 1; }

# repo_value FILE KEY: a text value of [repo] in the config of an instance.
repo_value() { sed -n '/^\[repo\]/,/^\[/s/^[[:space:]]*'"$2"'[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -n 1; }

# record_kind RECORD: broker or host, or nothing when it does not say it.
record_kind() {
	case $(field "$1" repo):$(field "$1" instance) in
	code6x/nodkey:nodkey-broker | code6x/sealtap:sealtap-broker) echo broker ;;
	code6x/nodkey:nodkey-host | code6x/sealtap:sealtap-host) echo host ;;
	esac
}

# find_instances sets instances to "NAME:broker NAME:host", with one or both,
# and left to the instances of nodkey that a person left out, and that must
# not run any more. It stops when it is not sure.
find_instances() {
	brokers='' hosts='' left=''
	for a in $names; do
		n=${a%%=*}
		[ -f "$etc/$n.toml" ] ||
			stop "there is no $etc/$n.toml. $same Give the names as ls /etc/pullgate/*.toml shows them."
		known=$(record_kind "$etc/$n.recipe")
		case $a in
		*=*) kind=${a#*=} ;;
		*) kind=$known ;;
		esac
		[ -n "$kind" ] ||
			stop "$etc/$n.recipe does not say which kind of instance $n is. $same Give the kind too: $n=broker for the instance with broker.toml, or $n=host for the one with host.yml."
		[ -z "$known" ] || [ "$kind" = "$known" ] ||
			stop "$etc/$n.recipe says that the kind of $n is $known, not $kind. $same Give $n=$known."
		add_instance "$n" "$kind"
	done
	for f in "$etc"/*.toml; do
		[ -f "$f" ] || continue
		n=${f##*/}
		n=${n%.toml}
		case $n in *[!a-z0-9-]*) continue ;; esac # no name for pullgate
		case "$names " in *" $n "* | *" $n="*) continue ;; esac
		record=$etc/$n.recipe
		if [ ! -e "$record" ]; then
			# As sealtap setup move finds an instance: its config names
			# nodkey, and has an apply. The other files there, such as
			# listener.toml, only name instances.
			if ! grep -Eq 'nodkey|sealtap' "$f" || ! grep -Eq '^[[:space:]]*apply[[:space:]]*=' "$f"; then continue; fi
			# When both are given, this is another one. sealtap setup move
			# refuses as long as it is active.
			if [ -n "$names" ] && [ -n "$brokers" ] && [ -n "$hosts" ]; then
				! grep -Eq '^[[:space:]]*apply[[:space:]]*=.*nodkey' "$f" || left="$left $n"
				continue
			fi
			stop "$n has something of nodkey or sealtap in its config, but no record $record of a recipe. $same Is it the instance with broker.toml or the one with host.yml? Then give all names by hand, with its kind: $n=broker or $n=host. If it is neither, give the names of these two, or move $f away until the move is done."
		fi
		project=$(field "$record" repo)
		case $project in
		code6x/nodkey | code6x/sealtap) ;;
		'') stop "cannot read in $record which recipe $n has. $same Give the names of the instances by hand, or move $f and the record away when pullgate does not use them." ;;
		*) continue ;;
		esac
		kind=$(record_kind "$record")
		[ -n "$kind" ] ||
			stop "$record does not say which kind of instance $n is. $same Give the instances by hand, with the kind: $n=broker for the instance with broker.toml, or $n=host for the one with host.yml."
		if [ -n "$names" ]; then
			case $kind:$brokers:$hosts in
			broker::* | host:*:) stop "$n has the recipe of $project too, and you did not give it. $same Give all instances:$names $n." ;;
			esac
			[ "$project" != code6x/nodkey ] || left="$left $n"
			continue
		fi
		manager=$(field "$record" managed_by)
		[ -z "$manager" ] ||
			stop "$n was added by the pullgate manager $manager, which still names the recipe of nodkey. $same Take its entry out of the instances.toml of $manager first, with a commit and a tap. Then give the instances by hand, with the kind, such as $n=$kind."
		add_instance "$n" "$kind"
	done
	[ -n "$brokers$hosts" ] ||
		stop "no pullgate instance on this host has the recipe of nodkey or of sealtap. $same If there is one, give its name and its kind, such as NAME=broker. On a host without pullgate, install sealtap and run sealtap setup move (docs/setup.md section 13)."
	for l in "$brokers" "$hosts"; do
		case $l in
		*' '*) stop "more than one instance has the same kind: $l. $same Give the names of the right ones, one of each kind at most." ;;
		esac
	done
	instances="${brokers:+$brokers:broker}${brokers:+${hosts:+ }}${hosts:+$hosts:host}"
	[ -z "$left" ] || left=" Never resume$left: it still has the recipe of nodkey."
}
add_instance() {
	case $2 in
	broker) brokers=${brokers:+$brokers }$1 ;;
	host) hosts=${hosts:+$hosts }$1 ;;
	esac
}

# each ACTION: pullgate status with --pause or --resume, for each instance.
each() {
	for i in $instances; do pullgate status "${i%:*}" "$1" >/dev/null || return 1; done
}

# sound: no instance is broken, and no apply runs or was cut off. bad is
# the one that is not sound. A resume would end this state without a look at
# the host.
sound() {
	for i in $instances; do
		bad=${i%:*}
		! grep -Eqs '^ *"(broken|in_progress)":' "$ROOT/var/lib/pullgate/$bad/state.json" || return 1
	done
}

# get_sealtap OPT [ARGS...]: install.sh of the role in OPT, which
# host-get-recipe.sh checked, gets sealtap and checks it. Its lines are
# shown only when it fails: at the end it says to restart the broker, and
# that is not for here.
get_sealtap() {
	role=$1/sealtap-ansible-$V
	shift
	if ! said=$(sh "$role/roles/sealtap/files/install.sh" --version "$V" ${NKH_GH:+--gh "$NKH_GH"} "$@" 2>&1); then
		printf '%s\n' "$said"
		return 1
	fi
	if [ "$have" = "$V" ]; then
		echo "sealtap $V is installed already. Its file was not checked again."
	else
		echo "sealtap $V is there: install.sh checked its SHA-256 and its build attestation."
	fi
}

# doctor COMMAND...: runs the command, and shows its lines, but not the ones
# that are ok: they do not fit on a phone.
doctor() {
	code=0
	said=$("$@" 2>&1) || code=$?
	echo "$* (only what is not ok):"
	printf '%s\n' "$said" | grep -v '^ok ' || :
	return "$code"
}

# check_move: sealtap setup move --check of the version that makes the move.
# When it is not installed yet, a checked copy in a folder of root does it,
# which goes away.
check_move() {
	program=sealtap
	if [ "$have" != "$V" ]; then
		echo "sealtap $V is not installed yet. This gets it into a temporary folder, only to look."
		tmp=$(mktemp -d "$ROOT/root/.sealtap-move-check.XXXXXX") || stop "cannot make a temporary folder in $ROOT/root. $same Fix what it says above."
		trap 'rm -rf "$tmp"' EXIT
		trap 'exit 1' HUP INT TERM PIPE
		if ! mkdir "$tmp/opt" "$tmp/work" "$tmp/bin" ||
			! NKH_OPT=$tmp/opt NKH_WORK=$tmp/work "$dir/host-get-recipe.sh" "$V" ||
			! get_sealtap "$tmp/opt" --bin-dir "$tmp/bin"; then
			stop "cannot get sealtap $V, or it did not pass its checks. $same Fix what it says above, then run the same command again."
		fi
		program=$tmp/bin/sealtap
	fi
	if said=$("$program" setup move --check 2>&1); then
		printf '%s\n' "$said"
		return 0
	fi
	printf '%s\n' "$said" | not_ours || return 1
	echo "The move can start. It installs sealtap and pauses the instances first, and gives them the new recipe at the end."
}

# not_ours shows what "sealtap setup move --check" said, without the refusals
# for what this script does itself before the move: it installs sealtap, and
# pauses its instances; and without the note that they need the new recipe.
# It fails when there is another refusal, or when it cannot tell. A test
# compares the texts here with the ones of sealtap.
not_ours() {
	awk -v v="$V" -v names=" $(for i in $instances; do printf '%s ' "${i%:*}"; done)" '
		/^refused: / {
			all++
			own = $0 == "refused: /usr/local/bin/sealtap is not there" ||
				$0 == "refused: /usr/local/bin/sealtap is not the sealtap " v " that runs now" ||
				(index($0, "refused: the pullgate instance " $5 " is active: ") == 1 && index(names, " " $5 " "))
			if (!own) others++
		}
		/^(refused:|    fix:) / && own { next }
		/^Nothing was changed\. The move does not start before the [0-9]+ refused/ {
			told = $11
			next
		}
		# A move that began has another last line.
		/^Nothing was changed\. As root, sealtap setup move goes on/ { told = all }
		/^note: the pullgate instances .* stay paused: they have the recipe of nodkey\./ {
			list = $0
			sub(/^note: the pullgate instances /, "", list)
			sub(/ stay paused: .*/, "", list)
			n = split(list, each, ", ")
			known = 0
			for (i = 1; i <= n; i++) if (index(names, " " each[i] " ")) known++
			if (known == n) next
		}
		{ print }
		END { exit !(all > 0 && told == all && !others) }'
}

run() {
	if [ "$mode" = check ]; then echo "== Check this host. Nothing is changed"; else echo "== 1. Check this host, and get sealtap $V"; fi
	begun='' phase='' off='' switched=yes now="nodkey runs as before" same="Nothing was changed."
	[ "$(readlink "$ROOT/etc/nodkey")" != sealtap ] || begun=yes phase=moved
	[ ! -e "$mark" ] || begun=yes phase=$(sed -n 's/^ *"phase": "\([a-z]*\)".*/\1/p' "$mark")
	clean="Fix that first, and run the same command again."
	if [ "$phase" = moved ]; then
		now="this host is moved"
	elif [ -n "$begun" ]; then
		now="the move began, so maybe no broker runs: go on with sealtap setup move, or undo it with sealtap setup move --back"
		same="This run changed nothing, but $now."
	elif [ -e "$ours" ]; then
		now="nodkey runs as before, but pullgate is still paused"
		same="This run changed nothing, but pullgate is still paused."
	fi
	if [ -n "$begun" ] && { [ "$phase" != moved ] || [ -e "$ours" ]; }; then
		clean="Check the host. Then run pullgate status NAME --resume && pullgate status NAME --pause, and run the same command again."
	fi

	why=$(folder_ok) ||
		stop "the folder $dir is not as pullgate unpacked it: $why. $same Move the folder away, run pullgate recipe fetch $url, then run the same command again."
	find_instances
	set --
	echo "The pullgate instances:"
	for i in $instances; do
		n=${i%:*} kind=${i#*:}
		from=$(repo_value "$etc/$n.toml" url) keys=$(repo_value "$etc/$n.toml" known_hosts)
		case $kind in
		broker) text="the broker config" ;;
		*) text="the host settings" ;;
		esac
		echo "  $n: $text, from ${from:-an unknown repo}, with the recipe $(field "$etc/$n.recipe" repo) $(field "$etc/$n.recipe" version)"
		[ -n "$from" ] || stop "cannot read url in [repo] of $etc/$n.toml. $same Write it as url = \"...\"."
		[ ! -e "$ROOT/var/lib/pullgate/$n/paused" ] || off=$n
		[ "$(field "$etc/$n.recipe" repo)" = code6x/sealtap ] || switched=
		set -- "$@" --instance "$n" --recipe-instance "sealtap-$kind" --repo "$from" ${keys:+--known-hosts "$keys"}
	done
	echo "If one is missing or wrong, stop here, and give the names by hand (move-host.sh --help)."
	sound || stop "$bad is broken, or an apply runs or was cut off. $same See why with pullgate status $bad. $clean"
	if [ "$phase" = moved ] && [ -n "$switched" ] && [ ! -e "$ours" ]; then
		[ -z "$off" ] || stop "this host is moved, with the new recipe, but $off is paused. $same If you did not pause it, run pullgate status $off --resume."
		echo "DONE: this host was moved before. $same$left"
		exit 0
	fi
	if [ -z "$begun" ]; then
		[ -z "$off" ] || [ -e "$ours" ] || stop "$off is paused. $same See why with pullgate status $off, then run pullgate status $off --resume."
		[ "$(nodkey version --offline)" = "nodkey 0.15.1" ] || stop "this host does not have nodkey 0.15.1. $same Update nodkey first, with a commit and a tap."
		doctor pullgate doctor || stop "pullgate has a problem. $same Fix what it says above."
	fi
	have=$(sealtap version --offline 2>/dev/null)
	have=${have#sealtap }
	[ "$(printf '%s\n' "$have" "$V" | sort -V | tail -n 1)" = "$V" ] ||
		stop "this host has sealtap $have, and this recipe does not put the older $V in its place. $same Run the move-host.sh of the recipe of that version: pullgate recipe fetch $releases/vX.Y.Z/sealtap_X.Y.Z_pullgate.tar.gz, with its X.Y.Z."
	if [ "$mode" = check ]; then
		[ "$phase" != back ] || stop "a way back to nodkey did not come to its end. This run changed nothing. Finish it with sealtap setup move --back. Or go to sealtap again with $command"
		check_move || stop "sealtap setup move --check refuses this host. $same Fix what it says above, then run the same command again."
		echo "READY: the checks passed. $same$left To move this host, run: $command"
		exit 0
	fi
	if [ -z "$begun" ] || [ "$have" != "$V" ]; then
		if ! "$dir/host-get-recipe.sh" "$V" || ! get_sealtap "$ROOT/opt"; then
			stop "sealtap $V is not installed; $now. Fix what it says above, then run the same command again."
		fi
	fi

	echo "== 2. Pause pullgate, and move the host"
	next="Leave the instances paused, and run the same command again after that."
	if [ -z "$begun" ]; then
		next="Then run pullgate status NAME --resume for each instance, and run the same command again."
		clean="Fix that. $next"
	fi
	if ! touch "$ours" || ! each --pause; then
		[ -n "$begun" ] || rm -f "$ours"
		stop "cannot pause all instances; $now. Fix what it says above. $next"
	fi
	if ! sound; then
		[ -n "$begun" ] || rm -f "$ours"
		stop "$bad is broken, or an apply runs or was cut off, and pullgate is paused; $now. See why with pullgate status $bad. $clean"
	fi
	if ! sealtap setup move; then
		if [ -n "$begun" ] || [ -e "$mark" ]; then
			stop "the move is not done, and pullgate is paused. Do what it says above, then run the same command again. To undo the move: sealtap setup move --back"
		fi
		rm -f "$ours"
		each --resume || stop "the move did not begin; nodkey runs as before, but an instance is still paused. Run pullgate status NAME --resume."
		stop "the move did not begin; nodkey runs as before, and pullgate too. Fix what it says above, then run the same command again."
	fi

	echo "== 3. Give the instances the recipe of sealtap"
	pullgate bootstrap --add --recipe "$url" --replace-config "$@" ||
		stop "sealtap runs, but pullgate is paused. Fix what it says above, then run the same command again."
	if ! each --resume || ! rm -f "$ours"; then
		stop "sealtap runs, with the new recipe, but an instance is still paused. Fix what it says above, then run the same command again."
	fi
	note=''
	doctor sealtap doctor broker || note=" sealtap doctor broker names a problem above."
	doctor pullgate doctor || note="$note pullgate doctor names a problem above."
	echo "DONE: this host runs sealtap $V, and pullgate has its recipe.$note$left"
	exit 0
}

busy() { systemctl is-active --quiet "$unit.service"; }

# follow shows the lines of the unit up to its end.
follow() {
	pid=$(systemctl show -p MainPID --value "$unit.service" 2>/dev/null) || pid=''
	case $pid in
	'' | 0 | *[!0-9]*) cat -- "$log" ;;
	*) tail -n +1 -s 0.2 -f --pid="$pid" -- "$log" ;;
	esac
	case $(tail -n 1 -- "$log") in
	DONE:*) exit 0 ;;
	STOPPED:*) exit 1 ;;
	esac
	stop "the run ended in the middle, as after a kill or a restart of the machine. Run the same command again: it goes on, or says what to do."
}

# start runs this script as a unit, and shows its lines.
start() {
	if busy; then
		echo "The move runs already, as the unit $unit. These are its lines:"
		follow
	fi
	if [ -e "$log" ]; then mv -f "$log" "$log.old"; fi
	(umask 077 && : >"$log") || stop "cannot write $log. Nothing was changed. Fix what it says above, then run the same command again."
	# shellcheck disable=SC2086 # the names, one word each
	systemd-run --quiet --collect --unit="$unit" -p Type=exec "$dir/move-host.sh" --in-unit $names || busy ||
		stop "systemd did not start the unit $unit. Nothing was changed. Fix what it says above, then run the same command again."
	echo "The move runs as the unit $unit. If the connection ends, it goes on: log in again, and run the same command to see the rest."
	follow
}

main() {
	mode=move names=''
	for a in "$@"; do
		case $a in
		--check) mode=check ;;
		--in-unit) mode=unit ;; # only start gives this
		-h | --help)
			usage
			exit 0
			;;
		-*) usage_error "unknown option $a" ;;
		*)
			# Also no line break: grep looks at each line.
			case $a in
			*[!a-z0-9=-]*) usage_error "'$a' is not NAME, NAME=broker or NAME=host" ;;
			esac
			printf '%s\n' "$a" | grep -Eqx '[a-z0-9][a-z0-9-]{0,31}(=(broker|host))?' ||
				usage_error "'$a' is not NAME, NAME=broker or NAME=host"
			names="$names $a"
			;;
		esac
	done
	[ "$(id -u)" = "$ROOT_UID" ] || stop "run this as root. Nothing was changed."
	dir=$(cd -- "$(dirname -- "$0")" 2>/dev/null && pwd -P) || dir=''
	V=${dir##*/}
	if [ "$dir" != "$recipes/$V" ] || ! printf '%s\n' "$V" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'; then
		stop "this script runs only in the folder that pullgate made. Nothing was changed. Run pullgate recipe fetch $releases/vX.Y.Z/sealtap_X.Y.Z_pullgate.tar.gz, then $recipes/X.Y.Z/move-host.sh ($docs)."
	fi
	url=$releases/v$V/sealtap_${V}_pullgate.tar.gz
	command=$dir/move-host.sh$names
	case $mode in
	check)
		! busy || stop "the move runs now, as the unit $unit. To see it, run: $command"
		run
		;;
	unit)
		exec >>"$log" 2>&1
		run
		;;
	*) start ;;
	esac
}

main "$@"
