# shellcheck shell=sh
# The shared part of the host instance of the pullgate recipe of sealtap
# (docs/setup.md, "The host instance"). host-check.sh, host-summary.sh,
# host-apply.sh, host-get-recipe.sh and setup.sh source it from their own
# directory. It is never run alone.
#
# The data repo of the host instance holds only data: host.yml. All code
# that reads it comes from a checked sealtap release: this recipe, and the
# Ansible recipe in /opt. pullgate runs each script with a fixed
# environment (PATH and the PULLGATE_ values only), so the NKH_ values
# below are the paths on a host. Only the tests set them.

NKH_SEALTAP=${NKH_SEALTAP:-/usr/local/bin/sealtap}
NKH_PULLGATE=${NKH_PULLGATE:-/usr/local/bin/pullgate}
NKH_OPT=${NKH_OPT:-/opt}
NKH_PGETC=${NKH_PGETC:-/etc/pullgate}
NKH_WORK=${NKH_WORK:-/var/lib/sealtap-host}
NKH_PYTHON=${NKH_PYTHON:-/usr/bin/python3}
NKH_ANSIBLE_PLAYBOOK=${NKH_ANSIBLE_PLAYBOOK:-ansible-playbook}
NKH_UNIT_FILE=${NKH_UNIT_FILE:-/etc/systemd/system/sealtap.service}
NKH_UNIT=${NKH_UNIT:-sealtap.service}
# Every file of the code must be owned by root. Only the tests, which do
# not run as root, set NKH_ROOT_UID: then their own user counts as root.
NKH_ROOT_UID=${NKH_ROOT_UID:-0}
# The releases of sealtap. The tests set a local server.
NKH_RELEASES=${NKH_RELEASES:-https://github.com/code6x/sealtap/releases/download}
NKH_VERSION_RE='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

# The oldest installed sealtap that the host instance takes over: the
# first release with this name. A takeover runs the recipe of a newer
# release B with sealtap A installed, until its first Apply updates sealtap
# to B (docs/setup.md, "Take over a host with an older sealtap"). A host
# with nodkey, the name before 0.16.0, is never taken over: a person moves
# it first (moved-lib.sh).
NKH_OLDEST=0.16.0

# The mark of a new host: setup.sh writes it before it installs sealtap on
# a host with none, and host-apply.sh removes it after the first Apply
# whose playbook passed with a broker that runs. One line: "installing
# X.Y.Z", then "installed X.Y.Z". The check user reads it. No other host
# has it.
NKH_NEW_HOST=${NKH_NEW_HOST:-/etc/pullgate-recipes/${PULLGATE_INSTANCE:-sealtap-host}/new-host}

# The state directory of the broker (StateDirectory= of the unit). systemd
# makes it at the first start of the broker.
NKH_STATE_DIR=${NKH_STATE_DIR:-/var/lib/sealtap}

# The only broker config of the host. The role checks it with sealtap
# broker check of the new binary before a restart.
NKH_BROKER_CONFIG=/etc/sealtap/broker.toml

# The only files that the data repo may hold (docs/setup.md, "The data
# repo of the host instance"). Any other path fails the check: so a commit
# cannot push the summary out of the question with many files (pullgate
# cuts a long question).
NKH_ALLOWED_FILES='host.yml
README.md
schema/host.schema.json
.github/workflows/check.yml
.github/pull_request_template.md'

# nkh_root_only PATH...: each path is there, owned by root, no link, and
# nobody but root can write it.
nkh_root_only() {
	for p in "$@"; do
		if [ -L "$p" ] || [ ! -e "$p" ]; then
			echo "$p is missing, or is a link"
			return 1
		fi
		o=$(stat -c %u "$p")
		[ "$o" = 0 ] || [ "$o" = "$NKH_ROOT_UID" ] || {
			echo "$p is not owned by root"
			return 1
		}
		# The bits 020 and 002: a group or others may write.
		[ $((0$(stat -c %a "$p") & 022)) -eq 0 ] || {
			echo "$p can be written by a group or others"
			return 1
		}
	done
}

# nkh_dirs_of PATH prints PATH and each directory above it, up to /.
nkh_dirs_of() {
	p=$1
	while :; do
		printf '%s\n' "$p"
		[ "$p" != / ] || break
		p=${p%/*}
		[ -n "$p" ] || p=/
	done
}

# nkh_installed prints the version of the installed sealtap, X.Y.Z. It runs
# the binary only when only root can change it and each directory above it.
nkh_installed() {
	# shellcheck disable=SC2046 # the paths have no spaces: they are ours
	nkh_root_only $(nkh_dirs_of "$NKH_SEALTAP") || return 1
	[ -f "$NKH_SEALTAP" ] || {
		echo "$NKH_SEALTAP is not a plain file"
		return 1
	}
	v=$("$NKH_SEALTAP" version --offline 2>/dev/null | head -n 1) || v=
	v=${v#sealtap }
	if ! printf '%s\n' "$v" | grep -Eq "$NKH_VERSION_RE"; then
		echo "$NKH_SEALTAP version does not name a release; install a release as root (docs/setup.md section 2)"
		return 1
	fi
	printf '%s\n' "$v"
}

# nkh_absent: there is no sealtap at all, also no broken link.
nkh_absent() { [ ! -e "$NKH_SEALTAP" ] && [ ! -L "$NKH_SEALTAP" ]; }

# nkh_broker_state prints "running" when the broker runs, "stopped" when
# it does not run and systemd does not try to start it, and "starting" in
# every other state, such as between two tries of a broker that cannot
# start. It fails when systemd cannot be asked (such as in pullgate's
# check sandbox).
nkh_broker_state() {
	bs=$(systemctl show -P ActiveState "$NKH_UNIT" 2>/dev/null) || return 1
	case $bs in
	"") return 1 ;;
	inactive | failed) echo stopped ;;
	active | reloading) echo running ;;
	*) echo starting ;;
	esac
}

# nkh_new_host_mark VERSION prints "installing" or "installed" when the
# mark of a new host is there for VERSION, and only root can change it.
# Else it prints nothing and fails.
nkh_new_host_mark() {
	# shellcheck disable=SC2046 # the paths have no spaces: they are ours
	[ -f "$NKH_NEW_HOST" ] && nkh_root_only $(nkh_dirs_of "$NKH_NEW_HOST") >/dev/null || return 1
	case $(cat "$NKH_NEW_HOST") in
	"installing $1") echo installing ;;
	"installed $1") echo installed ;;
	*) return 1 ;;
	esac
}

# nkh_new_host_write STATE VERSION writes the mark, as a new file.
nkh_new_host_write() {
	(umask 022 && mkdir -p "${NKH_NEW_HOST%/*}" && printf '%s %s\n' "$1" "$2" >"$NKH_NEW_HOST.new" &&
		mv -f "$NKH_NEW_HOST.new" "$NKH_NEW_HOST")
}

# nkh_new_host_creds DATA: on a new host, the owner wrote the drop-in
# credentials.conf by hand. It fails when that file sets credentials, but
# DATA has no sealtap_credentials: the role would remove the file, the lines
# of the unit would count again, and the broker would not start when one of
# their files is missing. A file that cannot be read counts as missing
# here: host-apply.sh checks it again as root.
nkh_new_host_creds() {
	cc=$NKH_UNIT_FILE.d/credentials.conf
	grep -q '^[[:space:]]*LoadCredentialEncrypted[[:space:]]*=' "$cc" 2>/dev/null || return 0
	nc=$(nkh_value "$1" sealtap_credentials) || return 1
	[ -z "$nc" ] || return 0
	echo "This is a new host: $cc sets the credentials of the broker, but host.yml has no sealtap_credentials."
	echo "Apply would remove that file, and the broker could fail to start."
	echo "Fix: list the same credentials in sealtap_credentials of host.yml (docs/setup.md, \"Set up a new host\")."
	return 1
}

# nkh_playbook RECIPE DATA WORK runs broker-host.yml of the checked Ansible
# recipe RECIPE as root, on this host, with the data file DATA. WORK is a
# private folder of the caller. Never in the tree of a commit:
# ansible-playbook reads ansible.cfg from the working directory. The config
# is ours, and every Ansible path is in WORK.
nkh_playbook() {
	(
		if ! mkdir -p "$3/ansible" || ! printf '[defaults]\nretry_files_enabled = False\n' >"$3/ansible.cfg" || ! cd "$1"; then
			echo "cannot write $3/ansible.cfg, or cannot enter $1; check the disk and the folder as root"
			exit 1
		fi
		env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
			HOME="$3/ansible" LANG=C.UTF-8 \
			ANSIBLE_CONFIG="$3/ansible.cfg" ANSIBLE_HOME="$3/ansible" \
			ANSIBLE_LOCAL_TEMP="$3/ansible/tmp" ANSIBLE_REMOTE_TEMP="$3/ansible/tmp" \
			ANSIBLE_NOCOLOR=1 \
			"$NKH_ANSIBLE_PLAYBOOK" -i localhost, --connection local --diff \
			"$1/playbooks/broker-host.yml" -e "sealtap_data_file=$2"
	)
}

# nkh_older A B: version A is older than version B (both X.Y.Z).
nkh_older() {
	[ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t . -k 1,1n -k 2,2n -k 3,3n | head -n 1)" = "$1" ]
}

# NKH_NO_START_ENTRY is the last release whose audit log does not say which
# grants started: the first start after an update from it, or from an older
# one, opens no grant from before (docs/updating.md). After a later
# release, a restart ends only the short grants.
NKH_NO_START_ENTRY=0.14.0

# nkh_restart_ends A: which grants end at the restart that a person reads
# about, when sealtap A is installed, or was at the last apply. The broker
# may still run an older binary than A (nkh_started_before_binary).
nkh_restart_ends() {
	if ! nkh_older "$NKH_NO_START_ENTRY" "$1"; then
		echo "all grants end"
		return
	fi
	nkh_started_before_binary
	case $? in
	1) echo "short grants end" ;;
	*) echo "short grants end; all grants if the broker still runs nodkey $NKH_NO_START_ENTRY or older" ;;
	esac
}

# nkh_recipe_version prints the version of this pullgate recipe, from its
# manifest next to the script (pullgate checked that it is the version of
# the release).
nkh_recipe_version() {
	rv=$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' "${0%/*}/pullgate-recipe.toml" 2>/dev/null | head -n 1)
	printf '%s\n' "$rv" | grep -Eq "$NKH_VERSION_RE" || {
		echo "${0%/*}/pullgate-recipe.toml names no version X.Y.Z; get the recipe again with pullgate bootstrap --recipe"
		return 1
	}
	printf '%s\n' "$rv"
}

# nkh_takeover INSTALLED prints the version B of this recipe when a
# takeover is going on: the installed sealtap is older than B, and not
# older than NKH_OLDEST. Else it prints nothing and fails. Then the
# scripts run the Ansible recipe of B, and the first Apply updates
# sealtap to B.
nkh_takeover() {
	tb=$(nkh_recipe_version) || return 1
	nkh_older "$1" "$tb" && ! nkh_older "$1" "$NKH_OLDEST" && printf '%s\n' "$tb"
}

# nkh_started_before_binary: the broker runs, and it started before the
# installed sealtap file was last written (its mtime: sealtap update and
# install.sh write a new file; a chmod or chown does not count): it may
# run an older binary. The check user cannot read /proc/PID/exe of the
# broker, so this is the view of host-summary.sh; the role and health.sh
# --binary check the process itself, as root. In whole seconds, so a
# write in the second of the start does not count: else a broker that
# was installed and started in one second would show a restart line on
# each question. Exit 0: it started before; 1: no, or no broker runs;
# 2: it cannot tell: systemd cannot be asked (such as in pullgate's check
# sandbox), or the start time cannot be read.
nkh_started_before_binary() {
	sp=$(systemctl show -P MainPID "$NKH_UNIT" 2>/dev/null) || return 2
	case $sp in *[!0-9]*) return 2 ;; esac
	if [ -z "$sp" ] || [ "$sp" = 0 ]; then
		return 1
	fi
	# Seconds since 1970 (systemd 251 and newer); else the date in UTC.
	st=$(TZ=UTC0 systemctl show -P ExecMainStartTimestamp --timestamp=unix "$NKH_UNIT" 2>/dev/null) || st=
	case $st in
	@[0-9]*) st=${st#@} ;;
	*)
		st=$(TZ=UTC0 systemctl show -P ExecMainStartTimestamp "$NKH_UNIT" 2>/dev/null) || return 2
		[ -n "$st" ] || return 2
		st=$(TZ=UTC0 date -d "$st" +%s 2>/dev/null) || return 2
		;;
	esac
	st=${st%%.*}
	case $st in "" | *[!0-9]*) return 2 ;; esac
	bt=$(stat -L -c %Y "$NKH_SEALTAP" 2>/dev/null) || return 2
	[ "$bt" -gt "$st" ] || return 1
}

# nkh_recipe VERSION prints the directory of the checked Ansible recipe of
# a release, made by host-get-recipe.sh. Only root may be able to change
# it, any file in it, and the directories above it.
nkh_recipe() {
	d=$NKH_OPT/sealtap-ansible-$1
	# shellcheck disable=SC2046
	nkh_root_only $(nkh_dirs_of "$d") >/dev/null || {
		echo "the Ansible recipe of sealtap $1 is not in $d (or not safe); as root, run: ${0%/*}/host-get-recipe.sh $1"
		return 1
	}
	bad=$(find "$d" \( -type l -o \( ! -user 0 ! -user "$NKH_ROOT_UID" \) -o -perm /022 \) -print 2>/dev/null | head -n 1)
	if [ -n "$bad" ]; then
		echo "$bad in the Ansible recipe can be changed by someone other than root, or is a link; as root, remove $d and run ${0%/*}/host-get-recipe.sh $1"
		return 1
	fi
	printf '%s\n' "$d"
}

# nkh_plain FILE: a plain file, no link.
nkh_plain() {
	if [ -L "$1" ] || [ ! -f "$1" ]; then
		echo "$1 is missing, or is not a plain file (a link is refused)"
		return 1
	fi
}

# nkh_check_data RECIPE INSTALLED FILE runs check-data of a recipe.
nkh_check_data() {
	"$NKH_PYTHON" -I "$1/check-data" --side broker --installed "$2" "$3"
}

# NKH_LOAD is the start of each Python program here that reads a data file.
# load() gives the keys the names of today: the data repo of a host that was
# moved from nodkey still has the old ones, nodkey_NAME and a path in
# /etc/nodkey, and check-data takes them. host-unit.py has the same rule.
NKH_LOAD='
import sys, yaml
def load(path):
    with open(path, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    if not isinstance(d, dict):
        return d
    d = {"sealtap_" + k[7:] if isinstance(k, str) and k.startswith("nodkey_") else k: v for k, v in d.items()}
    c = d.get("sealtap_broker_config")
    if isinstance(c, str) and c.startswith("/etc/nodkey/"):
        d["sealtap_broker_config"] = "/etc/sealtap/" + c[12:]
    return d
'

# nkh_value FILE KEY prints the value of KEY of a data file that passed
# check-data: true or false for a bool, the text for a text, and an empty
# line when the key is not there.
nkh_value() {
	"$NKH_PYTHON" -I -c "$NKH_LOAD"'
v = load(sys.argv[1]).get(sys.argv[2], "")
print(("true" if v else "false") if isinstance(v, bool) else v)
' "$1" "$2"
}

# nkh_version FILE prints sealtap_version of a data file that passed
# check-data, and fails when it is not X.Y.Z.
nkh_version() {
	v=$(nkh_value "$1" sealtap_version) || return 1
	printf '%s\n' "$v" | grep -Eq "$NKH_VERSION_RE" || {
		echo "sealtap_version is not X.Y.Z"
		return 1
	}
	printf '%s\n' "$v"
}

# nkh_only_allowed TREE: every file of TREE is in NKH_ALLOWED_FILES. It
# prints the first other path. A path with a newline is never allowed.
nkh_only_allowed() {
	nl='
'
	all=$(cd "$1" && find . -mindepth 1 ! -type d -print) || {
		echo "cannot list the files of $1"
		return 1
	}
	nlp=$(cd "$1" && find . -mindepth 1 -name "*$nl*" -print) || {
		echo "cannot list the files of $1"
		return 1
	}
	[ -z "$nlp" ] || {
		echo "a path in the repo has a newline in its name"
		return 1
	}
	links=$(cd "$1" && find . -mindepth 1 -type l -print) || {
		echo "cannot list the files of $1"
		return 1
	}
	[ -z "$links" ] || {
		echo "the repo holds a link; only plain files are allowed"
		return 1
	}
	bad=$(printf '%s\n' "$all" | sed 's|^\./||' | grep -Fvx "$NKH_ALLOWED_FILES" | head -n 1) || bad=
	if [ -n "$bad" ]; then
		# Only printable characters, and not too long: the owner reads it.
		bad=$(printf '%s' "$bad" | tr -cd '[:print:]' | cut -c1-80)
		printf '%s is not an allowed file of the data repo\n' "$bad"
		return 1
	fi
}

# nkh_changed_allowed FILE FIRST: every name in FILE, the changed paths
# that pullgate gives in PULLGATE_CHANGED_FILES, is in NKH_ALLOWED_FILES.
# pullgate writes the file read-only, each path ended by a NUL byte: all
# paths on the first apply, the changed ones after. It lists submodules
# too, which the tree of PULLGATE_TREE leaves out: so nkh_only_allowed
# alone cannot see them. The file is split on NUL only, so a name with a
# newline stays one name, and is refused.
# An empty list is real after the first apply: a commit with the same
# tree as the applied one changes no path. On the first apply it lists
# all paths, host.yml at least, so an empty list fails when FIRST is 1. A
# missing or unreadable file fails.
nkh_changed_allowed() {
	"$NKH_PYTHON" -I -c '
import sys
path, first, allowed = sys.argv[1], sys.argv[2], sys.argv[3].split("\n")
try:
    with open(path, "rb") as f:
        data = f.read()
except OSError as e:
    print("cannot read the list of changed files %s: %s" % (path, e.strerror))
    sys.exit(1)
if data and not data.endswith(b"\0"):
    print("the list of changed files does not end with a NUL byte")
    sys.exit(1)
names = data.split(b"\0")[:-1] if data else []
if not names and first == "1":
    print("the list of changed files is empty on the first apply")
    sys.exit(1)
for n in names:
    if n.decode("utf-8", "replace") not in allowed:
        # A character that cannot be printed shows as "?", and not too
        # long: the owner reads it.
        shown = "".join(c if c.isprintable() else "?" for c in n.decode("utf-8", "replace"))[:80]
        print("%s is not an allowed file of the data repo (a submodule counts too)" % shown)
        sys.exit(1)
' "$1" "$2" "$NKH_ALLOWED_FILES"
}

# nkh_statement_names JSON NAME FILE: the output of gh attestation verify
# --format json names NAME with the SHA-256 of FILE in a signed statement.
nkh_statement_names() {
	sum=$(sha256sum "$3") || return 1
	"$NKH_PYTHON" -I -c '
import json, sys
path, name, sha = sys.argv[1:4]
try:
    with open(path, encoding="utf-8") as f:
        results = json.load(f)
    ok = any(
        s.get("name") == name and s.get("digest", {}).get("sha256") == sha
        for r in results
        for s in r["verificationResult"]["statement"]["subject"]
    )
except Exception:
    ok = False
sys.exit(0 if ok else 1)
' "$1" "$2" "${sum%% *}"
}

# nkh_rules NEW [INSTALLED OLD]: the rules of the host on a data file that
# passed check-data. sealtap_broker_config must be NKH_BROKER_CONFIG. And
# when NEW names another version than the INSTALLED one, no other key may
# differ from OLD (the last applied file). Against the installed version,
# so a fix after a failed update (installed already) may change other keys.
nkh_rules() {
	"$NKH_PYTHON" -I -c "$NKH_LOAD"'
new = load(sys.argv[2])
if new.get("sealtap_broker_config") != sys.argv[1]:
    print("sealtap_broker_config must be %s on the broker host, so the new sealtap checks the config before a restart" % sys.argv[1])
    sys.exit(1)
if len(sys.argv) > 3 and new.get("sealtap_version") != sys.argv[3]:
    try:
        old = load(sys.argv[4])
    except Exception:
        print("the last applied host.yml cannot be read, so a new sealtap_version cannot be checked against it")
        sys.exit(1)
    if isinstance(old, dict):
        other = sorted(k for k in set(old) | set(new) if k != "sealtap_version" and old.get(k) != new.get(k))
        if other:
            print("sealtap_version changes, and so does %s: change sealtap_version alone, the other keys in a later commit" % ", ".join(other))
            sys.exit(1)
' "$NKH_BROKER_CONFIG" "$@"
}

# nkh_our_instances prints "NAME VERSION" for each pullgate instance whose
# record (NKH_PGETC/NAME.recipe, written by pullgate bootstrap --recipe and
# pullgate recipe use) says that it runs this recipe: code6x/sealtap,
# sealtap_X.Y.Z_pullgate.tar.gz. A record that cannot be read is an error,
# and so is an instance that still has the recipe of nodkey: it would stay
# on it for good, with scripts that look for nodkey.service.
nkh_our_instances() {
	"$NKH_PYTHON" -I -c '
import glob, os, re, sys, tomllib
for p in sorted(glob.glob(os.path.join(sys.argv[1], "*.recipe"))):
    name = os.path.basename(p)[: -len(".recipe")]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", name):
        continue
    try:
        with open(p, "rb") as f:
            r = tomllib.load(f)
    except (OSError, ValueError) as e:
        print("cannot read the pullgate record %s: %s; run pullgate status %s" % (p, e, name))
        sys.exit(1)
    if r.get("repo") == "code6x/nodkey" and os.path.exists(p[: -len(".recipe")] + ".toml"):
        print("the pullgate instance %s still has the recipe of nodkey, the old name of sealtap. Fix: as root, give it the recipe of sealtap,"
              " as docs/setup.md section 13 says in \"A broker host with pullgate\"" % name)
        sys.exit(1)
    if r.get("repo") == "code6x/sealtap" and re.fullmatch(r"sealtap_[0-9]+\.[0-9]+\.[0-9]+_pullgate\.tar\.gz", str(r.get("file", ""))):
        v = str(r.get("version", ""))
        if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", v):
            print("the pullgate record %s has no version X.Y.Z; run pullgate status %s" % (p, name))
            sys.exit(1)
        print(name, v)
' "$NKH_PGETC"
}
