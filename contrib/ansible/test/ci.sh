#!/bin/sh
# ci.sh tests the Ansible recipe of this commit in a Debian stable
# container with systemd, for both sides.
#
# With NEW, a build of this commit (CI tests this commit, and does not
# depend on which releases are published):
#
#   - a first run sets up the host, and sealtap version prints NEW;
#   - a second run, and a run with --check --diff, change nothing;
#   - the unit that the role installs is the one of the commit;
#   - a wrong SHA-256 of install.sh fails, and installs nothing;
#   - a wrong SHA-256 of sealtap, and a file with no attestation or with the
#     one of another file, are refused by install.sh and sealtap update;
#   - an older version is refused;
#   - a data file with an unknown key fails before any change;
#   - the broker side makes the SSH keys of sealtap_ssh_keys, and a broker
#     signs an SSH login with a new key, through a fake ntfy server;
#   - sealtap_credentials and sealtap_memory_max: the drop-in credentials.conf,
#     a missing credential, a drop-in of the host, and a unit changed by
#     hand.
#
# With OLD, a real release of nodkey, the name of sealtap up to 0.15.x: the
# real role of OLD, from its release, sets up a broker host and an agent
# machine, with every check of its install.sh. Then nodkey 0.15.1 comes, as
# "sealtap setup move" needs it, and the role of NEW takes the host:
#
#   - without sealtap_move, it stops, and changes nothing;
#   - a move that is refused, and a move that stopped in the middle, stop it;
#   - with sealtap_move, it moves the host, the broker signs as before, the
#     agent has one ssh-agent, and a second run changes nothing;
#   - after "sealtap setup move --back", the role of 0.15.1 works again.
#
#   sh contrib/ansible/test/ci.sh DIST NEW OLD
#
# DIST holds the files of a test build of NEW:
#   sh scripts/build-release.sh NEW DIST
# NEW must be 0.16.X for the way back: "--back" is refused with another
# version. OLD is X.Y.Z, such as 0.14.0, the last release before 0.15. It does
# not change with a new release.
#
# Only the release workflow can sign a release, and no test goes around
# the check: the real gh refuses NEW here. So ci.sh puts the binaries of NEW
# and of nodkey 0.15.1 on the host by hand, and the role does the rest. What
# it does not test: a role whose own install.sh or "sealtap update" installs a
# release (#400). The CI job pullgate-takeover does the update on a broker host.
#
# The tests are in groups, which run at the same time: each one in a subshell,
# with its own containers and its own folder. The logs come at the end, in the
# order of the groups, each as one block. A group that fails fails the test, and
# the others go on to their end.
#
# It runs from the root of a git checkout with the last commit of nodkey
# 0.15 (old_commit). It needs Go, Docker, curl and network access, and
# removes the containers and the image that it makes.

set -eu

[ "$#" -eq 3 ] || {
	echo 'ci.sh: give DIST, NEW and OLD, such as: sh contrib/ansible/test/ci.sh dist 0.16.99 0.14.0 (exit 64)' >&2
	exit 64
}
dist=$1
new=$2
old=$3
last=0.15.1
old_commit=065260e10ddc30b13db9788cedce5c7bef2aa247
older=0.16.0
[ -f "$dist/sealtap_${new}_ansible.tar.gz" ] || {
	echo "ci.sh: $dist has no sealtap_${new}_ansible.tar.gz; build it first: sh scripts/build-release.sh $new $dist" >&2
	exit 1
}
image=sealtap-ansible-test:$$
# What all groups use: the programs, the recipes, the data files and the logs.
# After the setup, a group only makes its log and its own folder there, and
# $work is this folder.
shared=$(mktemp -d)
work=$shared
running=""
groups="" # NAME:PID of each group whose log was not shown yet

remove_containers() { # all of this run
	left=$(docker ps -aq --filter "label=sealtap-ansible-test=$$" 2>/dev/null || :)
	# shellcheck disable=SC2086 # a list of IDs
	[ -z "$left" ] || docker rm -f $left >/dev/null 2>&1 || :
}
cleanup() {
	trap '' HUP INT TERM
	# A group is left here only after a signal, or a failure outside of the
	# groups. It ends when its container is gone, and its log says how far it
	# came.
	for g in $groups; do kill "${g##*:}" 2>/dev/null || :; done
	remove_containers
	for g in $groups; do
		if wait "${g##*:}"; then end=passed; else end='failed or stopped'; fi
		show_group "${g%:*}" "$end"
	done
	remove_containers # one that was still in the making
	docker rmi -f "$image" >/dev/null 2>&1 || :
	rm -rf "$shared" || :
}
trap cleanup EXIT
# A second signal must not stop the cleanup: timeout sends TERM twice.
trap 'trap "" HUP INT TERM; exit 1' HUP INT TERM

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

pass() {
	printf 'PASS: %s\n' "$*"
}

# group NAME: the first command of a group, in its subshell.
group() {
	work=$shared/$1
	mkdir "$work"
	began=$(date +%s)
	trap group_end EXIT
	# The output of a play that hangs is still in $work/out only.
	trap 'trap "" HUP TERM; show || :; exit 1' HUP TERM
}
group_end() {
	[ -z "$running" ] || docker rm -f "$running" >/dev/null 2>&1 || :
	echo "($(($(date +%s) - began)) seconds)"
}

show_group() { # NAME END: the log of a group that is done.
	printf '\n--- %s: %s\n' "$1" "$2"
	cat "$shared/$1.log" || :
}

# get_old FILE: a file of the real release OLD of nodkey.
get_old() {
	curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/$1" \
		"https://github.com/code6x/nodkey/releases/download/v$old/$1"
}

# start NAME: a new container with systemd, and the recipes in /opt. The
# one before it, of the same group, goes.
start() {
	[ -z "$running" ] || docker rm -f "$running" >/dev/null
	ct="sealtap-ansible-$1-$$"
	running=$ct
	docker run -d --name "$ct" --label "sealtap-ansible-test=$$" --privileged --cgroupns=host \
		--tmpfs /run --tmpfs /run/lock \
		-v /sys/fs/cgroup:/sys/fs/cgroup:rw "$image" >/dev/null
	# systemd needs a moment before systemctl can reach it.
	state=""
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		state=$(docker exec "$ct" systemctl is-system-running --wait 2>/dev/null || :)
		case $state in running | degraded) break ;; esac
		sleep 1
	done
	case $state in
	running | degraded) ;;
	*) fail "systemd in $ct did not start: $state" ;;
	esac
	# systemd mounts the credentials of a unit from a child process: the
	# mounts of the container must be shared, as on a host.
	docker exec "$ct" mount --make-rshared /
	for v in "$old" "$last" "$older" "$new"; do docker cp -q "$shared/recipe-$v" "$ct:/opt/recipe-$v"; done
	docker cp "$shared/data" "$ct:/opt/data"
	docker cp contrib/ansible/test/test-cert.sh "$ct:/opt/test-cert.sh"
}

# put_new CT: the binary of NEW, put on the host by hand.
put_new() {
	docker cp "$shared/sealtap" "$1:/opt/sealtap"
	docker exec "$1" install -o root -g root -m 0755 /opt/sealtap /usr/local/bin/sealtap
	docker exec "$1" rm /opt/sealtap
}

# refuse_new CT: the role of NEW does not install NEW from a local release
# server with a wrong SHA-256, with no attestation, or with the real
# attestation of another file. The checks are those of the install.sh of
# this commit, with the real gh.
refuse_new() {
	rn_ct=$1
	rn_sh=/opt/recipe-$new/roles/sealtap/files/install.sh
	rn_repo=$(docker exec "$rn_ct" sed -n 's/^repo=//p' "$rn_sh")
	rn_rel=/srv/local-github/$rn_repo/releases/download/v$new
	docker cp "$dist" "$rn_ct:/opt/dist"
	docker cp contrib/ansible/test/local-github.sh "$rn_ct:/opt/local-github.sh"
	docker exec "$rn_ct" sh /opt/local-github.sh start /opt/dist "$new" "$rn_repo" "$rn_sh" ||
		fail "the local release server did not start"

	docker exec "$rn_ct" sed -i "s/^[0-9a-f]*  sealtap_${new}_linux_amd64/$(printf '%064d' 0)  sealtap_${new}_linux_amd64/" "$rn_rel/SHA256SUMS"
	refused "a wrong SHA-256" "the SHA-256 of sealtap_${new}_linux_amd64.tar.gz is not the one in SHA256SUMS"
	docker exec "$rn_ct" cp /opt/dist/SHA256SUMS "$rn_rel/SHA256SUMS"

	refused "no attestation" "$unproven" "unsupported media type"
	docker cp "$shared/nodkey_$old.sigstore.json" "$rn_ct:$rn_rel/sealtap_${new}.sigstore.json"
	refused "the attestation of another file" "$unproven" "verifying with issuer"
	docker exec "$rn_ct" sh /opt/local-github.sh stop
	docker exec "$rn_ct" rm -rf /opt/dist
}
unproven="gh attestation verify failed, so it is not proven that the release workflow built sealtap_${new}_linux_amd64.tar.gz"

# refused WHAT ERROR...: the role fails, and each ERROR is in the output.
# For an attestation, one of them is the reason of gh itself: gh fails too
# when it cannot reach Sigstore, and then it checked nothing.
refused() {
	rn_what=$1
	shift
	play "$rn_ct" "$new" broker broker-new.yml && { show; fail "$rn_what of sealtap $new passed"; }
	for rn_error in "$@"; do
		grep -q -F "$rn_error" "$work/out" || { show; fail "no error '$rn_error' for $rn_what of sealtap $new"; }
	done
	docker exec "$rn_ct" test ! -e /usr/local/bin/sealtap || fail "$rn_what installed sealtap $new"
	pass "sealtap $new with $rn_what is refused, and nothing is installed"
}

# unit_is CT FILE WHAT: the unit on the host is FILE.
unit_is() {
	docker cp "$1:/etc/systemd/system/sealtap.service" "$work/unit-host"
	cmp -s "$2" "$work/unit-host" || fail "the unit on the host is not the unit of $3"
}

# broker_files CT: the user and the folders of the broker side.
broker_files() {
	for spec in "root:root:755:/etc/sealtap" "root:root:700:/etc/sealtap/credentials"; do
		path=${spec##*:}
		want=${spec%:*}
		got=$(docker exec "$1" stat -c '%U:%G:%a' "$path")
		[ "$got" = "$want" ] || fail "$path is $got, not $want"
	done
	docker exec "$1" getent passwd sealtap | grep -q ':/var/lib/sealtap:/usr/sbin/nologin$' || fail "the user sealtap is wrong"
	[ -z "$(docker exec "$1" ls -A /etc/sealtap/credentials)" ] || fail "/etc/sealtap/credentials is not empty"
	docker exec "$1" test ! -e /etc/sealtap/broker.toml || fail "the role wrote broker.toml"
}

# no_change CT VERSION SIDE DATA: a second run, and a run with --check
# --diff, change nothing.
no_change() {
	play "$@" || { show; fail "the second run of the $3 side failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "the second run of the $3 side changed something"; }
	play "$@" --check --diff || { show; fail "the run of the $3 side with --check --diff failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "the run of the $3 side with --check --diff shows a change"; }
}

# play CT VERSION SIDE DATA [ARGS...]: run the playbook of a side as
# root in the container, with --connection local. Its output is in
# $work/out.
play() {
	p_ct=$1 p_version=$2 p_side=$3 p_data=$4
	shift 4
	case $p_version in
	"$old" | "$last") p_name=nodkey ;;
	*) p_name=sealtap ;;
	esac
	docker exec "$p_ct" ansible-playbook -i localhost, --connection local \
		"/opt/recipe-$p_version/playbooks/$p_side-host.yml" \
		-e "${p_name}_data_file=/opt/data/$p_data" "$@" >"$work/out" 2>&1
}

recap_changed() {
	sed -n 's/.* changed=\([0-9]*\) .*/\1/p' "$work/out" | tail -n 1
}

show() {
	cat "$work/out" >&2
}

# result TASK: the result of the last run of a task in $work/out, such as
# "changed". A task runs at most once in a play here.
result() {
	# Ansible may print an error with its lines before "fatal:".
	grep -A20 -F "$1]" "$work/out" | sed -n 's/^\(ok\|changed\|skipping\|fatal\|failed\):.*/\1/p' | head -n 1
}

installed() {
	docker exec "$1" /usr/local/bin/sealtap version | head -n 1
}

# wait_broker: wait until the broker takes connections.
wait_broker() {
	docker exec "$ct" python3 -c 'import socket, time
for _ in range(30):
    try:
        socket.create_connection(("127.0.0.1", 7743), 1).close()
        break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit(1)' || fail "keys: the broker takes no connection"
}

main_pid() { docker exec "$ct" systemctl show -p MainPID --value sealtap.service; }

creds_loaded() { # the names that systemd loads, sorted, on one line
	docker exec "$ct" busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/sealtap_2eservice \
		org.freedesktop.systemd1.Service LoadCredentialEncrypted | grep -o '"[a-z0-9-]*" "/' | cut -d'"' -f2 | sort | tr '\n' ' '
}

old_data() { # FILE VERSION [LINES]: a data file with the old names of the keys.
	printf 'nodkey_version: "%s"\n%s' "$2" "${3:-}" >"$work/$1"
	docker cp -q "$work/$1" "$ct:/opt/data/$1"
}

# put_last: nodkey 0.15.1 by hand, and its role does the rest.
put_last() {
	docker cp -q "$shared/nodkey" "$ct:/opt/nodkey"
	docker exec "$ct" install -o root -g root -m 0755 /opt/nodkey /usr/local/bin/nodkey
}

# snapshot: every file, folder and link of nodkey and sealtap on the host,
# but the program sealtap and what a running broker writes.
snapshot() {
	docker exec "$ct" sh -c 'for p in /etc/nodkey /etc/sealtap /var/lib/nodkey /var/lib/sealtap /var/lib/nodkey-ansible /var/lib/sealtap-ansible \
			/var/lib/sealtap-move /etc/systemd/system /etc/systemd/user /usr/local/bin; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		find "$p" ! -type s ! -name sealtap -printf "%p %y %m %U:%G %l\n"
		find "$p" -type f ! -name sealtap ! -name "reload-status.json" ! -name "audit.jsonl*" -exec sha256sum {} +
	done | sort; cut -d: -f1,3,4,6,7 /etc/passwd | sort'
}

(cd "$dist" && sha256sum --strict -c --quiet SHA256SUMS) || fail "the files in $dist are not the ones of its SHA256SUMS; build them again"
git cat-file -e "$old_commit^{commit}" 2>/dev/null || fail "the checkout has no commit $old_commit; get it with: git fetch --unshallow"
docker build -q -t "$image" contrib/ansible/test >/dev/null
# The real release OLD: its role, and its attestation of other files.
for f in "nodkey_${old}_ansible.tar.gz" "nodkey_$old.sigstore.json" SHA256SUMS; do get_old "$f"; done
(cd "$work" && grep "  nodkey_${old}_ansible.tar.gz\$" SHA256SUMS | sha256sum --strict -c --quiet -) || fail "the SHA-256 of the role of nodkey $old is wrong"
mkdir "$work/recipe-$old"
tar -xzf "$work/nodkey_${old}_ansible.tar.gz" -C "$work/recipe-$old"
# nodkey 0.15.1: its program and its role, from its last commit.
mkdir "$work/last"
git archive "$old_commit" | tar -xf - -C "$work/last"
(cd "$work/last" && CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-X main.version=$last" -o "$work/nodkey" ./cmd/nodkey &&
	sh contrib/ansible/build.sh "$last" . "$work/recipe-$last" >/dev/null)
sh contrib/ansible/build.sh "$older" . "$work/recipe-$older" >/dev/null
mkdir "$work/recipe-$new"
tar -xzf "$dist/sealtap_${new}_ansible.tar.gz" -C "$work/recipe-$new"
tar -xzf "$dist/sealtap_${new}_linux_amd64.tar.gz" -C "$work" sealtap

mkdir -p "$work/data"
printf 'sealtap_version: "%s"\nsealtap_broker_config: ""\n' "$new" >"$work/data/broker-new.yml"
printf 'sealtap_version: "%s"\n' "$older" >"$work/data/broker-old.yml"
printf 'sealtap_version: "%s"\nsealtap_ssh_agent_user: example-user\n' "$new" >"$work/data/agent-new.yml"
printf 'sealtap_version: "%s"\nsealtap_install_sh_sha256: "%s"\n' "$new" \
	0000000000000000000000000000000000000000000000000000000000000000 >"$work/data/broker-unknown-key.yml"

# --- The broker side.
(
	group broker
	start broker
	ct="sealtap-ansible-broker-$$"
	play "$ct" "$new" broker broker-unknown-key.yml && { show; fail "a data file with an unknown key passed"; }
	grep -q 'the key sealtap_install_sh_sha256 is not a key of the broker side' "$work/out" || { show; fail "no error for the unknown key"; }
	docker exec "$ct" test ! -e /usr/local/bin/sealtap || fail "the unknown key installed sealtap"
	pass "broker: a data file with an unknown key fails, and installs nothing"

	put_new "$ct"
	play "$ct" "$new" broker broker-new.yml || { show; fail "the first run of the broker side failed"; }
	[ "$(installed "$ct")" = "sealtap $new" ] || fail "sealtap version is not sealtap $new"
	unit_is "$ct" contrib/systemd/sealtap.service "this commit"
	pass "broker: the first run sets up sealtap $new, with contrib/systemd/sealtap.service of this commit"

	broker_files "$ct"
	pass "broker: the user, /etc/sealtap and the empty /etc/sealtap/credentials"

	no_change "$ct" "$new" broker broker-new.yml
	pass "broker: a second run, and a run with --check --diff, change nothing"

	play "$ct" "$older" broker broker-old.yml && { show; fail "an older version was not refused"; }
	grep -q "is older than the installed sealtap $new" "$work/out" || { show; fail "no error for the older version"; }
	[ "$(installed "$ct")" = "sealtap $new" ] || fail "the older version changed sealtap"
	# The role in a play of its own, without the data file: its own check
	# refuses the older version too.
	role_play() { # FILE VERSION LINES: a play with the role of VERSION and these settings.
		printf -- '- name: The role\n  hosts: all\n  roles:\n    - role: /opt/recipe-%s/roles/sealtap\n      vars:\n%s' "$2" "$3" >"$work/$1"
		docker cp -q "$work/$1" "$ct:/opt/data/$1"
		docker exec "$ct" ansible-playbook -i localhost, --connection local "/opt/data/$1" >"$work/out" 2>&1
	}
	role_play role-old.yml "$older" '        sealtap_side: broker
' && { show; fail "the role took an older version"; }
	grep -q "which is newer than sealtap_version $older" "$work/out" || { show; fail "no error of the role for the older version"; }
	[ "$(installed "$ct")" = "sealtap $new" ] || fail "the older role changed sealtap"
	pass "broker: an older version is refused, by check-data and by the role alone, and sealtap $new stays"

	# A play that was written for the role of nodkey.
	role_play role-names.yml "$new" '        nodkey_side: broker
        nodkey_restart: false
' && { show; fail "the role took settings with the old names"; }
	grep -q 'the setting nodkey_side has the old name' "$work/out" || { show; fail "no error for the setting nodkey_side"; }
	grep -q 'the setting nodkey_restart has the old name' "$work/out" || { show; fail "no error for the setting nodkey_restart"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "the role with old settings changed something"; }
	role_play role-both.yml "$new" '        nodkey_side: broker
        sealtap_side: broker
        nodkey_version: 0.15.1
        nodkey_broker_config: ""
        nodkey_restart: true
' || { show; fail "the role refused a play with the same settings under both names"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "the role with both names changed something"; }
	pass "broker: a setting that has only its old name is refused, and the same setting under both names passes"

	# A restart that a failed run left due is done by the next run.
	docker exec "$ct" sh -c 'install -d -m 0700 /var/lib/sealtap-ansible && touch /var/lib/sealtap-ansible/restart-due'
	play "$ct" "$new" broker broker-new.yml || { show; fail "the run with a restart due failed"; }
	[ "$(result 'Restart the broker')" = changed ] || { show; fail "the due restart did not run"; }
	docker exec "$ct" test ! -e /var/lib/sealtap-ansible/restart-due || fail "the mark of the restart is still there"
	pass "broker: a restart that is due runs at the next run"

	# A broker config that the host provides: the role checks it.
	docker exec "$ct" sh -c 'printf "listen = 1\n" > /etc/sealtap/broker.toml'
	printf 'sealtap_version: "%s"\nsealtap_broker_config: /etc/sealtap/broker.toml\n' "$new" >"$work/broker-config.yml"
	docker cp "$work/broker-config.yml" "$ct:/opt/data/broker-config.yml"
	play "$ct" "$new" broker broker-config.yml && { show; fail "a bad broker.toml passed"; }
	[ "$(result 'Check the config with sealtap broker check')" = fatal ] || { show; fail "the config check did not fail"; }
	pass "broker: a bad broker.toml of the host fails sealtap broker check"
) >"$work/broker.log" 2>&1 &
groups="$groups broker:$!"

# --- The SSH keys of the broker (sealtap_ssh_keys).
(
	group keys
	start keys
	ct="sealtap-ansible-keys-$$"
	docker cp contrib/ansible/test/fake-ntfy.py "$ct:/opt/fake-ntfy.py"
	docker cp contrib/ansible/test/sign-setup.sh "$ct:/opt/sign-setup.sh"
	keys_data() { # FILE [KEYS...]: a data file with these keys, NAME or NAME:TYPE.
		kd_file=$1
		shift
		{
			printf 'sealtap_version: "%s"\n' "$new"
			[ -z "${KEYS_EXTRA:-}" ] || printf '%s\n' "$KEYS_EXTRA"
			printf 'sealtap_ssh_keys:'
			[ "$#" -gt 0 ] || printf ' []'
			printf '\n'
			for k in "$@"; do
				case $k in
				*:*) printf '  - name: %s\n    type: %s\n' "${k%%:*}" "${k#*:}" ;;
				*) printf '  - name: %s\n' "$k" ;;
				esac
			done
		} >"$work/$kd_file"
		docker cp "$work/$kd_file" "$ct:/opt/data/$kd_file"
	}
	# private_keys: the SSH private keys in files on the host, but the host
	# keys of sshd, and the keys that systemd gives the running broker in
	# its credentials directory, in memory.
	private_keys() {
		docker exec "$ct" sh -c 'grep -rlsF -e "OPENSSH PRIVATE KEY" /run /tmp /var/tmp /etc /root /var/lib /home /opt 2>/dev/null |
		grep -v -e "^/etc/ssh/ssh_host_" -e "^/run/credentials/sealtap.service/" || :'
	}
	dropin=/etc/systemd/system/sealtap.service.d/ssh-keys.conf
	# The search finds a key that is there.
	docker exec "$ct" ssh-keygen -q -t ed25519 -N '' -f /run/canary-key
	[ "$(private_keys)" = /run/canary-key ] || fail "keys: the search for private keys does not find one"
	docker exec "$ct" rm -f /run/canary-key /run/canary-key.pub
	line() { printf 'LoadCredentialEncrypted=ssh-%s:/etc/sealtap/credentials/ssh-%s.cred' "$1" "$1"; }

	keys_data keys.yml deploy ops:ecdsa-p256
	play "$ct" "$new" broker keys.yml --check --diff || { show; fail "keys: --check on a new host failed"; }
	grep -q 'would make the SSH key ops (ecdsa-p256)' "$work/out" || { show; fail "keys: --check does not say what it would make"; }
	docker exec "$ct" sh -c '! ls -d /etc/sealtap/credentials/* /etc/sealtap/credentials/.ssh-* /etc/sealtap/ssh-* /run/sealtap-ssh-key.* /etc/systemd/system/sealtap.service.d 2>/dev/null' ||
		fail "keys: --check made something"
	pass "keys: --check makes no key and says what it would make"

	put_new "$ct"
	play "$ct" "$new" broker keys.yml || { show; fail "keys: the first run failed"; }
	for name in deploy ops; do
		got=$(docker exec "$ct" stat -c '%U:%G:%a' "/etc/sealtap/credentials/ssh-$name.cred" "/etc/sealtap/ssh-$name.pub" | tr '\n' ' ')
		[ "$got" = "root:root:600 root:root:644 " ] || fail "keys: the files of $name are $got"
		docker exec "$ct" grep -qx "$(line "$name")" "$dropin" || fail "keys: no line for $name in the drop-in"
		grep -q "made the SSH key $name, /etc/sealtap/ssh-$name.pub" "$work/out" || { show; fail "keys: the run does not show the key $name"; }
		docker exec "$ct" grep -q " sealtap-$name\$" "/etc/sealtap/ssh-$name.pub" || fail "keys: the comment of $name is wrong"
	done
	docker exec "$ct" grep -q '^ssh-ed25519 ' /etc/sealtap/ssh-deploy.pub || fail "keys: deploy is not ed25519"
	docker exec "$ct" grep -q '^ecdsa-sha2-nistp256 ' /etc/sealtap/ssh-ops.pub || fail "keys: ops is not ECDSA P-256"
	grep -q 'SHA256:.* sealtap-deploy (ED25519)' "$work/out" || { show; fail "keys: the run does not show the fingerprint"; }
	[ -z "$(private_keys)" ] || fail "keys: a private key is left: $(private_keys)"
	docker exec "$ct" sh -c '! ls -d /run/sealtap-ssh-key.* /etc/sealtap/credentials/.ssh-* 2>/dev/null' || fail "keys: a temporary file is left"
	pass "keys: a new name makes the .cred, the .pub and the line in the drop-in, and leaves no private key"

	docker exec "$ct" sha256sum /etc/sealtap/credentials/ssh-deploy.cred /etc/sealtap/ssh-deploy.pub "$dropin" >"$work/sums"
	play "$ct" "$new" broker keys.yml || { show; fail "keys: the second run failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "keys: the second run changed something"; }
	play "$ct" "$new" broker keys.yml --check --diff || { show; fail "keys: the run with --check failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "keys: the run with --check shows a change"; }
	pass "keys: a second run, and a run with --check, change nothing"

	# A broker that signs with the new key: a real SSH login, approved by
	# the fake ntfy server.
	docker exec "$ct" sh /opt/sign-setup.sh >"$work/out" 2>&1 || { show; fail "keys: the setup of the broker failed"; }
	docker exec "$ct" systemctl is-active --quiet sealtap.service || {
		docker exec "$ct" journalctl -u sealtap --no-pager | tail -n 30 >&2
		fail "keys: the broker does not run"
	}
	got=$(docker exec "$ct" busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/sealtap_2eservice \
		org.freedesktop.systemd1.Service LoadCredentialEncrypted | grep -o '"ssh-deploy"' | wc -l)
	[ "$got" -eq 1 ] || fail "keys: the broker loads ssh-deploy $got times"
	docker exec "$ct" systemd-analyze verify sealtap.service >"$work/out" 2>&1 || { show; fail "keys: systemd-analyze verify failed"; }
	wait_broker
	login() {
		docker exec "$ct" runuser -u example-user -- env HOME=/home/example-user \
			SSH_AUTH_SOCK=/home/example-user/run/sealtap/agent.sock SEALTAP_REASON="ansible test" \
			ssh -4 -o BatchMode=yes -o UserKnownHostsFile=/etc/sealtap/known_hosts \
			-o HostKeyAlgorithms=ssh-ed25519 deploy@localhost echo signed-in >"$work/out" 2>&1
	}
	login || {
		show
		docker exec "$ct" journalctl -u sealtap -u sealtap-test-agent --no-pager | tail -n 30 >&2
		fail "keys: the SSH login with the new key failed"
	}
	grep -qx signed-in "$work/out" || { show; fail "keys: the SSH login did not run the command"; }
	docker exec "$ct" grep -q '"approve_once"' /var/lib/sealtap/audit.jsonl || fail "keys: the audit log has no approval"
	pass "keys: the broker starts with the new key next to the ssh-deploy line of the unit, and signs with it"

	# An existing credential is never replaced: not by the role, and not
	# when the name has another type now.
	keys_data keys-type.yml deploy:ecdsa-p521 ops:ecdsa-p256
	play "$ct" "$new" broker keys-type.yml || { show; fail "keys: the run with another type failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "keys: another type changed something"; }
	docker exec -i "$ct" sha256sum -c --quiet - <"$work/sums" || fail "keys: an existing key was replaced"
	pass "keys: an existing .cred is never replaced"

	# sealtap_restart: false: a new key, and no restart.
	KEYS_EXTRA='sealtap_restart: false' keys_data keys-norestart.yml deploy ops:ecdsa-p256 backup
	pid=$(docker exec "$ct" systemctl show -p MainPID --value sealtap.service)
	play "$ct" "$new" broker keys-norestart.yml || { show; fail "keys: the run with sealtap_restart false failed"; }
	docker exec "$ct" test -e /etc/sealtap/credentials/ssh-backup.cred || fail "keys: the key backup was not made"
	[ "$(result 'Restart the broker')" = skipping ] || { show; fail "keys: sealtap_restart false restarted the broker"; }
	grep -q 'sealtap_restart is false' "$work/out" || { show; fail "keys: no notice that a restart is needed"; }
	[ "$(docker exec "$ct" systemctl show -p MainPID --value sealtap.service)" = "$pid" ] || fail "keys: the broker was restarted"
	pass "keys: with sealtap_restart false, a new key restarts nothing"

	# A name that leaves the list keeps its files, with a warning.
	keys_data keys-removed.yml deploy ops:ecdsa-p256
	pid=$(docker exec "$ct" systemctl show -p MainPID --value sealtap.service)
	play "$ct" "$new" broker keys-removed.yml || { show; fail "keys: the run without backup failed"; }
	[ "$(docker exec "$ct" systemctl show -p MainPID --value sealtap.service)" != "$pid" ] || fail "keys: a changed drop-in did not restart the broker"
	grep -q 'warning: the SSH key backup is no longer in sealtap_ssh_keys' "$work/out" || { show; fail "keys: no warning for the removed name"; }
	docker exec "$ct" sh -c 'test -e /etc/sealtap/credentials/ssh-backup.cred && test -e /etc/sealtap/ssh-backup.pub' || fail "keys: the files of a removed name are gone"
	docker exec "$ct" grep -q 'ssh-backup' "$dropin" && fail "keys: the drop-in still loads the removed name"
	pass "keys: a removed name keeps its files and gives a warning"

	# A new key alone, with no change of the drop-in, restarts the broker:
	# here the owner removed the key ops by hand.
	docker exec "$ct" rm /etc/sealtap/credentials/ssh-ops.cred
	wait_broker
	pid=$(docker exec "$ct" systemctl show -p MainPID --value sealtap.service)
	play "$ct" "$new" broker keys-removed.yml || { show; fail "keys: the run that makes ops again failed"; }
	grep -q 'made the SSH key ops, /etc/sealtap/ssh-ops.pub' "$work/out" || { show; fail "keys: ops was not made again"; }
	[ "$(docker exec "$ct" systemctl show -p MainPID --value sealtap.service)" != "$pid" ] || fail "keys: a new key did not restart the broker"
	pass "keys: a new key restarts the broker"

	# A run that stops before the rename: systemd-creds fails here, as
	# there is no TPM2 chip. It leaves no .cred and no private key, and the
	# next run makes the key.
	KEYS_EXTRA='sealtap_ssh_key_with_key: host+tpm2' keys_data keys-fail.yml deploy ops:ecdsa-p256 late
	play "$ct" "$new" broker keys-fail.yml && { show; fail "keys: a failing systemd-creds passed"; }
	grep -q 'the SSH key late was not made' "$work/out" || { show; fail "keys: no error for the key that was not made"; }
	docker exec "$ct" test ! -e /etc/sealtap/credentials/ssh-late.cred || fail "keys: a failed run left a .cred"
	[ -z "$(private_keys)" ] || fail "keys: a failed run left a private key: $(private_keys)"
	docker exec "$ct" sh -c '! ls -d /run/sealtap-ssh-key.* /etc/sealtap/credentials/.ssh-* 2>/dev/null' || fail "keys: a failed run left a temporary file"
	# What a killed run leaves in /run: the next run removes it first.
	docker exec "$ct" sh -c 'install -d -m 0700 /run/sealtap-ssh-key.killed && ssh-keygen -q -t ed25519 -N "" -f /run/sealtap-ssh-key.killed/key && touch /etc/sealtap/credentials/.ssh-late.cred.new'
	keys_data keys-late.yml deploy ops:ecdsa-p256 late
	play "$ct" "$new" broker keys-late.yml || { show; fail "keys: the run after the failed one failed"; }
	[ -z "$(private_keys)" ] || fail "keys: the run did not remove what a killed run left: $(private_keys)"
	docker exec "$ct" sh -c '! ls -d /run/sealtap-ssh-key.* /etc/sealtap/credentials/.ssh-* 2>/dev/null' || fail "keys: a temporary file of a killed run is left"
	docker exec "$ct" test -e /etc/sealtap/credentials/ssh-late.cred || fail "keys: the next run did not make the key"
	docker exec "$ct" grep -qx "$(line late)" "$dropin" || fail "keys: no line for late in the drop-in"
	pass "keys: a run that stops before the rename leaves no .cred and no private key; the next run makes the key"

	# A name that the unit loads from another file, such as a key made by
	# hand: the role refuses to make a new key for it.
	docker exec "$ct" sh -c 'printf "[Service]\nLoadCredentialEncrypted=ssh-hand:/etc/sealtap/credentials/hand.cred\n" >/etc/systemd/system/sealtap.service.d/hand.conf && systemctl daemon-reload'
	keys_data keys-hand.yml deploy ops:ecdsa-p256 late hand
	play "$ct" "$new" broker keys-hand.yml && { show; fail "keys: a name that the unit loads from another file passed"; }
	grep -q 'the unit loads the credential ssh-hand from' "$work/out" || { show; fail "keys: no error for the name that the unit loads"; }
	docker exec "$ct" sh -c 'test ! -e /etc/sealtap/credentials/ssh-hand.cred && test ! -e /etc/sealtap/ssh-hand.pub' || fail "keys: the role made a key for that name"
	docker exec "$ct" sh -c 'rm /etc/systemd/system/sealtap.service.d/hand.conf && systemctl daemon-reload'
	pass "keys: a name that the unit loads from another file is refused"

	# The README's drop-in that removes the lines of the unit: the drop-in
	# of the role sorts after it, so the keys stay loaded.
	docker exec "$ct" sh -c 'printf "LoadCredentialEncrypted=\nLoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred\nLoadCredentialEncrypted=ntfy-token:/etc/sealtap/credentials/ntfy-token.cred\n" >>/etc/systemd/system/sealtap.service.d/local.conf && systemctl daemon-reload && systemctl restart sealtap.service'
	wait_broker
	login || { show; fail "keys: the SSH login after an empty LoadCredentialEncrypted= in local.conf failed"; }
	pass "keys: an empty LoadCredentialEncrypted= in local.conf keeps the keys of the role"

	# An empty list removes the drop-in, but no key.
	keys_data keys-none.yml
	play "$ct" "$new" broker keys-none.yml || { show; fail "keys: the run with no keys failed"; }
	docker exec "$ct" test ! -e "$dropin" || fail "keys: the drop-in is still there"
	docker exec "$ct" test -e /etc/sealtap/credentials/ssh-deploy.cred || fail "keys: an empty list removed a key"
	pass "keys: an empty list removes the drop-in, and keeps the keys"

	# --- sealtap_credentials and sealtap_memory_max: the drop-in credentials.conf.
	# The broker of the SSH keys runs; local.conf keeps only its Environment=.
	docker exec "$ct" sh -c 'printf "[Service]\nEnvironment=SSL_CERT_FILE=/etc/sealtap/test-ca.pem\n" >/etc/systemd/system/sealtap.service.d/local.conf &&
	systemctl daemon-reload && systemctl restart sealtap.service'
	wait_broker
	cdropin=/etc/systemd/system/sealtap.service.d/credentials.conf
	unit_data() { # FILE LINES: a data file with sealtap_version and these lines.
		printf 'sealtap_version: "%s"\n%s' "$new" "$2" >"$work/$1"
		docker cp "$work/$1" "$ct:/opt/data/$1"
	}
	active() {
		docker exec "$ct" systemctl is-active --quiet sealtap.service || {
			docker exec "$ct" journalctl -u sealtap --no-pager | tail -n 30 >&2
			fail "$1: the broker does not run"
		}
	}
	nothing_due() { docker exec "$ct" test ! -e /var/lib/sealtap-ansible/restart-due || fail "$1: a restart is due"; }

	unit_data creds.yml 'sealtap_credentials: [broker-tls-key, ntfy-token, ssh-deploy]
'
	pid=$(main_pid)
	play "$ct" "$new" broker creds.yml || { show; fail "creds: the run with sealtap_credentials failed"; }
	docker exec "$ct" sh -c "grep -v '^#' $cdropin" >"$work/got"
	printf '%s\n' '[Service]' 'LoadCredentialEncrypted=' \
		'LoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred' \
		'LoadCredentialEncrypted=ntfy-token:/etc/sealtap/credentials/ntfy-token.cred' \
		'LoadCredentialEncrypted=ssh-deploy:/etc/sealtap/credentials/ssh-deploy.cred' >"$work/want"
	cmp -s "$work/got" "$work/want" || { cat "$work/got" >&2; fail "creds: the drop-in is not the list"; }
	[ "$(creds_loaded)" = "broker-tls-key ntfy-token ssh-deploy " ] || fail "creds: systemd loads $(creds_loaded)"
	[ "$(main_pid)" != "$pid" ] || fail "creds: the new drop-in did not restart the broker"
	active creds
	wait_broker
	login || { show; fail "creds: the SSH login with the listed credentials failed"; }
	pass "creds: the drop-in is written, and the broker starts with only the listed credentials"

	pid=$(main_pid)
	play "$ct" "$new" broker creds.yml || { show; fail "creds: the second run failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "creds: the second run changed something"; }
	[ "$(main_pid)" = "$pid" ] || fail "creds: the second run restarted the broker"
	pass "creds: a second run changes nothing and restarts nothing"

	# A changed list restarts the broker.
	unit_data creds-more.yml 'sealtap_credentials: [broker-tls-key, ntfy-token, ssh-deploy, telegram-token]
'
	play "$ct" "$new" broker creds-more.yml || { show; fail "creds: the run with a longer list failed"; }
	[ "$(creds_loaded)" = "broker-tls-key ntfy-token ssh-deploy telegram-token " ] || fail "creds: systemd loads $(creds_loaded)"
	[ "$(main_pid)" != "$pid" ] || fail "creds: a changed list did not restart the broker"
	active creds-more
	nothing_due creds-more
	pass "creds: a changed list restarts the broker"

	# A missing credential file stops the play before any change.
	docker exec "$ct" sha256sum /etc/systemd/system/sealtap.service "$cdropin" >"$work/sums"
	pid=$(main_pid)
	unit_data creds-missing.yml 'sealtap_credentials: [broker-tls-key, ntfy-token, ssh-deploy, example-missing]
sealtap_memory_max: "900M"
'
	play "$ct" "$new" broker creds-missing.yml && { show; fail "creds: a missing credential passed"; }
	grep -q '/etc/sealtap/credentials/example-missing.cred is missing' "$work/out" || { show; fail "creds: no error for the missing file"; }
	docker exec -i "$ct" sha256sum -c --quiet - <"$work/sums" || fail "creds: a missing credential changed the unit or the drop-in"
	[ "$(main_pid)" = "$pid" ] || fail "creds: a missing credential restarted the broker"
	nothing_due creds-missing
	pass "creds: a missing credential file stops the play, with no change and no restart"

	# A drop-in of the host that sets the same setting would win: refused.
	docker exec "$ct" sh -c 'printf "[Service]\nMemoryMax=800M\n" >/etc/systemd/system/sealtap.service.d/zz-host.conf && systemctl daemon-reload'
	unit_data mem-host.yml 'sealtap_credentials: [broker-tls-key, ntfy-token, ssh-deploy, telegram-token]
sealtap_memory_max: "900M"
'
	play "$ct" "$new" broker mem-host.yml && { show; fail "creds: a drop-in of the host with MemoryMax= passed"; }
	grep -q 'zz-host.conf sets MemoryMax=' "$work/out" || { show; fail "creds: no error for the drop-in of the host"; }
	docker exec -i "$ct" sha256sum -c --quiet - <"$work/sums" || fail "creds: the drop-in of the host let the role change something"
	[ "$(main_pid)" = "$pid" ] || fail "creds: the drop-in of the host restarted the broker"
	docker exec "$ct" sh -c 'rm /etc/systemd/system/sealtap.service.d/zz-host.conf && systemctl daemon-reload'
	pass "creds: a drop-in of the host that sets the same setting is refused, with no change"

	# Only sealtap_memory_max: the stock credential lines stay.
	unit_data mem.yml 'sealtap_memory_max: "900M"
'
	play "$ct" "$new" broker mem.yml || { show; fail "creds: the run with only sealtap_memory_max failed"; }
	docker exec "$ct" sh -c "grep -v '^#' $cdropin" >"$work/got"
	printf '%s\n' '[Service]' 'MemoryMax=900M' >"$work/want"
	cmp -s "$work/got" "$work/want" || { cat "$work/got" >&2; fail "creds: the drop-in of only MemoryMax is wrong"; }
	[ "$(docker exec "$ct" systemctl show -p MemoryMax --value sealtap.service)" = 943718400 ] || fail "creds: MemoryMax is not 900M"
	[ "$(creds_loaded)" = "broker-tls-key bw-master-password bws-token bws-token-backup infisical-secret ntfy-token op-token ssh-deploy telegram-token " ] ||
		fail "creds: with only sealtap_memory_max, systemd loads $(creds_loaded)"
	[ "$(main_pid)" != "$pid" ] || fail "creds: a new MemoryMax did not restart the broker"
	active mem
	pass "creds: only sealtap_memory_max keeps the stock credential lines"

	# Neither key: the drop-in of the role goes.
	pid=$(main_pid)
	unit_data none.yml ''
	play "$ct" "$new" broker none.yml || { show; fail "creds: the run with neither key failed"; }
	docker exec "$ct" test ! -e "$cdropin" || fail "creds: the drop-in is still there"
	[ "$(docker exec "$ct" systemctl show -p MemoryMax --value sealtap.service)" = 1073741824 ] || fail "creds: MemoryMax is not 1G again"
	[ "$(main_pid)" != "$pid" ] || fail "creds: the removed drop-in did not restart the broker"
	active none
	pass "creds: with neither key, the drop-in of the role is removed"

	# A unit changed by hand: a credential more, and another size.
	docker exec "$ct" sh -c 'printf unused | systemd-creds encrypt --with-key=host --name=example-extra - /etc/sealtap/credentials/example-extra.cred 2>/dev/null &&
	chmod 0600 /etc/sealtap/credentials/example-extra.cred &&
	sed -i -e "s|^LoadCredentialEncrypted=ssh-deploy:.*|&\nLoadCredentialEncrypted=example-extra:/etc/sealtap/credentials/example-extra.cred|" \
		-e "s|^MemoryMax=1G\$|MemoryMax=2G|" /etc/systemd/system/sealtap.service &&
	systemctl daemon-reload && systemctl restart sealtap.service'
	wait_broker
	docker exec "$ct" sha256sum /etc/systemd/system/sealtap.service >"$work/sums"
	pid=$(main_pid)
	stock='broker-tls-key, telegram-token, ntfy-token, bws-token, bws-token-backup, bw-master-password, op-token, infisical-secret, ssh-deploy'
	unit_data hand.yml "sealtap_credentials: [$stock]
"
	play "$ct" "$new" broker hand.yml && { show; fail "creds: a hand-edited unit with a credential that the data does not list passed"; }
	grep -q 'the live unit loads the credentials example-extra, which sealtap_credentials does not list' "$work/out" || { show; fail "creds: no error for the unlisted credential"; }
	docker exec -i "$ct" sha256sum -c --quiet - <"$work/sums" || fail "creds: the hand-edited unit was changed"
	docker exec "$ct" test ! -e "$cdropin" || fail "creds: the refused run wrote the drop-in"
	[ "$(main_pid)" = "$pid" ] || fail "creds: the refused run restarted the broker"
	pass "creds: a hand-edited unit with a credential that the data does not list is refused and left as it is"

	docker exec "$ct" sh -c 'cp /etc/systemd/system/sealtap.service /run/unit-hand && sed -i "s|^Type=exec|&\nEnvironment=EXAMPLE=do-not-show \\\\\n  doNotShowEither=|" /etc/systemd/system/sealtap.service && systemctl daemon-reload'
	unit_data hand-env.yml "sealtap_credentials: [$stock, example-extra]
"
	play "$ct" "$new" broker hand-env.yml && { show; fail "creds: a hand-edited unit with Environment= passed"; }
	docker exec "$ct" grep -q '^  doNotShowEither=$' /etc/systemd/system/sealtap.service || fail "creds: the test unit has no second line"
	grep -q 'in other lines than LoadCredentialEncrypted= and MemoryMax=: .*Environment' "$work/out" || { show; fail "creds: no error that names Environment"; }
	grep -q -e 'do-not-show' -e 'doNotShowEither' "$work/out" && { show; fail "creds: the error shows a value of the unit"; }
	docker exec "$ct" sh -c 'cp /run/unit-hand /etc/systemd/system/sealtap.service && systemctl daemon-reload'
	pass "creds: a hand-edited unit with another setting is refused, and the error names only the setting"

	play "$ct" "$new" broker hand-env.yml || { show; fail "creds: the hand-edited unit with the full list failed"; }
	grep -q 'warning: the live unit has MemoryMax=2G' "$work/out" || { show; fail "creds: no warning that MemoryMax goes back"; }
	unit_is "$ct" contrib/systemd/sealtap.service "this commit (creds: the hand-edited unit was not replaced)"
	case $(creds_loaded) in *example-extra*) ;; *) fail "creds: the broker does not load example-extra: $(creds_loaded)" ;; esac
	[ "$(main_pid)" != "$pid" ] || fail "creds: the replaced unit did not restart the broker"
	active hand
	wait_broker
	login || { show; fail "creds: the SSH login after the unit was replaced failed"; }
	pass "creds: a hand-edited unit with the full list is replaced, and the broker runs"

	# Back to the state before this part.
	play "$ct" "$new" broker none.yml || { show; fail "creds: the run back to no keys failed"; }
) >"$work/keys.log" 2>&1 &
groups="$groups keys:$!"

# --- A new host: --check --diff passes and changes nothing.
(
	group release
	start release
	ct="sealtap-ansible-release-$$"
	play "$ct" "$new" broker broker-new.yml --check --diff || { show; fail "--check --diff on a new host failed"; }
	docker exec "$ct" test ! -e /usr/local/bin/sealtap || fail "--check installed sealtap"
	docker exec "$ct" test ! -e /etc/systemd/system/sealtap.service || fail "--check installed the unit"
	pass "broker: --check --diff on a new host passes, and installs nothing"

	# --- A link in place of sealtap is never run.
	docker exec "$ct" sh -c 'printf "#!/bin/sh\ntouch /ran-as-root\n" > /tmp/evil && chmod 755 /tmp/evil && ln -s /tmp/evil /usr/local/bin/sealtap'
	play "$ct" "$new" broker broker-new.yml && { show; fail "a link in place of sealtap passed"; }
	grep -q 'is not a file that only root can' "$work/out" || { show; fail "no error for the link"; }
	docker exec "$ct" test ! -e /ran-as-root || fail "the link was run as root"
	docker exec "$ct" rm -f /usr/local/bin/sealtap /tmp/evil
	pass "a link in place of sealtap is refused, and not run"

	# --- A wrong SHA-256 of install.sh: nothing is installed.
	play "$ct" "$new" broker broker-new.yml -e sealtap_install_sh_sha256=0000000000000000000000000000000000000000000000000000000000000000 &&
		{ show; fail "a wrong SHA-256 passed"; }
	grep -q 'does not have the SHA-256 of' "$work/out" || { show; fail "no error for the wrong SHA-256"; }
	docker exec "$ct" test ! -e /usr/local/bin/sealtap || fail "a wrong SHA-256 installed sealtap"
	docker exec "$ct" test ! -e /etc/systemd/system/sealtap.service || fail "a wrong SHA-256 installed the unit"
	pass "a wrong SHA-256 of install.sh fails, and installs nothing"

	# --- A build that the release workflow did not sign: install.sh of this
	# commit refuses it.
	refuse_new "$ct"
) >"$work/release.log" 2>&1 &
groups="$groups release:$!"

# --- The agent side.
(
	group agent
	start agent
	ct="sealtap-ansible-agent-$$"
	play "$ct" "$new" agent agent-new.yml --check --diff || { show; fail "agent: --check --diff on a new host failed"; }
	docker exec "$ct" test ! -e /usr/local/bin/sealtap || fail "agent: --check installed sealtap"
	pass "agent: --check --diff on a new host passes, and installs nothing"
	# agent_files CT: what the agent side makes, and what it must not make.
	agent_files() {
		docker exec "$1" grep -qx 'ConditionUser=example-user' /etc/systemd/user/sealtap-ssh-agent.service || fail "the user unit is wrong"
		docker exec "$1" test -L /etc/systemd/user/default.target.wants/sealtap-ssh-agent.service || fail "the user unit is not enabled"
		docker exec "$1" test -e /var/lib/systemd/linger/example-user || fail "linger is off"
		docker exec "$1" test ! -e /etc/systemd/system/sealtap.service || fail "the agent side installed the broker unit"
		docker exec "$1" test ! -e /home/example-user/.config || fail "the role wrote into the home directory"
	}

	# The first run, on a host with no agent yet.
	start agent-new
	ct="sealtap-ansible-agent-new-$$"
	put_new "$ct"
	play "$ct" "$new" agent agent-new.yml || { show; fail "the first run of the agent side failed"; }
	[ "$(installed "$ct")" = "sealtap $new" ] || fail "sealtap version is not sealtap $new"
	agent_files "$ct"
	pass "agent: the first run sets up sealtap $new and the user unit"

	no_change "$ct" "$new" agent agent-new.yml
	pass "agent: a second run, and a run with --check --diff, change nothing"

	printf 'sealtap_version: "%s"\nsealtap_ssh_agent_user: ""\n' "$new" >"$work/agent-none.yml"
	docker cp "$work/agent-none.yml" "$ct:/opt/data/agent-none.yml"
	play "$ct" "$new" agent agent-none.yml || { show; fail "the agent run without an account failed"; }
	[ "$(result 'Stop sealtap ssh-agent of the old account')" = changed ] || { show; fail "the agent of the old account was not stopped"; }
	docker exec "$ct" test ! -e /etc/systemd/user/sealtap-ssh-agent.service || fail "the user unit is still there"
	docker exec "$ct" test ! -L /etc/systemd/user/default.target.wants/sealtap-ssh-agent.service || fail "the link of the user unit is still there"
	pass "agent: without an account, the agent stops and the user unit is removed"
) >"$work/agent.log" 2>&1 &
groups="$groups agent:$!"

# --- A broker host of nodkey, made with the real role of nodkey OLD.
(
	group move
	start move
	ct="sealtap-ansible-move-$$"
	docker cp -q contrib/ansible/test/fake-ntfy.py "$ct:/opt/fake-ntfy.py"
	sed -e 's/sealtap/nodkey/g' -e 's/SEALTAP/NODKEY/g' contrib/ansible/test/sign-setup.sh >"$work/sign-setup-old.sh"
	docker cp -q "$work/sign-setup-old.sh" "$ct:/opt/sign-setup-old.sh"
	broker_lines='nodkey_broker_config: /etc/nodkey/broker.toml
nodkey_ssh_keys:
  - name: deploy
nodkey_credentials: [broker-tls-key, ntfy-token]
nodkey_memory_max: "900M"
'
	running_broker() { docker exec "$ct" systemctl show -p MainPID --value "$1.service"; }
	# stops WHAT ERROR [ARGS...]: the role of NEW stops with this error, and
	# the host and the broker are as before.
	stops() {
		st_what=$1 st_error=$2
		shift 2
		snapshot >"$work/before"
		st_pid=$(running_broker "$unit")
		play "$ct" "$new" broker move.yml "$@" && { show; fail "move: $st_what did not stop the role"; }
		grep -q -F "$st_error" "$work/out" || { show; fail "move: no error '$st_error' with $st_what"; }
		[ "$(recap_changed)" = 0 ] || { show; fail "move: the role changed something with $st_what"; }
		snapshot | diff "$work/before" - >&2 || fail "move: the role changed the host with $st_what"
		[ "$(running_broker "$unit")" = "$st_pid" ] || fail "move: the broker was restarted with $st_what"
		pass "move: $st_what stops the role before any change"
	}
	# old_login SOCKET: a login of an agent whose scripts have the old names.
	old_login() {
		docker exec "$ct" runuser -u example-user -- env HOME=/home/example-user \
			SSH_AUTH_SOCK="$1" NODKEY_REASON="ansible test" \
			ssh -4 -o BatchMode=yes -o UserKnownHostsFile=/etc/nodkey/known_hosts \
			-o HostKeyAlgorithms=ssh-ed25519 deploy@localhost echo signed-in >"$work/out" 2>&1 &&
			grep -qx signed-in "$work/out"
	}
	socket=/home/example-user/run/nodkey/agent.sock

	old_data keys-old.yml "$old" 'nodkey_ssh_keys:
  - name: deploy
'
	play "$ct" "$old" broker keys-old.yml || { show; fail "move: the real role of nodkey $old failed"; }
	[ "$(docker exec "$ct" /usr/local/bin/nodkey version | head -n 1)" = "nodkey $old" ] || fail "move: nodkey $old is not installed"
	docker exec "$ct" sh /opt/sign-setup-old.sh >"$work/out" 2>&1 || { show; fail "move: the setup of the broker failed"; }
	old_data broker-old-names.yml "$old" "$broker_lines"
	play "$ct" "$old" broker broker-old-names.yml || { show; fail "move: the second run of the role of nodkey $old failed"; }
	wait_broker
	old_login "$socket" || { show; fail "move: no login with nodkey $old"; }
	pass "move: the real role of nodkey $old, from its release, sets up a broker that signs"

	old_data move.yml "$new" "$broker_lines"
	unit=nodkey
	stops "a host with nodkey, without sealtap_move," 'this host has nodkey, the old name of sealtap (/etc/nodkey, /etc/systemd/system/nodkey.service, /usr/local/bin/nodkey, /var/lib/nodkey), and is not moved to sealtap'
	docker exec "$ct" test ! -e /usr/local/bin/sealtap || fail "move: the role installed sealtap without sealtap_move"
	printf '%ssealtap_move: true\n' "$(cat "$work/move.yml")
" >"$work/move-key.yml"
	docker cp -q "$work/move-key.yml" "$ct:/opt/data/move-key.yml"
	play "$ct" "$new" broker move-key.yml && { show; fail "move: sealtap_move in the data file passed"; }
	grep -q 'the key sealtap_move is not a key of the broker side' "$work/out" || { show; fail "move: no error for sealtap_move in the data file"; }
	pass "move: the data file cannot start a move"

	# nodkey 0.14.0 cannot be moved: the check of the move says so.
	put_new "$ct"
	stops "nodkey $old with sealtap_move" '"sealtap setup move --check" says that this host cannot be moved yet' -e sealtap_move=true
	put_last
	old_data last.yml "$last" "$broker_lines"
	play "$ct" "$last" broker last.yml || { show; fail "move: the role of nodkey $last failed"; }
	docker exec "$ct" systemctl restart nodkey.service
	wait_broker
	play "$ct" "$last" broker last.yml || { show; fail "move: the second run of the role of nodkey $last failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "move: the second run of the role of nodkey $last changed something"; }

	# A file that the move does not know: the check refuses, nodkey stays.
	docker exec "$ct" install -d -m 0755 /etc/sealtap
	docker exec "$ct" sh -c 'echo test >/etc/sealtap/other-file'
	stops "a move that is refused" '"sealtap setup move --check" says that this host cannot be moved yet. nodkey was not changed and works as before' -e sealtap_move=true
	docker exec "$ct" rm -r /etc/sealtap

	snapshot >"$work/before"
	pid=$(running_broker nodkey)
	play "$ct" "$new" broker move.yml -e sealtap_move=true --check --diff || { show; fail "move: --check before the move failed"; }
	grep -q "would install sealtap $new and move this host from nodkey" "$work/out" || { show; fail "move: --check does not say that it would move"; }
	snapshot | diff "$work/before" - >&2 || fail "move: --check changed the host"
	[ "$(running_broker nodkey)" = "$pid" ] || fail "move: --check restarted the broker"
	pass "move: --check with sealtap_move says what it would do, and changes nothing"

	docker exec "$ct" sh -c 'install -d -m 0700 /var/lib/nodkey-ansible && touch /var/lib/nodkey-ansible/restart-due'
	snapshot >"$work/nodkey-tree"
	play "$ct" "$new" broker move.yml -e sealtap_move=true || { show; fail "move: the move failed"; }
	[ "$(result 'Move the host with sealtap setup move')" = changed ] || { show; fail "move: the role did not run sealtap setup move"; }
	grep -E '^changed:|^TASK' "$work/out" | grep -B1 '^changed:' | sed -n 's/^TASK \[\(.*\)\].*/  changed: \1/p'
	docker exec "$ct" sealtap setup move --check >"$work/out" 2>&1 || { show; fail "move: the host is not moved"; }
	unit=sealtap
	docker exec "$ct" systemctl is-active --quiet sealtap.service || fail "move: the broker does not run"
	docker exec "$ct" test ! -e /var/lib/nodkey-ansible || fail "move: the state of the old role is still there"
	unit_is "$ct" contrib/systemd/sealtap.service "this commit (after the move)"
	wait_broker
	old_login "$socket" || { show; fail "move: the agent of nodkey, which still runs, cannot log in"; }
	[ "$(docker exec "$ct" systemctl show -p MemoryMax --value sealtap.service)" = 943718400 ] || fail "move: MemoryMax is not 900M"
	[ "$(creds_loaded)" = "broker-tls-key ntfy-token ssh-deploy " ] || fail "move: systemd loads $(creds_loaded)"
	pass "move: with sealtap_move, the role moves the host, and the broker signs with the same key"

	pid=$(main_pid)
	no_change "$ct" "$new" broker move.yml
	play "$ct" "$new" broker move.yml -e sealtap_move=true || { show; fail "move: a second run with sealtap_move failed"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "move: a second run with sealtap_move changed something"; }
	[ "$(main_pid)" = "$pid" ] || fail "move: a run after the move restarted the broker"
	pass "move: the next runs, with old and new settings, change nothing"

	# The same data with the names of today.
	sed -e 's/nodkey/sealtap/g' "$work/move.yml" >"$work/move-new-names.yml"
	docker cp -q "$work/move-new-names.yml" "$ct:/opt/data/move-new-names.yml"
	no_change "$ct" "$new" broker move-new-names.yml
	[ "$(main_pid)" = "$pid" ] || fail "move: the new names restarted the broker"
	pass "move: the new names of the keys and of the paths change nothing"

	# A move or a way back that stopped in the middle, and a mark that says
	# nothing.
	docker exec "$ct" cp -p /var/lib/sealtap-move/state.json /run/state.json
	for phase in move back garbage; do
		docker exec "$ct" sed -i "s/^ \"phase\": \"moved\"/ \"phase\": \"$phase\"/" /var/lib/sealtap-move/state.json
		case $phase in
		move) hint='run "sealtap setup move" to go on, or "sealtap setup move --back" to undo it' ;;
		back) hint='run "sealtap setup move --back" to finish it, or "sealtap setup move" to go to sealtap again' ;;
		*) hint='run "sealtap setup move --check", which says it' ;;
		esac
		stops "the phase $phase" "$hint"
		stops "the phase $phase with sealtap_move" "$hint" -e sealtap_move=true
		docker exec "$ct" cp -p /run/state.json /var/lib/sealtap-move/state.json
	done
	docker exec "$ct" sh -c 'rm /usr/local/bin/nodkey && install -m 0755 /opt/nodkey /usr/local/bin/nodkey'
	stops "nodkey that is there again" 'this host was moved from nodkey to sealtap, and /usr/local/bin/nodkey of nodkey is there again' -e sealtap_move=true
	docker exec "$ct" mv /var/lib/sealtap-move/state.json /run/state.json
	stops "nodkey that is there again, without the state of the move," 'this host was moved from nodkey to sealtap, and /usr/local/bin/nodkey of nodkey is there again' -e sealtap_move=true
	docker exec "$ct" mv /run/state.json /var/lib/sealtap-move/state.json
	docker exec "$ct" ln -sfn sealtap /usr/local/bin/nodkey

	# Back to nodkey, with its own role and its own data file.
	docker exec "$ct" sealtap setup move --back >"$work/out" 2>&1 || { show; fail "move: --back failed"; }
	unit=nodkey
	wait_broker
	old_login "$socket" || { show; fail "move: no login after --back"; }
	snapshot | grep -v ' /var/lib/nodkey-ansible' >"$work/after"
	play "$ct" "$last" broker last.yml || { show; fail "move: the role of nodkey $last failed after --back"; }
	grep -E '^changed:|^TASK' "$work/out" | grep -B1 '^changed:' | sed -n 's/^TASK \[\(.*\)\].*/  changed: \1/p'
	play "$ct" "$last" broker last.yml || { show; fail "move: the role of nodkey $last failed the second time after --back"; }
	[ "$(recap_changed)" = 0 ] || { show; fail "move: the role of nodkey $last changes something at each run after --back"; }
	stops "a host that went back, without sealtap_move," 'is not moved to sealtap'
	pass "move: after --back, the role of nodkey $last works again"
) >"$work/move.log" 2>&1 &
groups="$groups move:$!"

# --- An agent machine of nodkey, made with the real role of nodkey OLD.
(
	group move-agent
	start move-agent
	ct="sealtap-ansible-move-agent-$$"
	old_data agent-old-names.yml "$old" 'nodkey_ssh_agent_user: example-user
'
	play "$ct" "$old" agent agent-old-names.yml || { show; fail "move: the agent side of the real role of nodkey $old failed"; }
	as_user() { docker exec "$ct" runuser -u example-user -- env HOME=/home/example-user XDG_RUNTIME_DIR=/run/user/1000 "$@"; }
	# shellcheck disable=SC2016 # the shell of example-user expands it
	as_user sh -c 'umask 077 && mkdir -p ~/.config/nodkey && nodkey keygen --out ~/.config/nodkey/client.key >/dev/null &&
	pin=$(nodkey keygen --out ~/other.key) && rm ~/other.key &&
	printf "broker = \"127.0.0.1:7743\"\nbroker_pin = \"%s\"\ntls_key = \"~/.config/nodkey/client.key\"\n" "$pin" >~/.config/nodkey/client.toml'
	as_user systemctl --user restart nodkey-ssh-agent.service
	agents() { docker exec "$ct" pgrep -a -u example-user -f '^/usr/local/bin/(nodkey|sealtap) ssh-agent' | cut -d' ' -f2- | tr '\n' ' '; }
	# The restart does not wait until the program runs.
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		[ -z "$(agents)" ] || break
		sleep 1
	done
	[ "$(agents)" = "/usr/local/bin/nodkey ssh-agent " ] || fail "move: the agents of nodkey $old: $(agents)"
	put_last
	old_data agent-last.yml "$last" 'nodkey_ssh_agent_user: example-user
'
	play "$ct" "$last" agent agent-last.yml || { show; fail "move: the agent side of the role of nodkey $last failed"; }

	old_data agent-move.yml "$new" 'nodkey_ssh_agent_user: example-user
'
	snapshot >"$work/before"
	play "$ct" "$new" agent agent-move.yml && { show; fail "move: the agent side moved without sealtap_move"; }
	grep -q -F 'this host has nodkey, the old name of sealtap' "$work/out" || { show; fail "move: no error of the agent side for nodkey"; }
	snapshot | diff "$work/before" - >&2 || fail "move: the refused agent side changed the host"
	[ "$(agents)" = "/usr/local/bin/nodkey ssh-agent " ] || fail "move: the refused run changed the agents: $(agents)"
	pass "move: the agent side stops on a host with nodkey, before any change"

	put_new "$ct"
	play "$ct" "$new" agent agent-move.yml -e sealtap_move=true || { show; fail "move: the agent side failed"; }
	[ "$(agents)" = "/usr/local/bin/sealtap ssh-agent " ] || fail "move: after the move, the agents are: $(agents)"
	docker exec "$ct" test ! -e /etc/systemd/user/nodkey-ssh-agent.service || fail "move: the old user unit is still there"
	docker exec "$ct" test ! -e /etc/systemd/system/sealtap.service || fail "move: the agent side has the broker unit"
	[ "$(as_user nodkey version | head -n 1)" = "sealtap $new" ] || fail "move: the old command does not work"
	as_user test -S /run/user/1000/nodkey/agent.sock || fail "move: the old socket is gone"
	as_user test -S /run/user/1000/sealtap/agent.sock || fail "move: the new socket is not there"
	# A real answer on the old socket: the agent speaks, and says that it
	# cannot reach its broker.
	as_user env SSH_AUTH_SOCK=/run/user/1000/nodkey/agent.sock ssh-add -l >"$work/out" 2>&1 && { show; fail "move: a broker answered"; }
	grep -q -i 'communication with agent failed\|agent refused\|no identities\|error fetching' "$work/out" || { show; fail "move: nobody answers on the old socket"; }
	no_change "$ct" "$new" agent agent-move.yml
	[ "$(agents)" = "/usr/local/bin/sealtap ssh-agent " ] || fail "move: after the second run, the agents are: $(agents)"
	pass "move: the agent side has one ssh-agent, the new one, which serves both sockets; the old command works"
) >"$work/move-agent.log" 2>&1 &
groups="$groups move-agent:$!"

# --- The end of each group, in the order above.
failed=""
for g in $groups; do
	if wait "${g##*:}"; then
		end=passed
	else
		end=FAILED
		failed="$failed ${g%:*}"
	fi
	show_group "${g%:*}" "$end"
	groups=${groups#" $g"}
done
[ -z "$failed" ] || fail "these groups failed:$failed; see their logs above"
echo "ci.sh: all tests passed"
