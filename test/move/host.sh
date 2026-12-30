#!/bin/sh
# host.sh is the part of test/move/ci.sh that runs in the container, as
# root. It is a test program: never run it on a real machine.
#
#   sh /opt/host.sh setup           a broker and a client of nodkey 0.15.0
#   sh /opt/host.sh grant           a new standing grant
#   sh /opt/host.sh check           the refusals, --check, and what others say
#   sh /opt/host.sh move            the move, with the time without a broker
#   sh /opt/host.sh moved           what must hold after the move
#   sh /opt/host.sh by-hand         someone starts the old unit
#   sh /opt/host.sh edited          someone edits files after the move
#   sh /opt/host.sh weaker WAY      a broker that runs with a weaker sandbox than its files say
#   sh /opt/host.sh broken          the new broker does not start, and is repaired
#   sh /opt/host.sh role            the old Ansible role, in the middle of the move
#   sh /opt/host.sh back            --back, and what must hold after it
#   sh /opt/host.sh paused          a pause of the broker, over the move and --back
#   sh /opt/host.sh ended           grants that a person ended, over the move and --back
#   sh /opt/host.sh kill WAY POINT DELAY   a kill in the middle (killat.py)
#   sh /opt/host.sh booted          what must hold after a restart in the middle
#
# "quick" after moved or back leaves the use of the grant out: a grant has 10.

set -eu

dir=/opt/test          # what the test keeps, also over a restart
client=/home/agent     # the account with the client
port=7743
job='nightly job'
kept=/var/lib/sealtap-move/kept
quick=${2:-}

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	journalctl -u nodkey -u sealtap --no-pager -n 40 >&2 || :
	exit 1
}
pass() { printf 'ok: %s\n' "$*"; }

# tree: each file, folder and link that belongs to nodkey or sealtap, with
# mode, owner and content, but not what a running broker writes.
tree() {
	for p in /etc/nodkey /etc/sealtap /var/lib/nodkey /var/lib/sealtap /etc/systemd /usr/local/bin; do
		[ -e "$p" ] || [ -L "$p" ] || continue
		find "$p" ! -type s -printf '%p %y %m %U:%G %l\n'
		find "$p" -type f ! -name reload-status.json ! -name 'audit.jsonl*' -exec sha256sum {} +
	done | sort
	# usermod can put the line of the user at another place.
	stat -c '%n %a %u:%g' /etc/passwd /etc/group /etc/shadow /etc/gshadow
	sort /etc/passwd /etc/group /etc/shadow /etc/gshadow
}

# brokers: how many brokers run.
brokers() { pgrep -c -f '^/usr/local/bin/(nodkey|sealtap) broker' || :; }
old_unit() { echo "$kept"/*-old-nodkey.service; } # before the move
one_broker() { # UNIT: only this one runs, and it is ready.
	[ "$(brokers)" = 1 ] || fail "$(brokers) brokers run, not 1"
	[ "$(systemctl is-active "$1")" = active ] || fail "$1 does not run"
	wait_port
}
wait_port() {
	for _ in $(seq 100); do
		if python3 -c "import socket; socket.create_connection(('127.0.0.1', $port), 1)" 2>/dev/null; then return; fi
		sleep 0.2
	done
	fail "no broker takes connections"
}

# audit PROGRAM: the whole log, with the journal of both units.
audit() {
	journalctl --sync
	journalctl -u nodkey -u sealtap -o cat | "$1" audit verify /var/lib/nodkey/audit.jsonl --anchors - >/tmp/audit 2>&1 ||
		fail "audit verify: $(cat /tmp/audit)"
}

as_agent() { runuser -u agent -- env HOME="$client" "$@"; }

# asked: how many questions the fake phone got since the machine started.
asked() { grep -c '' /run/faketg/asks 2>/dev/null || :; }

# use_grant: one use of the standing grant, with no tap: the fake phone
# taps nothing now.
use_grant() {
	touch /run/faketg/no-tap
	asks=$(asked)
	# shellcheck disable=SC2016 # the shell of the command expands it
	got=$(as_agent nodkey run --config "$client/.config/nodkey/client.toml" --grant-token "$client/token" \
		--secret V=tool-secret --reason "$job" -- sh -c 'printf %s "$V" | sha256sum' 2>/tmp/use) ||
		fail "the standing grant does not work: $(cat /tmp/use)"
	[ "$got" = "$(cat "$dir/secret.sum")" ] || fail "the grant gave another value"
	[ "$(asked)" = "$asks" ] || fail "the grant asked for a tap"
	rm -f /run/faketg/no-tap
}

# owner_does TEXT: "revoke", or a message to the bot (faketg.py).
owner_does() {
	printf '%s\n' "$1" >/run/faketg/.do
	mv /run/faketg/.do /run/faketg/do
}

# wait_for TEXT COMMAND...: up to 10 seconds.
wait_for() {
	text=$1
	shift
	for _ in $(seq 50); do
		if "$@" >/dev/null 2>&1; then return; fi
		sleep 0.2
	done
	fail "$text"
}

# no_grant TOKEN TEXT: the grant of this file gives nothing, asks nobody, and
# the client says TEXT.
no_grant() {
	touch /run/faketg/no-tap
	asks=$(asked)
	# shellcheck disable=SC2016 # the shell of the command expands it
	as_agent nodkey run --config "$client/.config/nodkey/client.toml" --grant-token "$1" \
		--secret V=tool-secret --reason "$job" -- sh -c 'printf %s "$V" | sha256sum' >/tmp/got 2>/tmp/use &&
		fail "$1 gives the secret: it must not"
	[ ! -s /tmp/got ] || fail "the command ran with $1"
	grep -q -e "$2" /tmp/use || fail "a use of $1 says: $(cat /tmp/use)"
	[ "$(asked)" = "$asks" ] || fail "a use of $1 asked for a tap"
	rm -f /run/faketg/no-tap
}

# sandbox UNIT: what protects the broker, as systemd and the kernel see it.
sandbox() {
	systemctl show "$1" | grep -E '^(User|Group|UMask|NoNewPrivileges|Capability|Ambient|Protect|Private|Restrict|SystemCall|Lock|MemoryDeny|MemoryMax|MemorySwapMax|RemoveIPC|KeyringMode|Limit|StateDirectory|Environment|ReadOnly|ReadWrite|Inaccessible|IPAddress|Device|LogRate|LoadCredentialEncrypted)' |
		grep -v '^RestartUSecNext' | sed 's/nodkey/sealtap/g' | sort |
		while read -r line; do
			case $line in
			IPAddress*) printf '%s ' "$line" | tr ' =' '\n' | sort | tr '\n' ' ' && echo ;; # systemd shows a set in any order
			*) printf '%s\n' "$line" ;;
			esac
		done
	pid=$(systemctl show -p MainPID --value "$1")
	grep -E '^(Uid|Gid|Groups|Cap[A-Z][a-z]+|NoNewPrivs|Seccomp):' "/proc/$pid/status"
	systemd-analyze security --no-pager "$1" | tail -n 1 | sed 's/nodkey/sealtap/g'
}

setup() {
	mkdir -p "$dir" /run/faketg
	install -d -m 0755 /etc/nodkey
	install -d -m 0700 /etc/nodkey/credentials
	useradd --system --home-dir /var/lib/nodkey --shell /usr/sbin/nologin --user-group nodkey
	useradd --create-home --shell /bin/sh agent

	# The fake Telegram, with a test CA that only the broker trusts.
	sh /opt/test-cert.sh "$dir" api.telegram.org
	install -m 0644 "$dir/ca.pem" /etc/nodkey/test-ca.pem
	printf '[Service]\nRuntimeDirectory=faketg\nRuntimeDirectoryPreserve=yes\nExecStart=/usr/bin/python3 -I /opt/faketg.py %s 123456789 /run/faketg\n[Install]\nWantedBy=multi-user.target\n' \
		"$dir/server.pem $dir/server.key" >/etc/systemd/system/faketg.service
	systemctl enable --now --quiet faketg.service

	# A program that gives out one secret, only with its token.
	token=$(openssl rand -hex 16)
	secret=$(openssl rand -hex 16)
	printf '%s' "$secret" | sha256sum >"$dir/secret.sum"
	# shellcheck disable=SC2016 # the new script expands them
	printf '#!/bin/sh\n[ "$TOOL_TOKEN" = %s ] && [ "$1" = infra/db ] && printf %%s %s\n' "$token" "$secret" >/usr/local/bin/get-secret
	chmod 0755 /usr/local/bin/get-secret

	# The keys and the credentials.
	pin=$(nodkey keygen --out /run/broker-tls-key)
	systemd-creds encrypt --with-key=host --name=broker-tls-key /run/broker-tls-key /etc/nodkey/credentials/broker-tls-key.cred
	rm /run/broker-tls-key
	printf '1:made-up-by-this-test-%s' "$(openssl rand -hex 16)" |
		systemd-creds encrypt --with-key=host --name=telegram-token - /etc/nodkey/credentials/telegram-token.cred
	printf %s "$token" | systemd-creds encrypt --with-key=host --name=tool-token - /etc/nodkey/credentials/tool-token.cred
	chmod 0600 /etc/nodkey/credentials/*.cred

	# The client.
	as_agent install -d -m 0700 "$client/.config" "$client/.config/nodkey"
	client_pin=$(as_agent nodkey keygen --out "$client/.config/nodkey/client.key")
	# shellcheck disable=SC2016 # the shell of the client expands it
	printf 'broker = "127.0.0.1:%s"\nbroker_pin = "%s"\ntls_key = "~/.config/nodkey/client.key"\n' "$port" "$pin" |
		as_agent sh -c 'umask 077; cat >"$HOME/.config/nodkey/client.toml"'

	ssh-keygen -q -t ed25519 -N '' -f /run/host-key
	printf 'web-1 %s\n' "$(cut -d' ' -f1,2 /run/host-key.pub)" >/etc/nodkey/known_hosts
	rm /run/host-key /run/host-key.pub
	chmod 0644 /etc/nodkey/known_hosts
	cat >/etc/nodkey/broker.toml <<TOML
listen = "127.0.0.1:$port"
tls_key = "\${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = "/var/lib/nodkey/audit.jsonl"
known_hosts = "/etc/nodkey/known_hosts"

[telegram]
token_file = "\${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = 123456789

[updates]
check = false

[standing]
max_uses = 10

[client.laptop]
pin = "$client_pin"

[store.tool]
type = "command"
program = "/usr/local/bin/get-secret"
args = ["{id}"]
token_file = "\${CREDENTIALS_DIRECTORY}/tool-token"
token_env = "TOOL_TOKEN"

[access.nightly]
clients = ["laptop"]
ask = "always"
standing = true

[secret.tool-secret]
store = "tool"
id = "infra/db"
access = ["nightly"]
TOML
	chmod 0644 /etc/nodkey/broker.toml

	# The unit of 0.15, with the lines of the credentials that are there,
	# and a drop-in that only root can read: it can hold a proxy.
	grep -vE '^LoadCredentialEncrypted=(bws|bw|op|infisical|ssh|ntfy)-' /opt/nodkey.service >/etc/systemd/system/nodkey.service
	sed -i 's|^\(LoadCredentialEncrypted=telegram-token:.*\)$|\1\nLoadCredentialEncrypted=tool-token:/etc/nodkey/credentials/tool-token.cred|' /etc/systemd/system/nodkey.service
	chmod 0644 /etc/systemd/system/nodkey.service
	install -d -m 0755 /etc/systemd/system/nodkey.service.d
	(umask 077 && printf '# Set by the owner of nodkey.\n[Service]\nEnvironment=SSL_CERT_FILE=/etc/nodkey/test-ca.pem\nMemoryMax=700M\nIPAddressDeny=any\nIPAddressAllow=localhost 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4\nSupplementaryGroups=nodkey\n' >/etc/systemd/system/nodkey.service.d/local.conf)
	systemctl daemon-reload
	systemctl enable --now --quiet nodkey
	one_broker nodkey

	grant
	systemctl restart nodkey # a second start, with the grant from the log
	one_broker nodkey
	use_grant
	audit nodkey

	# What the move makes in these folders would get their group, and an access
	# control list for the account agent.
	chgrp adm /etc/systemd/system/nodkey.service.d
	chgrp staff /etc/systemd/system
	chmod g+s /etc/systemd/system
	acl set
	pass "a broker of $(nodkey version), with a standing grant"
}

# acl set: new files in the folder of the units get an access control list.
# acl: the files of both units that have one.
acl() {
	python3 -I - "$(id -u agent)" "${1:-}" <<'PY'
import os, struct, sys
units, no = "/etc/systemd/system", 0xFFFFFFFF
if sys.argv[2]:
    rules = [(1, 7, no), (2, 7, int(sys.argv[1])), (4, 5, no), (16, 7, no), (32, 5, no)]
    os.setxattr(units, "system.posix_acl_default", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *r) for r in rules))
    assert os.listxattr(units)
for name in ("nodkey.service", "sealtap.service"):
    for path in (units + "/" + name, units + "/" + name + ".d"):
        for one in [path] + [path + "/" + n for n in (os.listdir(path) if os.path.isdir(path) else [])]:
            if os.path.lexists(one) and any("acl" in x for x in os.listxattr(one, follow_symlinks=False)):
                print(one)
PY
}

# grant: a new standing grant, with one tap. Its window has now in it. A
# grant has at most 10 uses, so a long test needs more than one.
grant() {
	new_grant "$client/token"
	use_grant
}
new_grant() { # TOKEN: the file for the token
	hour=$(date +%-H)
	window=$(printf '%02d:00-%02d:00' "$hour" "$((hour + 8))")
	[ "$hour" -lt 16 ] || window=16:00-23:59
	rm -f "$1"
	as_agent nodkey preapprove --secret tool-secret --daily "$window" --until "$(date -d '+3 days' +%Y-%m-%dT00:00)" \
		--uses 10 --grant-token "$1" --reason "$job" >"$dir/grant" 2>/tmp/preapprove ||
		fail "no standing grant: $(cat /tmp/preapprove)"
}

check() {
	tree >"$dir/before"
	sandbox nodkey >"$dir/sandbox"
	stat -c '%y %n' /etc/nodkey/* /var/lib /run >/tmp/times
	pid=$(systemctl show -p MainPID --value nodkey)
	sealtap setup move --check >/tmp/out 2>&1 || fail "--check: $(cat /tmp/out)"
	grep -q 'The move can start now' /tmp/out || fail "--check says: $(cat /tmp/out)"
	stat -c '%y %n' /etc/nodkey/* /var/lib /run >/tmp/times2
	cmp -s /tmp/times /tmp/times2 || fail "--check wrote a file: $(diff /tmp/times /tmp/times2)"
	sealtap setup broker --check >/tmp/out 2>&1 && fail "setup broker --check passed"
	grep -q 'sealtap setup move --check' /tmp/out || fail "setup broker --check does not name the move"
	[ "$(wc -l </tmp/out)" -le 4 ] || fail "setup broker --check shows other steps: $(cat /tmp/out)"
	sealtap setup broker >/tmp/out 2>&1 && fail "setup broker made a second broker"
	grep -q 'sealtap setup move --check' /tmp/out || fail "setup broker does not name the move"
	sealtap doctor broker >/tmp/out 2>&1 && fail "doctor broker passed"
	grep -q 'sealtap setup move --check' /tmp/out || fail "doctor broker does not name the move"
	tree | cmp -s - "$dir/before" || fail "a check changed something"
	[ "$(systemctl show -p MainPID --value nodkey)" = "$pid" ] || fail "a check restarted the broker"

	# The real --check of a damaged log, on a copy of the journal, is in the
	# Go tests. Here: a process of the user outside the unit.
	setpriv --reuid=nodkey --regid=nodkey --clear-groups sleep 100 &
	other=$!
	sleep 0.2
	sealtap setup move >/tmp/out 2>&1 && fail "the move began with a process of the user"
	grep -q "the process $other runs as the user of the broker" /tmp/out || fail "the refusal says: $(cat /tmp/out)"
	kill "$other"
	tree | cmp -s - "$dir/before" || fail "a refused move changed something"
	one_broker nodkey
	pass "--check, setup broker and doctor broker change nothing, and name the move"
}

move() {
	python3 -I /opt/probe.py "$port" /run/away &
	probe=$!
	sleep 1
	start=$(date +%s)
	sealtap setup move >"$dir/said" 2>&1 || fail "the move: $(cat "$dir/said")"
	end=$(date +%s)
	sleep 1
	kill "$probe"
	pass "the move took $((end - start)) seconds; no broker answered for $(cat /run/away) seconds"
}

moved() {
	one_broker sealtap
	sandbox sealtap | diff "$dir/sandbox" - || fail "the sandbox is not the same"
	for link in /etc/nodkey /var/lib/nodkey /usr/local/bin/nodkey; do
		[ "$(readlink "$link")" = sealtap ] || fail "$link is not a link to sealtap"
	done
	[ "$(systemctl is-enabled nodkey 2>/dev/null)" = masked ] || fail "nodkey.service is not masked"
	[ "$(stat -c '%a %U:%G' /var/lib/sealtap /etc/sealtap/credentials /etc/sealtap/broker.toml | tr '\n' ' ')" = '700 sealtap:sealtap 700 root:root 644 root:root ' ] ||
		fail "the modes: $(stat -c '%a %U:%G %n' /var/lib/sealtap /etc/sealtap/credentials /etc/sealtap/broker.toml)"
	[ "$(stat -c %a /etc/systemd/system/sealtap.service.d/local.conf)" = 600 ] || fail "the drop-in is open"
	[ "$(stat -c '%a %U:%G' /etc/systemd/system/sealtap.service.d /etc/systemd/system/sealtap.service | tr '\n' ' ')" = '755 root:adm 644 root:root ' ] ||
		fail "the owner or the mode of the unit: $(stat -c '%a %U:%G %n' /etc/systemd/system/sealtap.service*)"
	[ -z "$(acl)" ] || fail "an access control list lets another account in: $(acl)"
	[ "$(stat -c '%a %U' /var/lib/sealtap-move)" = '700 root' ] || fail "the folder of the move is open"
	# Each file in /etc/nodkey is the same one, with owner, mode and content.
	grep '/etc/nodkey/' "$dir/before" | sed 's|/etc/nodkey/|/etc/sealtap/|' | sort >/tmp/want
	[ "$(wc -l </tmp/want)" -ge 10 ] || fail "the list of the files is too short"
	tree | sort | comm -23 /tmp/want - >/tmp/lost
	[ ! -s /tmp/lost ] || fail "changed: $(cat /tmp/lost)"
	audit sealtap
	journalctl -u sealtap -o cat | sealtap audit verify /var/lib/sealtap/audit.jsonl --anchors - >/tmp/out 2>&1 &&
		fail "the journal of one unit passed: $(cat /tmp/out)"
	grep -q 'journalctl -u nodkey -u sealtap' /tmp/out || fail "audit verify does not name both units: $(cat /tmp/out)"
	[ "$quick" = quick ] || use_grant
	audit sealtap
	sealtap setup move | grep -q 'nothing to do' || fail "a second move does something"
	# The machine of the test may have swap on a disk, or save core dumps.
	if ! sealtap doctor broker >/tmp/out 2>&1; then
		grep -q '^FAIL' /tmp/out || fail "doctor broker failed with no FAIL line: $(cat /tmp/out)"
		! grep '^FAIL' /tmp/out | grep -qv '^FAIL *\(swap\|core_pattern\)' || fail "doctor broker: $(cat /tmp/out)"
	fi
	sealtap setup broker --check >/tmp/out 2>&1 || :
	grep -q '^done *unit' /tmp/out || fail "setup broker --check does not take the unit: $(cat /tmp/out)"
	grep -q nodkey /tmp/out && fail "setup broker --check still names nodkey: $(cat /tmp/out)"
	pass "moved: the pin, the grant, the sandbox and the audit chain hold"
}

# old_role: what the Ansible role of nodkey 0.15.0 does on a broker host:
# the group and the user, the folders, the unit in place of the mask, and a
# start. The role stops before all this when nodkey is a link to sealtap.
old_role() { # UNIT: the file of the unit
	getent group nodkey >/dev/null || groupadd --system nodkey
	getent passwd nodkey >/dev/null ||
		useradd --system --gid nodkey --home-dir /var/lib/nodkey --no-create-home --shell /usr/sbin/nologin nodkey 2>/dev/null
	install -d -m 0755 /etc/nodkey
	install -d -m 0700 /etc/nodkey/credentials
	rm -f /etc/systemd/system/nodkey.service
	install -m 0644 "$1" /etc/systemd/system/nodkey.service
	systemctl daemon-reload
	systemctl enable --quiet nodkey
	systemctl restart nodkey 2>/dev/null || :
}

# old_unit_started: the old unit was started, with a user nodkey that has
# another ID. The guard in its folder of drop-ins keeps it off, so systemd
# does not give the live files to the new user: systemd 255 would follow the
# link of the state folder.
old_unit_started() { # OWNER of the live state folder before it
	for _ in $(seq 20); do
		[ "$(brokers)" -le 1 ] || fail "two brokers run"
		sleep 0.1
	done
	[ "$(systemctl show -p ConditionResult,MainPID --value nodkey | sort | tr '\n' ' ')" = '0 no ' ] || fail "the guard did not keep the old unit off"
	owned "$1"
}
owned() { # OWNER of the live state folder and of what is in it
	[ "$(stat -c %u:%g /var/lib/sealtap)" = "$1" ] || fail "the owner of the state folder changed"
	[ -z "$(find /var/lib/sealtap ! -uid "${1%:*}")" ] || fail "a file of the state folder changed its owner"
}
mask_again() { # as the texts say
	systemctl disable --now --quiet nodkey 2>/dev/null || :
	mv /etc/systemd/system/nodkey.service /root/
	systemctl mask --quiet nodkey 2>/dev/null
}
# refused WAY TEXT...: the move, or --back, is refused with each TEXT, and
# neither a file nor the broker changed.
refused() {
	back=''
	[ "$1" = move ] || back=--back
	shift
	tree >/tmp/tree
	pids=$(systemctl show -p MainPID --value nodkey sealtap)
	# shellcheck disable=SC2086 # no argument when it is empty
	sealtap setup move $back >/tmp/out 2>&1 && fail "setup move $back was not refused: $*"
	for text in "$@"; do
		grep -qF -e "$text" /tmp/out || fail "setup move $back does not say '$text': $(cat /tmp/out)"
	done
	tree | diff /tmp/tree - || fail "the refused setup move $back changed something"
	[ "$(systemctl show -p MainPID --value nodkey sealtap)" = "$pids" ] || fail "the refused setup move $back changed a broker"
}

no_old_user() { # as the texts say
	userdel nodkey
	getent group nodkey >/dev/null && groupdel nodkey
	[ -d /var/lib/sealtap/stores ] || fail "userdel took the live files"
}

by_hand() {
	systemctl start nodkey 2>/dev/null && fail "the masked unit started"
	one_broker sealtap
	# Someone puts the unit and the user back, and starts it.
	owner=$(stat -c %u:%g /var/lib/sealtap)
	old_role "$(old_unit)"
	old_unit_started "$owner"
	sealtap doctor broker >/tmp/out 2>&1 || :
	for want in 'was moved to sealtap, and /etc/systemd/system/nodkey.service of nodkey is there again' 'systemctl disable --now nodkey.service' \
		'systemctl mask nodkey.service' 'systemctl start sealtap.service'; do
		grep -q "$want" /tmp/out || fail "doctor broker does not say '$want': $(cat /tmp/out)"
	done
	runuser -u agent -- sealtap doctor broker >/tmp/out 2>&1 || :
	grep -q 'run this as root' /tmp/out || fail "doctor broker without root says: $(cat /tmp/out)"
	grep -q -e '--back' /tmp/out && fail "doctor broker without root names --back: $(cat /tmp/out)"
	mask_again
	systemctl start sealtap
	one_broker sealtap
	owned "$owner"
	sealtap setup move --check >/tmp/out 2>&1 || fail "--check: $(cat /tmp/out)"
	grep -q 'there is a user nodkey again' /tmp/out || fail "--check does not name the new user: $(cat /tmp/out)"
	no_old_user
	use_grant
	audit sealtap
	pass "the old unit, started by hand, never runs next to the new one"
}

# edited: someone edits files after the move. --back refuses before it stops
# the broker, and what it says opens the way again.
edited() {
	drop=/etc/systemd/system/sealtap.service.d/local.conf
	echo '# mine' >>$drop
	systemctl daemon-reload
	refused back "$drop is new, or it changed" "cp -p --remove-destination $kept/"
	fix=$(sed -n 's/.*as root: \(cp -p --remove-destination .*\)/\1/p' /tmp/out)
	mv $drop /root/mine.conf
	mkdir $drop
	refused back "$drop is new, or it changed" "it must be a file"
	rmdir $drop
	sh -c "$fix" || fail "the fix does not work: $fix"
	sed -i.bak 's|^audit_log = .*|audit_log = "/var/lib/nodkey/other.jsonl"|' /etc/sealtap/broker.toml
	refused back 'the config names another audit log than before the move' 'audit_log = "/var/lib/nodkey/audit.jsonl"'
	mv /etc/sealtap/broker.toml.bak /etc/sealtap/broker.toml
	mkdir /tmp/other
	mount --bind /tmp/other /etc/sealtap/credentials
	refused back 'there is a mount at /etc/sealtap/credentials'
	umount /etc/sealtap/credentials
	systemctl add-wants --quiet timers.target sealtap.service 2>/dev/null || systemctl add-wants timers.target sealtap.service
	refused back timers.target.wants/sealtap.service
	rm /etc/systemd/system/timers.target.wants/sealtap.service
	rmdir /etc/systemd/system/timers.target.wants 2>/dev/null || :
	systemctl daemon-reload
	one_broker sealtap
	pass "a changed drop-in, audit_log, mount and link: --back was refused, the broker stayed, and the fix of the text works"
}

# weaker WAY: the move, or --back, was killed before its start. A person
# starts the broker with weaker settings, and takes them back then. The files
# are right, and the process is not. Its program was installed again too.
weaker() {
	unit=sealtap back=''
	[ "$1" = move ] || { unit=nodkey back=--back; }
	drop=/etc/systemd/system/$unit.service.d/weak.conf
	systemctl stop $unit # kill_at started it by hand
	printf '[Service]\nProtectSystem=no\nNoNewPrivileges=no\nCapabilityBoundingSet=~\n' >$drop
	systemctl daemon-reload
	systemctl start $unit
	one_broker $unit
	pid=$(systemctl show -p MainPID --value $unit)
	refused "$1" "systemd shows other values for these settings of $unit.service" NoNewPrivileges ProtectSystem
	rm $drop
	systemctl daemon-reload
	grep -q '^CapBnd:.*0000000000000000' "/proc/$pid/status" && fail "the broker is not weaker"
	cp -p /usr/local/bin/$unit /usr/local/bin/again
	mv /usr/local/bin/again /usr/local/bin/$unit
	# shellcheck disable=SC2086 # no argument when it is empty
	sealtap setup move $back >/tmp/out 2>&1 || fail "setup move $back: $(cat /tmp/out)"
	one_broker $unit
	sandbox $unit | diff "$dir/sandbox" - || fail "$unit runs with a weaker sandbox than its files say"
	pass "$unit ran with a weaker sandbox than its files say, and starts again"
}

# broken: the move stopped before the start of the new broker, and the unit
# needs a repair.
broken() {
	dropins=/etc/systemd/system/sealtap.service.d
	systemctl stop sealtap # kill_at started it by hand
	[ "$(brokers)" = 0 ] || fail "a broker runs"
	# After an update of systemd, a drop-in for all services changed.
	cp -p "$kept/../state.json" /root/state.json
	sed -i 's/"systemd": "/&another /' "$kept/../state.json"
	mkdir /etc/systemd/system/service.d
	printf '[Service]\nProtectSystem=no\n' >/etc/systemd/system/service.d/all.conf
	systemctl daemon-reload
	refused move 'systemd reads other drop-ins for sealtap.service' /etc/systemd/system/service.d/all.conf
	rm -r /etc/systemd/system/service.d
	mv /root/state.json "$kept/../state.json"
	printf '[Service]\nEnvironmentFile=/run/not-there\n' >$dropins/env.conf
	systemctl daemon-reload
	since=$(date +%s)
	sealtap setup move >/tmp/out 2>&1 && fail "the move is done without a broker"
	grep -Eq 'sealtap.service (does not start|did not get ready).*No broker runs now' /tmp/out || fail "the start that fails says: $(cat /tmp/out)"
	# The move gave systemd the time to start it again.
	journalctl --sync
	again=$(journalctl -u sealtap --since "@$since" -o cat | grep -c 'Scheduled restart job') || :
	[ "$again" -ge 2 ] || fail "systemd started the broker $again times again before the move gave up, not at least 2 times"
	for weaker in ProtectSystem=full NoNewPrivileges=no SystemCallFilter=@debug MemorySwapMax=1G LimitCORE=infinity 'ExecStartPre=+/bin/true' UMask=0022 \
		IPAddressAllow=any AmbientCapabilities=CAP_SYS_ADMIN SupplementaryGroups=root PAMName=login NetworkNamespacePath=/proc/1/ns/net \
		'ExecStart=\nExecStart=+/usr/local/bin/sealtap broker --config /etc/sealtap/broker.toml' \
		'ExecStart=\nExecStart=!/usr/local/bin/sealtap broker --config /etc/sealtap/broker.toml' \
		LoadCredential=tool-token:/etc/sealtap/token SetCredential=tool-token:made-up; do
		printf '[Service]\n%b\n' "$weaker" >$dropins/env.conf
		systemctl daemon-reload
		refused move 'systemd shows other values for these settings of sealtap.service' "${weaker%%=*}"
	done
	# The repair of the person: another name of the file, and less groups.
	printf 'X=1\n' >/etc/sealtap/env
	printf '[Service]\nEnvironmentFile=/etc/sealtap/env\n' >$dropins/env.conf
	systemctl daemon-reload
	sealtap setup move >/tmp/out 2>&1 || fail "the move after the repair: $(cat /tmp/out)"
	grep -q 'They stay as they are now' /tmp/out || fail "the move does not say that the files differ: $(cat /tmp/out)"
	one_broker sealtap
	refused back "$dropins/env.conf is new" 'move it away'
	mv $dropins/env.conf /etc/sealtap/env /root/
	systemctl daemon-reload
	systemctl restart sealtap
	one_broker sealtap
	pass "the new broker did not start: a repair that weakens the sandbox is refused, another one goes"
}

# role: the move was killed after it renamed the user, and then the old
# Ansible role runs.
role() {
	if [ ! -L /var/lib/nodkey ] || [ -L /usr/local/bin/nodkey ]; then
		fail "the kill came too early or too late"
	fi
	owner=$(stat -c %u:%g /var/lib/sealtap)
	# A role with another unit than the one before the move, and with that one.
	{ cat "$(old_unit)" && echo '# Another version.'; } >/root/other.service
	cp "$(old_unit)" /root/same.service
	for unit in other same; do
		old_role /root/$unit.service
		old_unit_started "$owner"
		for way in move back; do
			refused $way '/etc/systemd/system/nodkey.service is new, or it changed' 'systemctl mask nodkey.service' \
				'there is a user nodkey with the user ID' 'userdel nodkey (never with -r'
		done
		mask_again
		refused move 'there is a user nodkey with the user ID'
		no_old_user
	done
	sealtap setup move >/tmp/out 2>&1 || fail "the move after the old role: $(cat /tmp/out)"
	one_broker sealtap
	owned "$owner"
	pass "the old role in the middle: both ways were refused with the fix, and the move went on after it"
}

back() {
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back: $(cat /tmp/out)"
	one_broker nodkey
	[ "$(nodkey version)" = 'nodkey 0.15.0' ] || fail "nodkey is $(nodkey version)"
	tree | diff "$dir/before" - || fail "--back did not bring everything back"
	[ ! -e /var/lib/sealtap-move ] || fail "--back left its folder"
	[ "$quick" = quick ] || use_grant
	audit nodkey
	pass "--back: the old broker runs with its data and its grant"
}

# paused: a pause that was on before the move is on after it, after a start
# again and after --back, and a pause from after the move is on after --back.
# Only the owner ends it.
pause_file=/var/lib/nodkey/audit.jsonl.paused
still_paused() { # UNIT
	one_broker "$1"
	[ "$(stat -c '%a %s' $pause_file) $(sha256sum <$pause_file)" = "$pause" ] || fail "the file of the pause changed"
	no_grant "$client/token" 'paused the broker'
}
pause() {
	owner_does /pause
	wait_for 'the broker does not pause' test -s $pause_file
	pause="$(stat -c '%a %s' $pause_file) $(sha256sum <$pause_file)"
}
resume() {
	owner_does /resume
	wait_for 'the broker does not resume' test ! -e $pause_file
	no_grant "$client/token" denied # a pause ends every grant for good
	grant
}
paused() {
	pause
	still_paused nodkey
	sealtap setup move >/tmp/out 2>&1 || fail "the move of a paused broker: $(cat /tmp/out)"
	still_paused sealtap
	systemctl restart sealtap
	still_paused sealtap
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back of a paused broker: $(cat /tmp/out)"
	still_paused nodkey
	resume
	sealtap setup move >/tmp/out 2>&1 || fail "the move: $(cat /tmp/out)"
	one_broker sealtap
	use_grant
	pause
	still_paused sealtap
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back of a paused broker: $(cat /tmp/out)"
	still_paused nodkey
	resume
	audit nodkey
	pass "a pause of the broker stays on over the move and --back, until the owner ends it"
}

# ended: a grant that a person ended, before or after the move, never opens
# again: not after the move, not after --back, and not after a kill in the
# middle of them. The other grant goes on.
revokes() { grep '"grant_ended"' /var/lib/nodkey/audit.jsonl | grep -c '"cause":"revoked"' || :; }
one_more_revoke() { [ "$(revokes)" = $((count + 1)) ]; }
revoked_grant() { # TOKEN: a new grant, that the owner ends on the phone
	new_grant "$client/$1"
	count=$(revokes)
	owner_does revoke
	wait_for 'a tap on Revoke does not end the grant' one_more_revoke
}
still_ended() { # UNIT TOKEN...
	one_broker "$1"
	shift
	for token in "$@"; do no_grant "$client/$token" denied; done
}
ended() {
	revoked_grant ended-1
	still_ended nodkey ended-1
	sealtap setup move >/tmp/out 2>&1 || fail "the move: $(cat /tmp/out)"
	revoked_grant ended-2
	still_ended sealtap ended-1 ended-2
	use_grant
	kill_at back mark:back:start 0
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back: $(cat /tmp/out)"
	still_ended nodkey ended-1 ended-2
	use_grant
	kill_at move mark:move:start 0
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back: $(cat /tmp/out)"
	still_ended nodkey ended-1 ended-2
	use_grant
	sealtap setup move >/tmp/out 2>&1 || fail "the move: $(cat /tmp/out)"
	sealtap revoke --all >/tmp/out 2>&1 || fail "sealtap revoke --all: $(cat /tmp/out)"
	still_ended sealtap ended-1 ended-2 token
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back: $(cat /tmp/out)"
	still_ended nodkey ended-1 ended-2 token
	systemctl restart nodkey
	still_ended nodkey ended-1 ended-2 token
	audit nodkey
	pass "a grant that a person ended, before or after the move, stays ended over the move, --back and a kill"
	grant
}

# kill_at WAY POINT DELAY: a kill -9 of the move, or of --back, at this
# point. A kill that comes too late is a failure of the test: else nothing
# would show that a point is tested.
kill_at() {
	back=''
	[ "$1" = move ] || back=--back
	# shellcheck disable=SC2086 # no argument when it is empty
	python3 -I /opt/killat.py "$2" "$3" sealtap setup move $back >/tmp/missed || fail "no kill at $1 $2, $3 s: $(cat /tmp/missed /tmp/killat)"
	[ "$(brokers)" -le 1 ] || fail "after the kill, two brokers run"
	n=$(brokers)
	systemctl start nodkey 2>/dev/null || :
	systemctl start sealtap 2>/dev/null || :
	sleep 0.5
	[ "$(brokers)" -le 1 ] || fail "after the kill and both starts by hand, two brokers run"
	sealtap update --version 0.17.0 >/tmp/out 2>&1 && fail "sealtap update worked in the middle of a move"
	grep -q 'sealtap setup move' /tmp/out || fail "sealtap update says: $(cat /tmp/out)"
	printf '%s %s\n' "$1" "$2" >>"$dir/hit"
	pass "a kill at $1 $2, $3 s after it: $n broker(s), and $(brokers) after a start of both units by hand"
}

# hit WAY POINT...: a kill hit each of these points.
hit() {
	way=$1
	shift
	for point in "$@"; do
		grep -qxF "$way $point" "$dir/hit" || fail "no kill hit $way $point"
	done
	pass "a kill hit each of the $# points of $way"
}

booted() {
	systemctl is-system-running --wait >/dev/null || :
	old=$(systemctl is-enabled nodkey 2>/dev/null || :)
	new=$(systemctl is-enabled sealtap 2>/dev/null || :)
	case $old:$new in
	enabled:enabled) fail "both units are enabled" ;;
	enabled:*) one_broker nodkey ;;
	*:enabled) one_broker sealtap ;;
	*) [ "$(brokers)" = 0 ] || fail "a broker runs, and no unit is enabled" ;;
	esac
	pass "after a restart in the middle: $(brokers) broker(s); nodkey.service is $old, sealtap.service is $new"
}

case ${1:-} in
setup | grant | check | move | moved | edited | broken | role | back | booted | paused | ended) "$1" ;;
by-hand) by_hand ;;
kill) kill_at "$2" "$3" "$4" ;;
weaker) weaker "$2" ;;
hit) shift && hit "$@" ;;
*)
	echo 'host.sh: give a part, such as: sh /opt/host.sh setup (exit 64)' >&2
	exit 64
	;;
esac
