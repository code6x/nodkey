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
#   sh /opt/host.sh role            the old Ansible role, in the middle of the move
#   sh /opt/host.sh back            --back, and what must hold after it
#   sh /opt/host.sh kill PHASE STEP DELAY   a kill in the middle
#   sh /opt/host.sh booted          what must hold after a restart in the middle

set -eu

dir=/opt/test          # what the test keeps, also over a restart
client=/home/agent     # the account with the client
port=7743
job='nightly job'
old_unit=/var/lib/sealtap-move/kept/1-nodkey.service # the unit before the move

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
		find "$p" -printf '%p %y %m %U:%G %l\n'
		find "$p" -type f ! -name reload-status.json ! -name 'audit.jsonl*' -exec sha256sum {} +
	done | sort
	# usermod can put the line of the user at another place.
	stat -c '%n %a %u:%g' /etc/passwd /etc/group /etc/shadow /etc/gshadow
	sort /etc/passwd /etc/group /etc/shadow /etc/gshadow
}

# brokers: how many brokers run.
brokers() { pgrep -c -f '^/usr/local/bin/(nodkey|sealtap) broker' || :; }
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

# sandbox UNIT: what protects the broker, as systemd and the kernel see it.
sandbox() {
	systemctl show "$1" | grep -E '^(User|Group|UMask|NoNewPrivileges|Capability|Ambient|Protect|Private|Restrict|SystemCall|Lock|MemoryDeny|MemoryMax|MemorySwapMax|RemoveIPC|KeyringMode|Limit|StateDirectory|Environment|ReadOnly|ReadWrite|Inaccessible|IPAddress|Device|LogRate|LoadCredentialEncrypted)' |
		grep -v '^RestartUSecNext' | sed 's/nodkey/sealtap/g' | sort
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
	(umask 077 && printf '# Set by the owner of nodkey.\n[Service]\nEnvironment=SSL_CERT_FILE=/etc/nodkey/test-ca.pem\nMemoryMax=700M\n' >/etc/systemd/system/nodkey.service.d/local.conf)
	systemctl daemon-reload
	systemctl enable --now --quiet nodkey
	one_broker nodkey

	grant
	systemctl restart nodkey # a second start, with the grant from the log
	one_broker nodkey
	use_grant
	audit nodkey
	pass "a broker of $(nodkey version), with a standing grant"
}

# grant: a new standing grant, with one tap. Its window has now in it. A
# grant has at most 10 uses, so a long test needs more than one.
grant() {
	hour=$(date +%-H)
	window=$(printf '%02d:00-%02d:00' "$hour" "$((hour + 8))")
	[ "$hour" -lt 16 ] || window=16:00-23:59
	rm -f "$client/token"
	as_agent nodkey preapprove --secret tool-secret --daily "$window" --until "$(date -d '+3 days' +%Y-%m-%dT00:00)" \
		--uses 10 --grant-token "$client/token" --reason "$job" >"$dir/grant" 2>/tmp/preapprove ||
		fail "no standing grant: $(cat /tmp/preapprove)"
	use_grant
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
	use_grant
	audit sealtap
	sealtap setup move | grep -q 'nothing to do' || fail "a second move does something"
	sealtap doctor broker >/tmp/out 2>&1 || grep -E '^FAIL' /tmp/out | grep -qv '^FAIL *\(swap\|core_pattern\)' && fail "doctor broker: $(cat /tmp/out)"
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
# another ID. There is never a second broker. systemd refuses the link of the
# state folder and changes no owner, but systemd 255 follows it: then the old
# unit runs the only broker, and its files belong to the new user.
old_unit_started() { # OWNER of the live state folder before it
	for _ in $(seq 30); do
		[ "$(brokers)" -le 1 ] || fail "two brokers run"
		sleep 0.1
	done
	if [ "$(systemctl show -p MainPID --value nodkey)" != 0 ]; then
		version=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
		[ "$version" = 255 ] || fail "systemd $version runs the old broker on the moved folders"
		[ "$(systemctl is-active sealtap)" != active ] || fail "both units run"
		return
	fi
	status=$(systemctl show -p ExecMainStatus --value nodkey)
	[ "$status" = 238 ] || fail "nodkey.service ended with $status, not with 238 (STATE_DIRECTORY)"
	owned "$1"
}
owned() { # OWNER of the live state folder and of what is in it
	[ "$(stat -c %u:%g /var/lib/sealtap)" = "$1" ] || fail "the owner of the state folder changed"
	[ -z "$(find /var/lib/sealtap ! -uid "${1%:*}")" ] || fail "a file of the state folder changed its owner"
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
	old_role "$old_unit"
	old_unit_started "$owner"
	sealtap doctor broker >/tmp/out 2>&1 || :
	for want in 'was moved to sealtap, and /etc/systemd/system/nodkey.service of nodkey is there again' 'systemctl disable --now nodkey.service' \
		'systemctl mask nodkey.service' 'systemctl start sealtap.service'; do
		grep -q "$want" /tmp/out || fail "doctor broker does not say '$want': $(cat /tmp/out)"
	done
	runuser -u agent -- sealtap doctor broker >/tmp/out 2>&1 || :
	grep -q 'run this as root' /tmp/out || fail "doctor broker without root says: $(cat /tmp/out)"
	grep -q -e '--back' /tmp/out && fail "doctor broker without root names --back: $(cat /tmp/out)"
	systemctl disable --now --quiet nodkey 2>/dev/null || :
	mv /etc/systemd/system/nodkey.service /root/
	systemctl mask --quiet nodkey 2>/dev/null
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

# role: the move was killed after it renamed the user, and then the old
# Ansible role runs.
role() {
	if [ ! -L /var/lib/nodkey ] || [ -L /usr/local/bin/nodkey ]; then
		fail "the kill came too early or too late"
	fi
	owner=$(stat -c %u:%g /var/lib/sealtap)
	# A role with another unit than the one before the move.
	{ cat "$old_unit" && echo '# Another version.'; } >/root/other.service
	old_role /root/other.service
	old_unit_started "$owner"
	for back in '' --back; do
		# shellcheck disable=SC2086 # no argument when it is empty
		sealtap setup move $back >/tmp/out 2>&1 && fail "setup move $back went on next to an unknown unit"
		grep -q 'something put /etc/systemd/system/nodkey.service there' /tmp/out || fail "setup move $back says: $(cat /tmp/out)"
	done
	systemctl disable --now --quiet nodkey 2>/dev/null || :
	mv /etc/systemd/system/nodkey.service /root/
	systemctl mask --quiet nodkey 2>/dev/null
	# The same unit as before the move: then the move masks it again itself.
	old_role "$old_unit"
	old_unit_started "$owner"
	refused=0
	for goes_on in yes no; do
		pid=$(systemctl show -p MainPID --value sealtap)
		sealtap setup move --back >/tmp/out 2>&1 && fail "--back began next to a new user nodkey"
		grep -q 'there is a user nodkey with the user ID' /tmp/out || fail "--back says: $(cat /tmp/out)"
		grep -q 'userdel nodkey (never with -r' /tmp/out || fail "--back does not name the fix: $(cat /tmp/out)"
		[ "$(systemctl show -p MainPID --value sealtap)" = "$pid" ] || fail "the refused --back stopped the broker"
		refused=$((refused + 1))
		[ "$goes_on" = no ] || sealtap setup move >"$dir/said" 2>&1 || fail "the move after the old role: $(cat "$dir/said")"
	done
	one_broker sealtap
	owned "$owner"
	grep -q 'there is a user nodkey again' "$dir/said" || fail "the move does not name the new user: $(cat "$dir/said")"
	no_old_user
	pass "the old role in the middle: --back was refused $refused times with its fix, the running broker stayed, and the move went on"
}

back() {
	sealtap setup move --back >/tmp/out 2>&1 || fail "--back: $(cat /tmp/out)"
	one_broker nodkey
	[ "$(nodkey version)" = 'nodkey 0.15.0' ] || fail "nodkey is $(nodkey version)"
	tree | diff "$dir/before" - || fail "--back did not bring everything back"
	[ ! -e /var/lib/sealtap-move ] || fail "--back left its folder"
	use_grant
	audit nodkey
	pass "--back: the old broker runs with its data and its grant"
}

# kill_at PHASE STEP DELAY: a kill -9 at that step of the move, or of the
# way back.
kill_at() {
	back=''
	[ "$1" = move ] || back=--back
	# shellcheck disable=SC2086 # no argument when it is empty
	if python3 -I /opt/killat.py "$1" "$2" "$3" sealtap setup move $back; then
		[ "$(brokers)" -le 1 ] || fail "after the kill, two brokers run"
		n=$(brokers)
		systemctl start nodkey 2>/dev/null || :
		systemctl start sealtap 2>/dev/null || :
		sleep 0.5
		[ "$(brokers)" -le 1 ] || fail "after the kill and both starts by hand, two brokers run"
		sealtap update --version 0.17.0 >/tmp/out 2>&1 && fail "sealtap update worked in the middle of a move"
		grep -q 'sealtap setup move' /tmp/out || fail "sealtap update says: $(cat /tmp/out)"
		pass "a kill at $1 $2, $3 s after its mark: $n broker(s), and $(brokers) after a start of both units by hand"
	else
		pass "the step $2 ended before the kill"
	fi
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
setup | grant | check | move | moved | role | back | booted) "$1" ;;
by-hand) by_hand ;;
kill) kill_at "$2" "$3" "$4" ;;
*)
	echo 'host.sh: give a part, such as: sh /opt/host.sh setup (exit 64)' >&2
	exit 64
	;;
esac
