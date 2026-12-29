#!/bin/sh
# The test of sealtap setup broker inside the container of TestSetupBroker,
# as root, with the real systemd-creds. /usr/local/bin/sealtap is the build
# under test. The container of TestSetupFirewall starts it with "listen", and
# runs it again there with "firewall". In the container of TestFirewallAtBoot,
# where systemd runs, units start it with "listen" and "slow".
set -eu
fail() {
	echo "FAIL: $*" >&2
	exit 1
}
state() {
	find /etc /var/lib -type f -exec sha256sum {} + | sort
	find /etc /var/lib -exec stat -c '%n %a %u %g' {} + | sort
}
no_temps() { [ -z "$(find /etc -name '.sealtap-setup-*')" ] || fail "a temporary file is left"; }

# listen: in place of a broker, a program on its port that says hello. As
# sealtap.service, it takes the port from the config, and writes which config it
# uses, as a broker does.
if [ "${1:-}" = listen ]; then
	port=7743
	if [ -n "${STATE_DIRECTORY:-}" ]; then
		port=$(sed -n 's/^listen = ".*:\([0-9]*\)"$/\1/p' /etc/sealtap/broker.toml)
		start=$(sed 's/.*) //' "/proc/$$/stat" | cut -d ' ' -f 20)
		sum=$(sha256sum /etc/sealtap/broker.toml | cut -d ' ' -f 1)
		echo "{\"pid\":$$,\"start\":$start,\"config_sha256\":\"$sum\"}" >/var/lib/sealtap/reload-status.json
	fi
	exec perl -MIO::Socket::INET -e '
		my $s = IO::Socket::INET->new(LocalPort => $ARGV[0], Listen => 5, ReuseAddr => 1) or die "listen: $!";
		while (1) { my $c = $s->accept or next; print $c "hello\n"; close $c; }' "$port"
fi

# slow: a command of the unit of the firewall before nft. It looks at the
# sandbox of the unit, and then holds the rules back.
if [ "${1:-}" = slow ]; then
	grep -q '^CapBnd:.*0000000000001000$' /proc/self/status || fail "the unit has not only CAP_NET_ADMIN"
	if touch /etc/sealtap/written 2>/dev/null; then fail "the unit can write to /etc"; fi
	sleep 3
	exit
fi

# firewall: the setup asks for the agent machine on a terminal, and loads the
# real rules with the real nft.
if [ "${1:-}" = firewall ]; then
	sealtap setup broker >/tmp/out 2>&1 || fail "the setup failed: $(cat /tmp/out)"
	printf '123456:made-up' | systemd-creds encrypt --name=telegram-token - /etc/sealtap/credentials/telegram-token.cred 2>/dev/null
	: >/etc/sealtap/known_hosts
	cat >/etc/sealtap/broker.toml <<-'END'
		listen = "192.0.2.10:7743"
		tls_key = "${CREDENTIALS_DIRECTORY}/broker-tls-key"
		audit_log = "/var/lib/sealtap/audit.jsonl"
		known_hosts = "/etc/sealtap/known_hosts"

		[telegram]
		token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
		user_id = 5550001
	END
	if nft list table inet sealtap >/dev/null 2>&1; then fail "a table is there before"; fi
	mkfifo /tmp/in
	script -qefc "sealtap setup broker" /tmp/log </tmp/in >/dev/null &
	pid=$!
	exec 3>/tmp/in
	# answer QUESTION TEXT: the terminal drops what is typed before a question.
	answer() {
		tries=0
		until grep -q "$1" /tmp/log 2>/dev/null; do
			tries=$((tries + 1))
			[ "$tries" -lt 300 ] || fail "no question \"$1\": $(cat /tmp/log)"
			sleep 0.1
		done
		echo "$2" >&3
	}
	answer 'first agent machine' 192.0.2.21
	answer 'next agent machine' ''
	[ ! -e /etc/sealtap/firewall.nft ] || fail "the rules are written before the yes"
	answer 'Load these rules' y
	wait "$pid" || fail "the setup of the firewall failed: $(cat /tmp/log)"
	exec 3>&-
	no_temps
	systemd-analyze verify --man=no /etc/systemd/system/sealtap-firewall.service 2>/tmp/out || fail "the unit is wrong: $(cat /tmp/out)"
	if grep -F sealtap-firewall.service /tmp/out; then fail "the unit has a warning"; fi
	[ -L /etc/systemd/system/sysinit.target.wants/sealtap-firewall.service ] || fail "the unit does not start at boot"
	sealtap setup broker --check >/tmp/out || true
	grep -q '^done       firewall: the loaded rules let in only 192.0.2.21 to port 7743' /tmp/out || fail "the check: $(grep firewall /tmp/out)"
	# With systemd, TestFirewallAtBoot goes on, with real restarts.
	if [ -d /run/systemd/system ]; then
		echo PASS
		exit
	fi

	# A second run asks nothing about the firewall and changes nothing.
	before=$(state)
	rules=$(nft list table inet sealtap)
	script -qefc "sealtap setup broker" /tmp/log </dev/null >/dev/null || fail "the second run failed: $(cat /tmp/log)"
	[ "$(state)" = "$before" ] || fail "the second run changed a file"
	[ "$(nft list table inet sealtap)" = "$rules" ] || fail "the second run changed the rules"

	# After a restart, only the command of the unit loads the rules.
	nft delete table inet sealtap
	sealtap setup broker --check >/tmp/out || true
	grep -q '^missing    firewall' /tmp/out || fail "the check does not see that the rules are gone"
	sed -n 's/^ExecStart=//p' /etc/systemd/system/sealtap-firewall.service >/tmp/start
	sh -e /tmp/start
	[ "$(nft list table inet sealtap)" = "$rules" ] || fail "the unit loads other rules"
	echo PASS
	exit
fi

# A new machine: the check changes nothing, and fails.
before=$(state)
if sealtap setup broker --check >/tmp/out; then fail "the check passed on a new machine"; fi
grep -q '^missing    credential broker-tls-key' /tmp/out || fail "the check does not say what is missing"
[ "$(state)" = "$before" ] || fail "the check changed the machine"

# A setup that is killed at any moment leaves nothing half there. timeout
# kills itself too and waits for nothing, so the next setup starts while the
# killed one still ends and its useradd still runs. It must wait for both.
for t in 0.005 0.01 0.02 0.04 0.08 0.15; do
	timeout -s KILL "$t" sealtap setup broker >/dev/null 2>&1 || true
	for f in /etc/sealtap/credentials/*.cred; do
		[ -e "$f" ] || continue
		systemd-creds decrypt --name=broker-tls-key "$f" - 2>/dev/null | grep -q 'END CERTIFICATE' || fail "a credential does not open after a kill"
	done
done
sealtap setup broker >/tmp/out 2>&1 || fail "the setup failed: $(cat /tmp/out)"
no_temps
grep -q '^sealtap:' /etc/passwd || fail "there is no user"
[ "$(stat -c '%a %U' /etc/sealtap/credentials)" = "700 root" ] || fail "the folder of the credentials"
[ "$(stat -c '%a %U' /etc/sealtap/credentials/broker-tls-key.cred)" = "600 root" ] || fail "the mode of the credential"
grep -qx 'LoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred' /etc/systemd/system/sealtap.service || fail "the unit does not load the key"

# The second run changes nothing.
before=$(state)
sealtap setup broker >/tmp/out 2>&1 || fail "the second run failed: $(cat /tmp/out)"
[ "$(state)" = "$before" ] || fail "the second run changed the machine"

# The key is nowhere in clear.
systemd-creds decrypt --name=broker-tls-key /etc/sealtap/credentials/broker-tls-key.cred - 2>/dev/null | sed -n 2p >/dev/shm/line
[ "$(wc -c </dev/shm/line)" -gt 40 ] || fail "cannot read the key"
if grep -rqFf /dev/shm/line /etc /var /tmp /run /root /home; then fail "the key is in a file in clear"; fi

# An SSH key: also a run that is killed at any moment leaves nothing half
# there, and the next one goes on with the same key.
cred=/etc/sealtap/credentials/ssh-deploy.cred
for t in 0.005 0.01 0.02 0.04 0.08 0.15; do
	timeout -s KILL "$t" sealtap setup key deploy >/dev/null 2>&1 || true
	[ -e "$cred" ] || continue
	systemd-creds decrypt --name=ssh-deploy "$cred" - 2>/dev/null | grep -q 'END OPENSSH PRIVATE KEY' || fail "an SSH key does not open after a kill"
	sum=$(sha256sum "$cred")
	[ "${first:=$sum}" = "$sum" ] || fail "an SSH key was replaced"
done
sealtap setup key deploy >/tmp/out 2>&1 || fail "setup key failed: $(cat /tmp/out)"
sum=$(sha256sum "$cred")
[ "${first:=$sum}" = "$sum" ] || fail "the SSH key was replaced"
no_temps
[ "$(stat -c '%a %U' "$cred")" = "600 root" ] || fail "the mode of the SSH credential"
[ "$(grep -cx "LoadCredentialEncrypted=ssh-deploy:$cred" /etc/systemd/system/sealtap.service)" = 1 ] || fail "the unit does not load the SSH key once"
grep -qxFf /etc/sealtap/ssh-deploy.pub /tmp/out || fail "the public key is not in the output"
grep -qx '\[key.deploy\]' /tmp/out || fail "the section for the config is not in the output"
before=$(state)
sealtap setup key deploy >/tmp/out2 2>&1 || fail "the second setup key failed: $(cat /tmp/out2)"
[ "$(state)" = "$before" ] || fail "the second setup key changed the machine"
grep -qxFf /etc/sealtap/ssh-deploy.pub /tmp/out2 || fail "the second run does not print the public key"
sealtap setup broker >/tmp/out 2>&1 || fail "the setup after setup key failed: $(cat /tmp/out)"
[ "$(state)" = "$before" ] || fail "the setup after setup key changed the machine"
systemd-creds decrypt --name=ssh-deploy "$cred" - 2>/dev/null | sed -n 2,4p >/dev/shm/lines
[ "$(wc -l </dev/shm/lines)" = 3 ] || fail "cannot read the SSH key"
# The first line of an OpenSSH key is the same in every key.
sed -i 1d /dev/shm/lines
if grep -rqFf /dev/shm/lines /etc /var /tmp /run /root /home; then fail "the SSH key is in a file in clear"; fi

# A unit with another setting is replaced only with the flag.
sed -i 's/^LimitCORE=1$/LimitCORE=0/' /etc/systemd/system/sealtap.service
if sealtap setup broker >/tmp/out 2>&1; then fail "a different unit passed"; fi
sealtap setup broker --replace-unit >/tmp/out 2>&1 || fail "--replace-unit failed: $(cat /tmp/out)"
grep -qx 'LimitCORE=1' /etc/systemd/system/sealtap.service || fail "the unit was not replaced"
[ -f /etc/systemd/system/sealtap.service.old-1 ] || fail "the old unit was not kept"
grep -q '^LoadCredentialEncrypted=ssh-deploy:' /etc/systemd/system/sealtap.service || fail "the new unit lost the SSH key"

# For the test outside: the key as systemd gives it to the broker.
mkdir -m 0700 /made
systemd-creds decrypt --name=ssh-deploy "$cred" /made/ssh-deploy 2>/dev/null
echo PASS
