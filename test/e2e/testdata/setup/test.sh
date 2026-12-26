#!/bin/sh
# The test of nodkey setup broker inside the container of TestSetupBroker,
# as root, with the real systemd-creds. /usr/local/bin/nodkey is the build
# under test.
set -eu
fail() {
	echo "FAIL: $*" >&2
	exit 1
}
state() {
	find /etc /var/lib -type f -exec sha256sum {} + | sort
	find /etc /var/lib -exec stat -c '%n %a %u %g' {} + | sort
}
no_temps() { [ -z "$(find /etc -name '.nodkey-setup-*')" ] || fail "a temporary file is left"; }

# A new machine: the check changes nothing, and fails.
before=$(state)
if nodkey setup broker --check >/tmp/out; then fail "the check passed on a new machine"; fi
grep -q '^missing    credential broker-tls-key' /tmp/out || fail "the check does not say what is missing"
[ "$(state)" = "$before" ] || fail "the check changed the machine"

# A setup that is killed at any moment leaves nothing half there. timeout
# kills itself too and waits for nothing, so the next setup starts while the
# killed one still ends and its useradd still runs. It must wait for both.
for t in 0.005 0.01 0.02 0.04 0.08 0.15; do
	timeout -s KILL "$t" nodkey setup broker >/dev/null 2>&1 || true
	for f in /etc/nodkey/credentials/*.cred; do
		[ -e "$f" ] || continue
		systemd-creds decrypt --name=broker-tls-key "$f" - 2>/dev/null | grep -q 'END CERTIFICATE' || fail "a credential does not open after a kill"
	done
done
nodkey setup broker >/tmp/out 2>&1 || fail "the setup failed: $(cat /tmp/out)"
no_temps
grep -q '^nodkey:' /etc/passwd || fail "there is no user"
[ "$(stat -c '%a %U' /etc/nodkey/credentials)" = "700 root" ] || fail "the folder of the credentials"
[ "$(stat -c '%a %U' /etc/nodkey/credentials/broker-tls-key.cred)" = "600 root" ] || fail "the mode of the credential"
grep -qx 'LoadCredentialEncrypted=broker-tls-key:/etc/nodkey/credentials/broker-tls-key.cred' /etc/systemd/system/nodkey.service || fail "the unit does not load the key"

# The second run changes nothing.
before=$(state)
nodkey setup broker >/tmp/out 2>&1 || fail "the second run failed: $(cat /tmp/out)"
[ "$(state)" = "$before" ] || fail "the second run changed the machine"

# The key is nowhere in clear.
systemd-creds decrypt --name=broker-tls-key /etc/nodkey/credentials/broker-tls-key.cred - 2>/dev/null | sed -n 2p >/dev/shm/line
[ "$(wc -c </dev/shm/line)" -gt 40 ] || fail "cannot read the key"
if grep -rqFf /dev/shm/line /etc /var /tmp /run /root /home; then fail "the key is in a file in clear"; fi

# A unit with another setting is replaced only with the flag.
sed -i 's/^LimitCORE=1$/LimitCORE=0/' /etc/systemd/system/nodkey.service
if nodkey setup broker >/tmp/out 2>&1; then fail "a different unit passed"; fi
nodkey setup broker --replace-unit >/tmp/out 2>&1 || fail "--replace-unit failed: $(cat /tmp/out)"
grep -qx 'LimitCORE=1' /etc/systemd/system/nodkey.service || fail "the unit was not replaced"
[ -f /etc/systemd/system/nodkey.service.old-1 ] || fail "the old unit was not kept"
echo PASS
