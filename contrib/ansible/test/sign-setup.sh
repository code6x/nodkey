#!/bin/sh
# sign-setup.sh runs as root in the test container of ci.sh, after the
# role made the SSH key deploy. It sets up what a broker needs to sign
# with that key, as docs/setup.md does by hand, but for a test:
#
#   - fake-ntfy.py, a fake ntfy server on 127.0.0.1:8443, with a test CA
#     that only the broker trusts (SSL_CERT_FILE in a drop-in);
#   - sshd on 127.0.0.1, with the account deploy, which accepts
#     /etc/sealtap/ssh-deploy.pub;
#   - the broker's TLS key, its ntfy token and broker.toml, and an empty
#     credential for each other line of the stock unit;
#   - the client of the account example-user, with sealtap ssh-agent.
#
# Then it starts the broker. The keys and tokens are made here, for the
# test only.
#
#   sh /opt/sign-setup.sh

set -eu

creds=/etc/sealtap/credentials
setup=/run/sealtap-test
install -d -m 0700 "$setup"

# The test CA and the certificate of the fake ntfy server.
sh /opt/test-cert.sh "$setup" localhost
install -m 0644 "$setup/ca.pem" /etc/sealtap/test-ca.pem
systemd-run --quiet --unit fake-ntfy python3 /opt/fake-ntfy.py \
	"$setup/server.pem" "$setup/server.key" 8443 sealtap-answers

# sshd and the account deploy.
ssh-keygen -A >/dev/null
useradd --create-home --shell /bin/sh deploy
install -d -o deploy -g deploy -m 0700 /home/deploy/.ssh
install -o deploy -g deploy -m 0600 /etc/sealtap/ssh-deploy.pub /home/deploy/.ssh/authorized_keys
printf 'ListenAddress 127.0.0.1\nPasswordAuthentication no\n' >/etc/ssh/sshd_config.d/test.conf
systemctl start ssh.service
printf 'localhost %s\n' "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >/etc/sealtap/known_hosts
chmod 0644 /etc/sealtap/known_hosts

# The client of example-user.
home=/home/example-user
runuser -u example-user -- install -d -m 0700 "$home/.config" "$home/.config/sealtap" "$home/run"
client_pin=$(runuser -u example-user -- /usr/local/bin/sealtap keygen --out "$home/.config/sealtap/client.key")

# The broker.
broker_pin=$(/usr/local/bin/sealtap keygen --out "$setup/broker-tls-key")
systemd-creds encrypt --with-key=host --name=broker-tls-key "$setup/broker-tls-key" "$creds/broker-tls-key.cred" 2>/dev/null
rm -f "$setup/broker-tls-key"
printf 'tk_test%s' "$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')" |
	systemd-creds encrypt --with-key=host --name=ntfy-token - "$creds/ntfy-token.cred" 2>/dev/null
# The other lines of the stock unit need a file each. ssh-deploy is the
# key that the role made.
for name in telegram-token bws-token bws-token-backup bw-master-password op-token infisical-secret; do
	printf 'unused' | systemd-creds encrypt --with-key=host --name="$name" - "$creds/$name.cred" 2>/dev/null
done
chmod 0600 "$creds"/*.cred

cat >/etc/sealtap/broker.toml <<EOF
listen = "127.0.0.1:7743"
tls_key = "\${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = "/var/lib/sealtap/audit.jsonl"
known_hosts = "/etc/sealtap/known_hosts"

[ntfy]
server = "https://localhost:8443"
request_topic = "sealtap-requests"
answer_topic = "sealtap-answers"
token_file = "\${CREDENTIALS_DIRECTORY}/ntfy-token"
timeout = "60s"
ssh_timeout = "60s"

[client.laptop]
pin = "$client_pin"

[key.deploy]
file = "\${CREDENTIALS_DIRECTORY}/ssh-deploy"
clients = ["laptop"]
ask = "always"
EOF
chmod 0644 /etc/sealtap/broker.toml

# Only the broker trusts the test CA. The owner's own drop-in: it sorts
# before ssh-keys.conf of the role.
install -d -m 0755 /etc/systemd/system/sealtap.service.d
printf '[Service]\nEnvironment=SSL_CERT_FILE=/etc/sealtap/test-ca.pem\n' >/etc/systemd/system/sealtap.service.d/local.conf
systemctl daemon-reload
systemctl start sealtap.service

cat >"$home/.config/sealtap/client.toml" <<EOF
broker = "127.0.0.1:7743"
broker_pin = "$broker_pin"
tls_key = "~/.config/sealtap/client.key"
EOF
chown example-user:example-user "$home/.config/sealtap/client.toml"
systemd-run --quiet --unit sealtap-test-agent --uid=example-user \
	--setenv=HOME="$home" --setenv=XDG_RUNTIME_DIR="$home/run" \
	/usr/local/bin/sealtap ssh-agent
for _ in 1 2 3 4 5 6 7 8 9 10; do
	[ -S "$home/run/sealtap/agent.sock" ] && break
	sleep 1
done
[ -S "$home/run/sealtap/agent.sock" ] || {
	echo 'sign-setup.sh: sealtap ssh-agent did not start (exit 1)' >&2
	exit 1
}
