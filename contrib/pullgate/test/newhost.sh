#!/bin/sh
# newhost.sh VERSION [fake-attestation]: the part of
# contrib/pullgate/test/ci.sh that runs as root inside the container with
# systemd, for a host with no sealtap (docs/setup.md, "Set up a new host").
# ci.sh put there:
#   /opt/test/dist      the files of a test build of VERSION (build-release.sh)
#   /opt/test/*         this script, faketg.py, and install.sh and the
#                       helpers of fake-attestation
#   /usr/local/bin/pullgate   pullgate of the pinned release
#
# VERSION is a published release: the install.sh of the role gets it from
# GitHub and checks it. The scripts and the Ansible recipe are those of
# the test build.
#
# With fake-attestation, VERSION is a build of this commit that is not
# published, and THE ATTESTATION CHECK OF VERSION THAT PASSES IS A FAKE
# ONE; the run without it does the real check. A local server plays GitHub
# for install.sh. The setup of the host instance gets VERSION from there,
# and the real gh refuses it. Then install.sh --gh, run by hand, gets the
# fake gh, and the next bootstrap goes on with the setup. What this mode
# does not test: a setup whose own install.sh installs VERSION.
#
# - pullgate recipe fetch takes the recipe on a host with no sealtap.
# - The broker config instance alone is refused, and installs nothing.
# - pullgate bootstrap --recipe of the host instance installs sealtap and
#   its unit, starts no broker, and passes pullgate doctor.
# - The first commit gets a notice, no question, until the broker runs.
# - The broker is set up by hand; the first commit is asked and applied.
# - The broker config instance is added, and its first commit applied.
set -eu

v=$1
fake=${2:-}
t=/opt/test
dist=$t/dist
tg=18444
rel=18445
ok() { echo "PASS: $*"; }
fail() {
	echo "FAIL: $*" >&2
	exit 1
}
wait_for() {
	n=$1
	shift
	while [ "$n" -gt 0 ]; do
		if "$@" >/dev/null 2>&1; then
			return 0
		fi
		n=$((n - 1))
		sleep 1
	done
	return 1
}
broker_runs() {
	pid=$(systemctl show -P MainPID sealtap) && [ "$pid" != 0 ] &&
		grep -q "^{\"pid\":$pid," /var/lib/sealtap/reload-status.json
}
[ ! -e /usr/local/bin/sealtap ] || fail "sealtap is installed before the test"
[ ! -e /etc/sealtap ] || fail "/etc/sealtap is there before the test"

# The Ansible recipe of VERSION in /opt, as host-get-recipe.sh puts it there
# (it keeps a recipe that is there; the download is tested by the Go tests).
install -d -o root -g root -m 0755 "/opt/sealtap-ansible-$v"
tar --no-same-owner -xzf "$dist/sealtap_${v}_ansible.tar.gz" -C "/opt/sealtap-ansible-$v"
chown -R root:root "/opt/sealtap-ansible-$v"
chmod -R go-w "/opt/sealtap-ansible-$v"

# --- The data repo of the host instance.
repo() {
	install -d -m 0755 "/srv/git/$1.git" "/srv/src/$1"
	git init -q --bare -b main "/srv/git/$1.git"
	git -C "/srv/src/$1" init -q -b main
	git -C "/srv/src/$1" remote add origin "/srv/git/$1.git"
}
commit() {
	git -C "/srv/src/$1" add -A
	git -C "/srv/src/$1" -c user.name=test -c user.email=test@example.com commit -q -m "$2"
	git -C "/srv/src/$1" push -q origin main
}
repo host-data
printf 'sealtap_version: "%s"\nsealtap_broker_config: /etc/sealtap/broker.toml\n' "$v" >/srv/src/host-data/host.yml
commit host-data "the host settings"

# --- The fake release of the recipe, a fake gh, a fake Telegram.
d=/srv/releases/code6x/sealtap/releases/download/v$v
install -d -m 0755 "$d"
cp "$dist/sealtap_${v}_pullgate.tar.gz" "$dist/SHA256SUMS" "$d/"
printf '{}\n' >"$d/sealtap_${v}_pullgate.sigstore.json"
install -d -o root -g root -m 0755 /usr/local/lib/sealtap-test
cat >/usr/local/lib/sealtap-test/gh <<'EOF'
#!/bin/sh
# A fake gh: it prints the signed statement with the name and SHA-256 of
# the file.
set -eu
if [ "$1" = --version ]; then echo "gh version 2.102.0 (2026-01-01)"; exit 0; fi
[ "$1 $2" = "attestation verify" ] || exit 9
printf '[{"verificationResult":{"statement":{"subject":[{"name":"%s","digest":{"sha256":"%s"}}]}}}]' "$(basename "$3")" "$(sha256sum "$3" | cut -d ' ' -f 1)"
EOF
chmod 0755 /usr/local/lib/sealtap-test/gh
if [ -n "$fake" ]; then
	repo_name=$(sed -n 's/^repo=//p' "$t/install.sh")
	sh "$t/fake-gh-setup.sh" /usr/local/lib/sealtap-test "$repo_name" "$(sed -n 's/^cert_identity=//p' "$t/install.sh")" \
		"$d/sealtap_${v}_pullgate.tar.gz" "$dist/sealtap_${v}_linux_amd64.tar.gz"
fi
texts=/srv/work/texts
install -d -m 0755 /srv/work
python3 -I "$t/faketg.py" "$tg" /srv/work/tg.log --tap "$texts" &
python3 -I -m http.server --bind 127.0.0.1 --directory /srv/releases "$rel" >/dev/null 2>&1 &
port_open() { python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$1"; }
wait_for 20 port_open "$tg" || fail "the fake Telegram did not start"
wait_for 20 port_open "$rel" || fail "the fake release server did not start"

# --- A host with no sealtap.
url=http://127.0.0.1:$rel/code6x/sealtap/releases/download/v$v/sealtap_${v}_pullgate.tar.gz
pullgate recipe fetch "$url" --gh /usr/local/lib/sealtap-test/gh || fail "pullgate recipe fetch failed on a host with no sealtap"
ok "pullgate recipe fetch takes the recipe on a host with no sealtap"

# bootstrap OUT ARGS...: pullgate bootstrap --recipe with a pairing.
bootstrap() {
	boot=$1
	shift
	printf '123:a-test-token-made-by-the-test\n' |
		pullgate bootstrap --token-stdin --api-url "http://127.0.0.1:$tg" \
			--recipe "$url" --gh /usr/local/lib/sealtap-test/gh "$@" >"$boot" 2>&1 &
	bpid=$!
	code=
	n=0
	while [ -z "$code" ]; do
		code=$(sed -n 's/^    \([0-9]\{4\}\) \([0-9]\{4\}\)$/\1\2/p' "$boot")
		[ -z "$code" ] || break
		n=$((n + 1))
		[ "$n" -lt 240 ] || {
			cat "$boot"
			fail "pullgate bootstrap printed no pairing code"
		}
		sleep 0.5
	done
	python3 -I -c 'import json, sys, urllib.request
urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%s/test/say" % sys.argv[1], data=json.dumps({"text": sys.argv[2]}).encode(), method="POST"), timeout=5)' "$tg" "$code"
	rc=0
	wait "$bpid" || rc=$?
	cat "$boot"
	return "$rc"
}

# --- The broker config instance alone: refused, nothing installed.
repo config
printf 'a placeholder\n' >/srv/src/config/README.md
commit config "no config yet"
if bootstrap /srv/work/broker-first.out --instance sealtap-broker --repo /srv/git/config.git; then
	fail "the broker config instance was set up on a host with no sealtap"
fi
grep -q "PROBLEM: sealtap is not installed. Fix: set up the host instance first" /srv/work/broker-first.out ||
	fail "the setup of sealtap-broker does not name the host instance"
[ ! -e /usr/local/bin/sealtap ] || fail "the setup of sealtap-broker installed sealtap"
ok "sealtap-broker alone is refused on a host with no sealtap, and names sealtap-host"

# --- With fake-attestation: the setup refuses the build that is not
# signed. Then a person installs it with the fake gh.
if [ -n "$fake" ]; then
	sh "$t/local-github.sh" start "$dist" "$v" "$repo_name" "$t/install.sh"
	if bootstrap /srv/work/unsigned.out --instance sealtap-host --repo /srv/git/host-data.git; then
		fail "the setup installed a sealtap that nobody signed"
	fi
	grep -q -F "gh attestation verify failed, so it is not proven that the release workflow built sealtap_${v}_linux_amd64.tar.gz" "$boot" ||
		fail "the setup did not fail at the attestation of sealtap $v"
	# The reason of gh: gh fails too when it cannot reach Sigstore, and then
	# it checked nothing.
	grep -q -F "unsupported media type" "$boot" || fail "gh did not look at the attestation of sealtap $v"
	[ ! -e /usr/local/bin/sealtap ] || fail "the refused setup installed sealtap"
	ok "the setup of sealtap-host refuses sealtap $v with the real gh: nobody signed it"

	sh "$t/install.sh" --version "$v" --gh /usr/local/lib/sealtap-test/gh ||
		fail "install.sh did not install sealtap $v with the fake gh"
	sh "$t/local-github.sh" stop
	ok "install.sh --gh installed sealtap $v of this commit, with a FAKE attestation check"
fi

# --- The host instance: its setup installs sealtap (with fake-attestation,
# sealtap is there already, and the setup goes on from there).
bootstrap /srv/work/bootstrap.out --instance sealtap-host --repo /srv/git/host-data.git ||
	fail "pullgate bootstrap --recipe failed"
grep -q "^sealtap setup (sealtap-host): ok: sealtap $v and its unit are installed; the broker was not started$" "$boot" ||
	fail "the setup did not finish the install of sealtap"
grep -q "^sealtap setup (sealtap-host): every check passed" "$boot" || fail "the setup of sealtap-host did not pass"
[ "$(sealtap version --offline)" = "sealtap $v" ] || fail "sealtap $v is not installed"
cmp "/opt/sealtap-ansible-$v/roles/sealtap/files/sealtap.service" /etc/systemd/system/sealtap.service || fail "the unit is not the one of the role"
[ "$(systemctl show -P MainPID sealtap)" = 0 ] || fail "the setup started the broker"
[ ! -e /etc/sealtap/broker.toml ] || fail "the setup wrote a broker config"
systemctl is-enabled --quiet pullgate-run@sealtap-host.timer || fail "pullgate-run@sealtap-host.timer is not enabled"
pullgate doctor || fail "pullgate doctor found a problem"
if [ -n "$fake" ]; then
	ok "pullgate bootstrap --recipe finished the setup of sealtap $v on a new host, and pullgate doctor finds no problem"
else
	ok "pullgate bootstrap --recipe installed sealtap $v on a new host, and pullgate doctor finds no problem"
fi

# --- Before the broker runs: a notice, no question.
n=0
until grep -q -F "This is a new host: sealtap $v is installed, but" "$texts"; do
	systemctl start pullgate-run@sealtap-host.service || :
	n=$((n + 1))
	[ "$n" -lt 30 ] || {
		cat "$texts" || :
		journalctl -t pullgate --no-pager | tail -n 60
		fail "no notice for the commit before the broker runs"
	}
	sleep 2
done
grep -q -F "First apply" "$texts" && fail "a question came before the broker runs"
ok "before the broker runs, the first commit gets a notice and no question"

# --- The owner sets up the broker by hand and starts it.
install -d -o root -g root -m 0700 /etc/sealtap/test
sealtap keygen --out /etc/sealtap/test/broker-tls-key >/dev/null
pin=$(sealtap keygen --out /root/client-tls-key)
printf '123456789:%s\n' AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA >/etc/sealtap/test/telegram-token
chown -R sealtap:sealtap /etc/sealtap/test
chmod 0600 /etc/sealtap/test/*
: >/etc/sealtap/known_hosts
chmod 0644 /etc/sealtap/known_hosts
cat >/etc/sealtap/broker.toml <<EOF
listen = "127.0.0.1:7743"
tls_key = "/etc/sealtap/test/broker-tls-key"
audit_log = "/var/lib/sealtap/audit.jsonl"
known_hosts = "/etc/sealtap/known_hosts"

[telegram]
token_file = "/etc/sealtap/test/telegram-token"
user_id = 123456789

[updates]
check = false

[client.test]
pin = "$pin"
EOF
chmod 0644 /etc/sealtap/broker.toml
# The container cannot give the unit encrypted credentials: a drop-in
# turns them off (the test key and token are plain files).
install -d -m 0755 /etc/systemd/system/sealtap.service.d
printf '[Service]\nLoadCredentialEncrypted=\n' >/etc/systemd/system/sealtap.service.d/test.conf
systemctl daemon-reload
# The config is there, but the broker does not run: no question yet.
: >"$texts"
pullgate status sealtap-host --ask-again
n=0
until grep -q -F "is installed, but the broker does not run yet" "$texts"; do
	systemctl start pullgate-run@sealtap-host.service || :
	n=$((n + 1))
	[ "$n" -lt 30 ] || {
		cat "$texts" || :
		fail "no notice for the commit while the broker does not run"
	}
	sleep 2
done
grep -q -F "First apply" "$texts" && fail "a question came before the broker runs"
systemctl enable --now sealtap
wait_for 30 broker_runs || {
	journalctl -u sealtap --no-pager | tail -n 30
	fail "the broker of sealtap $v does not run"
}
ok "the broker, set up by hand, runs"

# apply_tip NAME REPO: start runs until the tip of the repo is applied.
apply_tip() {
	tip=$(git -C "/srv/src/$2" rev-parse HEAD)
	n=0
	until pullgate status "$1" | grep -q "^applied: *$tip\$"; do
		systemctl start "pullgate-run@$1.service" || :
		n=$((n + 1))
		[ "$n" -lt 150 ] || {
			pullgate status "$1" || :
			journalctl -t pullgate --no-pager | tail -n 80
			cat "$texts" 2>/dev/null || :
			fail "the first commit of $1 was not applied"
		}
		sleep 2
	done
}

# --- The first commit: asked again, tapped, applied.
[ -f /etc/pullgate-recipes/sealtap-host/new-host ] || fail "the mark of the new host is gone too early"
pullgate status sealtap-host --ask-again
apply_tip sealtap-host host-data
grep -q -F 'First apply: the values in host.yml.' "$texts" || fail "the question of sealtap-host has no summary of host.yml"
[ ! -e /etc/pullgate-recipes/sealtap-host/new-host ] || fail "the mark of the new host is still there after the first Apply"
wait_for 30 broker_runs || fail "the broker does not run after the first Apply"
ok "with the broker running, the first commit was asked and applied"

# --- The broker config instance, added to the paired host.
rm /srv/src/config/README.md
cp /etc/sealtap/broker.toml /etc/sealtap/known_hosts /srv/src/config/
commit config "the live config"
pullgate bootstrap --add --recipe "$url" --gh /usr/local/lib/sealtap-test/gh \
	--instance sealtap-broker --repo /srv/git/config.git || fail "pullgate bootstrap --add of sealtap-broker failed"
apply_tip sealtap-broker config
wait_for 30 broker_runs || fail "the broker does not run after the apply of its config"
ok "sealtap-broker was added, and its first commit applied"

pullgate doctor || fail "pullgate doctor found a problem"
ok "pullgate doctor finds no problem"
