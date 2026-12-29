#!/bin/sh
# takeover.sh OLD NEW [fake-attestation]: the part of
# contrib/pullgate/test/ci.sh that runs as root inside the container with
# systemd, for the takeover of a broker host that runs an older sealtap
# (docs/setup.md, "Take over a host with an older sealtap"). ci.sh put
# there:
#   /opt/test/dist      the files of a test build of NEW (build-release.sh)
#   /opt/test/*         this script, faketg.py, install.sh, the install.sh
#                       of the tag of OLD (install-old.sh), and the
#                       helpers of fake-attestation
#   /opt/test/old       only when OLD is a test build: its files
#   /usr/local/bin/pullgate   pullgate of the pinned release
#
# NEW is a published release: the first Apply runs "sealtap update
# --version NEW" with the installed sealtap OLD, which gets NEW from GitHub
# and checks it. The scripts and the Ansible recipe are those of the test
# build of NEW.
#
# With fake-attestation, NEW is a build of this commit that is not
# published, and THE ATTESTATION CHECK OF NEW THAT PASSES IS A FAKE ONE;
# the runs without it do the real check. A local server plays GitHub for
# "sealtap update" of OLD. The first Apply gets NEW from there, and the real
# gh refuses it. Then "sealtap update --gh" of OLD, run by hand, gets the
# fake gh, and the Apply goes on after pullgate status --resume. What this
# mode does not test: an Apply whose own "sealtap update" installs NEW.
#
# - A broker host set up by hand: sealtap OLD, installed with its own
#   install.sh (a test build: put there by hand), the stock unit and a
#   broker that runs.
# - pullgate bootstrap --recipe of the host instance: its setup passes
#   and says that the first Apply updates sealtap.
# - The first commit is asked with the ⚠ line of the takeover, tapped and
#   applied: then sealtap NEW is installed, the broker runs it, and the
#   health check passed.
# - A binary replaced with no restart, then a commit: the question has
#   the restart line, and after the Apply the broker runs the new file.
# - A commit with no change: no ⚠ line, and no restart.
# - Not with fake-attestation: install.sh of this commit installs the
#   published NEW again, with the real check.
set -eu

old=$1
new=$2
fake=${3:-}
t=/opt/test

# The OLD side: a real release, from GitHub, or a test build. Its address,
# file names and attestation identity are the ones that it was published
# with, whatever the NEW side has. Its install.sh and its sealtap update use
# them; the test checks that.
old_repo=code6x/sealtap
old_tarball=sealtap_${old}_linux_amd64.tar.gz
old_bundle=sealtap_${old}.sigstore.json
old_identity=https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main

# The NEW side: the recipe of this commit.
new_repo=code6x/sealtap
new_recipe=sealtap_${new}_pullgate.tar.gz
new_recipe_bundle=sealtap_${new}_pullgate.sigstore.json
new_identity=https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main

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
# runs_installed: the broker's process runs /usr/local/bin/sealtap, the
# file on disk now.
runs_installed() {
	pid=$(systemctl show -P MainPID sealtap) && [ "$pid" != 0 ] || return 1
	case $(readlink "/proc/$pid/exe") in *" (deleted)") return 1 ;; esac
	[ "$(stat -L -c %d:%i "/proc/$pid/exe")" = "$(stat -c %d:%i /usr/local/bin/sealtap)" ]
}

# --- A broker host set up by hand, with sealtap OLD.
grep -qxF "repo=$old_repo" "$t/install-old.sh" || fail "install.sh of sealtap $old does not use the repository $old_repo"
grep -qxF "cert_identity=$old_identity" "$t/install-old.sh" || fail "install.sh of sealtap $old does not check the identity $old_identity"
if [ -d "$t/old" ]; then
	# A test build: nobody signed it, so it comes by hand.
	tar -xzf "$t/old/$old_tarball" -C /tmp sealtap
	install -o root -g root -m 0755 /tmp/sealtap /usr/local/bin/sealtap
else
	sh "$t/install-old.sh" --version "$old" >/tmp/install-old.out || {
		cat /tmp/install-old.out
		fail "install.sh of sealtap $old failed"
	}
	cat /tmp/install-old.out
	grep -qxF "Downloading $old_tarball, SHA256SUMS and $old_bundle." /tmp/install-old.out || fail "install.sh did not get the files of sealtap $old"
	grep -qF "The attestation is valid: the release workflow of $old_repo on main built this file." /tmp/install-old.out ||
		fail "install.sh did not check the attestation of sealtap $old"
fi
[ "$(sealtap version --offline)" = "sealtap $old" ] || fail "sealtap $old is not installed"
useradd --system --home-dir /var/lib/sealtap --shell /usr/sbin/nologin sealtap
install -d -o root -g root -m 0755 /etc/sealtap
install -d -o root -g root -m 0700 /etc/sealtap/credentials
# The stock unit: the same file in every release from 0.16.0 on
# (contrib/ansible/stock-units.txt).
tar -xzf "$dist/sealtap_${new}_ansible.tar.gz" -C /tmp roles/sealtap/files/sealtap.service
install -o root -g root -m 0644 /tmp/roles/sealtap/files/sealtap.service /etc/systemd/system/sealtap.service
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
systemctl enable --now sealtap
wait_for 30 broker_runs || {
	journalctl -u sealtap --no-pager | tail -n 30
	fail "the broker of sealtap $old does not run"
}
runs_installed || fail "the broker does not run /usr/local/bin/sealtap"
ok "a broker host set up by hand: sealtap $old, a broker that runs"

# The Ansible recipe of NEW in /opt, as host-get-recipe.sh puts it there
# (it keeps a recipe that is there; the download is tested by the Go tests).
install -d -o root -g root -m 0755 "/opt/sealtap-ansible-$new"
tar --no-same-owner -xzf "$dist/sealtap_${new}_ansible.tar.gz" -C "/opt/sealtap-ansible-$new"
chown -R root:root "/opt/sealtap-ansible-$new"
chmod -R go-w "/opt/sealtap-ansible-$new"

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
printf 'sealtap_version: "%s"\nsealtap_broker_config: /etc/sealtap/broker.toml\n' "$new" >/srv/src/host-data/host.yml
printf '# host-data\n\nThe host settings of example-host.\n' >/srv/src/host-data/README.md
commit host-data "the host settings"

# --- The fake release of the recipe, a fake gh, a fake Telegram.
d=/srv/releases/$new_repo/releases/download/v$new
install -d -m 0755 "$d"
cp "$dist/$new_recipe" "$dist/SHA256SUMS" "$d/"
printf '{}\n' >"$d/$new_recipe_bundle"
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
	# The strict ones: for the recipe of NEW, and for sealtap update of OLD.
	sh "$t/fake-gh-setup.sh" /usr/local/lib/sealtap-test "$new_repo" "$new_identity" "$d/$new_recipe"
	sh "$t/fake-gh-setup.sh" /usr/local/lib/sealtap-test-update "$old_repo" "$old_identity" \
		"$dist/sealtap_${new}_linux_amd64.tar.gz"
	sh "$t/local-github.sh" start "$dist" "$new" "$old_repo" "$t/install-old.sh"
fi
texts=/srv/work/texts
install -d -m 0755 /srv/work
python3 -I "$t/faketg.py" "$tg" /srv/work/tg.log --tap "$texts" &
python3 -I -m http.server --bind 127.0.0.1 --directory /srv/releases "$rel" >/dev/null 2>&1 &
port_open() { python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$1"; }
wait_for 20 port_open "$tg" || fail "the fake Telegram did not start"
wait_for 20 port_open "$rel" || fail "the fake release server did not start"

# --- pullgate bootstrap --recipe, the host instance first.
url=http://127.0.0.1:$rel/$new_repo/releases/download/v$new/$new_recipe
boot=/srv/work/bootstrap.out
printf '123:a-test-token-made-by-the-test\n' |
	pullgate bootstrap --token-stdin --api-url "http://127.0.0.1:$tg" \
		--recipe "$url" --gh /usr/local/lib/sealtap-test/gh \
		--instance sealtap-host --repo /srv/git/host-data.git >"$boot" 2>&1 &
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
wait "$bpid" || {
	cat "$boot"
	fail "pullgate bootstrap --recipe failed"
}
cat "$boot"
grep -q "^sealtap setup (sealtap-host): ok: sealtap $old is installed; the first Apply updates it to $new (the broker restarts, short grants end)$" "$boot" ||
	fail "the setup did not take over sealtap $old"
grep -q "^sealtap setup (sealtap-host): ok: .* is the stock unit of a release; the first Apply replaces it with the unit of sealtap $new$" "$boot" ||
	fail "the setup did not take the stock unit"
grep -q "^sealtap setup (sealtap-host): every check passed" "$boot" || fail "the setup of sealtap-host did not pass"
ok "pullgate bootstrap --recipe of sealtap $new set up sealtap-host on a host with sealtap $old"

# apply_tip NAME: start runs until the tip of the data repo is applied.
apply_tip() {
	tip=$(git -C /srv/src/host-data rev-parse HEAD)
	n=0
	until pullgate status sealtap-host | grep -q "^applied: *$tip\$"; do
		systemctl start pullgate-run@sealtap-host.service || :
		n=$((n + 1))
		[ "$n" -lt 150 ] || {
			pullgate status sealtap-host || :
			journalctl -t pullgate --no-pager | tail -n 80
			cat "$texts" 2>/dev/null || :
			fail "$1 was not applied"
		}
		sleep 2
	done
}

# --- With fake-attestation: the first Apply refuses the build that is not
# signed. Then a person installs it with the fake gh, and asks again.
if [ -n "$fake" ]; then
	before=$(systemctl show -P MainPID sealtap)
	# With the reason of gh: gh fails too when it cannot reach Sigstore, and
	# then it checked nothing.
	refused() {
		journalctl --no-pager | grep -F "gh attestation verify failed, so it is not proven that the release workflow built sealtap_${new}_linux_amd64.tar.gz" |
			grep -F "unsupported media type" >/dev/null
	}
	held() { pullgate status sealtap-host | grep -q "^held: .*the last apply failed"; }
	n=0
	until refused && held; do
		systemctl start pullgate-run@sealtap-host.service || :
		n=$((n + 1))
		[ "$n" -lt 150 ] || {
			pullgate status sealtap-host || :
			journalctl -t pullgate --no-pager | tail -n 80
			fail "the first Apply did not refuse the build that is not signed"
		}
		sleep 2
	done
	[ "$(sealtap version --offline)" = "sealtap $old" ] || fail "the refused Apply changed sealtap $old"
	[ "$(systemctl show -P MainPID sealtap)" = "$before" ] || fail "the refused Apply restarted the broker"
	ok "the first Apply refuses sealtap $new with the real gh: nobody signed it; sealtap $old stays, and the broker runs"

	sealtap update --version "$new" --gh /usr/local/lib/sealtap-test-update/gh ||
		fail "sealtap update of $old did not install sealtap $new with the fake gh"
	[ "$(sealtap version --offline)" = "sealtap $new" ] || fail "sealtap $new is not installed after sealtap update"
	sh "$t/local-github.sh" stop
	pullgate status sealtap-host --resume --ask-again
	ok "sealtap update --gh of $old installed sealtap $new of this commit, with a FAKE attestation check"
fi

# --- The first commit: asked with the ⚠ line, tapped, applied.
apply_tip "the first commit"
grep -q -F "⚠ sealtap $old → $new: Apply updates sealtap and restarts the broker; short grants end" "$texts" ||
	fail "the first question has no ⚠ line of the takeover"
[ "$(sealtap version --offline)" = "sealtap $new" ] || fail "sealtap $new is not installed after the first Apply"
wait_for 30 broker_runs || fail "the broker does not run after the first Apply"
runs_installed || fail "the broker does not run the new sealtap file after the first Apply"
journalctl --no-pager >/srv/work/journal
grep -q -F "sealtap host apply: done, sealtap $new" /srv/work/journal || fail "host-apply.sh did not finish"
grep -q "sealtap health: the broker (process [0-9]*) runs /etc/sealtap/broker.toml" /srv/work/journal || fail "the health check did not pass"
grep -q "^version = \"$new\"$" /etc/pullgate/sealtap-host.recipe || fail "sealtap-host does not run the recipe of $new"
grep -q -F '/health.sh", "--binary"]' /etc/pullgate/sealtap-host.toml || fail "the health check of sealtap-host has no --binary"
if [ -n "$fake" ]; then
	ok "the Apply after it finished the takeover from $old to $new; the broker runs the new file; the health check passed"
else
	ok "the first Apply updated sealtap $old to $new; the broker runs the new file; the health check passed"
fi

# --- A binary replaced with no restart (as sealtap update by hand), then
# a commit: the question says that the restart is due, and the Apply
# restarts the broker.
sleep 1.1
cp /usr/local/bin/sealtap /tmp/sealtap-copy
install -o root -g root -m 0755 /tmp/sealtap-copy /usr/local/bin/sealtap
runs_installed && fail "the broker still runs the file on disk after it was replaced"
before=$(systemctl show -P MainPID sealtap)
: >"$texts"
printf '\nA note.\n' >>/srv/src/host-data/README.md
commit host-data "a note"
apply_tip "the commit after the binary was replaced"
grep -q "⚠ broker restart: \(all\|short\) grants end" "$texts" || fail "the question has no restart line for the replaced binary"
grep -q -F "The broker started before /usr/local/bin/sealtap changed" "$texts" || fail "the question does not say why the restart is due"
wait_for 30 broker_runs || fail "the broker does not run after the Apply"
[ "$(systemctl show -P MainPID sealtap)" != "$before" ] || fail "the broker did not restart"
runs_installed || fail "the broker does not run the new sealtap file after the Apply"
ok "a binary replaced with no restart: the question says so, and after the Apply the broker runs the new file"

# --- A commit with no change for the broker: no ⚠ line, no restart.
before=$(systemctl show -P MainPID sealtap)
: >"$texts"
printf '\nAnother note.\n' >>/srv/src/host-data/README.md
commit host-data "another note"
apply_tip "the commit with no change"
grep -q '⚠' "$texts" && {
	cat "$texts"
	fail "a question with a ⚠ line, but nothing changed"
}
[ "$(systemctl show -P MainPID sealtap)" = "$before" ] || fail "the broker restarted, but nothing changed"
journalctl --no-pager | grep -E 'localhost +: ok=[0-9]+ +changed=0 ' >/dev/null ||
	fail "the playbook of the commit with no change did not run with changed=0"
ok "a commit with no change: no ⚠ line, no restart, changed=0"

pullgate doctor || fail "pullgate doctor found a problem"
ok "pullgate doctor finds no problem"

# --- The install.sh of this commit takes a real release from GitHub, with
# the real gh.
if [ -z "$fake" ]; then
	sh "$t/install.sh" --version "$new" --reinstall >/tmp/install-new.out || {
		cat /tmp/install-new.out
		fail "install.sh of this commit does not install the published sealtap $new"
	}
	grep -qF "The attestation is valid: the release workflow of $new_repo on main built this file." /tmp/install-new.out ||
		fail "install.sh of this commit did not check the attestation of sealtap $new"
	ok "install.sh of this commit installs the published sealtap $new, with the real check of its attestation"
fi
