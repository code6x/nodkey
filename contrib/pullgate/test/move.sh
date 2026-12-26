#!/bin/sh
# move.sh is the part of contrib/pullgate/test/ci.sh that runs as root
# inside the container with systemd, for a broker host of nodkey, the old
# name of sealtap, that pullgate manages (docs/setup.md section 13, "A broker
# host with pullgate").
#
#   sh move.sh before NEW OLD LAST
#   sh move.sh after NEW OLD LAST
#
# Between the two, ci.sh runs the inside.sh of the tag of nodkey OLD: it sets
# up both instances with the real recipe and the real role of nodkey OLD.
# "before" gives it what a newer pullgate asks for: the API of the fake
# release server, and a gh for the attestations. ci.sh put there:
#
#   /opt/new/dist       the files of the test build of sealtap NEW
#   /opt/new/last       the files of a build of nodkey LAST (0.15.1)
#   /opt/new/block.sh   the block of docs/setup.md, with no change
#   /opt/new/back.sh    the commands of "Going back" there, with the two URLs
#   /opt/new/*          this script and helpers
#   /opt/test/*         what inside.sh of nodkey OLD had
#
# Then:
#   - nodkey LAST comes with a commit and a tap;
#   - a cut paste does nothing; the block stops, and changes nothing, with
#     a wrong name, with a paused instance, when the real gh refuses the
#     build that nobody signed, and when the move is refused;
#   - the block runs, and its connection dies in the middle: DONE;
#   - a commit of each repo is asked, tapped and applied;
#   - the way back, and a commit of each repo again;
#   - the block once more, killed in the middle, and pasted again: DONE.
#
# What is not real here: Telegram, the attestations (a fake gh passes the
# recipes), and the download of sealtap and of its role. The real check
# refuses them, so this script puts them on the host by hand.
set -eu

what=$1
new=$2
old=$3
last=$4
t=/opt/new
texts=/srv/work/texts
web=/srv/local-github
log=/root/sealtap-switch.log
ok() { echo "PASS: $*"; }
fail() {
	echo "FAIL: $*" >&2
	tail -n 60 "$log" >&2 2>/dev/null || :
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
broker_runs() { # UNIT
	pid=$(systemctl show -P MainPID "$1") && [ "$pid" != 0 ] &&
		grep -q "^{\"pid\":$pid," "/var/lib/$1/reload-status.json"
}
broker_pid() { systemctl show -P MainPID "$1"; }
commit() {
	git -C "/srv/src/$1" add -A
	git -C "/srv/src/$1" -c user.name=test -c user.email=test@example.com commit -q -m "$2"
	git -C "/srv/src/$1" push -q origin main
}
applied() { pullgate status "$1" | grep -q "^applied: *$(git -C "/srv/src/$2" rev-parse HEAD)\$"; }
apply_tip() { # INSTANCE REPO WHAT
	n=0
	until applied "$1" "$2"; do
		systemctl start "pullgate-run@$1.service" || :
		n=$((n + 1))
		[ "$n" -lt 90 ] || {
			pullgate status "$1" || :
			journalctl -t pullgate --no-pager | tail -n 60
			fail "$3 was not applied"
		}
		sleep 2
	done
	ok "$3 was asked and applied"
}
# playbook_same: the last playbook run of the host instance changed nothing.
playbook_same() {
	journalctl --no-pager | grep -E 'localhost +: ok=[0-9]+ ' | tail -n 1 | grep -q ' changed=0 '
}
paused() { [ -e "/var/lib/pullgate/$1/paused" ]; }
none_paused() {
	for i in nodkey-broker nodkey-host; do
		paused "$i" && return 1
	done
	return 0
}

# api DIR NAME VERSION FILES: what the API of GitHub says about the release
# with these files, for a server that has DIR at /.
api() {
	install -d -m 0755 "$1/repos/code6x/$2/releases/tags"
	(cd "$4" && printf '%s\n' * "$2_$3_pullgate.sigstore.json" | sort -u) |
		python3 -I -c 'import json, sys
print(json.dumps({"tag_name": "v" + sys.argv[1], "draft": False, "prerelease": False, "assets": [{"name": n} for n in sys.stdin.read().split()]}))' "$3" \
			>"$1/repos/code6x/$2/releases/tags/v$3"
}

if [ "$what" = before ]; then
	api /srv/releases/api/v3 nodkey "$old" /opt/test/dist
	# The gh of the host is a fake one, for the three recipes only.
	identity=/.github/workflows/release.yml@refs/heads/main
	sh "$t/fake-gh-setup.sh" /usr/local/lib/test-gh/nodkey code6x/nodkey "https://github.com/code6x/nodkey$identity" \
		"/opt/test/dist/nodkey_${old}_pullgate.tar.gz" "$t/last/nodkey_${last}_pullgate.tar.gz"
	sh "$t/fake-gh-setup.sh" /usr/local/lib/test-gh/sealtap code6x/sealtap "https://github.com/code6x/sealtap$identity" \
		"$t/dist/sealtap_${new}_pullgate.tar.gz"
	cat >/usr/bin/gh <<'EOF'
#!/bin/sh
name=sealtap
for a in "$@"; do [ "$a" != code6x/nodkey ] || name=nodkey; done
exec "/usr/local/lib/test-gh/$name/gh" "$@"
EOF
	chmod 0755 /usr/bin/gh
	exit 0
fi

# --- GitHub is this container now: the releases of sealtap NEW and of
# nodkey LAST, with bundles that prove nothing, and the API.
sh "$t/local-github.sh" start "$t/dist" "$new" code6x/sealtap "$t/install.sh"
printf '{}\n' >"$web/code6x/sealtap/releases/download/v$new/sealtap_${new}_pullgate.sigstore.json"
rel=$web/code6x/nodkey/releases/download/v$last
install -d -m 0755 "$rel"
cp "$t/last"/*.tar.gz "$t/last/SHA256SUMS" "$rel/"
printf '{}\n' >"$rel/nodkey_${last}_pullgate.sigstore.json"
api "$web" sealtap "$new" "$web/code6x/sealtap/releases/download/v$new"
api "$web" nodkey "$last" "$rel"
install -d -m 0700 /run/test-api
sh "$t/test-cert.sh" /run/test-api api.github.com
install -m 0644 /run/test-api/ca.pem /usr/local/share/ca-certificates/test-api.crt
update-ca-certificates >/dev/null 2>&1
systemd-run --quiet --unit test-api --working-directory="$web" \
	openssl s_server -quiet -accept 127.0.0.2:443 -WWW -cert /run/test-api/server.pem -key /run/test-api/server.key
echo '127.0.0.2 api.github.com' >>/etc/hosts
wait_for 20 curl -q -fsS -o /dev/null "https://api.github.com/repos/code6x/sealtap/releases/tags/v$new" ||
	fail "the local api.github.com does not answer"

# --- nodkey LAST: the program and the two recipes by hand, as the Apply of
# the old recipe does it. It checks them with the real gh, which refuses a
# build that nobody signed. Then a commit and a tap.
unpack() { # TARBALL DIR
	install -d -o root -g root -m 0755 "$2"
	tar --no-same-owner -xzf "$1" -C "$2"
	chown -R root:root "$2"
	chmod -R go-w "$2"
}
unpack "$t/last/nodkey_${last}_ansible.tar.gz" "/opt/nodkey-ansible-$last"
unpack "$t/last/nodkey_${last}_linux_amd64.tar.gz" /srv/work/last
install -o root -g root -m 0755 /srv/work/last/nodkey /usr/local/bin/nodkey
pullgate recipe fetch "https://github.com/code6x/nodkey/releases/download/v$last/nodkey_${last}_pullgate.tar.gz" --gh /usr/bin/gh ||
	fail "pullgate did not take the recipe of nodkey $last"
for i in nodkey-broker nodkey-host; do
	pullgate recipe use "$i" "$last" || fail "$i does not take the recipe of nodkey $last"
done
git -C /srv/src/host-data rm -q notes.txt
sed -i "s/^nodkey_version: .*/nodkey_version: \"$last\"/" /srv/src/host-data/host.yml
commit host-data "nodkey $last"
apply_tip nodkey-host host-data "the commit with nodkey $last"
[ "$(nodkey version --offline)" = "nodkey $last" ] || fail "nodkey $last is not installed"
wait_for 30 broker_runs nodkey || fail "the broker of nodkey $last does not run"
for i in nodkey-broker nodkey-host; do
	grep -q "^version = \"$last\"$" "/etc/pullgate/$i.recipe" || fail "$i does not run the recipe of nodkey $last"
done
pullgate doctor || fail "pullgate doctor found a problem before the move"

# --- The block. unchanged WHAT: nodkey and pullgate are as before.
sh -n "$t/block.sh"
pid=$(broker_pid nodkey)
unchanged() {
	[ "$(broker_pid nodkey)" = "$pid" ] || fail "$1: the broker of nodkey was restarted or stopped"
	[ ! -e /var/lib/sealtap-move ] || fail "$1: the move began"
	[ "$(nodkey version --offline)" = "nodkey $last" ] || fail "$1: the program nodkey is another one"
	for i in nodkey-broker nodkey-host; do
		grep -q "/usr/local/lib/pullgate/recipes/code6x/nodkey/$last/" "/etc/pullgate/$i.toml" || fail "$1: the config of $i changed"
	done
}
# paste: what a person pastes, in a new bash. It ends with DONE or STOPPED.
paste() { timeout 600 bash "$1" >/srv/work/paste 2>&1 </dev/null || :; }
# stopped WHAT TEXT: the block stopped with this text.
stopped() {
	tail -n 1 /srv/work/paste | grep -q -F "STOPPED: $2" || {
		cat /srv/work/paste >&2
		fail "$1: the block did not stop with '$2'"
	}
	unchanged "$1"
	ok "the block stops, and changes nothing, with $1"
}
idle() { ! systemctl is-active --quiet sealtap-switch.service; }

head -n 40 "$t/block.sh" >/srv/work/cut.sh
paste /srv/work/cut.sh
[ ! -e /root/sealtap-switch.sh ] || fail "a cut paste made the script"
[ ! -e "$log" ] || fail "a cut paste started the script"
unchanged "a cut paste"
cat "$t/block.sh" >>/srv/work/cut.sh
paste /srv/work/cut.sh
[ ! -e "$log" ] || fail "a cut paste, and the whole block after it in the same shell, started the script"
unchanged "a cut paste and a whole one after it"
ok "a block that was cut in the middle of the paste does nothing"

sed 's/nodkey-host:/other-host:/' "$t/block.sh" >/srv/work/names.sh
cmp -s "$t/block.sh" /srv/work/names.sh && fail "the block has no instance nodkey-host"
paste /srv/work/names.sh
stopped "a wrong name" "there is no /etc/pullgate/other-host.toml. Nothing was changed."

pullgate status nodkey-host --pause >/dev/null
paste "$t/block.sh"
stopped "a paused instance" "nodkey-host is paused. Nothing was changed."
pullgate status nodkey-host --resume >/dev/null

paste "$t/block.sh"
grep -q 'gh attestation verify failed\|unsupported media type' /srv/work/paste || {
	cat /srv/work/paste
	fail "the real gh did not refuse the files that nobody signed"
}
stopped "a release that nobody signed" "sealtap $new is not installed; nodkey runs as before."
[ ! -e /usr/local/bin/sealtap ] || fail "the block installed a program that nobody signed"
[ ! -e "/opt/sealtap-ansible-$new" ] || fail "the block installed a role that nobody signed"
none_paused || fail "the refused block paused an instance"

# From here on, sealtap NEW and its role are there, put by hand: the block
# keeps both.
unpack "$t/dist/sealtap_${new}_ansible.tar.gz" "/opt/sealtap-ansible-$new"
unpack "$t/dist/sealtap_${new}_linux_amd64.tar.gz" /srv/work/new
install -o root -g root -m 0755 /srv/work/new/sealtap /usr/local/bin/sealtap
install -d -m 0755 /etc/sealtap
echo test >/etc/sealtap/other-file
paste "$t/block.sh"
stopped "a host that cannot be moved" "the move did not begin; nodkey runs as before, and pullgate too."
none_paused || fail "the block left an instance paused, but the move did not begin"
rm -r /etc/sealtap

# The connection dies: the shell of the person and all its children go.
rm -f "$log"
setsid bash "$t/block.sh" >/srv/work/paste 2>&1 </dev/null &
shell=$!
wait_for 60 grep -q '^== 1' "$log" || fail "the block did not start"
kill -KILL "-$shell"
idle && fail "the block died with its connection"
paste "$t/block.sh"
grep -q '^DONE\|^STOPPED' /srv/work/paste && fail "a second block ran next to the first one"
tail -n 2 "$t/block.sh" | grep -q '^  tail -n +1 -f /root/sealtap-switch.log | sed' || fail "the last line of the block is another one"
tail -n 1 "$t/block.sh" >/srv/work/see.sh
paste /srv/work/see.sh
cat /srv/work/paste
grep -q "^DONE: this host runs sealtap $new" /srv/work/paste || fail "the block did not end with DONE"
ok "the block goes on when the connection dies, a second one does not start next to it, and it ends with DONE"

moved() {
	[ "$(readlink /usr/local/bin/nodkey)" = sealtap ] || fail "the program nodkey is not the link"
	wait_for 30 broker_runs sealtap || fail "the broker of sealtap does not run"
	for i in "nodkey-broker sealtap-broker config" "nodkey-host sealtap-host host-data"; do
		# shellcheck disable=SC2086 # the three words of i
		set -- $i
		paused "$1" && fail "$1 is paused"
		grep -q "/usr/local/lib/pullgate/recipes/code6x/sealtap/$new/" "/etc/pullgate/$1.toml" || fail "$1 does not run the scripts of sealtap $new"
		grep -q "code6x/nodkey" "/etc/pullgate/$1.toml" && fail "$1 still names the recipe of nodkey"
		grep -q "/srv/git/$3.git" "/etc/pullgate/$1.toml" || fail "$1 has another repo"
		[ ! -e "/etc/pullgate/$2.toml" ] || fail "the block made a new instance $2"
	done
	pullgate doctor >/srv/work/doctor 2>&1 || {
		cat /srv/work/doctor
		fail "pullgate doctor found a problem after the move"
	}
}
moved
paste "$t/block.sh"
tail -n 1 /srv/work/paste | grep -q '^DONE: this host was moved before. Nothing was changed.' || {
	cat /srv/work/paste
	fail "the block does something on a host that is moved"
}
ok "both instances kept their names and repos, and run the recipe of sealtap $new"

# --- A commit of each repo after the move.
asked=$(grep -c . "$texts")
systemctl start pullgate-run@nodkey-broker.service pullgate-run@nodkey-host.service
sleep 3
[ "$(grep -c . "$texts")" = "$asked" ] || fail "an instance asks again for a commit that is applied"
printf '\n# A note after the move.\n' >>/srv/src/config/broker.toml
commit config "a note in the broker config"
apply_tip nodkey-broker config "a config commit after the move, with the old paths in broker.toml,"
grep -q '^# A note after the move' /etc/sealtap/broker.toml || fail "the config commit is not in /etc/sealtap/broker.toml"
grep -q '^known_hosts = "/etc/nodkey/known_hosts"' /etc/sealtap/broker.toml || fail "broker.toml does not have the old path"

: >"$texts"
printf '\nA note.\n' >>/srv/src/host-data/README.md
commit host-data "a note, with the old version"
refused() { grep -q -F "older than the installed sealtap $new" "$texts"; }
n=0
until refused; do
	systemctl start pullgate-run@nodkey-host.service || :
	n=$((n + 1))
	[ "$n" -lt 30 ] || {
		cat "$texts"
		fail "no notice for a host.yml with nodkey $last after the move"
	}
	sleep 2
done
applied nodkey-host host-data && fail "a host.yml with nodkey $last was applied after the move"
ok "a host commit that still has nodkey $last gets a notice, and is not applied"
[ -d /var/lib/nodkey-ansible ] || fail "the folder of the role of nodkey is not there: change this test"
before=$(broker_pid sealtap)
sed -i "s/^nodkey_version: .*/nodkey_version: \"$new\"/" /srv/src/host-data/host.yml
commit host-data "sealtap $new"
apply_tip nodkey-host host-data "the host commit with nodkey_version $new, with the old key names,"
# The block moves the host without the role, so the first run of the role
# removes the folder of the old one, and nothing else.
if [ -e /var/lib/nodkey-ansible ] || ! journalctl --no-pager | grep -E 'localhost +: ok=[0-9]+ ' | tail -n 1 | grep -q ' changed=1 '; then
	journalctl --no-pager | grep -E 'TASK \[|changed: \[|localhost +: ok=' | grep -B1 'changed: \[\|ok=' | tail -n 20
	fail "the playbook changed more than the folder of the old role at the first host commit after the move"
fi
[ "$(broker_pid sealtap)" = "$before" ] || fail "the first host commit after the move restarted the broker"

# --- The way back.
bash -e "$t/back.sh" >/srv/work/back 2>&1 </dev/null || {
	cat /srv/work/back
	fail "the way back failed"
}
wait_for 30 broker_runs nodkey || fail "the broker of nodkey does not run after the way back"
[ "$(nodkey version --offline)" = "nodkey $last" ] || fail "the way back did not bring nodkey $last"
for i in nodkey-broker nodkey-host; do
	paused "$i" && fail "$i is paused after the way back"
	grep -q "/usr/local/lib/pullgate/recipes/code6x/nodkey/$last/" "/etc/pullgate/$i.toml" || fail "$i does not run the recipe of nodkey $last"
done
grep -q '^# A note after the move' /etc/nodkey/broker.toml || fail "the way back lost the config commit"
pullgate doctor || fail "pullgate doctor found a problem after the way back"
ok "the way back: nodkey $last runs, and both instances have its recipe"
printf '\n# A note after the way back.\n' >>/srv/src/config/broker.toml
commit config "a note after the way back"
apply_tip nodkey-broker config "a config commit after the way back"
sed -i "s/^nodkey_version: .*/nodkey_version: \"$last\"/" /srv/src/host-data/host.yml
commit host-data "nodkey $last again"
apply_tip nodkey-host host-data "the host commit with nodkey $last after the way back"
playbook_same || fail "the playbook changed something after the way back"

# --- Once more, and every process of the block is killed in the middle, as
# when the machine stops: first in the move, then with the new recipe. A
# person pastes it again each time.
# The first paste finds what a stop just before the move leaves: both
# instances paused, with the mark of the block.
[ ! -e /root/sealtap-switch.paused ] || fail "the mark of the block is still there after the way back"
touch /root/sealtap-switch.paused
for i in nodkey-broker nodkey-host; do pullgate status "$i" --pause >/dev/null; done
for step in 2 3; do
	rm -f "$log"
	bash "$t/block.sh" >/srv/work/paste 2>&1 </dev/null &
	shell=$!
	wait_for 300 grep -q "^== $step" "$log" || fail "the block did not come to step $step"
	[ "$step" = 3 ] || wait_for 60 test -e /var/lib/sealtap-move/state.json || fail "the move did not begin"
	systemctl kill --signal=KILL sealtap-switch.service
	kill "$shell" 2>/dev/null || :
	wait_for 20 idle || fail "the block still runs"
	grep -q '^DONE' "$log" && fail "the block was done before the kill in step $step"
	none_paused && fail "no instance is paused after a kill in step $step"
done
paste "$t/block.sh"
grep -q "^DONE: this host runs sealtap $new" /srv/work/paste || {
	cat /srv/work/paste
	fail "the block did not go on after a kill in the middle"
}
moved
ok "a block that was killed in the move, and again in the switch of the recipe, ends with DONE when it is pasted again"
sed -i -e "s/^nodkey_version: .*/sealtap_version: \"$new\"/" -e 's/^nodkey_/sealtap_/' /srv/src/host-data/host.yml
commit host-data "sealtap $new, with the new key names"
apply_tip nodkey-host host-data "the host commit with the new key names"
playbook_same || fail "the playbook changed something with the new key names"
