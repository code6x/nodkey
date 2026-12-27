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
#   /opt/new/look.sh, move-now.sh, back-now.sh   the commands of docs/setup.md
#   /opt/new/*          this script and helpers
#   /opt/test/*         what inside.sh of nodkey OLD had
#
# Then:
#   - nodkey LAST comes with a commit and a tap;
#   - move-host.sh stops, and changes nothing, with a changed recipe folder,
#     a wrong name, an instance with no record, a paused instance or one that
#     is off, a broker that is off, a host with no gh, when the
#     real gh refuses the build that nobody signed, and when the move is
#     refused;
#   - --check says READY, and no file on the host is another one after it;
#   - move-host.sh runs, and its connection dies in the middle: DONE;
#   - a commit of each repo is asked, tapped and applied;
#   - move-host.sh --back, killed in each of its steps, and run again: DONE,
#     and a commit of each repo again;
#   - the way back from the middle of the move;
#   - move-host.sh once more, killed in the middle, and run again: DONE;
#   - the way back when host.yml has the new key names. It does not begin when
#     broker.toml has a new path.
#
# What is not real here: Telegram, and the attestations. A fake gh passes the
# recipes. The real gh refuses the role and the program of sealtap first, and
# then the fake one passes them too (NKH_GH).
set -eu

what=$1
new=$2
old=$3
last=$4
t=/opt/new
texts=/srv/work/texts
web=/srv/local-github
log=/root/sealtap-move-host.log
recipe=/usr/local/lib/pullgate/recipes/code6x/sealtap/$new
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
	# The gh of the host is a fake one, for the three recipes, and the role and
	# the program of sealtap NEW.
	identity=/.github/workflows/release.yml@refs/heads/main
	sh "$t/fake-gh-setup.sh" /usr/local/lib/test-gh/nodkey code6x/nodkey "https://github.com/code6x/nodkey$identity" \
		"/opt/test/dist/nodkey_${old}_pullgate.tar.gz" "$t/last/nodkey_${last}_pullgate.tar.gz"
	sh "$t/fake-gh-setup.sh" /usr/local/lib/test-gh/sealtap code6x/sealtap "https://github.com/code6x/sealtap$identity" \
		"$t/dist/sealtap_${new}_pullgate.tar.gz" "$t/dist/sealtap_${new}_ansible.tar.gz" "$t/dist/sealtap_${new}_linux_amd64.tar.gz"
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

# --- The move. unchanged WHAT: nodkey and pullgate are as before.
pid=$(broker_pid nodkey)
unchanged() {
	[ "$(broker_pid nodkey)" = "$pid" ] || fail "$1: the broker of nodkey was restarted or stopped"
	[ ! -e /var/lib/sealtap-move ] || fail "$1: the move began"
	[ ! -e /usr/local/bin/sealtap ] || fail "$1: sealtap is installed"
	[ "$(nodkey version --offline)" = "nodkey $last" ] || fail "$1: the program nodkey is another one"
	for i in nodkey-broker nodkey-host; do
		grep -q "/usr/local/lib/pullgate/recipes/code6x/nodkey/$last/" "/etc/pullgate/$i.toml" || fail "$1: the config of $i changed"
	done
}
# person COMMAND...: what a person sees who runs it.
person() { timeout 600 "$@" >/srv/work/seen 2>&1 </dev/null || :; }
# stopped WHAT TEXT: it stopped with this text.
stopped() {
	tail -n 1 /srv/work/seen | grep -q -F "STOPPED: $2" || {
		cat /srv/work/seen >&2
		fail "$1: it did not stop with '$2'"
	}
	unchanged "$1"
	ok "it stops, and changes nothing, with $1"
}
idle() { ! systemctl is-active --quiet sealtap-move-host.service; }
# fake_gh on, off: whether the scripts take the fake gh for the role and the
# program of sealtap too, here and in the unit.
fake_gh() {
	if [ "$1" = on ]; then
		export NKH_GH=/usr/bin/gh
		systemctl set-environment NKH_GH=/usr/bin/gh
	else
		unset NKH_GH
		systemctl unset-environment NKH_GH
	fi
}
# files: each file of the host with its mode, owner, time and content, and
# the units. The time of a folder is left out: --check makes a folder in
# /root, and removes it. The listener of pullgate writes "alive" each minute.
files() {
	alive=/var/lib/pullgate-listener/alive
	find /etc /opt /root /home /srv/git /tmp /usr /var -xdev -not -path '/var/log/journal/*' -not -path "$alive" \
		\( -type f -printf '%p %m %U:%G %T@ %s\n' -o -printf '%p %y %m %U:%G %l\n' \) | sort
	find /etc /root /usr/local /var/lib -xdev -type f -not -path "$alive" -exec sha256sum {} + | sort
	systemctl list-units --all --plain --no-legend 'nodkey*' 'sealtap*' 'pullgate*' '*.timer'
	systemctl show-environment
}

# The real gh refuses what nobody signed. The first commands get the recipe
# of sealtap, which the gh of the host passes.
person bash "$t/look.sh"
grep -q 'gh attestation verify failed\|unsupported media type' /srv/work/seen || {
	cat /srv/work/seen
	fail "the real gh did not refuse the files that nobody signed"
}
stopped "a release that nobody signed, at the first look" "cannot get sealtap $new, or it did not pass its checks. Nothing was changed."
person bash "$t/move-now.sh"
stopped "a release that nobody signed" "sealtap $new is not installed; nodkey runs as before."
[ ! -e "/opt/sealtap-ansible-$new" ] || fail "it installed a role that nobody signed"
none_paused || fail "the refused run paused an instance"

# A file of the recipe folder changed. pullgate does not take the folder either
# then, and the fix of the text works.
echo '# mine' >>"$recipe/host-lib.sh"
for command in "$recipe/move-host.sh --check" "$recipe/move-host.sh"; do
	# shellcheck disable=SC2086 # the words of the command
	person $command
	stopped "a changed file of the recipe" "the folder $recipe is not as pullgate unpacked it: host-lib.sh changed after pullgate unpacked it. Nothing was changed. Move the folder away, run pullgate recipe fetch https://github.com/code6x/sealtap/releases/download/v$new/sealtap_${new}_pullgate.tar.gz, then"
done
person bash "$t/look.sh"
grep -q '^== ' /srv/work/seen && fail "pullgate took the changed folder, and the script ran"
mv "$recipe" /srv/work/changed-recipe
fake_gh on
person bash "$t/look.sh"
tail -n 1 /srv/work/seen | grep -q '^READY: ' || {
	cat /srv/work/seen
	fail "the first look does not say READY"
}
cat /srv/work/seen
grep -q '^refused: \|stay paused\|systemctl restart' /srv/work/seen && fail "the first look shows a refusal, or says to do what the script does itself"
[ "$(wc -l </srv/work/seen)" -lt 40 ] || fail "the first look is too long for a phone"
for i in nodkey-broker nodkey-host; do grep -q "^  $i: " /srv/work/seen || fail "the first look does not show $i"; done
unchanged "the first look"

# --check changes nothing on the whole host. Nothing else may change it now.
timers=$(systemctl list-units --plain --no-legend --state=active '*.timer' | awk '{ print $1 }')
# shellcheck disable=SC2086 # the names of the timers
systemctl stop $timers
wait_for 60 sh -c '! systemctl is-active --quiet "pullgate-run@*.service" "pullgate-apply@*.service"' || fail "pullgate does not stop"
files >/srv/files-before
person "$recipe/move-host.sh" --check
tail -n 1 /srv/work/seen | grep -q '^READY: ' || fail "--check: $(cat /srv/work/seen)"
files >/srv/files-after
diff /srv/files-before /srv/files-after || fail "--check changed something"
[ "$(wc -l </srv/files-before)" -gt 1000 ] || fail "the list of the files is too short"
# shellcheck disable=SC2086 # the names of the timers
systemctl start $timers
unchanged "--check"
ok "--check says READY, before sealtap is installed, and no file and no unit of the host is another one after it"

person "$recipe/move-host.sh" nodkey-broker other-host
stopped "a wrong name" "there is no /etc/pullgate/other-host.toml. Nothing was changed."
mv /etc/pullgate/nodkey-host.recipe /srv/work/
person "$recipe/move-host.sh"
stopped "an instance with no record" "nodkey-host has something of nodkey or sealtap in its config, but no record /etc/pullgate/nodkey-host.recipe of a recipe. Nothing was changed."
mv /srv/work/nodkey-host.recipe /etc/pullgate/
pullgate status nodkey-host --pause >/dev/null
person "$recipe/move-host.sh"
stopped "a paused instance" "nodkey-host is paused. Nothing was changed."
pullgate status nodkey-host --resume >/dev/null

# What would leave the host with no broker, with the recipe of nodkey, or with
# an instance that is on and was off, stops both before the move.
both_stop() { # WHAT TEXT
	for command in "$recipe/move-host.sh --check" "$recipe/move-host.sh"; do
		# shellcheck disable=SC2086 # the words of the command
		person $command
		stopped "$1 ($command)" "$2"
	done
}
systemctl stop nodkey
pid=0
both_stop "a broker that is off" "this host has nodkey $last, but nodkey does not run. Nothing was changed."
systemctl start nodkey
wait_for 30 broker_runs nodkey || fail "the broker of nodkey does not start again"
pid=$(broker_pid nodkey)
mv /usr/bin/gh /srv/work/gh
both_stop "no gh" "pullgate cannot get the recipe of sealtap $new again, or it did not pass its checks, and step 3 needs it. Nothing was changed."
grep -q 'there is no /usr/bin/gh' /srv/work/seen || fail "it does not show what pullgate says about gh: $(cat /srv/work/seen)"
mv /srv/work/gh /usr/bin/gh
sed -i 's/^mode = "ask"/mode = "off"/' /etc/pullgate/nodkey-host.toml
both_stop "an instance that is off" "/etc/pullgate/nodkey-host.toml does not have mode = \"ask\", and step 3 writes this mode. Nothing was changed."
sed -i 's/^mode = "off"/mode = "ask"/' /etc/pullgate/nodkey-host.toml
none_paused || fail "a run that stopped in step 1 paused an instance"

# --check and the move name what stands in the way. The move gets sealtap
# first, with the real download from the local server.
install -d -m 0755 /etc/sealtap
echo test >/etc/sealtap/other-file
person "$recipe/move-host.sh" --check
grep -q '^refused: .*/etc/sealtap' /srv/work/seen || fail "--check does not name /etc/sealtap: $(cat /srv/work/seen)"
[ "$(grep -c '^refused: ' /srv/work/seen)" = 1 ] || fail "--check shows its own work as a refusal: $(cat /srv/work/seen)"
stopped "a host that cannot be moved, at the first look" "sealtap setup move --check refuses this host. Nothing was changed."
person bash "$t/move-now.sh"
tail -n 1 /srv/work/seen | grep -q '^STOPPED: the move did not begin; nodkey runs as before, and pullgate too.' || {
	cat /srv/work/seen
	fail "it does not say that the move did not begin"
}
none_paused || fail "it left an instance paused, but the move did not begin"
[ "$(sealtap version --offline)" = "sealtap $new" ] || fail "sealtap $new is not installed"
rm -r /etc/sealtap
rm /usr/local/bin/sealtap
unchanged "a refused move"
ok "it stops, and only installs sealtap, on a host that cannot be moved"

# The connection dies: the shell of the person and all its children go.
rm -f "$log"
setsid bash "$t/move-now.sh" >/srv/work/seen 2>&1 </dev/null &
shell=$!
wait_for 60 grep -q '^== 1' "$log" || fail "the script did not start"
kill -KILL "-$shell"
idle && fail "the script died with its connection"
person "$recipe/move-host.sh" --check
tail -n 1 /srv/work/seen | grep -q '^STOPPED: a run of this script goes on, as the unit sealtap-move-host. Nothing was changed.' || fail "--check next to the move: $(cat /srv/work/seen)"
person bash "$t/move-now.sh"
cat /srv/work/seen
head -n 1 /srv/work/seen | grep -q '^A run of this script goes on already, as the unit sealtap-move-host.' || fail "a second run does not show the first one"
tail -n 1 /srv/work/seen | grep -q "^DONE: this host runs sealtap $new" || fail "it did not end with DONE"
[ "$(grep -c '^== 1' /srv/work/seen)" = 1 ] || fail "a second move ran next to the first one"
ok "it goes on when the connection dies, the same command shows the rest, and it ends with DONE"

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
		[ ! -e "/etc/pullgate/$2.toml" ] || fail "the move made a new instance $2"
	done
	pullgate doctor >/srv/work/doctor 2>&1 || {
		cat /srv/work/doctor
		fail "pullgate doctor found a problem after the move"
	}
}
moved
for command in "$t/look.sh" "$t/move-now.sh"; do
	person bash "$command"
	tail -n 1 /srv/work/seen | grep -q '^DONE: this host was moved before. Nothing was changed.' || {
		cat /srv/work/seen
		fail "it does something on a host that is moved"
	}
done
fake_gh off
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
# The script moves the host without the role, so the first run of the role
# removes the folder of the old one, and nothing else.
if [ -e /var/lib/nodkey-ansible ] || ! journalctl --no-pager | grep -E 'localhost +: ok=[0-9]+ ' | tail -n 1 | grep -q ' changed=1 '; then
	journalctl --no-pager | grep -E 'TASK \[|changed: \[|localhost +: ok=' | grep -B1 'changed: \[\|ok=' | tail -n 20
	fail "the playbook changed more than the folder of the old role at the first host commit after the move"
fi
[ "$(broker_pid sealtap)" = "$before" ] || fail "the first host commit after the move restarted the broker"

# --- The way back, after a host commit with the new version, and killed in each
# of its steps, as when the machine stops. A person runs it again each time.
# soon COMMAND...: waits for it, and looks often.
soon() {
	n=6000
	until "$@" >/dev/null 2>&1; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || return 1
		sleep 0.05
	done
}
# killed FILE STEP [COMMAND...]: runs the command of the docs in FILE, and kills
# every process of the script in STEP, when COMMAND is true.
killed() {
	rm -f "$log"
	bash "$t/$1" >/srv/work/seen 2>&1 </dev/null &
	shell=$!
	what="a kill of $1 in step $2"
	soon grep -q "^== $2" "$log" || fail "$what: it did not come to this step"
	next=$(($2 + 1))
	shift 2
	[ $# = 0 ] || soon "$@" || fail "$what: it did not come to: $*"
	systemctl kill --signal=KILL sealtap-move-host.service
	wait "$shell" && fail "$what: the person sees no fault"
	# Not later: the next run must also work when systemd still has the old unit.
	soon idle || fail "$what: the script still runs"
	grep -q "^DONE\|^== $next" "$log" && fail "$what: the kill came too late"
	tail -n 1 /srv/work/seen | grep -q '^STOPPED: the run ended in the middle' || fail "$what: the person sees: $(tail -n 3 /srv/work/seen)"
}
phase() { grep -q "^ *\"phase\": \"$1\"" /var/lib/sealtap-move/state.json; }
# came_back WHAT: the last run of the way back came to its end.
came_back() {
	tail -n 1 /srv/work/seen | grep -q "^DONE: this host is back at nodkey $last: nodkey runs, and pullgate has its recipe\..* Now host.yml must have nodkey_version: \"$last\"" || {
		cat /srv/work/seen
		fail "$1: the way back did not end with DONE"
	}
	wait_for 30 broker_runs nodkey || fail "$1: the broker of nodkey does not run"
	[ "$(nodkey version --offline)" = "nodkey $last" ] || fail "$1: it did not bring nodkey $last"
	[ ! -e /root/sealtap-move-host.paused ] || fail "$1: the mark of the script is still there"
	[ ! -e /var/lib/sealtap-move ] || fail "$1: the state of the move is still there"
	for i in nodkey-broker nodkey-host; do
		paused "$i" && fail "$1: $i is paused"
		grep -q "/usr/local/lib/pullgate/recipes/code6x/nodkey/$last/" "/etc/pullgate/$i.toml" || fail "$1: $i does not run the recipe of nodkey $last"
		grep -q 'code6x/sealtap' "/etc/pullgate/$i.toml" "/etc/pullgate/$i.recipe" && fail "$1: $i still names the recipe of sealtap"
	done
	pullgate doctor >/srv/work/doctor 2>&1 || {
		cat /srv/work/doctor
		fail "$1: pullgate doctor found a problem"
	}
	ok "$1: nodkey $last runs, and both instances have its recipe"
}
before=$(broker_pid sealtap)
killed back-now.sh 1
[ "$(broker_pid sealtap)" = "$before" ] || fail "the way back stopped sealtap in step 1"
none_paused || fail "the way back paused an instance in step 1"
killed back-now.sh 2 phase back
none_paused && fail "no instance is paused after a kill in step 2 of the way back"
person "$recipe/move-host.sh" --check
tail -n 1 /srv/work/seen | grep -q "^STOPPED: a way back to nodkey did not come to its end. This run changed nothing. Finish it with $recipe/move-host.sh --back." ||
	fail "--check in the way back: $(cat /srv/work/seen)"
killed back-now.sh 3
none_paused && fail "no instance is paused after a kill in step 3 of the way back"
broker_runs nodkey || fail "the broker of nodkey does not run in step 3 of the way back"
person bash "$t/back-now.sh"
cat /srv/work/seen
came_back "the way back, killed in each step"
grep -q '^# A note after the move' /etc/nodkey/broker.toml || fail "the way back lost the config commit"
person bash "$t/back-now.sh"
tail -n 1 /srv/work/seen | grep -q "^DONE: this host has nodkey $last and its recipe, and no move to undo. This run changed nothing, and nodkey runs." ||
	fail "it does something on a host that is back: $(cat /srv/work/seen)"
printf '\n# A note after the way back.\n' >>/srv/src/config/broker.toml
commit config "a note after the way back"
apply_tip nodkey-broker config "a config commit after the way back"
sed -i "s/^nodkey_version: .*/nodkey_version: \"$last\"/" /srv/src/host-data/host.yml
commit host-data "nodkey $last again"
apply_tip nodkey-host host-data "the host commit with nodkey $last after the way back"
playbook_same || fail "the playbook changed something after the way back"

# --- Once more, and killed in the move. From there, first back: the instances
# never had the new recipe.
fake_gh on
sum=$(sha256sum /etc/pullgate/*.toml /etc/pullgate/*.recipe)
killed move-now.sh 2 phase move
none_paused && fail "no instance is paused after a kill in the move"
person bash "$t/back-now.sh"
came_back "the way back from the middle of the move"
[ "$(sha256sum /etc/pullgate/*.toml /etc/pullgate/*.recipe)" = "$sum" ] || fail "the way back from the middle of the move changed the config of pullgate"

# Then to sealtap, and killed in the move, and again with the new recipe.
# The first run finds what a stop just before the move leaves: both
# instances paused, with the mark of the script.
touch /root/sealtap-move-host.paused
for i in nodkey-broker nodkey-host; do pullgate status "$i" --pause >/dev/null; done
killed move-now.sh 2 test -e /var/lib/sealtap-move/state.json
none_paused && fail "no instance is paused after a kill in the move"
killed move-now.sh 3
none_paused && fail "no instance is paused after a kill in the switch of the recipe"
# Two persons at once: one run, and both see its lines.
bash "$t/move-now.sh" >/srv/work/seen-too 2>&1 </dev/null &
shell=$!
person bash "$t/move-now.sh"
wait "$shell" || :
for seen in /srv/work/seen /srv/work/seen-too; do
	grep -q "^DONE: this host runs sealtap $new" "$seen" || {
		cat "$seen"
		fail "it did not go on after a kill in the middle"
	}
done
[ "$(cat /srv/work/seen /srv/work/seen-too | grep -c '^A run of this script goes on already, as the unit sealtap-move-host.')" = 1 ] ||
	fail "two starts at once: $(head -n 2 /srv/work/seen /srv/work/seen-too)"
fake_gh off
moved
ok "two starts at once make one run, and both show its lines"
ok "a run that was killed in the move, and again in the switch of the recipe, ends with DONE when it runs again"
sed -i -e "s/^nodkey_version: .*/sealtap_version: \"$new\"/" -e 's/^nodkey_/sealtap_/' /srv/src/host-data/host.yml
commit host-data "sealtap $new, with the new key names"
apply_tip nodkey-host host-data "the host commit with the new key names"
playbook_same || fail "the playbook changed something with the new key names"

# --- Back from there too. First with a new path in broker.toml, which nodkey
# would not find: nothing begins.
before=$(broker_pid sealtap)
sed -i 's|^known_hosts = "/etc/nodkey/|known_hosts = "/etc/sealtap/|' /etc/sealtap/broker.toml
person bash "$t/back-now.sh"
grep -q 'the config names /etc/sealtap or /var/lib/sealtap, in line [0-9]*, and nodkey would not find them' /srv/work/seen ||
	fail "it does not name the line of broker.toml: $(cat /srv/work/seen)"
tail -n 1 /srv/work/seen | grep -q '^STOPPED: the way back did not begin: sealtap runs, as before, and pullgate too.' || fail "a new path in broker.toml: $(cat /srv/work/seen)"
[ "$(broker_pid sealtap)" = "$before" ] || fail "a way back that is refused stopped sealtap"
moved
ok "it stops, and changes nothing, with a path in broker.toml that nodkey does not have"
sed -i 's|^known_hosts = "/etc/sealtap/|known_hosts = "/etc/nodkey/|' /etc/sealtap/broker.toml
# The connection dies.
rm -f "$log"
setsid bash "$t/back-now.sh" >/srv/work/seen 2>&1 </dev/null &
shell=$!
soon grep -q '^== 1' "$log" || fail "the way back did not start"
kill -KILL "-$shell"
person bash "$t/back-now.sh"
came_back "the way back with the new key names in host.yml, after the connection died"
sed -i -e "s/^sealtap_version: .*/nodkey_version: \"$last\"/" -e 's/^sealtap_/nodkey_/' /srv/src/host-data/host.yml
commit host-data "nodkey $last, with the old key names"
apply_tip nodkey-host host-data "the host commit with the old key names after the way back"
playbook_same || fail "the playbook changed something with the old key names"
