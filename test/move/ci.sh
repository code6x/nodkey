#!/bin/sh
# ci.sh tests sealtap setup move end to end, in a container with systemd
# and a real broker of nodkey 0.15.0: with encrypted credentials, a
# drop-in, a standing grant and an audit log with its anchors in the
# journal (host.sh has the parts):
#
#   - --check, setup broker and doctor broker change nothing;
#   - the move: the pin, the grant, the sandbox and the audit chain hold;
#   - the old unit, started by hand, never runs next to the new broker;
#   - files that someone edited: --back is refused while the broker runs, and
#     the fix of the text works;
#   - --back: the old broker runs with its data;
#   - a pause of the broker stays on over the move and --back, and a grant
#     that a person ended never opens again;
#   - a broker that runs already, with a weaker sandbox than its files say: it
#     starts again, both ways;
#   - a new broker that does not start, and repairs of its unit;
#   - what the Ansible role of nodkey 0.15.0 does, in the middle of the
#     move;
#   - a kill at each step, between the two renames of the folders and their
#     links, and between the files that usermod and groupmod write (with
#     them, as in a power cut, and without them), of the move and of
#     --back, also with a restart of the machine after it. Then the
#     same command goes on, or the other one. A kill that comes too late fails
#     the test.
#
#   sh test/move/ci.sh [IMAGE]
#
# IMAGE is the base image, such as debian:bookworm-slim or ubuntu:24.04. It
# needs apt. Without it, the test uses the Debian 13 of the Dockerfile.
#
# It builds nodkey 0.15.0 from its last commit, so the checkout needs that
# commit, and sealtap 0.16.0 from the files that are here, with a shorter wait
# (below). It needs Go, Docker, and network access for the image. It removes
# the container, its volumes and the image that it makes. It never touches the
# nodkey or the sealtap of this machine.

set -eu

if [ $# -gt 1 ]; then
	echo 'ci.sh: give at most one base image, such as: sh test/move/ci.sh ubuntu:24.04 (exit 64)' >&2
	exit 64
fi
base=${1:-}
old_commit=39015afb0113dbddfa993597821f1857a03a1769
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
image=sealtap-move-test:$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
ct=$(printf %s "$image" | tr : -)
cleanup() {
	docker rm -f -v "$ct" >/dev/null 2>&1 || :
	docker rmi -f "$image" >/dev/null 2>&1 || :
	rm -rf "$work" || :
}
trap cleanup EXIT
trap 'exit 1' INT TERM
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

git cat-file -e "$old_commit^{commit}" 2>/dev/null || fail "the checkout has no commit $old_commit; get it with: git fetch --unshallow"
mkdir "$work/old" "$work/bin"
git archive "$old_commit" | tar -xf - -C "$work/old"
(cd "$work/old" && CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags '-X main.version=0.15.0' -o "$work/bin/nodkey" ./cmd/nodkey)
# In host.sh broken, systemd starts a broker again and again that never gets
# ready, and the move waits 2 minutes for it. Only this build waits 20 seconds:
# go build -overlay takes a copy of the file with another number. The file
# itself, and so each release, keeps the 2 minutes (TestMoveLimits,
# TestNoOverlay).
limits=internal/setup/moveunit_linux.go
sed 's/^\(\tupPolls  *= \)240 /\140 /' "$limits" >"$work/limits.go"
[ "$(diff "$limits" "$work/limits.go" | grep -c '^>')" = 1 ] || fail "$limits has not one line upPolls = 240; change the sed here with it"
printf '{"Replace": {"%s": "%s"}}\n' "$limits" "$work/limits.go" >"$work/overlay.json"
CGO_ENABLED=0 go build -buildvcs=false -trimpath -overlay "$work/overlay.json" -ldflags '-X main.version=0.16.0' -o "$work/bin/sealtap" ./cmd/sealtap

docker build -q -t "$image" ${base:+--build-arg "base=$base"} test/move >/dev/null
# wait_boot: wait for the systemd of the container.
wait_boot() {
	state=''
	for _ in $(seq 60); do
		state=$(docker exec "$ct" systemctl is-system-running --wait 2>/dev/null || :)
		case $state in running | degraded) break ;; esac
		sleep 1
	done
	case $state in running | degraded) ;; *) fail "systemd did not start in the container: $state" ;; esac
}
docker run -d --name "$ct" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
	-v /sys/fs/cgroup:/sys/fs/cgroup:rw --add-host api.telegram.org:127.0.0.1 "$image" >/dev/null
wait_boot
for f in test/move/host.sh test/move/faketg.py test/move/killat.py test/move/probe.py contrib/ansible/test/test-cert.sh "$work/old/contrib/systemd/nodkey.service"; do
	docker cp -q "$f" "$ct:/opt/"
done
docker cp -q "$work/bin/nodkey" "$ct:/usr/local/bin/nodkey"
docker cp -q "$work/bin/sealtap" "$ct:/usr/local/bin/sealtap"
docker exec "$ct" sh -c 'chown -R root:root /opt /usr/local/bin && chmod 0755 /opt /usr/local/bin/nodkey /usr/local/bin/sealtap'

host() { docker exec "$ct" sh /opt/host.sh "$@"; }

reboot() {
	docker restart "$ct" >/dev/null
	wait_boot
	host booted
}

move_points='mark:move:keep mark:move:stop mark:move:mask mark:move:audit mark:move:folders gone:/var/lib/nodkey gone:/etc/nodkey
	mark:move:user half:/etc/passwd:/etc/shadow half:/etc/group:/etc/gshadow mark:move:unit mark:move:start mark:move:program'
back_points='mark:back:program mark:back:start mark:back:unit mark:back:user half:/etc/passwd:/etc/shadow half:/etc/group:/etc/gshadow
	mark:back:folders gone:/etc/nodkey gone:/var/lib/nodkey mark:back:audit mark:back:mask mark:back:stop mark:back:keep'
# Only the move is killed here, and usermod goes on. After it, the user is
# renamed, so half cannot come in the same round. After half, the machine is
# at this point already. So only the second round has it.
held=held:/etc/passwd:/etc/shadow

host setup
host check
host move
host moved
host by-hand
host edited
host back
host paused
host ended

# A kill at each point, one after the other, and the same command goes on.
for point in $move_points; do
	host kill move "$point" 0
	case $point in *:stop | gone:/etc/* | half:/etc/passwd:* | *:unit | *:start) reboot ;; esac
done
host move
host moved
for point in $back_points; do
	host kill back "$point" 0
	case $point in *:program | *:unit | half:/etc/group:* | gone:/var/* | *:stop) reboot ;; esac
done
host back

# A kill at each point, and then the other command.
for point in $move_points $held; do
	host kill move "$point" 0
	host back quick
done
host grant
for point in $held $back_points; do
	host move
	host moved quick
	host kill back "$point" 0
	case $point in *:keep) host back quick ;; esac # it must be finished first
done
# While the broker stops, and while it starts.
for delay in 0.1 0.3; do
	host kill move mark:move:stop "$delay"
	host back quick
	host kill move mark:move:start "$delay"
	host back quick
done
# shellcheck disable=SC2086 # a list of words
host hit move $move_points $held
# shellcheck disable=SC2086 # a list of words
host hit back $back_points $held

host kill move mark:move:start 0
host weaker move
host moved
host kill back mark:back:stop 0
host weaker back
host kill move mark:move:start 0
host role
host moved
host back
host kill move mark:move:start 0
host broken
host moved
host back
host move
reboot
host moved
echo PASS
