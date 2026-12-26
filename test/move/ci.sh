#!/bin/sh
# ci.sh tests sealtap setup move end to end, in a container with systemd
# and a real broker of nodkey 0.15.0: with encrypted credentials, a
# drop-in, a standing grant and an audit log with its anchors in the
# journal (host.sh has the parts):
#
#   - --check, setup broker and doctor broker change nothing;
#   - the move: the pin, the grant, the sandbox and the audit chain hold;
#   - the old unit, started by hand, never runs next to the new broker;
#   - --back: the old broker runs with its data;
#   - what the Ansible role of nodkey 0.15.0 does, in the middle of the
#     move: a new user nodkey stands in the way of --back, and --back says so
#     while the new broker still runs;
#   - a kill at each step, of the move and of --back, also with a restart
#     of the machine after it; then the same command goes on.
#
#   sh test/move/ci.sh [IMAGE]
#
# IMAGE is the base image, such as debian:bookworm-slim or ubuntu:24.04. It
# needs apt. Without it, the test uses the Debian 13 of the Dockerfile.
#
# It builds nodkey 0.15.0 from its last commit, so the checkout needs that
# commit, and sealtap 0.16.0 from the files that are here. It needs Go,
# Docker, and network access for the image. It removes the container, its
# volumes and the image that it makes. It never touches the nodkey or the
# sealtap of this machine.

set -eu

if [ $# -gt 1 ]; then
	echo 'ci.sh: give at most one base image, such as: sh test/move/ci.sh ubuntu:24.04 (exit 64)' >&2
	exit 64
fi
base=${1:-}
old_commit=2e84a4f7898ef5c94dc608094896eb1e3e9b8e52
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
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags '-X main.version=0.16.0' -o "$work/bin/sealtap" ./cmd/sealtap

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

host setup
host check
host move
host moved
host by-hand
host back

for step in keep stop audit folders user unit start program; do
	host kill move "$step" 0
	case $step in
	stop | folders | user | unit | start)
		docker restart "$ct" >/dev/null
		wait_boot
		host booted
		;;
	esac
done
host move
host moved
for step in program start unit user folders audit stop keep; do
	host kill back "$step" 0.01
	case $step in
	program | unit | folders | stop)
		docker restart "$ct" >/dev/null
		wait_boot
		host booted
		;;
	esac
done
host back
host grant
host kill move start 0
host role
host moved
host back
for delay in 0.05 0.2 0.5 1; do
	host kill move stop "$delay"
done
host move
host moved
docker restart "$ct" >/dev/null
wait_boot
host moved
echo PASS
