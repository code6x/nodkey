#!/bin/sh
# ci.sh tests the pullgate recipe of sealtap end to end, in a Debian 13
# container with systemd, with pullgate of a pinned release:
#
#   - a broker host set up with the Ansible recipe of the test build, with
#     a real broker (a fake bot token; api.telegram.org is 127.0.0.1);
#   - pullgate bootstrap --recipe on the recipe of the test build, the one
#     command of docs/setup.md, with a fake GitHub release server, a fake
#     gh and a fake Telegram on 127.0.0.1 (pullgate's options for a test);
#   - both instances are set up, each setup passes, and the first commit
#     of each data repo is asked, tapped and applied; the playbook of the
#     host instance with changed=0; pullgate doctor finds no problem.
#
#   sh contrib/pullgate/test/ci.sh DIST VERSION [OLD | new-host] [fake-attestation]
#
# DIST holds the files of a test build of VERSION:
#   sh scripts/build-release.sh VERSION DIST
#
# With OLD, it tests the takeover of a host with sealtap OLD instead
# (takeover.sh): the host instance alone, set up on a host where sealtap
# OLD was installed by hand, and its first Apply updates sealtap to
# VERSION. Then VERSION must be a published release, newer than OLD: the
# first Apply gets it from GitHub with "sealtap update" of OLD. It needs
# network access to GitHub, and the tag vOLD in the checkout.
#
# With new-host, it tests a host with no sealtap (newhost.sh): the setup of
# the host instance installs sealtap VERSION. Then VERSION must be a
# published release too: install.sh gets it from GitHub.
#
# With fake-attestation after OLD or new-host, VERSION is a build of this
# commit that is not published: CI tests this commit, and does not depend
# on which releases are published. A local server gives it to install.sh
# and sealtap update, which do not change. Nobody signed it, so the real gh
# must refuse it first. Then a person gives a fake gh with --gh, and the
# test goes on. So in this mode THE ATTESTATION CHECK OF sealtap VERSION
# THAT PASSES IS A FAKE ONE. OLD and new-host without it do the real check.
# The recipe itself is a test build in every mode, and gets a fake gh.
#
# It runs from the root of the repository, needs Docker, curl and network
# access (for the image and pullgate), and removes the container and the
# image that it makes.

set -eu

# pullgate of a pinned release, checked against the SHA-256 of its
# SHA256SUMS. Update both together, by hand.
pullgate_version=0.4.0
pullgate_sha256=3ec1f734771cad4c0622879a2623e14340164e903d05d6006361b0a3b95350f4

case $# in
2 | 3 | 4) ;;
*)
	echo 'ci.sh: give DIST, VERSION, then maybe OLD or new-host, then maybe fake-attestation, such as: sh contrib/pullgate/test/ci.sh dist 1.2.3 (exit 64)' >&2
	exit 64
	;;
esac
dist=$1
v=$2
old=${3:-}
fake=${4:-}
[ -z "$fake" ] || [ "$fake" = fake-attestation ] || {
	echo "ci.sh: the last argument '$fake' is not fake-attestation (exit 64)" >&2
	exit 64
}
[ -z "$old" ] || [ "$old" = new-host ] || printf '%s\n' "$old" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || {
	echo "ci.sh: the version OLD '$old' is not X.Y.Z or new-host (exit 64)" >&2
	exit 64
}
printf '%s\n' "$v" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || {
	echo "ci.sh: the version '$v' is not X.Y.Z (exit 64)" >&2
	exit 64
}
[ -f "$dist/sealtap_${v}_pullgate.tar.gz" ] || {
	echo "ci.sh: $dist has no sealtap_${v}_pullgate.tar.gz; build it first: sh scripts/build-release.sh $v $dist" >&2
	exit 1
}
image=sealtap-pullgate-test:$$
ct=sealtap-pullgate-test-$$
work=$(mktemp -d)
cleanup() {
	docker rm -f "$ct" >/dev/null 2>&1 || :
	docker rmi -f "$image" >/dev/null 2>&1 || :
	rm -rf "$work" || :
}
trap cleanup EXIT
fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

# The install.sh of the old release, from its tag.
if [ -n "$old" ] && [ "$old" != new-host ]; then
	git show "v$old:install.sh" >"$work/install-old.sh" ||
		fail "the checkout has no tag v$old; get the tags with: git fetch --tags"
fi

tarball=pullgate_${pullgate_version}_linux_amd64.tar.gz
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/$tarball" \
	"https://github.com/code6x/pullgate/releases/download/v$pullgate_version/$tarball"
echo "$pullgate_sha256  $work/$tarball" | sha256sum -c --quiet - || fail "the SHA-256 of $tarball is wrong"
tar -xzf "$work/$tarball" -C "$work" pullgate

docker build -q -t "$image" contrib/pullgate/test >/dev/null
docker run -d --name "$ct" --privileged --cgroupns=host \
	--tmpfs /run --tmpfs /run/lock \
	-v /sys/fs/cgroup:/sys/fs/cgroup:rw \
	--add-host api.telegram.org:127.0.0.1 "$image" >/dev/null
state=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
	state=$(docker exec "$ct" systemctl is-system-running --wait 2>/dev/null || :)
	case $state in running | degraded) break ;; esac
	sleep 1
done
case $state in
running | degraded) ;;
*) fail "systemd in the container did not start: $state" ;;
esac
# systemd mounts the credentials of a unit from a child process: the
# mounts of the container must be shared, as on a host.
docker exec "$ct" mount --make-rshared /
docker exec "$ct" install -d -o root -g root -m 0755 /opt/test
docker cp "$dist" "$ct:/opt/test/dist"
for f in inside.sh takeover.sh newhost.sh faketg.py fake-gh.sh fake-gh-setup.sh; do
	docker cp "contrib/pullgate/test/$f" "$ct:/opt/test/$f"
done
for f in local-github.sh test-cert.sh; do
	docker cp "contrib/ansible/test/$f" "$ct:/opt/test/$f"
done
docker cp install.sh "$ct:/opt/test/install.sh"
[ ! -f "$work/install-old.sh" ] || docker cp "$work/install-old.sh" "$ct:/opt/test/install-old.sh"
docker cp "$work/pullgate" "$ct:/usr/local/bin/pullgate"
docker exec "$ct" sh -c 'chown -R root:root /opt/test /usr/local/bin/pullgate && chmod -R go-w /opt/test && chmod 0755 /usr/local/bin/pullgate'
docker exec "$ct" pullgate --version
if [ "$old" = new-host ]; then
	docker exec "$ct" sh /opt/test/newhost.sh "$v" "$fake"
elif [ -n "$old" ]; then
	docker exec "$ct" sh /opt/test/takeover.sh "$old" "$v" "$fake"
else
	docker exec "$ct" sh /opt/test/inside.sh "$v"
fi
