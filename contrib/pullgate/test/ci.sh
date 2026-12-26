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
#   sh contrib/pullgate/test/ci.sh DIST VERSION [OLD | new-host | move] [fake-attestation]
#
# DIST holds the files of a test build of VERSION:
#   sh scripts/build-release.sh VERSION DIST
#
# With OLD, the version of a published release or the folder of a test build,
# it tests the takeover of a host with sealtap OLD instead (takeover.sh):
# the host instance alone, set up on a host where sealtap OLD was installed
# by hand, and its first Apply updates sealtap to VERSION. Then VERSION
# must be a published release, newer than OLD: the first Apply gets it from
# GitHub with "sealtap update" of OLD. It needs network access to GitHub,
# and the tag vOLD in the checkout.
#
# With move, it tests a broker host of nodkey, the old name of sealtap
# (move.sh): the real recipe and role of nodkey 0.14.0, from its release, set
# up both instances. Then nodkey 0.15.1 comes, a build of its last commit,
# and the commands of docs/setup.md section 13, with move-host.sh, move the
# host to sealtap VERSION, and back. VERSION must be the one there. pullgate is a
# newer one here. It needs Go, network access to GitHub, and a checkout with
# the tag v0.14.0 and that commit.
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
# With move: a broker host of today.
move_pullgate_version=0.19.2
move_pullgate_sha256=05222fbe8479926e8ff26af91b356361e478d740559d3656a51096a91629ee33
# The real release of nodkey, and the last version of nodkey: its last commit.
move_old=0.14.0
move_last=0.15.1
move_last_commit=2e84a4f7898ef5c94dc608094896eb1e3e9b8e52

case $# in
2 | 3 | 4) ;;
*)
	echo 'ci.sh: give DIST, VERSION, then maybe OLD, new-host or move, then maybe fake-attestation, such as: sh contrib/pullgate/test/ci.sh dist 1.2.3 (exit 64)' >&2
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
# The folder of a test build of OLD: its version is in the file names.
old_dist=""
if [ -d "$old" ]; then
	old_dist=$old
	old=$(cd "$old_dist" && printf '%s\n' sealtap_*_linux_amd64.tar.gz | sed 's/^sealtap_\(.*\)_linux_amd64\.tar\.gz$/\1/')
fi
[ -z "$old" ] || [ "$old" = new-host ] || [ "$old" = move ] || printf '%s\n' "$old" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || {
	echo "ci.sh: the version OLD '$old' is not X.Y.Z, the folder of a test build, new-host or move (exit 64)" >&2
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

# The commands of docs/setup.md for the move and the way back, the real release
# of nodkey, and nodkey 0.15.1.
if [ "$old" = move ]; then
	pullgate_version=$move_pullgate_version
	pullgate_sha256=$move_pullgate_sha256
	# fence TEXT: the one shell block of docs/setup.md with this line in it.
	fence() {
		awk -v want="$1" '
			/^```/ { if (inside && hit) { printf "%s", text; n++ } inside = ($0 == "```sh"); text = ""; hit = 0; next }
			inside { text = text $0 "\n"; if (index($0, want) == 1) hit = 1 }
			END { exit n != 1 }' docs/setup.md
	}
	script=/usr/local/lib/pullgate/recipes/code6x/sealtap/$v/move-host.sh
	fence 'pullgate recipe fetch https://github.com/code6x/sealtap/' >"$work/look.sh" || fail "docs/setup.md does not have one block with pullgate recipe fetch"
	printf '%s\n' "pullgate recipe fetch https://github.com/code6x/sealtap/releases/download/v$v/sealtap_${v}_pullgate.tar.gz &&" "  $script --check" |
		cmp -s - "$work/look.sh" || fail "the first commands of docs/setup.md are not the ones for sealtap $v: give the version that they have"
	grep -qxF "$script" docs/setup.md || fail "docs/setup.md does not have the line $script"
	echo "$script" >"$work/move-now.sh"
	fence 'pullgate bootstrap --add --replace-config' >"$work/back" || fail "docs/setup.md does not have one block for the way back with pullgate"
	sed -e 's|CONFIG_REPO|/srv/git/config.git|' -e 's|HOST_REPO|/srv/git/host-data.git|' "$work/back" >"$work/back.sh"
	mkdir "$work/old"
	for f in SHA256SUMS "nodkey_${move_old}_linux_amd64.tar.gz" "nodkey_${move_old}_ansible.tar.gz" "nodkey_${move_old}_pullgate.tar.gz"; do
		curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/old/$f" "https://github.com/code6x/nodkey/releases/download/v$move_old/$f"
	done
	(cd "$work/old" && sha256sum --strict -c --quiet --ignore-missing SHA256SUMS) || fail "a file of nodkey $move_old has a wrong SHA-256"
	mkdir "$work/old-test"
	git archive "v$move_old" contrib/pullgate/test contrib/ansible/test install.sh | tar -xf - -C "$work/old-test" ||
		fail "the checkout has no tag v$move_old; get the tags with: git fetch --tags"
	# Its own fake gh does not know the arguments of a newer pullgate.
	sed 's|--gh /usr/local/lib/nodkey-test/gh |--gh /usr/bin/gh |' "$work/old-test/contrib/pullgate/test/inside.sh" >"$work/inside.sh"
	cmp -s "$work/inside.sh" "$work/old-test/contrib/pullgate/test/inside.sh" && fail "inside.sh of nodkey $move_old does not name its fake gh"
	mv "$work/inside.sh" "$work/old-test/contrib/pullgate/test/inside.sh"
	# build-release.sh needs a checkout with the commit.
	git clone -q --no-checkout . "$work/last-src"
	git -C "$work/last-src" checkout -q "$move_last_commit" ||
		fail "the checkout has no commit $move_last_commit; get it with: git fetch --unshallow"
	(cd "$work/last-src" && sh scripts/build-release.sh "$move_last" "$work/last") >/dev/null 2>"$work/build.log" || {
		cat "$work/build.log" >&2
		fail "cannot build nodkey $move_last"
	}
fi

# The install.sh of the old release, from its tag.
if [ -n "$old" ] && [ "$old" != new-host ] && [ "$old" != move ]; then
	if [ -n "$old_dist" ]; then
		cp install.sh "$work/install-old.sh"
	else
		git show "v$old:install.sh" >"$work/install-old.sh" ||
			fail "the checkout has no tag v$old; get the tags with: git fetch --tags"
	fi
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
if [ "$old" = move ]; then
	docker exec "$ct" install -d -o root -g root -m 0755 /opt/test /opt/new
	docker cp -q "$work/old" "$ct:/opt/test/dist"
	for d in pullgate ansible; do docker cp -q "$work/old-test/contrib/$d/test/." "$ct:/opt/test"; done
	docker cp -q "$dist" "$ct:/opt/new/dist"
	docker cp -q "$work/last" "$ct:/opt/new/last"
	for f in contrib/pullgate/test/move.sh contrib/pullgate/test/fake-gh.sh contrib/pullgate/test/fake-gh-setup.sh \
		contrib/ansible/test/local-github.sh contrib/ansible/test/test-cert.sh install.sh "$work/look.sh" "$work/move-now.sh" "$work/back.sh"; do
		docker cp -q "$f" "$ct:/opt/new/${f##*/}"
	done
	docker cp -q "$work/pullgate" "$ct:/usr/local/bin/pullgate"
	docker exec "$ct" sh -c 'chown -R root:root /opt/test /opt/new /usr/local/bin/pullgate && chmod -R go-w /opt/test /opt/new && chmod 0755 /usr/local/bin/pullgate'
	docker exec "$ct" pullgate --version
	docker exec "$ct" sh /opt/new/move.sh before "$v" "$move_old" "$move_last"
	# The old inside.sh reads this file at once, maybe before it is there.
	docker exec "$ct" install -D -m 0644 /dev/null /srv/work/bootstrap.out
	docker exec "$ct" sh /opt/test/inside.sh "$move_old"
	docker exec "$ct" sh /opt/new/move.sh after "$v" "$move_old" "$move_last"
	exit 0
fi
docker exec "$ct" install -d -o root -g root -m 0755 /opt/test
docker cp "$dist" "$ct:/opt/test/dist"
for f in inside.sh takeover.sh newhost.sh faketg.py fake-gh.sh fake-gh-setup.sh; do
	docker cp "contrib/pullgate/test/$f" "$ct:/opt/test/$f"
done
for f in local-github.sh test-cert.sh; do
	docker cp "contrib/ansible/test/$f" "$ct:/opt/test/$f"
done
docker cp install.sh "$ct:/opt/test/install.sh"
[ -z "$old_dist" ] || docker cp "$old_dist" "$ct:/opt/test/old"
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
