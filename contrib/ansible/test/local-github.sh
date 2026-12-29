#!/bin/sh
# local-github.sh plays github.com in a test container, so that install.sh
# and sealtap update, with no change, get a build of this commit: CI tests
# this commit, and does not depend on which releases are published. It
# runs as root in the containers of contrib/ansible/test/ci.sh and
# contrib/pullgate/test/ci.sh.
#
#   sh local-github.sh start DIST VERSION REPO INSTALL_SH
#   sh local-github.sh stop
#
# start serves the files of DIST (scripts/build-release.sh) on 127.0.0.1
# as the release vVERSION of REPO, with a bundle that proves nothing, {}.
# It gets the real gh that INSTALL_SH names from GitHub first, and serves
# it too: install.sh checks its SHA-256, and the real gh refuses each file
# that the release workflow did not sign. The files are in WEB below; a
# test may change them. A test CA that the container trusts signs the
# certificate.
#
# stop ends this: then github.com is GitHub again.

set -eu

web=/srv/local-github
run=/run/sealtap-local-github
ca=/usr/local/share/ca-certificates/sealtap-test-ca.crt
line='127.0.0.1 github.com'

# /etc/hosts is a mount of Docker: it cannot be renamed, only written.
no_line() {
	grep -vxF "$line" /etc/hosts >"$run/hosts" || :
	cat "$run/hosts" >/etc/hosts
}

# It changes the TLS trust and /etc/hosts: never on a real host.
[ -e /.dockerenv ] || {
	echo 'local-github.sh: run it only in a test container; contrib/ansible/test/ci.sh does that (exit 1)' >&2
	exit 1
}

case ${1:-} in
start)
	[ "$#" -eq 5 ] || {
		echo 'local-github.sh: give start DIST VERSION REPO INSTALL_SH (exit 64)' >&2
		exit 64
	}
	dist=$2
	rel=$web/$4/releases/download/v$3
	install -d -m 0755 "$run" "$rel"
	cp "$dist"/*.tar.gz "$dist/SHA256SUMS" "$rel/"
	printf '{}\n' >"$rel/sealtap_$3.sigstore.json"

	gh=$(sed -n 's/^gh_version=\([0-9.]*\)$/\1/p' "$5")
	gh_path=cli/cli/releases/download/v$gh/gh_${gh}_linux_amd64.tar.gz
	install -d -m 0755 "$web/${gh_path%/*}"
	curl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$web/$gh_path" "https://github.com/$gh_path"

	sh "${0%/*}/test-cert.sh" "$run" github.com
	install -m 0644 "$run/ca.pem" "$ca"
	update-ca-certificates >/dev/null 2>&1
	systemd-run --quiet --unit sealtap-local-github --working-directory="$web" \
		openssl s_server -quiet -accept 127.0.0.1:443 -WWW -cert "$run/server.pem" -key "$run/server.key"
	no_line
	echo "$line" >>/etc/hosts
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		curl -q -fsS -o "$run/sums" "https://github.com/$4/releases/download/v$3/SHA256SUMS" 2>/dev/null && break
		sleep 1
	done
	cmp "$run/sums" "$dist/SHA256SUMS" || {
		echo 'local-github.sh: the local release server does not answer; see journalctl -u sealtap-local-github (exit 1)' >&2
		exit 1
	}
	;;
stop)
	systemctl stop sealtap-local-github
	no_line
	rm -rf "$ca" "$web" "$run"
	update-ca-certificates --fresh >/dev/null 2>&1
	;;
*)
	echo 'local-github.sh: give start or stop (exit 64)' >&2
	exit 64
	;;
esac
