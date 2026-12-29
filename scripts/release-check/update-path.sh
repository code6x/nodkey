#!/bin/sh
# update-path.sh checks the update path of a release candidate (check 3
# of the Release check workflow, docs/releasing.md): a real older sealtap
# runs "sealtap update", and the install.sh of its own release runs, and
# both install the candidate from a local HTTPS server that plays GitHub.
# A broken release is refused, and the old sealtap stays.
#
#   sh scripts/release-check/update-path.sh DIST VERSION OLD...
#
# DIST holds the files of the candidate (scripts/build-release.sh), and
# VERSION is its version. Each OLD is VERSION:BIN:INSTALL_SH of an older
# release: its version, its sealtap binary for linux/amd64, and its
# install.sh. It needs Docker and openssl, and runs all in a container of
# debian:trixie, as root, where github.com and api.github.com are the
# local server.
#
# The facts about each release come from facts.sh, by version. The server
# has the files of the candidate's release, and also the files that the
# older program looks for. The check first compares these facts of the
# older release and of the candidate: the repository, the identity, the
# module, the program, the instances of the pullgate recipe, and the file
# names of the amd64 tarball and of the bundle. With another repository,
# identity, program or file name, the older program cannot update itself
# from the real release: that has only the candidate's files, with only the
# candidate's identity. The cases could still pass here, because this
# server has the files that the older program looks for, and the fake gh
# does not look at the identity. So the check always fails when one of
# these facts differs, with a text that says which, and a person must
# decide how the users of the older release get the new one
# (docs/releasing.md, "The facts about a release"). The cases still run, to
# show what the older program does with the candidate.
#
# The candidate has no attestation: only the Release workflow on main can
# sign one. So a fake gh stands for "gh attestation verify" here: it
# passes when the bundle file was downloaded, and fails when the file
# /root/gh-fail exists (install.sh clears the environment of gh). The real check of the attestation is in the
# verify job of release.yml.
#
# It prints one line per case, "ok: CASE" or "FAILED: CASE: why", and
# exits with 1 when a case failed.

set -eu

die() {
	echo "update-path.sh: $*" >&2
	exit 2
}

# is_version: X.Y.Z, digits only, on one line.
is_version() {
	case $1 in *'
'*) return 1 ;;
	esac
	printf '%s\n' "$1" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'
}

[ "$#" -ge 3 ] || die "give DIST VERSION and at least one OLD as VERSION:BIN:INSTALL_SH"
dist=$1
version=$2
shift 2
is_version "$version" || die "the version '$version' is not X.Y.Z"
[ -f "$dist/SHA256SUMS" ] || die "$dist has no SHA256SUMS; build the candidate with scripts/build-release.sh first"

facts=$(dirname -- "$0")/facts.sh
# fact V FACT prints what the program of version V expects of the
# candidate. For the candidate itself, it is the fact of its release. An
# unknown version stops the script (set -e): each fact is asked in an
# assignment of its own.
fact() {
	sh "$facts" "$1" "$2" "$version"
}
new_tarball=$(fact "$version" linux_amd64)
[ -f "$dist/$new_tarball" ] || die "$dist has no $new_tarball; build the candidate with scripts/build-release.sh first"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/old"
cp "$facts" "$work/facts.sh"

# serve V puts the candidate on the server under the repository and the
# names that the program of version V looks for.
serve() {
	repo=$(fact "$1" repository)
	tarball=$(fact "$1" linux_amd64)
	bundle=$(fact "$1" bundle)
	rel=$work/web/$repo/releases/download/v$version
	[ ! -e "$rel/$tarball" ] || return 0 # an earlier V has the same names
	mkdir -p "$rel" "$work/web/repos/$repo/releases"
	cp "$dist/$new_tarball" "$rel/$tarball"
	[ -e "$rel/SHA256SUMS" ] || cp "$dist/SHA256SUMS" "$rel/SHA256SUMS"
	if [ "$tarball" != "$new_tarball" ]; then
		sed -n "s/  $new_tarball\$/  $tarball/p" "$dist/SHA256SUMS" >>"$rel/SHA256SUMS"
	fi
	# A made-up bundle: only the fake gh reads it.
	echo '{"fake": "bundle of the release check"}' >"$rel/$bundle"
	printf '{\n  "tag_name": "v%s",\n  "draft": false\n}\n' "$version" >"$work/web/repos/$repo/releases/latest"
}
serve "$version"

failed=0
olds=
for old in "$@"; do
	v=${old%%:*}
	rest=${old#*:}
	bin=${rest%%:*}
	script=${rest#*:}
	if ! is_version "$v" || [ ! -f "$bin" ] || [ ! -f "$script" ]; then
		die "OLD $old: give VERSION:BIN:INSTALL_SH, with X.Y.Z and files that exist"
	fi
	cp "$bin" "$work/old/program-$v"
	cp "$script" "$work/old/install-$v.sh"
	olds="$olds $v"
	serve "$v"
	other=
	for f in repository identity module program instances linux_amd64 bundle; do
		was=$(fact "$v" "$f")
		now=$(fact "$version" "$f")
		[ "$was" = "$now" ] || other="$other; $f: $v expects $was, the candidate has $now"
	done
	if [ -n "$other" ]; then
		program=$(fact "$v" program)
		echo "FAILED: $program $v has other facts than the candidate $version$other. A person must decide how the users of $v get $version: docs/releasing.md, \"The facts about a release\""
		failed=1
	fi
done

# A CA of this run only, and the certificate of the server.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
	-subj "/CN=sealtap release check CA" -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=github.com" \
	-keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:github.com,DNS:api.github.com\n' >"$work/ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial \
	-days 1 -extfile "$work/ext" -out "$work/server.crt" 2>/dev/null
rm -f "$work/ca.key"

cat >"$work/inside.sh" <<'INSIDE'
#!/bin/sh
# Runs in the container, as root.
set -eu
version=$1
shift
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl ca-certificates openssl >/dev/null
cp /work/ca.crt /usr/local/share/ca-certificates/release-check.crt
update-ca-certificates >/dev/null 2>&1
web=/srv/web
cp -r /work/web "$web"
(cd "$web" && openssl s_server -quiet -accept 443 -WWW -cert /work/server.crt -key /work/server.key \
	>/var/log/fixture.log 2>&1) &
sleep 1

# The fake gh: see update-path.sh.
cat >/usr/local/bin/gh <<'GH'
#!/bin/sh
if [ "$1" = --version ]; then
	echo "gh version 2.102.0 (2026-09-30)"
	exit 0
fi
[ "$1 $2" = "attestation verify" ] || exit 2
[ ! -e /root/gh-fail ] || exit 1
bundle=
while [ "$#" -gt 0 ]; do
	[ "$1" = --bundle ] && bundle=$2
	shift
done
[ -s "$bundle" ]
GH
chmod 755 /usr/local/bin/gh

# As in update-path.sh.
fact() {
	sh /work/facts.sh "$1" "$2" "$version"
}
new_program=$(fact "$version" program)
failed=0
pass() { echo "ok: $1"; }
fail() {
	echo "FAILED: $1: $2"
	failed=1
}
# put_old OLD: the program of OLD is installed, under its own name.
put_old() {
	install -m 755 "/work/old/program-$1" "$bin"
}
restore() {
	cp /root/SHA256SUMS.good "$rel/SHA256SUMS"
	cp /root/tarball.good "$rel/$tarball"
}
# want_new CASE: the candidate is installed.
want_new() {
	got=$("$bin" version --offline 2>&1) || true
	if [ "$got" = "$new_program $version" ]; then pass "$1"; else fail "$1" "$program version says '$got'"; fi
}
# want_refused CASE OLD CODE: the update failed, and the old file stays.
want_refused() {
	if [ "$3" -eq 0 ]; then
		fail "$1" "it exited with 0"
	elif cmp -s "/work/old/program-$2" "$bin"; then
		pass "$1"
	else
		fail "$1" "the old $program is gone"
	fi
}

for old in "$@"; do
	# What this old program looks for on the server, and its own name.
	repo=$(fact "$old" repository)
	program=$(fact "$old" program)
	tarball=$(fact "$old" linux_amd64)
	bin=/usr/local/bin/$program
	rel=$web/$repo/releases/download/v$version
	cp "$rel/SHA256SUMS" /root/SHA256SUMS.good
	cp "$rel/$tarball" /root/tarball.good

	put_old "$old"
	if "$bin" update --gh /usr/local/bin/gh >"/root/log-$old" 2>&1; then
		want_new "$program $old: $program update installs $version"
	else
		fail "$program $old: $program update installs $version" "it failed: $(tail -n 3 "/root/log-$old" | tr '\n' ' ')"
	fi
	put_old "$old"
	if sh "/work/old/install-$old.sh" --version "$version" --bin-dir /usr/local/bin --gh /usr/local/bin/gh >"/root/log-$old-sh" 2>&1; then
		want_new "$program $old: its install.sh installs $version"
	else
		fail "$program $old: its install.sh installs $version" "it failed: $(tail -n 3 "/root/log-$old-sh" | tr '\n' ' ')"
	fi

	put_old "$old"
	sed "s/^[0-9a-f]\{64\}  $tarball\$/$(printf '%064d' 0)  $tarball/" /root/SHA256SUMS.good >"$rel/SHA256SUMS"
	code=0
	"$bin" update --gh /usr/local/bin/gh >/dev/null 2>&1 || code=$?
	want_refused "$program $old: a wrong checksum is refused" "$old" "$code"
	restore

	put_old "$old"
	grep -v " $tarball\$" /root/SHA256SUMS.good >"$rel/SHA256SUMS" || true
	code=0
	"$bin" update --gh /usr/local/bin/gh >/dev/null 2>&1 || code=$?
	want_refused "$program $old: a missing checksum is refused" "$old" "$code"
	restore

	put_old "$old"
	rm -f "$rel/$tarball"
	code=0
	"$bin" update --gh /usr/local/bin/gh >/dev/null 2>&1 || code=$?
	want_refused "$program $old: a missing file is refused" "$old" "$code"
	restore

	put_old "$old"
	printf 'x' >>"$rel/$tarball"
	code=0
	"$bin" update --gh /usr/local/bin/gh >/dev/null 2>&1 || code=$?
	want_refused "$program $old: a changed file is refused" "$old" "$code"
	restore

	put_old "$old"
	code=0
	: >/root/gh-fail
	"$bin" update --gh /usr/local/bin/gh >/dev/null 2>&1 || code=$?
	rm -f /root/gh-fail
	want_refused "$program $old: a failed attestation check is refused" "$old" "$code"
done
exit "$failed"
INSIDE

# debian:trixie, pinned. Update the digest by hand, with
# docker buildx imagetools inspect debian:trixie.
image=debian:trixie@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6

# Only root may change the files that the script runs (install.sh checks).
chmod -R go-w "$work"
# $olds is a list of checked versions: digits and dots, split on purpose.
# shellcheck disable=SC2086
docker run --rm --network bridge \
	--add-host github.com:127.0.0.1 --add-host api.github.com:127.0.0.1 \
	-v "$work:/work:ro" "$image" sh /work/inside.sh "$version" $olds || exit "$?"
exit "$failed"
