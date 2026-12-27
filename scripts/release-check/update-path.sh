#!/bin/sh
# update-path.sh checks the update path of a release candidate (check 3
# of the Release check workflow, docs/releasing.md), with real programs
# and a local HTTPS server that plays GitHub:
#
#   - each older sealtap runs "sealtap update", and the install.sh of its
#     own release runs, and both install the candidate. A broken release is
#     refused, and the old sealtap stays;
#   - the candidate itself does the same with its own release, with
#     --reinstall: the next release needs an update that works;
#   - an older nodkey, the name of sealtap up to 0.15.x, cannot update
#     itself to sealtap. So the check proves that it refuses the candidate
#     and stays as it is, and that the install.sh of the candidate, run by
#     hand, puts sealtap next to it.
#
#   sh scripts/release-check/update-path.sh DIST VERSION OLD...
#
# DIST holds the files of the candidate (scripts/build-release.sh), and
# VERSION is its version. Each OLD is VERSION:BIN:INSTALL_SH of an older
# release: its version, its program for linux/amd64, and its install.sh.
# The install.sh of the candidate is the one of this checkout. It needs
# Docker and openssl, and runs all in a container of debian:trixie, as
# root, where github.com and api.github.com are the local server.
#
# The facts about each release come from facts.sh, by version. The check
# first compares these facts of the older release and of the candidate: the
# repository, the identity, the module, the program, the instances of the
# pullgate recipe, and the file names of the amd64 tarball and of the
# bundle. When they are the same, the older program must install the
# candidate. When one differs, there are two ways:
#
#   - facts.sh says by_hand: the step from nodkey to sealtap, and no other
#     one. Then every one of these facts must differ, and the check is the
#     one for nodkey above. The server does what GitHub does after a
#     repository gets a new name: it sends the old address to the new one.
#     The new repository has the candidate's files, and the older releases.
#   - any other older release: the check always fails, with a text that says
#     which facts differ, and a person must decide how the users of the older
#     release get the new one (docs/releasing.md, "The facts about a
#     release"). The cases still run, to show what the older program does
#     with the candidate under the names that it looks for.
#
# The candidate has no attestation: only the Release workflow on main can
# sign one. So a fake bundle names the repository, the identity and the
# files of a release, and a fake gh stands for "gh attestation verify": it
# passes when the arguments and the file fit the bundle. The real check of
# the attestation is in the verify job of release.yml.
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

here=$(dirname -- "$0")
facts=$here/facts.sh
# fact V FACT [RELEASE] prints what the program of version V expects of
# RELEASE, or of the candidate. For the candidate itself, it is the fact of
# its release. An unknown version stops the script (set -e): each fact is
# asked in an assignment of its own.
fact() {
	sh "$facts" "$1" "$2" "${3:-$version}"
}
new_repo=$(fact "$version" repository)
new_identity=$(fact "$version" identity)
new_program=$(fact "$version" program)
new_tarball=$(fact "$version" linux_amd64)
[ -f "$dist/$new_tarball" ] || die "$dist has no $new_tarball; build the candidate with scripts/build-release.sh first"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/old" "$work/new"
cp "$facts" "$work/facts.sh"
cp "$here/../../install.sh" "$work/old/install-$version.sh"
tar -xzf "$dist/$new_tarball" -C "$work/new" "$new_program" || die "$dist/$new_tarball has no file $new_program; build the candidate with scripts/build-release.sh"
mv "$work/new/$new_program" "$work/old/program-$version"

# fake_bundle REPOSITORY IDENTITY SHA256SUMS prints the fake bundle of a
# release: only the fake gh reads it.
fake_bundle() {
	echo "a fake bundle of the release check"
	echo "repository $1"
	echo "identity $2"
	sed 's/^/file /' "$3"
}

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
	fake_bundle "$new_repo" "$new_identity" "$rel/SHA256SUMS" >"$rel/$bundle"
	printf '{\n  "tag_name": "v%s",\n  "draft": false\n}\n' "$version" >"$work/web/repos/$repo/releases/latest"
}
serve "$version"

# serve_old V puts the release V itself into the repository of the
# candidate, as the rename of a repository leaves it: with its own file
# names and its own identity.
serve_old() {
	program=$(fact "$1" program "$1")
	tarball=$(fact "$1" linux_amd64 "$1")
	bundle=$(fact "$1" bundle "$1")
	repo=$(fact "$1" repository "$1")
	identity=$(fact "$1" identity "$1")
	rel=$work/web/$new_repo/releases/download/v$1
	mkdir -p "$rel" "$work/pack"
	install -m 755 "$work/old/program-$1" "$work/pack/$program"
	tar -czf "$rel/$tarball" -C "$work/pack" "$program"
	rm -rf "$work/pack"
	(cd "$rel" && sha256sum "$tarball" >SHA256SUMS)
	fake_bundle "$repo" "$identity" "$rel/SHA256SUMS" >"$rel/$bundle"
	# The server sends the old address to the new one.
	echo "$repo $new_repo" >>"$work/moved"
}
: >"$work/moved"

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
	[ "$v" != "$version" ] || die "OLD $old: this is the version of the candidate; give an older release"
	cp "$bin" "$work/old/program-$v"
	cp "$script" "$work/old/install-$v.sh"
	other=
	same=
	for f in repository identity module program instances linux_amd64 bundle; do
		was=$(fact "$v" "$f")
		now=$(fact "$version" "$f")
		if [ "$was" = "$now" ]; then
			same="$same $f"
		else
			other="$other; $f: $v expects $was, the candidate has $now"
		fi
	done
	by_hand=$(fact "$v" by_hand)
	program=$(fact "$v" program)
	if [ "$by_hand" = yes ] && [ -z "$same" ]; then
		echo "$program $v cannot update itself to $new_program $version. This is decided: a person installs $new_program by hand (docs/updating.md)"
		serve_old "$v"
		olds="$olds $v:by_hand"
		continue
	fi
	serve "$v"
	olds="$olds $v:update"
	if [ "$by_hand" = yes ]; then
		echo "FAILED: facts.sh says that a person installs $new_program $version by hand over $program $v, but these facts are the same for both:$same. Correct the rows of scripts/release-check/facts.sh"
		failed=1
	elif [ -n "$other" ]; then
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

# The two parts that run in the container.
cp "$here/github.py" "$here/update-path-inside.sh" "$work/"

# debian:trixie, pinned. Update the digest by hand, with
# docker buildx imagetools inspect debian:trixie.
image=debian:trixie@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6

# Only root may change the files that the script runs (install.sh checks).
chmod -R go-w "$work"
# $olds is a list of checked versions and ways, split on purpose.
# shellcheck disable=SC2086
docker run --rm --network bridge \
	--add-host github.com:127.0.0.1 --add-host api.github.com:127.0.0.1 \
	-v "$work:/work:ro" "$image" sh /work/update-path-inside.sh "$version" $olds || exit "$?"
exit "$failed"
