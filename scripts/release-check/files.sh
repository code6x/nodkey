#!/bin/sh
# files.sh checks that the build of a release has the files of its version,
# and nothing else:
#
#   sh scripts/release-check/files.sh DIR VERSION
#
# DIR is the OUT_DIR of scripts/build-release.sh. The names come from
# facts.sh: a tarball for each system of the version, the two recipes, and
# SHA256SUMS. The verify gate (scripts/verify-release.sh) asks for the same
# files, but only when the tag of the release is there, and then the version
# is lost. The Release check workflow asks before the release pull request is
# merged (docs/releasing.md, "When the version is too low").
#
# It prints "ok: ..." or "FAILED: ...", and exits with 1 when the files are
# others, or 2 on a usage error.
set -eu

[ "$#" -eq 2 ] || {
	echo "files.sh: give DIR VERSION, such as: sh scripts/release-check/files.sh dist 1.2.3 (exit 2)" >&2
	exit 2
}
dir=$1
version=$2
[ -d "$dir" ] || {
	echo "files.sh: $dir is not a directory; give the OUT_DIR of scripts/build-release.sh (exit 2)" >&2
	exit 2
}
facts=$(dirname -- "$0")/facts.sh
binaries=$(sh "$facts" "$version" binaries)
want=SHA256SUMS
for kind in $binaries pullgate ansible; do
	name=$(sh "$facts" "$version" "$kind")
	want="$want
$name"
done
LC_ALL=C
export LC_ALL
want=$(printf '%s\n' "$want" | sort)
got=$(ls -A -- "$dir")
[ "$got" != "$want" ] || {
	echo "ok: files: the build has the files of a release $version"
	exit 0
}

echo "FAILED: files: the build has other files than a release $version (scripts/release-check/facts.sh)."
echo "It has:"
printf '%s\n' "$got" | sed 's/^/  /'
echo "It must have:"
printf '%s\n' "$want" | sed 's/^/  /'
# The systems of the version, a colon, and the files of the build.
case "$binaries:$got" in
*darwin_*:*) ;; # a version with files for macOS is not too low
*_darwin_*)
	echo "How to fix it: do not merge the release pull request. The next version must be 0.17.0 or newer, because the client for macOS is a new feature. See docs/releasing.md, \"When the version is too low\"."
	exit 1
	;;
esac
echo "How to fix it: do not merge the release pull request. Make scripts/build-release.sh and the row of $version in scripts/release-check/facts.sh fit each other. See docs/releasing.md, \"The facts about a release\"."
exit 1
