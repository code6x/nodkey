#!/bin/sh
# facts.sh prints one fact about a release. The facts about a release are
# in one place, by version: the Release check workflow, the verify gate,
# their scripts and the weekly check of the newest release in ci.yml look
# at several releases, and all of them ask here (docs/releasing.md, "The
# facts about a release").
#
#   sh scripts/release-check/facts.sh VERSION FACT [RELEASE]
#
# FACT is one of:
#   repository       the GitHub repository, OWNER/NAME
#   identity         the identity of the build attestation, for an exact match
#   module           the Go module path in the build info of the program
#   program          the program: its file in the tarball, and the first
#                    word that "PROGRAM version" prints
#   instances        the instances of the pullgate recipe
#   binaries         the systems that have a tarball with the program, in the
#                    form of the next line
#   linux_amd64, linux_arm64, darwin_amd64, darwin_arm64, pullgate, ansible
#                    the file name of this tarball
#   bundle           the file name of the attestation bundle
#   pullgate_bundle  the file name of its copy for the pullgate recipe
#   by_hand          with RELEASE: "yes" when the program of VERSION cannot
#                    update itself to RELEASE, and the owner decided that a
#                    person installs RELEASE by hand; else "no"
# A file name says how the file is named, not that the release has it.
# SHA256SUMS has this name in every release.
#
# With RELEASE, the answer is what the program of VERSION expects of the
# release RELEASE: a program that updates itself looks for the files of the
# newer release under the names that it knows.
#
# A malformed version, a version without a row, a row that misses a fact,
# and an unknown fact are errors: exit 2, and nothing on stdout.
# Ask for each fact in an assignment of its own, x=$(...): there "set -e"
# stops the caller after an error, but not inside the arguments of a
# command.

set -eu

die() {
	echo "facts.sh: $* (exit 2)" >&2
	exit 2
}

# check_version V refuses all but X.Y.Z, without leading zeros, on one line.
check_version() {
	case $1 in *'
'*) die "the version has a line break; give one line, for example 1.2.3" ;;
	esac
	printf '%s\n' "$1" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' ||
		die "the version '$1' is not X.Y.Z; give the version without the v, for example 1.2.3"
}

# row V sets the facts of the version V. The first row that matches counts.
# When a fact changes, add a row for the versions before the change, above
# the open row of the newest versions. Never change a fact of a published
# release: its files and its attestation do not change. Each row has a
# row_name of its own.
row() {
	# A fact is never a variable of the caller's environment.
	unset repository identity module program files instances binaries row_name
	case $1 in
	0.[1-9].* | 0.1[0-5].*) # 0.1.0, the first release, to 0.15.x, the last ones with the name nodkey
		repository=code6x/nodkey
		identity=https://github.com/code6x/nodkey/.github/workflows/release.yml@refs/heads/main
		module=github.com/code6x/nodkey
		program=nodkey
		files=nodkey # the first part of each file name
		instances="nodkey-broker nodkey-host"
		binaries="linux_amd64 linux_arm64"
		row_name=nodkey # for by_hand only
		;;
	0.16.*) # the first releases with the name sealtap, with no files for macOS
		repository=code6x/sealtap
		identity=https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main
		module=sealtap.dev/sealtap
		program=sealtap
		files=sealtap # the first part of each file name
		instances="sealtap-broker sealtap-host"
		binaries="linux_amd64 linux_arm64"
		row_name=sealtap-linux
		;;
	0.[1-9]*.* | [1-9]*.*.*) # 0.17.0, the first release with files for macOS, and newer
		repository=code6x/sealtap
		identity=https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main
		module=sealtap.dev/sealtap
		program=sealtap
		files=sealtap # the first part of each file name
		instances="sealtap-broker sealtap-host"
		binaries="linux_amd64 linux_arm64 darwin_amd64 darwin_arm64"
		row_name=sealtap
		;;
	*) die "there are no facts about the release $1: no row of scripts/release-check/facts.sh has this version; check the version, or add a row" ;;
	esac
	for fact in "${repository-}" "${identity-}" "${module-}" "${program-}" "${files-}" "${instances-}" "${binaries-}" "${row_name-}"; do
		[ -n "$fact" ] || die "the row of the release $1 in scripts/release-check/facts.sh misses a fact; add it to the row"
	done
}

if [ "$#" -ne 2 ] && [ "$#" -ne 3 ]; then
	die "give VERSION FACT [RELEASE], for example: sh scripts/release-check/facts.sh 1.2.3 repository"
fi
version=$1
release=${3-$1}
check_version "$version"
check_version "$release"
row "$release" # RELEASE must have a row too
to=$row_name
row "$version"

case $2 in
repository) answer=$repository ;;
identity) answer=$identity ;;
module) answer=$module ;;
program) answer=$program ;;
instances) answer=$instances ;;
binaries) answer=$binaries ;;
linux_amd64 | linux_arm64 | darwin_amd64 | darwin_arm64 | pullgate | ansible) answer=${files}_${release}_$2.tar.gz ;;
bundle) answer=${files}_${release}.sigstore.json ;;
pullgate_bundle) answer=${files}_${release}_pullgate.sigstore.json ;;
by_hand)
	# Only the change of the name from nodkey to sealtap, one way, and no
	# pattern: any other pair of rows needs a decision of its own.
	case "$row_name $to" in
	"nodkey sealtap-linux" | "nodkey sealtap") answer=yes ;;
	*) answer=no ;;
	esac
	;;
*) die "unknown fact '$2'; the facts are listed at the top of scripts/release-check/facts.sh" ;;
esac
printf '%s\n' "$answer"
