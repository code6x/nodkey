#!/bin/sh
# A fake gh for the tests in a container: it stands for "gh attestation
# verify" where a build of this commit has no attestation. It proves
# nothing about who built a file. It is as strict as a fake one can be: it
# passes only for a file whose SHA-256 the test gave it, and only with the
# repository, the identity and --deny-self-hosted-runners of the test.
# Then it prints the signed statement with the name and SHA-256 of the
# file, as the real one does with --format json.
#
# fake-gh-setup.sh puts it on the host, with the file "expect" next to it:
# the repository, the identity, then lines of SHA256SUMS.
set -eu
die() {
	echo "fake gh: $*" >&2
	exit 1
}
expect=${0%/*}/expect
if [ "$*" = --version ]; then
	echo "gh version 2.102.0 (2026-01-01)"
	exit 0
fi
[ "${1:-} ${2:-}" = "attestation verify" ] || die "unknown command"
[ "$#" -ge 3 ] || die "no file"
file=$3
shift 3
repo='' identity='' bundle='' github_hosted='' json=''
while [ "$#" -gt 0 ]; do
	case $1 in
	--repo) repo=${2:?} ;;
	--cert-identity) identity=${2:?} ;;
	--bundle) bundle=${2:?} ;;
	--format)
		[ "${2:?}" = json ] || die "unknown format $2"
		json=1
		;;
	--deny-self-hosted-runners)
		github_hosted=1
		shift
		continue
		;;
	*) die "unknown argument $1" ;;
	esac
	shift 2
done
[ "$repo" = "$(sed -n 1p "$expect")" ] || die "wrong --repo '$repo'"
[ "$identity" = "$(sed -n 2p "$expect")" ] || die "wrong --cert-identity '$identity'"
[ -n "$github_hosted" ] || die "no --deny-self-hosted-runners"
if [ ! -f "$bundle" ] || [ ! -s "$bundle" ]; then die "no --bundle"; fi
sum=$(sha256sum <"$file") || die "cannot read $file"
sum=${sum%% *}
name=$(sed -n "3,\$s/^$sum  //p" "$expect")
[ -n "$name" ] || die "$file is not a file that the test gave"
[ -n "$json" ] || exit 0
printf '[{"verificationResult":{"statement":{"subject":[{"name":"%s","digest":{"sha256":"%s"}}]}}}]\n' "$name" "$sum"
