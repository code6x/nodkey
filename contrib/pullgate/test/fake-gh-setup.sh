#!/bin/sh
# fake-gh-setup.sh puts the strict fake gh (fake-gh.sh) on the host in a
# test container, and tests that it refuses what it must refuse. It runs
# as root.
#
#   sh fake-gh-setup.sh DIR REPO IDENTITY FILE...
#
# DIR/gh is the fake gh then. It passes only for these FILEs, with --repo
# REPO, --cert-identity IDENTITY and --deny-self-hosted-runners.
set -eu

[ "$#" -ge 4 ] || {
	echo 'fake-gh-setup.sh: give DIR, REPO, IDENTITY and each FILE (exit 64)' >&2
	exit 64
}
dir=$1
repo=$2
identity=$3
shift 3
install -d -o root -g root -m 0755 "$dir"
install -o root -g root -m 0755 "${0%/*}/fake-gh.sh" "$dir/gh"
printf '%s\n%s\n' "$repo" "$identity" >"$dir/expect"
for f in "$@"; do
	(cd "${f%/*}" && sha256sum -- "${f##*/}") >>"$dir/expect"
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo '{}' >"$tmp/bundle"
cp "$1" "$tmp/other"
echo x >>"$tmp/other"
bundle=$tmp/bundle
verify() {
	v_file=$1
	shift
	"$dir/gh" attestation verify "$v_file" --bundle "$bundle" "$@" >"$tmp/out" 2>&1
}
refuse() {
	what=$1
	want=$2
	shift 2
	if verify "$@" || ! grep -q -F "fake gh: $want" "$tmp/out"; then
		cat "$tmp/out" >&2
		echo "FAIL: the fake gh does not refuse $what" >&2
		exit 1
	fi
}
for f in "$@"; do
	verify "$f" --repo "$repo" --cert-identity "$identity" --deny-self-hosted-runners || {
		cat "$tmp/out" >&2
		echo "FAIL: the fake gh refuses $f" >&2
		exit 1
	}
done
refuse "a wrong file" "$tmp/other is not a file that the test gave" \
	"$tmp/other" --repo "$repo" --cert-identity "$identity" --deny-self-hosted-runners
refuse "a wrong repository" "wrong --repo" \
	"$1" --repo "$repo-other" --cert-identity "$identity" --deny-self-hosted-runners
refuse "no repository" "wrong --repo" \
	"$1" --cert-identity "$identity" --deny-self-hosted-runners
refuse "a wrong identity" "wrong --cert-identity" \
	"$1" --repo "$repo" --cert-identity "$identity-other" --deny-self-hosted-runners
refuse "no identity" "wrong --cert-identity" \
	"$1" --repo "$repo" --deny-self-hosted-runners
refuse "a self-hosted runner" "no --deny-self-hosted-runners" \
	"$1" --repo "$repo" --cert-identity "$identity"
refuse "an unknown option" "unknown argument" \
	"$1" --repo "$repo" --cert-identity "$identity" --deny-self-hosted-runners --no-public-good
for bundle in "$tmp/missing" "$tmp"; do
	refuse "a bundle that is not a file" "no --bundle" \
		"$1" --repo "$repo" --cert-identity "$identity" --deny-self-hosted-runners
done
bundle=$tmp/bundle
verify "$1" --repo "$repo" --cert-identity "$identity" --deny-self-hosted-runners
if [ -s "$tmp/out" ]; then
	echo "FAIL: the fake gh prints the statement without --format json" >&2
	exit 1
fi
echo "PASS: the fake gh takes only the files of the test, with the right repository, identity and --deny-self-hosted-runners"
