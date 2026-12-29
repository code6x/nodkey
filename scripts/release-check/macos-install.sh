#!/bin/sh
# macos-install.sh checks install.sh on a real macOS, with the programs that
# macOS brings: stat, ls, shasum, unzip and tar are not the ones of Linux.
#
#   sudo sh scripts/release-check/macos-install.sh SEALTAP
#
# SEALTAP is a sealtap that was built on this Mac as version 9.9.9. The script
# makes and removes /opt/sealtap-check. It uses the network: the real gh, and
# 0.16.0, a real release without files for macOS. It never installs a real
# release.
#
# It prints "ok: ..." for each check, and stops with 1 at the first failure.

set -eu

fail() {
	echo "FAILED: $*" >&2
	exit 1
}
[ "$#" -eq 1 ] || fail "give the sealtap to install"
[ "$(uname -s)" = Darwin ] || fail "this is not macOS"
[ "$(id -u)" = 0 ] || fail "run it as root"
sealtap=$1

root=/opt/sealtap-check
[ ! -e "$root" ] || fail "$root exists already; remove it"
trap 'rm -rf -- "$root"' EXIT
mkdir -p "$root/bin" "$root/work"

# refused DIR TEXT: install.sh refuses the bin directory DIR and says TEXT.
refused() {
	if out=$(sh install.sh --version 0.16.0 --bin-dir "$1" 2>&1); then
		fail "install.sh took $1: $out"
	fi
	case $out in
	*"$2"*) ;;
	*) fail "install.sh does not say '$2' for $1: $out" ;;
	esac
	[ ! -e "$1/sealtap" ] || fail "install.sh left a file in $1"
	echo "ok: refused: $(printf '%s\n' "$out" | tail -n 1)"
}

# 1. A release without files for macOS, and what the mode does not show.
refused "$root/bin" "sealtap 0.16.0 has no file for macOS"
mkdir "$root/acl" "$root/group" "$root/user"
chmod +a "everyone allow add_file" "$root/acl"
refused "$root/acl" "has an access control list (ACL) that gives someone access"
chmod 0775 "$root/group"
refused "$root/group" "group or others can write to"
chown 501 "$root/user"
refused "$root/user" "is owned by user 501"
chmod +a "everyone deny delete" "$root/bin"
refused "$root/bin" "sealtap 0.16.0 has no file for macOS" # this ACL is fine

# A volume that ignores owners: a disk image does, unless asked otherwise.
hdiutil create -quiet -size 5m -fs HFS+ -volname sealtap-check "$root/work/disk.dmg"
mkdir "$root/disk"
hdiutil attach -quiet -nobrowse -owners off -mountpoint "$root/disk" "$root/work/disk.dmg"
trap 'hdiutil detach -quiet -force "$root/disk" || :; rm -rf -- "$root"' EXIT
mkdir "$root/disk/bin"
refused "$root/disk/bin" "is on a volume that ignores the owners of files"

# 2. The other steps: the real gh out of its zip file, a tarball, and the
# new file in place. Only the download and the attestation of sealtap itself
# are left out, because no release has the file.
sed '$d' install.sh >"$root/work/functions.sh"
cp "$sealtap" "$root/work/sealtap"
cat >"$root/work/steps.sh" <<'STEPS'
set -eu
. "$1/work/functions.sh"
bin_dir=$1/bin want_version= gh= reinstall= notes= tmp= tmp_target= platform= dir_fix=
trap cleanup EXIT
clean_env
check_platform
check_paths
make_tmp
version=9.9.9
get_gh
echo "ok: gh $gh_have runs, out of $gh_file"
if verify_out=$(run_gh attestation verify "$tmp/$gh_file" --repo cli/cli --bundle /dev/null 2>&1); then
	die "gh takes an empty bundle: $verify_out"
fi
tarball=sealtap_9.9.9_${platform}_${arch}.tar.gz
tar -czf "$tmp/$tarball" -C "$1/work" sealtap
sha256_of "$tmp/$tarball"
echo "$file_sha256  $tarball" >"$tmp/SHA256SUMS"
check_sha256
unpack
install_new
print_restart
STEPS
sh "$root/work/steps.sh" "$root" || fail "the steps of install.sh failed"
[ "$(stat -f '%u %g %Mp%Lp' "$root/bin/sealtap")" = "0 0 0755" ] || fail "the owner or the mode of the new file: $(ls -le "$root/bin/sealtap")"
[ "$("$root/bin/sealtap" version --offline)" = "sealtap 9.9.9" ] || fail "the new file does not run"
echo "ok: install.sh puts sealtap in place"

# 3. sealtap update runs the same script, out of the binary.
if out=$("$root/bin/sealtap" update --version 0.16.0 2>&1); then
	fail "sealtap update took a release without files for macOS: $out"
fi
case $out in
*"sealtap 0.16.0 has no file for macOS"*) echo "ok: sealtap update says the same" ;;
*) fail "sealtap update: $out" ;;
esac
