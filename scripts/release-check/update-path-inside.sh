#!/bin/sh
# update-path-inside.sh is the part of update-path.sh that runs in its
# container, as root. Never run it on a real host: it changes the TLS trust
# and installs a fake gh.
#
#   sh /work/update-path-inside.sh VERSION OLD:WAY...
#
# WAY is update (the program of OLD must install the candidate VERSION) or
# by_hand (it must refuse it, and a person installs the candidate). /work is
# the folder that update-path.sh makes.

set -eu

[ -e /.dockerenv ] || {
	echo 'update-path-inside.sh: run it only in the container of update-path.sh (exit 2)' >&2
	exit 2
}
version=$1
shift
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends curl ca-certificates python3 >/dev/null
cp /work/ca.crt /usr/local/share/ca-certificates/release-check.crt
update-ca-certificates >/dev/null 2>&1
web=/srv/web
moved=/srv/moved
log=/var/log/github.log
cp -r /work/web "$web"
cp /work/moved "$moved"
python3 -I /work/github.py "$web" "$moved" "$log" /work/server.crt /work/server.key 2>/var/log/github.err &

# The fake gh: see update-path.sh. With /root/gh-fail it refuses all, and
# with /root/gh-pass it accepts all (install.sh clears the environment of
# gh).
gh=/usr/local/bin/gh
cat >"$gh" <<'GH'
#!/bin/sh
if [ "$1" = --version ]; then
	echo "gh version 2.102.0 (2026-09-30)"
	exit 0
fi
[ "$1 $2" = "attestation verify" ] || exit 2
[ ! -e /root/gh-fail ] || exit 1
[ ! -e /root/gh-pass ] || exit 0
sum=$(sha256sum <"$3") || exit 1
file="file ${sum%% *}  ${3##*/}"
shift 3
bundle='' repo='' identity='' hosted=''
while [ "$#" -gt 0 ]; do
	case $1 in
	--bundle) bundle=$2 && shift ;;
	--repo) repo=$2 && shift ;;
	--cert-identity) identity=$2 && shift ;;
	--deny-self-hosted-runners) hosted=1 ;;
	*) exit 2 ;;
	esac
	shift
done
[ -n "$hosted" ] || exit 1
for want in "repository $repo" "identity $identity" "$file"; do
	grep -qxF -- "$want" "$bundle" || {
		echo "fake gh: the bundle does not say: $want" >&2
		exit 1
	}
done
GH
chmod 755 "$gh"

# As in update-path.sh.
fact() {
	sh /work/facts.sh "$1" "$2" "${3:-$version}"
}
new_repo=$(fact "$version" repository)
new_program=$(fact "$version" program)
new_tarball=$(fact "$version" linux_amd64)
new_bundle=$(fact "$version" bundle)
new_rel=$web/$new_repo/releases/download/v$version

up=
for _ in 1 2 3 4 5 6 7 8 9 10; do
	if curl -q -fsS --max-time 10 -o /dev/null "https://github.com/$new_repo/releases/download/v$version/SHA256SUMS" 2>/dev/null; then
		up=1
		break
	fi
	sleep 1
done
[ -n "$up" ] || {
	echo "FAILED: the local server does not answer: $(tail -n 1 /var/log/github.err)"
	exit 1
}

# Each run has a bin directory with nothing but the program of its case.
dir=/opt/bin
out=/root/out
failed=0
pass() { echo "ok: $1"; }
fail() {
	echo "FAILED: $1: $2"
	failed=1
}
# state FILE: a new file has another inode, also with the same bytes.
state() {
	stat -c '%i %a %u:%g %s %y' "$1" && sha256sum <"$1"
}
# put V: only the program of V is installed, under its own name.
put() {
	rm -rf "$dir"
	mkdir -p "$dir"
	bin=$dir/$(fact "$1" program)
	install -m 755 "/work/old/program-$1" "$bin"
	before=$(state "$bin")
	: >"$log"
}
# run COMMAND...: its output goes to $out, and its exit code to code.
run() {
	code=0
	"$@" >"$out" 2>&1 </dev/null || code=$?
}
said() { tail -n 3 "$out" | tr '\n' ' '; }
files() { find "$dir" -mindepth 1 -printf '%f\n' | LC_ALL=C sort | tr '\n' ' '; }
# want_installed CASE V FILE: the run replaced or made FILE, and it is the
# program of V.
want_installed() {
	wi_name=$(fact "$2" program "$2")
	wi_got=$("$3" version --offline 2>&1) || true
	if [ "$code" -ne 0 ]; then
		fail "$1" "it failed: $(said)"
	elif [ "$wi_got" != "$wi_name $2" ]; then
		fail "$1" "$3 version says '$wi_got'"
	elif ! cmp -s "/work/old/program-$2" "$3"; then
		fail "$1" "$3 is not the program of the release"
	elif [ "$3" = "$bin" ] && [ "$(state "$bin")" = "$before" ]; then
		fail "$1" "it did not replace the file"
	else
		pass "$1"
	fi
}
# want_kept CASE FILES: the program of put is as it was, and the bin
# directory has exactly FILES. It prints a line only when that is wrong.
want_kept() {
	if [ ! -f "$bin" ] || [ "$(state "$bin")" != "$before" ]; then
		fail "$1" "the installed ${bin##*/} is not as it was"
	elif [ "$(files)" != "$2 " ]; then
		fail "$1" "$dir has other files: $(files)"
	else
		return 0
	fi
	return 1
}
# want_refused CASE TEXT: the run failed with TEXT, and not for another
# reason, and nothing changed.
want_refused() {
	if [ "$code" -ne 1 ]; then
		fail "$1" "it exited with $code, want 1: $(said)"
	elif ! grep -qF -- "$2" "$out" || ! grep -qF "nothing was installed (exit 1)" "$out"; then
		fail "$1" "it did not say '$2', but: $(said)"
	elif want_kept "$1" "${bin##*/}"; then
		pass "$1"
	fi
}
# broken CASE V REPO TARBALL COMMAND...: the program of V is installed, and
# COMMAND, which downloads TARBALL of the candidate from REPO, refuses each
# broken release.
broken() {
	b_case=$1 b_old=$2 b_repo=$3 b_tarball=$4
	b_rel=$web/$b_repo/releases/download/v$version
	shift 4
	cp "$b_rel/SHA256SUMS" /root/SHA256SUMS.good
	cp "$b_rel/$b_tarball" /root/tarball.good
	for how in "a wrong checksum" "a missing checksum" "a missing file" "a changed file" "a failed attestation check"; do
		put "$b_old"
		case $how in
		"a wrong checksum")
			sed "s/^[0-9a-f]\{64\}  $b_tarball\$/$(printf '%064d' 0)  $b_tarball/" /root/SHA256SUMS.good >"$b_rel/SHA256SUMS"
			why="the SHA-256 of $b_tarball is not the one in SHA256SUMS"
			;;
		"a missing checksum")
			grep -v " $b_tarball\$" /root/SHA256SUMS.good >"$b_rel/SHA256SUMS" || :
			why="SHA256SUMS has no line for $b_tarball"
			;;
		"a missing file")
			rm -f "$b_rel/$b_tarball"
			why="cannot download https://github.com/$b_repo/releases/download/v$version/$b_tarball"
			;;
		"a changed file")
			printf x >>"$b_rel/$b_tarball"
			why="the SHA-256 of $b_tarball is not the one in SHA256SUMS"
			;;
		"a failed attestation check")
			: >/root/gh-fail
			why="gh attestation verify failed"
			;;
		esac
		run "$@"
		want_refused "$b_case: $how is refused" "$why"
		rm -f /root/gh-fail
		cp /root/SHA256SUMS.good "$b_rel/SHA256SUMS"
		cp /root/tarball.good "$b_rel/$b_tarball"
	done
}

# updates V [--reinstall]: the program of V installs the candidate, and so
# does its install.sh. It refuses each broken release.
updates() {
	old=$1
	shift
	program=$(fact "$old" program)
	repo=$(fact "$old" repository)
	tarball=$(fact "$old" linux_amd64)
	put "$old"
	run "$bin" update "$@" --gh "$gh"
	want_installed "$program $old: $program update${1:+ $1} installs $version" "$version" "$bin"
	put "$old"
	run sh "/work/old/install-$old.sh" --version "$version" --bin-dir "$dir" --gh "$gh" "$@"
	want_installed "$program $old: its install.sh installs $version" "$version" "$bin"
	broken "$program $old" "$old" "$repo" "$tarball" "$bin" update "$@" --gh "$gh"
}

# refuses V NEAREST: the program of V refuses the candidate in each way in
# which its users can meet it. NEAREST is the newest release that it can get.
refuses() {
	old=$1
	program=$(fact "$old" program)
	repo=$(fact "$old" repository)
	tarball=$(fact "$old" linux_amd64)
	bundle=$(fact "$old" bundle)
	gone="cannot download https://github.com/$repo/releases/download/v$version/$tarball"

	# First a case that must work. So the redirect, the server and the fake
	# gh are good, and each case after it is refused for its own reason.
	name="$program $old: $program update --version $2 still works, through the redirect of the renamed repository"
	put "$old"
	run "$bin" update --version "$2" --reinstall --gh "$gh"
	want_installed "$name" "$2" "$bin"
	grep -qF "301 github.com /$repo/" "$log" || fail "$name" "the server did not send $repo to $new_repo"

	for how in "$program update" "$program update --version $version" "its install.sh" "its install.sh --version $version"; do
		put "$old"
		case $how in
		"$program update") run "$bin" update --gh "$gh" ;;
		"$program update "*) run "$bin" update --version "$version" --gh "$gh" ;;
		"its install.sh") run sh "/work/old/install-$old.sh" --bin-dir "$dir" --gh "$gh" ;;
		*) run sh "/work/old/install-$old.sh" --version "$version" --bin-dir "$dir" --gh "$gh" ;;
		esac
		name="$program $old: $how refuses $new_program $version behind the redirect"
		want_refused "$name" "$gone"
		grep -qxF "404 github.com /$new_repo/releases/download/v$version/$tarball" "$log" ||
			fail "$name" "it did not ask the renamed repository for $tarball"
		if [ "$how" = "$program update" ]; then
			echo "    the person reads: $(tail -n 1 "$out")"
		fi
	done

	cp "$moved" /root/moved.good
	: >"$moved"
	put "$old"
	run "$bin" update --gh "$gh"
	want_refused "$program $old: $program update refuses when the old address has no redirect" "cannot ask GitHub for the newest release"
	put "$old"
	run "$bin" update --version "$version" --gh "$gh"
	want_refused "$program $old: $program update --version $version refuses when the old address has no redirect" "$gone"
	cp /root/moved.good "$moved"

	# The files of the candidate under the old names too, with checksums and
	# a bundle. Then the identity is another one, and the tarball holds no
	# program with the old name.
	cp "$new_rel/SHA256SUMS" /root/SHA256SUMS.good
	cp "$new_rel/$new_tarball" "$new_rel/$tarball"
	line=$(cd "$new_rel" && sha256sum "$tarball")
	echo "$line" >>"$new_rel/SHA256SUMS"
	{ cat "$new_rel/$new_bundle" && echo "file $line"; } >"$new_rel/$bundle"
	name="$program $old: $program update refuses the files of $new_program under the old names, as another workflow built them"
	put "$old"
	run "$bin" update --gh "$gh"
	want_refused "$name" "gh attestation verify failed"
	grep -qxF "fake gh: the bundle does not say: repository $repo" "$out" || fail "$name" "it did not ask gh for $repo: $(said)"
	: >/root/gh-pass
	put "$old"
	run "$bin" update --gh "$gh"
	want_refused "$program $old: $program update refuses them also when gh accepts them, as they hold no $program" "cannot take $program out of $tarball"
	rm -f /root/gh-pass "$new_rel/$tarball" "$new_rel/$bundle"
	cp /root/SHA256SUMS.good "$new_rel/SHA256SUMS"
}

# next_to V: the install.sh of the candidate, run by hand, puts the
# candidate next to the program of V, which stays as it is.
next_to() {
	old=$1
	program=$(fact "$old" program)
	identity=$(fact "$old" identity)
	script=/work/old/install-$version.sh
	who="install.sh of $new_program $version next to $program $old"
	broken "$who" "$old" "$new_repo" "$new_tarball" sh "$script" --bin-dir "$dir" --gh "$gh"

	cp "$new_rel/$new_bundle" /root/bundle.good
	sed "s|^identity .*|identity $identity|" /root/bundle.good >"$new_rel/$new_bundle"
	put "$old"
	run sh "$script" --bin-dir "$dir" --gh "$gh"
	want_refused "$who: a file that the workflow of $program built is refused" "gh attestation verify failed"
	cp /root/bundle.good "$new_rel/$new_bundle"

	for how in "" "--version $version"; do
		name="$who${how:+, $how}: it is installed, and $program stays as it was"
		put "$old"
		# $how is two words or none, split on purpose.
		# shellcheck disable=SC2086
		run sh "$script" --bin-dir "$dir" --gh "$gh" $how
		if want_kept "$name" "$program $new_program"; then
			want_installed "$name" "$version" "$dir/$new_program"
		fi
		grep -qF "$new_program setup move --check" "$out" || fail "$name" "it does not name the next step, $new_program setup move --check: $(said)"
	done
	name="$who: then $new_program update works, and $program stays as it was"
	inode=$(stat -c %i "$dir/$new_program") || inode=none # want_kept says it
	run "$dir/$new_program" update --reinstall --gh "$gh"
	if want_kept "$name" "$program $new_program"; then
		want_installed "$name" "$version" "$dir/$new_program"
	fi
	[ "$(stat -c %i "$dir/$new_program" || echo none)" != "$inode" ] || fail "$name" "it did not replace the file"
}

nearest=
for old in "$@"; do
	[ "${old#*:}" = by_hand ] || continue
	nearest=$(printf '%s\n' "${nearest:-0.0.0}" "${old%%:*}" | sort -V | tail -n 1)
done
for old in "$@"; do
	case ${old#*:} in
	update) updates "${old%%:*}" ;;
	by_hand)
		refuses "${old%%:*}" "$nearest"
		next_to "${old%%:*}"
		;;
	*) fail "$old" "the way must be update or by_hand" ;;
	esac
done
# The candidate itself: nobody can leave a release by its own update when
# that does not work.
updates "$version" --reinstall
exit "$failed"
