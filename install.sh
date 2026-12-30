#!/bin/sh
# install.sh installs sealtap from a release on GitHub, or updates it.
#
# Run it as root on the host itself: the broker host, or an agent machine.
# Never run it as the user of the agent: the agent could change what that
# user downloads. docs/setup.md (section 2) shows how to run it, and
# THREAT-MODEL.md (T20) says what it trusts.
#
#   sh install.sh [--version X.Y.Z] [--bin-dir DIR] [--gh PATH] [--reinstall | --notes]
#
# sealtap update runs the copy of this script that is built into sealtap,
# with --bin-dir set to the directory of its own file.
#
# Up to 0.15.x, sealtap had the name nodkey. On a machine with nodkey, this
# script puts sealtap next to it and changes nothing else. Then the person
# runs "sealtap setup move" (docs/setup.md section 13).
#
# It installs nothing unless every check passes:
#   - only root can change the bin directory, the old file, the temporary
#     directory and the gh of --gh (when the script does not run as root,
#     the user who runs it may too);
#   - the SHA-256 of the tarball is the one in SHA256SUMS of the release;
#   - gh attestation verify, with the bundle file of the release, says that
#     the release workflow of code6x/sealtap on main built the tarball, on a
#     runner that GitHub hosts;
#   - the new sealtap says that it is the version asked for. The attestation
#     proves which workflow built a file, not its version, so this check
#     stops an older build that was published under a newer name.
#
# All the work is in functions, and only the last line starts it. So if a
# download through "curl ... | sh" stops in the middle, nothing runs.
#
# Exit codes: 0 done or nothing to do, 1 failure, 64 wrong usage.

set -eu

# The gh that checks the attestation when --gh is not given, and the
# SHA-256 of its tarball for each CPU, and of its zip file for macOS. The
# SHA-256s are the lines of gh_2.102.0_checksums.txt of that release, and
# all four files passed "gh attestation verify --repo cli/cli", the
# tarballs on 2026-10-17 and the zip files on 2026-12-27. Change the version
# and all SHA-256s together, and check them in the same way.
gh_version=2.102.0
gh_sha256_amd64=bb766f710eef8ede859c18578c72c327597cd4c8a85b06001b1f3843c6019386
gh_sha256_arm64=7862c86c72f43df3a2d93ddde6f473285b4e2af61b494849846827e513ef6484
gh_sha256_macos_amd64=b245f24eb2bf5f75b426b4c26da3651a107f8d5b6f4fddfbfccc5679041378b3
gh_sha256_macos_arm64=da922c20d1792e5b2cbf375593d7a658acf034c12c84e007e71c76ef959c337e

# The oldest gh that --gh may name. Older versions have known bugs in
# gh attestation verify (GHSA-fgw4-v983-mgp8, GHSA-8xvp-7hj6-mcj9). Newer
# advisories (GHSA-mm27-mwq9-fr5g, GHSA-wjmr-j3rp-mh2g, GHSA-4mq3-hpgx-9cx8)
# are about --signer-repo, --signer-workflow and --source-ref only, which
# this script does not use.
gh_min_version=2.93.0

repo=code6x/sealtap

# The first release with the name sealtap. The files of the releases before
# it have the old name, and another workflow identity.
first_version=0.16.0

# Only the release workflow on main may have built the tarball. This is
# the identity of docs/releasing.md, "Verify a download".
cert_identity=https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main

# As root, the script runs only the programs of these directories.
root_path=/usr/sbin:/usr/bin:/sbin:/bin

# Size limits of the downloads, in bytes. An older curl checks only the
# size that the server announces.
max_small=1048576 # 1 MiB: the answer of the API, SHA256SUMS, the bundle
max_big=67108864  # 64 MiB: the tarballs of sealtap and of gh

usage() {
	cat <<EOF
Usage: sh install.sh [--version X.Y.Z] [--bin-dir DIR] [--gh PATH] [--reinstall | --notes]

Install sealtap from a release on GitHub, or update it. Run it as root on
the host itself: the broker host or an agent machine, with Linux or macOS.
Never run it as the user of the agent.

  --version X.Y.Z  install this version, also one that is older than the
                   installed one (default: the newest release)
  --bin-dir DIR    install sealtap as DIR/sealtap (default /usr/local/bin)
  --gh PATH        check the attestation with this gh, $gh_min_version or newer,
                   which only root can change (default: download gh
                   $gh_version and check its SHA-256)
  --reinstall      install also when this version is installed already
  --notes          check the release in the same way, but install nothing:
                   run the new, checked sealtap to print its changes since
                   the installed version
  --help           print this help

Before it installs anything, it checks the SHA-256 and the build
attestation of the release, and the version of the new sealtap. It
restarts nothing.

Exit codes: 0 done or nothing to do, 1 failure, 64 wrong usage.
EOF
}

# say prints a line for the person.
say() {
	printf '%s\n' "$*"
}

# die prints the last line of a failed run, in the form of the other
# sealtap commands (DESIGN.md section 15), and exits with 1. The old file
# is replaced only in the very last step, so nothing is installed then.
die() {
	printf 'sealtap: %s; nothing was installed (exit 1)\n' "$*" >&2
	exit 1
}

# usage_error prints the usage, and the last line says why the usage is
# wrong. It exits with 64.
usage_error() {
	usage >&2
	printf 'sealtap: %s (exit 64)\n' "$*" >&2
	exit 64
}

# cleanup removes the temporary directory and a new file that was not
# renamed yet (step 11). It runs at every exit, also after a failure. It
# must return 0: under set -e, a failed trap would change the exit code.
cleanup() {
	if [ -n "$tmp_target" ]; then
		rm -f "$tmp_target" || :
	fi
	if [ -n "$tmp" ]; then
		rm -rf "$tmp" || :
	fi
	return 0
}

# clean_env removes the variables that change what the programs of the
# script do in a way that is not safe here, sets LC_ALL=C, and sets uid.
# As root, PATH becomes root_path, so that only the programs of the system
# run. The variables:
#   - TAR_OPTIONS: options for tar, such as --to-command or
#     --checkpoint-action=exec, which run commands as root;
#   - GZIP: options for gzip;
#   - POSIXLY_CORRECT: changes how the GNU programs read their arguments;
#   - CURL_HOME: where curl finds .curlrc (download gives curl -q too);
#   - CURL_CA_BUNDLE, SSL_CERT_FILE, SSL_CERT_DIR: the TLS certificates
#     that curl and gh trust;
#   - SSLKEYLOGFILE: a file that curl writes the TLS keys to;
#   - OPENSSL_CONF, OPENSSL_MODULES, OPENSSL_ENGINES: the config of
#     OpenSSL, which curl reads at its start, and the places of the
#     modules it loads. A config can name any library to load as a
#     provider;
#   - LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, GCONV_PATH, and the DYLD_
#     names of macOS: code that each program loads;
#   - PERL5LIB, PERLLIB, PERL5OPT, PERL5DB, PERLIO, PERL_UNICODE: code that shasum of macOS
#     loads, which is a Perl program, and how it reads bytes;
#   - UNZIP, UNZIPOPT, ZIPINFO, ZIPINFOOPT: options for unzip;
#   - CDPATH and IFS: how cd finds a directory and how the shell splits
#     words.
# The shell that runs the script got them too, so sealtap update starts
# it with a fixed environment (DESIGN.md section 15).
clean_env() {
	unset TAR_OPTIONS GZIP POSIXLY_CORRECT CURL_HOME CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR \
		SSLKEYLOGFILE OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES \
		LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT GCONV_PATH CDPATH IFS \
		DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH \
		DYLD_FALLBACK_LIBRARY_PATH DYLD_FALLBACK_FRAMEWORK_PATH DYLD_VERSIONED_LIBRARY_PATH \
		DYLD_VERSIONED_FRAMEWORK_PATH DYLD_ROOT_PATH DYLD_PRINT_TO_FILE \
		PERL5LIB PERLLIB PERL5OPT PERL5DB PERLIO PERL_UNICODE UNZIP UNZIPOPT ZIPINFO ZIPINFOOPT
	LC_ALL=C
	export LC_ALL
	uid=$(
		PATH=$root_path
		export PATH
		id -u
	) || die "cannot run id -u"
	case $uid in
	'' | *[!0-9]*) die "id -u does not print a user ID" ;;
	esac
	owners=root
	if [ "$uid" = 0 ]; then
		PATH=$root_path
		export PATH
	else
		owners="root or user $uid"
	fi
}

# is_number reports whether $1 is a number of at most 9 digits, without a
# leading zero.
is_number() {
	case $1 in
	0) return 0 ;;
	'' | 0* | *[!0-9]* | ??????????*) return 1 ;;
	esac
	return 0
}

# is_version reports whether $1 is a version X.Y.Z: three numbers, and
# nothing else.
is_version() {
	case $1 in
	*.*.*.* | *[!0-9.]*) return 1 ;;
	*.*.*) ;;
	*) return 1 ;;
	esac
	v_rest=${1#*.}
	is_number "${1%%.*}" && is_number "${v_rest%%.*}" && is_number "${v_rest#*.}"
}

# compare_versions sets cmp to -1, 0 or 1 when the version $1 is older
# than, the same as, or newer than the version $2. Both must pass
# is_version, so each part is a small number.
compare_versions() {
	cmp_a=$1
	cmp_b=$2
	cmp=0
	for _ in 1 2 3; do
		if [ "${cmp_a%%.*}" -lt "${cmp_b%%.*}" ]; then
			cmp=-1
			return 0
		fi
		if [ "${cmp_a%%.*}" -gt "${cmp_b%%.*}" ]; then
			cmp=1
			return 0
		fi
		cmp_a=${cmp_a#*.}
		cmp_b=${cmp_b#*.}
	done
}

# real_dir sets real to the path of the directory $1 without links, . or
# .. in it. The script then uses this path, so a link that someone changes
# later does not matter.
real_dir() {
	real=$(cd -P -- "$1" && pwd -P) || die "cannot find the directory $1"
}

# check_entry checks that only $owners can change the path $1: its owner
# must be one of them, and group and others must not be able to write to
# it. With $2 "shared", a directory may let them write when it has the
# sticky bit, as /tmp does: then they cannot rename or remove what is not
# theirs in it. On macOS, check_acl checks its access list too.
check_entry() {
	if [ "$platform" = darwin ]; then
		check_volume "$1" # first: elsewhere the owner means nothing
		ce_stat=$(stat -f '%u %Mp%Lp' "$1") || die "cannot read the owner and the mode of $1"
	else
		ce_stat=$(stat -c '%u %a' "$1") || die "cannot read the owner and the mode of $1"
	fi
	ce_owner=${ce_stat%% *}
	ce_mode=${ce_stat#* }
	case $ce_owner$ce_mode in
	'' | *[!0-9]*) die "cannot read the owner and the mode of $1" ;;
	esac
	if [ "$ce_owner" != 0 ] && [ "$ce_owner" != "$uid" ]; then
		die "$1 is owned by user $ce_owner; it must be owned by $owners$dir_fix"
	fi
	if [ "$((0$ce_mode & 022))" != 0 ]; then
		if [ "$2" != shared ] || [ ! -d "$1" ] || [ "$((0$ce_mode & 01000))" = 0 ]; then
			die "group or others can write to $1; only $owners may$dir_fix"
		fi
	fi
	if [ "$platform" = darwin ]; then
		check_acl "$1"
	fi
}

# check_volume checks on macOS that the owner of the path $1 means something:
# its volume must be apfs or hfs, and not ignore owners, as external disks
# often do. There every user is the owner of each file. df names the device,
# and mount prints a line "DEVICE on DIRECTORY (apfs, local, ...)" for it.
# DIRECTORY can hold " (" too, so only what comes after the last one counts. A
# line break in it would cut the line, so such a path is refused.
check_volume() {
	case $1 in *'
'*) die "the path that begins with ${1%%'
'*} has a line break in it; use a directory without one" ;;
	esac
	cv_dev=$(df -P "$1" | sed -n '2s/[[:space:]].*//p') || die "cannot find the volume of $1"
	cv_mounts=$(mount) || die "cannot list the volumes"
	cv_line=$(printf '%s\n' "$cv_mounts" | awk -v dev="$cv_dev" '$1 == dev && $2 == "on"')
	case $cv_line in
	*" ("*noowners*) die "$1 is on a volume that ignores the owners of files; use a directory on the disk of the system" ;;
	esac
	case ${cv_line##*" ("} in
	"apfs, "*")" | "hfs, "*")") ;;
	*) die "$1 is not on a volume of the type apfs or hfs; use a directory on the disk of the system" ;;
	esac
}

# check_acl checks the access list (ACL) of the path $1 on macOS, which the
# mode does not show. After the line of the file, ls -e prints each entry as
# " 0: group:everyone deny delete". Only entries that deny pass, such as this
# one, which macOS puts on home directories. Any other line fails, also the
# second line of a path with a line break.
check_acl() {
	ca_out=$(ls -lde "$1") || die "cannot read the access control list (ACL) of $1"
	# No here-document: some shells put it into a file in TMPDIR, which is not
	# checked yet.
	ca_nl='
'
	ca_rest=$ca_out$ca_nl
	ca_rest=${ca_rest#*"$ca_nl"}
	while [ -n "$ca_rest" ]; do
		ca_line=${ca_rest%%"$ca_nl"*}
		ca_rest=${ca_rest#*"$ca_nl"}
		case $ca_line in
		*" allow "*) ;;
		" "[0-9]*": "*" deny "*) continue ;;
		esac
		die "$1 has an access control list (ACL) that gives someone access; see it with ls -lde, and remove it with chmod -N"
	done
}

# check_tree checks the absolute path $1 as check_entry does, with $2, and
# each directory above it, up to /, as shared. $1 must have no link, . or
# .. in it (real_dir).
check_tree() {
	ct_path=$1
	check_entry "$ct_path" "$2"
	while [ "$ct_path" != / ]; do
		ct_path=${ct_path%/*}
		if [ -z "$ct_path" ]; then
			ct_path=/
		fi
		check_entry "$ct_path" shared
	done
}

# parse_args reads the arguments into want_version, bin_dir, gh and
# reinstall.
parse_args() {
	while [ "$#" -gt 0 ]; do
		case $1 in
		--version)
			if [ "$#" -lt 2 ]; then
				usage_error "--version needs a version, such as 0.17.0"
			fi
			if ! is_version "$2"; then
				usage_error "--version must be X.Y.Z, such as 0.17.0"
			fi
			want_version=$2
			shift 2
			;;
		--bin-dir)
			if [ "$#" -lt 2 ]; then
				usage_error "--bin-dir needs a directory"
			fi
			bin_dir=$2
			shift 2
			;;
		--gh)
			if [ "$#" -lt 2 ]; then
				usage_error "--gh needs the path of gh"
			fi
			gh=$2
			shift 2
			;;
		--reinstall)
			reinstall=1
			shift
			;;
		--notes)
			notes=1
			shift
			;;
		--help | -h)
			usage
			exit 0
			;;
		*)
			usage_error "unknown argument: $1"
			;;
		esac
	done
	if [ -n "$reinstall" ] && [ -n "$notes" ]; then
		usage_error "--notes installs nothing, so it does not go with --reinstall"
	fi
	case $bin_dir in
	/*) ;;
	*) usage_error "--bin-dir must be an absolute path" ;;
	esac
	case $gh in
	'' | /*) ;;
	*) usage_error "--gh must be an absolute path" ;;
	esac
}

# check_platform checks that this is Linux or macOS on amd64 or arm64
# (step 1). It sets platform and arch, as in the names of the files of
# sealtap, and the file of gh for them.
check_platform() {
	os=$(uname -s) || die "cannot run uname -s"
	case $os in
	Linux) platform=linux ;;
	Darwin)
		platform=darwin
		dir_fix="; if another program needs it so, such as Homebrew, make a directory for sealtap as root, such as /opt/sealtap/bin (docs/setup.md section 11, On a Mac)"
		;;
	*) die "sealtap runs on Linux, and its client on macOS, and this is $os" ;;
	esac
	machine=$(uname -m) || die "cannot run uname -m"
	case $machine in
	x86_64 | amd64)
		arch=amd64
		gh_sha256=$gh_sha256_amd64
		;;
	aarch64 | arm64)
		arch=arm64
		gh_sha256=$gh_sha256_arm64
		;;
	*)
		die "sealtap has releases for amd64 and arm64 only, and this machine is $machine"
		;;
	esac
	gh_name=gh_${gh_version}_linux_${arch}
	gh_file=$gh_name.tar.gz
	if [ "$platform" = darwin ]; then
		gh_name=gh_${gh_version}_macOS_${arch}
		gh_file=$gh_name.zip
		case $arch in
		amd64) gh_sha256=$gh_sha256_macos_amd64 ;;
		*) gh_sha256=$gh_sha256_macos_arm64 ;;
		esac
	fi
}

# check_paths checks, before anything is downloaded, the places that the
# script runs programs from and writes to: the bin directory, the old
# file, and the gh of --gh. The script runs the old file and the gh, and
# as root it must not run a file that another user can change. A link as
# the old file or as the gh is refused: name the file itself.
check_paths() {
	if [ ! -d "$bin_dir" ]; then
		die "$bin_dir is not a directory${dir_fix:+; make it as root with mkdir -p}"
	fi
	real_dir "$bin_dir"
	bin_dir=$real
	check_tree "$bin_dir" own
	dir_fix=
	if [ ! -w "$bin_dir" ]; then
		die "cannot write to $bin_dir; run this as root"
	fi
	target=$bin_dir/sealtap
	if [ -L "$target" ]; then
		die "$target is a link; the script replaces only a file"
	fi
	if [ -e "$target" ]; then
		if [ ! -f "$target" ]; then
			die "$target is not a file"
		fi
		check_entry "$target" own
	fi
	if [ -n "$gh" ]; then
		if [ -L "$gh" ] || [ ! -f "$gh" ] || [ ! -x "$gh" ]; then
			die "--gh $gh is not a program file; name the file itself, not a link"
		fi
		gh_dir=${gh%/*}
		real_dir "${gh_dir:-/}"
		gh=${real%/}/${gh##*/}
		check_tree "$gh" own
	fi
}

# make_tmp makes the private temporary directory in TMPDIR, or /tmp:
# mktemp gives it mode 0700. TMPDIR, and each directory above it, must be
# safe as check_tree says: else another user could swap a checked file in
# it for another one. The trap of main removes the directory. It also sets
# tmp_fix, the advice when programs cannot run there.
make_tmp() {
	root_home=/root
	if [ "$platform" = darwin ]; then
		root_home=/var/root
	fi
	# sealtap update runs this script as sealtap-install, always with /tmp:
	# it passes no TMPDIR on (DESIGN.md section 15).
	if [ "$0" = sealtap-install ]; then
		tmp_fix="run install.sh as root with TMPDIR set to a directory that only root can write, such as $root_home, as sealtap update always uses /tmp"
	else
		tmp_fix="set TMPDIR to a directory that only root can write, such as $root_home"
	fi
	# On macOS, TMPDIR of a user is a directory of that user, and a root
	# shell can still have it.
	if [ "$platform" = darwin ]; then
		dir_fix="; $tmp_fix"
	fi
	real_dir "${TMPDIR:-/tmp}"
	tmp_parent=$real
	check_tree "$tmp_parent" shared
	dir_fix=
	tmp=$(mktemp -d "$tmp_parent/sealtap-install.XXXXXXXX") || die "cannot make a temporary directory in $tmp_parent"
	mkdir "$tmp/home" "$tmp/gh" "$tmp/new" || die "cannot make directories in $tmp"
}

# download gets the URL $1 into the file $2, at most $3 bytes: HTTPS only,
# also after a redirect, with TLS 1.2 or newer, with retries and a time
# limit. An HTTP error is a failure. -q comes first, so curl reads no
# .curlrc.
download() {
	curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
		--retry 3 --connect-timeout 30 --max-time 600 --max-filesize "$3" --output "$2" "$1" </dev/null
}

# sha256_of sets file_sha256 to the SHA-256 of the file $1, in hex.
sha256_of() {
	if [ "$platform" = darwin ]; then
		file_sha256=$(shasum -b -a 256 <"$1") || die "cannot compute the SHA-256 of $1"
	else
		file_sha256=$(sha256sum <"$1") || die "cannot compute the SHA-256 of $1"
	fi
	file_sha256=${file_sha256%% *}
}

# run_gh runs gh with no login and an empty config: no token and no host
# from the environment, and the home, the config and the XDG directories
# in the temporary directory. It turns off the update notices, the prompts
# and the telemetry of gh.
run_gh() {
	(
		unset GH_TOKEN GITHUB_TOKEN GH_HOST GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN
		HOME=$tmp/home
		GH_CONFIG_DIR=$tmp/home/.config/gh
		XDG_CONFIG_HOME=$tmp/home/.config
		XDG_CACHE_HOME=$tmp/home/.cache
		XDG_DATA_HOME=$tmp/home/.local/share
		XDG_STATE_HOME=$tmp/home/.local/state
		GH_NO_UPDATE_NOTIFIER=1
		GH_NO_EXTENSION_UPDATE_NOTIFIER=1
		GH_PROMPT_DISABLED=1
		GH_TELEMETRY=false
		export HOME GH_CONFIG_DIR XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME \
			GH_NO_UPDATE_NOTIFIER GH_NO_EXTENSION_UPDATE_NOTIFIER GH_PROMPT_DISABLED GH_TELEMETRY
		exec "$gh" "$@" </dev/null
	)
}

# choose_version sets version: the one of --version, or the newest release
# (step 2). GitHub must name the newest release as vX.Y.Z.
choose_version() {
	if [ -n "$want_version" ]; then
		version=$want_version
		compare_versions "$version" "$first_version"
		if [ "$cmp" = -1 ]; then
			if [ "$platform" = darwin ]; then
				die "there is no sealtap $version: before $first_version, sealtap was nodkey, which had no release for macOS; leave out --version to install the newest release"
			fi
			die "there is no sealtap $version: before $first_version, sealtap was nodkey, and its releases have files with other names, which this script does not install; give --version $first_version or newer"
		fi
		return 0
	fi
	say "Asking GitHub for the newest release of sealtap."
	download "https://api.github.com/repos/$repo/releases/latest" "$tmp/latest.json" "$max_small" ||
		die "cannot ask GitHub for the newest release"
	tag=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/latest.json") ||
		die "cannot read the answer of GitHub"
	version=${tag#v}
	if [ "v$version" != "$tag" ] || ! is_version "$version"; then
		die "GitHub does not name the newest release in the form vX.Y.Z"
	fi
	compare_versions "$version" "$first_version"
	if [ "$cmp" = -1 ]; then
		die "the newest release on GitHub is $version, and there is no sealtap before $first_version: it was nodkey then; run this again when $first_version is out"
	fi
}

# check_installed reads the version of the installed sealtap, and stops
# when there is nothing to do (step 3). A build from the source says
# "sealtap dev" or a commit: its version is unknown, and any version
# replaces it. Only the text that the installed file prints counts here:
# the installed file is not checked.
check_installed() {
	installed=
	replaces=
	if [ -e "$target" ]; then
		replaces=1
	fi
	if [ -f "$target" ] && [ -x "$target" ]; then
		installed_out=$("$target" version </dev/null 2>/dev/null) || installed_out=
		installed=${installed_out#sealtap }
		if [ "sealtap $installed" != "$installed_out" ] || ! is_version "$installed"; then
			installed=
		fi
	fi
	if [ -n "$notes" ]; then
		check_installed_notes
		return 0
	fi
	if [ -z "$installed" ]; then
		if [ -e "$target" ]; then
			say "$target has an unknown version. sealtap $version will replace it."
		else
			say "Installing sealtap $version as $target."
		fi
		return 0
	fi
	compare_versions "$version" "$installed"
	case $cmp in
	0)
		if [ -z "$reinstall" ]; then
			say "$target says that it is sealtap $version already. Nothing to do."
			say "This did not check the installed file. To replace it with a checked copy, run this again with --reinstall."
			print_move || :
			exit 0
		fi
		say "Installing sealtap $version again as $target, as --reinstall asks."
		;;
	1)
		say "Updating $target from sealtap $installed to sealtap $version."
		;;
	*)
		if [ -z "$want_version" ]; then
			say "$target says that it is sealtap $installed, which is newer than $version, the newest release. Nothing to do."
			say "This did not check the installed file. To install $version anyway, run this again with --version $version."
			exit 0
		fi
		say "Replacing sealtap $installed with the older sealtap $version, as --version asks."
		;;
	esac
}

# check_installed_notes is check_installed for --notes. The changes are
# those after the installed version, so it must be known, and older than
# the release.
check_installed_notes() {
	if [ -z "$installed" ]; then
		die "$target has an unknown version, so it is not known which changes are new"
	fi
	compare_versions "$version" "$installed"
	if [ "$cmp" != 1 ]; then
		say "$target says that it is sealtap $installed, and sealtap $version is not newer. No changes to show."
		exit 0
	fi
	say "Checking sealtap $version to print its changes since sealtap $installed. This installs nothing."
}

# download_release gets the tarball for this machine, SHA256SUMS and the
# bundle of the build attestation (step 4). On macOS it gets SHA256SUMS
# first, and stops when the release has no file for macOS: 0.16.0, before
# the client ran there, has none.
download_release() {
	tarball=sealtap_${version}_${platform}_${arch}.tar.gz
	bundle=sealtap_${version}.sigstore.json
	base=https://github.com/$repo/releases/download/v$version
	if [ "$platform" = darwin ]; then
		download "$base/SHA256SUMS" "$tmp/SHA256SUMS" "$max_small" || die "cannot download $base/SHA256SUMS"
		if ! awk -v name="$tarball" '$2 == name || $2 == "*" name { found = 1 } END { exit !found }' "$tmp/SHA256SUMS"; then
			die "sealtap $version has no file for macOS on $arch; use a newer release, when there is one (docs/setup.md section 11, On a Mac)"
		fi
	fi
	say "Downloading $tarball, SHA256SUMS and $bundle."
	download "$base/$tarball" "$tmp/$tarball" "$max_big" || die "cannot download $base/$tarball"
	if [ "$platform" != darwin ]; then
		download "$base/SHA256SUMS" "$tmp/SHA256SUMS" "$max_small" || die "cannot download $base/SHA256SUMS"
	fi
	download "$base/$bundle" "$tmp/$bundle" "$max_small" ||
		die "cannot download $base/$bundle (see docs/setup.md section 2)"
}

# check_sha256 checks the SHA-256 of the tarball against its own line in
# SHA256SUMS (step 5). It finds a broken download early. It proves
# nothing about who built the file: whoever can publish a release can
# publish its SHA256SUMS too. The attestation proves that.
check_sha256() {
	want=
	while read -r line_sum line_name || [ -n "$line_sum" ]; do
		if [ "$line_name" = "$tarball" ] || [ "$line_name" = "*$tarball" ]; then
			if [ -n "$want" ]; then
				die "SHA256SUMS has more than one line for $tarball"
			fi
			want=$line_sum
		fi
	done <"$tmp/SHA256SUMS"
	if [ -z "$want" ]; then
		die "SHA256SUMS has no line for $tarball"
	fi
	sha256_of "$tmp/$tarball"
	if [ "$file_sha256" != "$want" ]; then
		die "the SHA-256 of $tarball is not the one in SHA256SUMS"
	fi
}

# get_gh sets gh to the gh that checks the attestation (step 6): the one
# of --gh, which check_paths checked, or gh $gh_version, downloaded and
# checked against the SHA-256 in this script. It must be $gh_min_version
# or newer: the first line of gh --version must be "gh version X.Y.Z",
# then a space or nothing, so a version such as 2.93.0-rc.1 does not
# count.
get_gh() {
	gh_hint=
	if [ -z "$gh" ]; then
		gh_hint=" (if programs cannot run in $tmp_parent, use --gh, or $tmp_fix)"
		say "Downloading gh $gh_version to check the attestation."
		download "https://github.com/cli/cli/releases/download/v$gh_version/$gh_file" "$tmp/$gh_file" "$max_big" ||
			die "cannot download $gh_file"
		sha256_of "$tmp/$gh_file"
		if [ "$file_sha256" != "$gh_sha256" ]; then
			die "the SHA-256 of $gh_file is not the one in this script"
		fi
		if [ "$platform" = darwin ]; then
			unzip -q "$tmp/$gh_file" "$gh_name/bin/gh" -d "$tmp/gh" </dev/null || die "cannot take gh out of $gh_file"
		else
			tar --no-same-owner -xzf "$tmp/$gh_file" -C "$tmp/gh" "$gh_name/bin/gh" </dev/null ||
				die "cannot take gh out of $gh_file"
		fi
		gh=$tmp/gh/$gh_name/bin/gh
		if [ ! -f "$gh" ] || [ ! -x "$gh" ]; then
			die "$gh_file holds no program gh"
		fi
	fi
	if ! gh_out=$(run_gh --version); then
		die "cannot run $gh --version$gh_hint"
	fi
	case $gh_out in
	"gh version "*) gh_have=${gh_out#gh version } ;;
	*) gh_have= ;;
	esac
	gh_have=${gh_have%%[[:space:]]*}
	if ! is_version "$gh_have"; then
		die "cannot tell the version of $gh; it must be gh $gh_min_version or newer"
	fi
	compare_versions "$gh_have" "$gh_min_version"
	if [ "$cmp" = -1 ]; then
		die "$gh is gh $gh_have; it must be gh $gh_min_version or newer"
	fi
}

# verify_attestation checks the build attestation of the tarball with the
# bundle of the release (step 7). It proves that the release workflow of
# code6x/sealtap on main built this exact file, on a runner that GitHub
# hosts. With --bundle, gh needs no login. It gets the trusted root of
# Sigstore online.
verify_attestation() {
	say "Checking the build attestation of $tarball with gh $gh_have."
	if ! run_gh attestation verify "$tmp/$tarball" --bundle "$tmp/$bundle" \
		--repo "$repo" --cert-identity "$cert_identity" --deny-self-hosted-runners; then
		die "gh attestation verify failed, so it is not proven that the release workflow built $tarball"
	fi
	say "The attestation is valid: the release workflow of $repo on main built this file."
}

# unpack takes only the file sealtap out of the tarball (step 8).
unpack() {
	tar --no-same-owner -xzf "$tmp/$tarball" -C "$tmp/new" sealtap </dev/null ||
		die "cannot take sealtap out of $tarball"
	if [ ! -f "$tmp/new/sealtap" ] || [ -L "$tmp/new/sealtap" ]; then
		die "$tarball holds no file sealtap"
	fi
}

# show_notes runs the new sealtap from the temporary directory, after all
# the checks, to print its changes since the installed version (--notes).
# It checks first that the new sealtap says it is sealtap $version, as
# install_new does. It installs nothing.
show_notes() {
	chmod 0700 "$tmp/new/sealtap" || die "cannot make the new sealtap a program"
	new_out=$("$tmp/new/sealtap" version </dev/null) || die "the new sealtap does not run (if programs cannot run in $tmp_parent, $tmp_fix)"
	if [ "$new_out" != "sealtap $version" ]; then
		die "the new sealtap does not say that it is sealtap $version"
	fi
	say "The checked sealtap $version says what is new:"
	say ""
	"$tmp/new/sealtap" changes --since "$installed" </dev/null ||
		die "the new sealtap cannot print its changes; read the release notes: https://github.com/$repo/releases/tag/v$version"
	say ""
	if [ -n "$want_version" ]; then
		say "Nothing was installed. To install it, run as root (docs/setup.md section 2): sealtap update --version $version"
	else
		say "Nothing was installed. To install it, run as root (docs/setup.md section 2): sealtap update"
	fi
}

# print_changes runs the new file to print its changes since the old
# version, after an update to a newer version. A failure here does not
# fail the update: the new file is in place already.
print_changes() {
	if [ -z "$installed" ]; then
		return 0
	fi
	compare_versions "$version" "$installed"
	if [ "$cmp" != 1 ]; then
		return 0
	fi
	say "What is new since sealtap $installed:"
	say ""
	if ! "$target" changes --since "$installed" </dev/null; then
		say "The new sealtap cannot print its changes. Read the release notes: https://github.com/$repo/releases/tag/v$version"
	fi
	say ""
}

# install_new copies the new sealtap into the directory of the old one,
# under a new name, and checks that it says it is sealtap $version, and
# nothing else (step 8). Then it renames it over the old file (step 9). A
# rename in one directory replaces the file in one step: whoever starts
# sealtap gets the old file or the new one, never a part of one. The new
# file runs from the bin directory, so a temporary directory that does
# not allow programs to run does not matter here.
install_new() {
	tmp_target=$(mktemp "$bin_dir/.sealtap.XXXXXXXX") || die "cannot make a new file in $bin_dir"
	install -m 0755 "$tmp/new/sealtap" "$tmp_target" || die "cannot copy sealtap into $bin_dir"
	if [ "$uid" = 0 ]; then
		chown 0:0 "$tmp_target" || die "cannot make $tmp_target owned by root"
	fi
	new_out=$("$tmp_target" version </dev/null) || die "the new sealtap does not run"
	if [ "$new_out" != "sealtap $version" ]; then
		die "the new sealtap does not say that it is sealtap $version"
	fi
	mv -f "$tmp_target" "$target" || die "cannot rename the new file to $target"
	tmp_target=
}

# print_move says the next step on a machine that still has nodkey, the
# name of sealtap up to 0.15.x: a file, not the link that sealtap setup
# move leaves. It fails when there is none, and on macOS: nodkey had no
# release for it, and sealtap setup move runs on Linux only.
print_move() {
	if [ "$platform" = darwin ] || [ -L "$bin_dir/nodkey" ] || [ ! -f "$bin_dir/nodkey" ]; then
		return 1
	fi
	say "This machine still has nodkey, the old name of sealtap: $bin_dir/nodkey. This script did not change it"
	say "or anything that it set up, so it goes on as before."
	say "Next step, as root: sealtap setup move --check"
	say "  It changes nothing. It says what the move to sealtap would do on this machine, and what stands in"
	say "  its way (docs/setup.md section 13, \"From nodkey to sealtap\")."
}

# print_restart prints what the new file says, and what to restart
# (step 10). It restarts nothing.
print_restart() {
	if done_out=$("$target" version </dev/null); then
		say "Done. $target version says: $done_out"
	fi
	if [ "$platform" = darwin ]; then
		say "Restart each sealtap ssh-agent that still runs the old version (docs/setup.md section 11, On a Mac);"
		say "this script restarts nothing."
		return 0
	fi
	# A sealtap that was here before can run already, next to nodkey.
	if print_move && [ -z "$replaces" ]; then
		return 0
	fi
	say "Restart what still runs the old version; this script restarts nothing:"
	say "  - on the broker host, the broker: systemctl restart sealtap"
	say "    A restart ends the grants of an Approve tap. Before it, compare the example unit of"
	say "    the new version with yours (docs/setup.md section 13)."
	say "  - on each agent machine, each sealtap ssh-agent."
}

main() {
	bin_dir=/usr/local/bin
	want_version=
	gh=
	reinstall=
	notes=
	tmp=
	tmp_target=
	platform=
	dir_fix=
	trap cleanup EXIT
	# A signal ends the script through exit, so the EXIT trap runs too.
	trap 'exit 1' HUP INT PIPE TERM

	clean_env
	parse_args "$@"
	check_platform
	check_paths
	make_tmp
	choose_version
	check_installed
	download_release
	check_sha256
	get_gh
	verify_attestation
	unpack
	if [ -n "$notes" ]; then
		show_notes
		return 0
	fi
	install_new
	print_changes
	print_restart
}

main "$@"
