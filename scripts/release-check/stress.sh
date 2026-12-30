#!/bin/sh
# stress.sh is check 7 of the Release check workflow (docs/releasing.md):
# all tests, many times, with several CPU counts.
#
#   go test -race -count=5 -cpu 1,2,4 ./...
#
# One job needs too long for it. So the table below divides the tests into
# parts, and the workflow runs each part in a job of its own, all at the
# same time. Each test is in exactly one part.
#
#   sh scripts/release-check/stress.sh parts       the names of the parts
#   sh scripts/release-check/stress.sh list PART   the tests of one part
#   sh scripts/release-check/stress.sh run PART    runs one part
#
# Run it at the root of the repository, on Linux. It needs go, jq, Python 3
# and what the tests need. "run" prints the whole output of each test that
# fails. Then it checks that each test of the part has all its results, so
# a test that did not run is an error too (stress-events.py). It exits with
# 1 when something failed, and with 2 when the part cannot run.
#
# A line of the table is PART PACKAGE TEST:
#   - PACKAGE TestX    this one test;
#   - PACKAGE TestX*   the tests whose name begins so, but not those that a
#                      longer line fits;
#   - PACKAGE *        all other tests of this package;
#   - * *              all packages that have no line.
# So a new test and a new package are always in a part. When a part gets
# too slow, give its slowest tests to another part: "run" prints them at
# the end. A new part must also be in .github/workflows/release-check.yml;
# a test checks that (scripts_linux_test.go).
table='
setup-1 ./internal/setup TestMoveTwoStops
setup-2 ./internal/setup TestMoveBackStops
setup-2 ./internal/setup TestMoveStops
setup-2 ./internal/setup TestMoveRepairIsWeaker
setup-3 ./internal/setup TestMoveRepair
setup-3 ./internal/setup TestMoveRole
setup-3 ./internal/setup TestMoveProgramFails
setup-3 ./internal/setup TestMovePowerCut
setup-3 ./internal/setup TestMoveOpenPort
setup-3 ./internal/setup TestMoveChangedByAPerson
setup-4 ./internal/setup *
pullgate-host ./ TestPullgateHost*
pullgate-host ./ TestMoveHost*
pullgate ./ TestPullgate*
root ./ TestPullgateHostUnitData*
root ./ *
cmd-broker ./cmd/sealtap TestBroker*
cmd ./cmd/sealtap *
rest * *
'

COUNT=5
CPUS=1,2,4
# The results of one test: COUNT for each of the CPUS. An example runs only
# once, whatever -count and -cpu say (go help testflag).
RESULTS=15
# The limit of go test for one package. The job has a longer one
# (timeout-minutes), so that the evidence of a test that hangs is not lost,
# also when its package begins late in the part.
TIMEOUT=45m

set -eu

die() {
	echo "stress.sh: $* (exit 2)" >&2
	exit 2
}

parts() {
	printf '%s\n' "$table" | awk 'NF && !seen[$1]++ { print $1 }'
}

# choose PART reads lines "PACKAGE" or "PACKAGE TEST", and prints those of
# the part. For a line "PACKAGE", these are all packages that can have a
# test of the part.
choose() {
	LC_ALL=C table="$table" awk -v part="$1" '
		function fail(text) {
			print "stress.sh: " text "; correct the table in scripts/release-check/stress.sh (exit 2)" >"/dev/stderr"
			failed = 1
			exit 2
		}
		BEGIN {
			n = split(ENVIRON["table"], lines, "\n")
			for (i = 1; i <= n; i++) {
				if (lines[i] == "") continue
				if (split(lines[i], f, " ") != 3) fail("the line \"" lines[i] "\" of the table is not PART PACKAGE TEST")
				if ((f[2], f[3]) in owner) fail("the table has two lines for " f[2] " " f[3])
				owner[f[2], f[3]] = f[1]
				named[f[2]] = 1
				has[f[1], f[2]] = 1
			}
			for (p in named)
				if (!((p, "*") in owner)) fail("the table has no line \"PART " p " *\" for the other tests of " p)
			if (!(("*", "*") in owner)) fail("the table has no line \"PART * *\" for the other packages")
		}
		NF == 1 {
			if ($1 in named ? (part, $1) in has : owner["*", "*"] == part) print
			next
		}
		{
			p = $1 in named ? $1 : "*"
			name = p == "*" ? "*" : $2
			# From the whole name to the empty one: the longest line counts.
			for (i = length(name); !((p, name) in owner); i--) name = substr($2, 1, i) "*"
			used[p, name] = 1
			if (owner[p, name] == part) print
			tests = 1
		}
		END {
			if (failed || !tests) exit failed ? 2 : 0
			# A line for a test that is gone makes the parts uneven.
			for (key in owner) {
				split(key, f, SUBSEP)
				if (owner[key] == part && f[2] != "*" && !(key in used))
					fail("the table names " f[1] " " f[2] ", but there is no such test")
			}
		}'
}

# list PART writes these files in $tmp: packages, the packages of the part;
# all, the tests of these packages; and list, the tests of the part. go test
# itself names the tests, with the same build as in "run". A line that is no
# name is an error, because it could hide one. go test names the benchmarks
# too, but runs none without -bench.
list() {
	module=$(go list -m) || die "go list -m failed; run it at the root of the repository"
	# From here on, the table has import paths, as go prints them.
	table=$(printf '%s\n' "$table" | sed -e "s# \./ # $module #" -e "s# \./# $module/#")
	# With -race, as go test: a file can be only for this build.
	go list -race ./... >"$tmp/every" || die "go list -race ./... failed; correct the error above"
	choose "$1" <"$tmp/every" >"$tmp/packages"
	[ -s "$tmp/packages" ] || die "the part $1 has no package; correct the table in scripts/release-check/stress.sh"
	# shellcheck disable=SC2046 # one argument for each package
	go test -race -json -list . $(cat "$tmp/packages") >"$tmp/names" || {
		jq -rj '.Output // empty' "$tmp/names" >&2 || cat "$tmp/names" >&2
		die "go test -race -list . failed; correct the error above, go vet ./... shows it too"
	}
	jq -rj 'select(.Action == "output") | "\(.Package) \(.Output)"' "$tmp/names" >"$tmp/lines"
	awk '
		NF == 2 && $2 ~ /^(Test|Fuzz|Example)/ { print; next }
		NF == 2 && $2 ~ /^Benchmark/ { next }
		($2 == "ok" || $2 == "?") && $3 == $1 { next } # the last line of a package
		{
			print "stress.sh: go test -list printed a line that is no name of a test, for the package " $0 "; let TestMain and init print nothing there (exit 2)" >"/dev/stderr"
			exit 2
		}' \
		"$tmp/lines" >"$tmp/unsorted"
	LC_ALL=C sort "$tmp/unsorted" >"$tmp/all"
	choose "$1" <"$tmp/all" >"$tmp/list"
	[ -s "$tmp/list" ] || die "the part $1 has no test; correct the table in scripts/release-check/stress.sh"
}

run() {
	list "$1"
	pattern=.
	if ! cmp -s "$tmp/all" "$tmp/list"; then
		pattern="^($(awk '{ printf "%s%s", sep, $2; sep = "|" }' "$tmp/list"))\$"
	fi
	n=$(awk 'END { print NR }' "$tmp/list")
	echo "part $1: $n tests, of these packages:"
	cat "$tmp/packages"
	failed=0
	# shellcheck disable=SC2046 # one argument for each package
	{
		code=0
		go test -race -json -count="$COUNT" -cpu "$CPUS" -timeout "$TIMEOUT" -run "$pattern" $(cat "$tmp/packages") || code=$?
		echo "$code" >"$tmp/code"
	} | python3 -I "$here/stress-events.py" "$tmp/list" "$RESULTS" || failed=1
	code=$(cat "$tmp/code") || code=unknown
	if [ "$code" != 0 ]; then
		echo "FAILED: the exit code of go test is $code"
		failed=1
	fi
	[ "$failed" = 0 ] || {
		echo "FAILED: part $1. Read the output of the failed tests above, and correct them. To run the part again: sh scripts/release-check/stress.sh run $1"
		exit 1
	}
	echo "ok: part $1: each of its $n tests has its $RESULTS results (an example has 1)"
}

usage="give \"parts\", \"list PART\" or \"run PART\", such as: sh scripts/release-check/stress.sh run rest"
[ "$#" -gt 0 ] || die "$usage"
here=$(dirname -- "$0")
case $1 in
parts)
	[ "$#" -eq 1 ] || die "$usage"
	parts
	;;
list | run)
	[ "$#" -eq 2 ] || die "$usage"
	known=no
	for part in $(parts); do
		[ "$part" != "$2" ] || known=yes
	done
	[ "$known" = yes ] || die "there is no part '$2'; the parts are: $(parts | tr '\n' ' ')"
	tmp=$(mktemp -d)
	trap 'rm -rf -- "$tmp"' EXIT
	if [ "$1" = run ]; then
		run "$2"
	else
		list "$2"
		cat "$tmp/list"
	fi
	;;
*) die "$usage" ;;
esac
