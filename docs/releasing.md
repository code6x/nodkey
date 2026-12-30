# Releasing sealtap

Releases are automatic. A tool called
[release-please](https://github.com/googleapis/release-please) makes them
from the commit messages on `main`. This page explains how it works, how the
repository is protected, and the one-time setup it needs.

## Pull request titles

Every pull request title must follow
[Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>: <what changed>
<type>(<scope>): <what changed>
```

Examples:

- `feat: add the approve command`
- `fix(sign): reject an empty key name`
- `docs: explain the threat model`

The allowed types are `security`, `feat`, `fix`, `perf`, `revert`, `docs`,
`chore`, `ci`, `test`, `refactor`, `build` and `style`.

For a breaking change, add `!` after the type. For example:
`feat!: change the config file format`.

The **PR title** check tests the title. If the check fails, edit the title.
The check runs again by itself.

### The PR title workflow

The workflow `.github/workflows/pr-title.yml` has one job,
**Conventional Commits title**. It is a required check of `main`. It
checks the title with a shell step, then runs the behavior-change gate
(see [The check](#the-check)).

Since 2026-12-06 it is a plain `pull_request` workflow. Until then it
was a `pull_request_target` workflow. From 2026-12-03 every run of it
ended with `startup_failure`, so the required check never reported and
no pull request could be merged (#247). The cause is not known.

**Watch for this:** if a pull request waits for
**Conventional Commits title**, and the run of **PR title** shows
`startup_failure` or does not start, the workflow is broken, not the
title. Fix the workflow in a pull request; do not remove the required
check. A required check that never starts blocks every merge. A pull
request with a merge conflict also gets no run of a `pull_request`
workflow: resolve the conflict first.

A `pull_request` workflow runs the workflow file of the pull request
itself, as every check in `ci.yml` does. A pull request from a fork gets
a token that can only read and no secrets. A pull request from a branch
of this repository needs write access, which can already change
workflows. So:

- **Read a pull request that changes `pr-title.yml` carefully before you
  trust its green check.** The check of that same pull request already
  runs the new file, so it can change what the check does.
- **Read a pull request that changes `tools/prgate` carefully too.** The
  workflow runs `tools/prgate` from the base commit, so the change takes
  effect only after it is merged, unless the pull request also changes
  `pr-title.yml`.
- A pull request from a new contributor may wait until an owner approves
  its workflows. Until then the required check does not report.
- After a fix to the workflow is merged, an open pull request needs a new
  event (a push, an edit of the title, or close and reopen) to start the
  check again.

## Changes in behavior for callers

Before 1.0, a feature and a breaking change both make a minor release
(see [Versions before 1.0](#versions-before-10)). So the version number
does not warn the people who update. 0.6.0 changed a default that
programs and scripts depend on (#171), and it was listed as a normal
feature (#191). This gate makes such a change visible.

### The line in the description

The description of every pull request has this line, with `yes` or `no`
([`.github/pull_request_template.md`](../.github/pull_request_template.md)):

```text
Changes behavior for existing callers: no
```

"Behavior" means: defaults, the content of stdout and stderr, exit codes,
signals, which process runs the command, the meaning of the config, and
time limits. A program or a script that uses sealtap can break when one
of them changes.

For `yes`, the pull request must also:

- have `!` after the type or the scope of the title, for example
  `feat(run)!: mask the output by default`;
- add a section `## Updating from X` to
  [docs/updating.md](updating.md). It says who is affected, what to do,
  and gives a command that shows the new way. `X` is the newest release
  that still has the old behavior, for example `0.5.0 or older`.

### The check

The **PR title** workflow runs the check in its job
**Conventional Commits title**, after the title check. This job is
already a required check of `main`. The check fails when:

- the line is missing, is there more than once, or has another value
  than `yes` or `no` (in small letters, with nothing else; a line in an
  HTML comment `<!-- -->` does not count);
- the answer is `yes` and the title has no `!`;
- the answer is `yes` and the pull request adds no line
  `## Updating from X` to `docs/updating.md`;
- the answer is `no` and the title has a `!`;
- the pull request changes, removes or moves a file under
  `test/contract/`, and the answer is `no`. These tests pin what callers
  see, so a change to one of them is a change in behavior for callers.
  A new test file right in `test/contract/` (a name that ends in
  `_test.go`) does not count: a new test pins behavior that callers
  already have. A change to `test/contract/README.md` does not count
  either. Any other new file there counts, such as a `go.mod` or a file
  in `testdata/`, because it can change the tests that are there. A
  new test file can still change the others, for example with a
  `TestMain`: the review must check this.

The error says what to fix. Edit the title or the description: the
check runs again by itself.

Two kinds of pull requests need no line:

- the release pull request of release-please: its author is the release
  App, its branch is `release-please--branches--main`, and it changes
  only `CHANGELOG.md` and `.release-please-manifest.json`. Its commits
  passed the check one by one;
- a pull request of Dependabot with no `!` in the title that changes
  only `go.mod`, `go.sum`, files under `.github/workflows/` and files
  under `test/e2e/testdata/sshd/`.

The check is `tools/prgate`, with its tests in
`tools/prgate/main_test.go`. The workflow checks out the base commit of
the pull request and runs `tools/prgate` from there, not from the pull
request, with a token that can only read and with no cache. Only the
`gh` call gets the token. The steps of the workflow come from the pull
request itself (see [The PR title workflow](#the-pr-title-workflow)).
It reads only the title, the description, the author and the
branch name of the pull request, and the list of changed files from the
GitHub API: their names, their status (added, changed, removed, moved),
and the diff of `docs/updating.md` only, as text. It never prints text of the pull request to the log. A change to
`tools/prgate` alone takes effect only after it is merged; a change to
`pr-title.yml` takes effect in its own pull request.

### "⚠ BREAKING CHANGES" in the release notes

release-please lists a commit with `!` after the type or the scope under
**⚠ BREAKING CHANGES**, at the top of the release notes and of
CHANGELOG.md. The commit on `main` must keep the `!`. It does: the
squash commit takes the pull request title as its message (repository
setting: the default commit message of a squash merge is the pull
request title; checked on 2026-11-17). So never change the title in the
merge dialog, and never remove the `!` from it. Before you merge a
release pull request, check that each change of `docs/updating.md` since
the last release has its line under **⚠ BREAKING CHANGES**.

## Security fixes

Use the type `security` for a pull request that fixes a real security
problem, and only for that. If other pull requests use it, the mark means
nothing. Examples:

- `security: deny a request with two Host headers`
- `security(deps): bump golang.org/x/crypto (GHSA-xxxx-xxxx-xxxx)`

The title may name the IDs of published advisories, in the form
`GHSA-xxxx-xxxx-xxxx`.

A `security` pull request puts its line in a `### Security` section. This
section comes first in CHANGELOG.md and in the release notes. The update
notices of sealtap will use this section to flag a security release (issue
#122).

Do not name an unfixed problem in public. Fix a privately reported problem
in the temporary private fork of its GitHub security advisory, and merge it
from there just before the release. The title becomes public when it is
merged, before the advisory is published. So keep the advisory ID and the
details of the problem out of that title.

## Squash merges

This repository allows only squash merges. When you merge a pull request,
GitHub makes one commit on `main`. The commit message is only the pull
request title. release-please reads this title. For `security`, `feat`,
`fix`, `perf`, `revert` and `docs`, the title also becomes a line in the
changelog.

release-please also reads the description of each merged pull request. A
`BEGIN_COMMIT_OVERRIDE` block there replaces the commit message, even after
the merge. Do not write such a block unless you mean it. This is one more
reason to read the release pull request carefully before you merge it.

## What release-please does

After every push to `main`, the **Release** workflow runs release-please.

1. It reads the commit messages since the last release.
2. If one of them makes a release (see the table below), it opens a
   *release pull request*. Its title looks like `chore(main): release 0.2.0`.
   It changes `CHANGELOG.md` and `.release-please-manifest.json`.
3. Later merges to `main` update the same release pull request. You can
   leave it open as long as you want.
4. **Before you merge the release pull request, read the version and every
   line of the changelog in it.** This text becomes the release notes.
5. When you merge it, release-please creates the tag (for example `v0.2.0`)
   and a **draft** GitHub release with the release notes.
6. Then four more jobs run in the same workflow:
   - `build` can only read the repository. It checks that the tag is the
     commit of this workflow run. Then it runs
     [`scripts/build-release.sh`](../scripts/build-release.sh), the one
     build of the release files. It builds static `sealtap` binaries
     for Linux and macOS, each for amd64 and arm64 (`CGO_ENABLED=0`,
     `-trimpath`; on macOS, Go always loads the system library), packs each
     one with `LICENSE` and `README.md` into
     `sealtap_<version>_<linux or darwin>_<arch>.tar.gz`. It packs the files
     of `contrib/pullgate/` (not its `test/` folder) with `LICENSE` into
     `sealtap_<version>_pullgate.tar.gz`, the pullgate recipe, and writes
     the version into its manifest `pullgate-recipe.toml`. It makes the Ansible recipe
     with `contrib/ansible/build.sh` and packs it into
     `sealtap_<version>_ansible.tar.gz`, and writes `SHA256SUMS`.
   - `upload` gets these files from `build`. It checks them against
     `SHA256SUMS` and checks the tag again. Then it makes a signed build
     provenance attestation for the tarballs. It saves the attestation as
     one more file, `sealtap_<version>.sigstore.json` (a Sigstore bundle
     for all tarballs), and the same file again as
     `sealtap_<version>_pullgate.sigstore.json`: `pullgate recipe fetch`
     looks for the bundle of a recipe under that name. It checks all tarballs with it, with no login,
     as in [Verify a download](#verify-a-download). Then it uploads the
     files to the draft release, and downloads them back from the draft.
   - `verify` checks the files of the draft before anybody can see them
     (see [The verify gate](#the-verify-gate)). It can only read.
   - `publish` runs only when `verify` passed. It publishes the draft.

The release is never public without its files. Immutable releases are on
for this repository: after a release is published, nobody can change its
files or move its tag. This is why the files are added while the release is
still a draft.

### The verify gate

The `verify` job ([`verify-release.yml`](../.github/workflows/verify-release.yml),
with [`scripts/verify-release.sh`](../scripts/verify-release.sh)) checks
the files of the draft release, as a user gets them:

1. The draft has exactly the expected files: the six tarballs (Linux and
   macOS, each for two CPUs, and the two recipes), `SHA256SUMS`, the bundle
   and its copy for the pullgate recipe, and nothing else.
2. `SHA256SUMS` names each tarball once, and each tarball matches it.
3. The attestation in the bundle verifies each tarball, offline, with
   the identity of [Verify a download](#verify-a-download). The bundle
   names exactly the tarballs of `SHA256SUMS`.
4. Each binary is built for its system and CPU, from the commit of the release, as
   version `v<version>`, from a clean checkout (its build info). The
   amd64 binary for Linux also runs and prints `sealtap <version>`.
5. `install.sh` of the release installs the draft's tarball as root in a
   clean `debian:trixie` container, with the same checks that a user
   runs: the pinned gh and the real bundle. Only `github.com` and
   `api.github.com` are a local HTTPS server there, because the files of
   a draft are not public yet.
6. The pullgate tarball is a pullgate recipe of this version
   ([`scripts/release-check/recipe.sh`](../scripts/release-check/recipe.sh)):
   only plain files, the manifest with this version and the instances
   `sealtap-broker` and `sealtap-host`, and templates that set none of the
   keys that pullgate sets itself and name only programs of the recipe.
   `sealtap_<version>_pullgate.sigstore.json` is the same file as the
   bundle.

The names, the repository and the identity come from the checked-out
commit (see [The facts about a release](#the-facts-about-a-release)).

`publish` needs `verify`. When `verify` fails, nothing is published: the
release stays a draft, and nobody but the maintainers can see it.

**Dry run.** To see the gate work without a release, run the
**Verify release** workflow by hand (Actions, "Verify release", "Run
workflow"), with a published version from 0.2.0 on (0.1.0 has no bundle and
no `install.sh`) and a way to break a file:

```sh
gh workflow run verify-release.yml --repo code6x/sealtap -f version=0.7.0 -f break=tarball
```

It downloads the files of that release, breaks one if you ask, and runs
the same checks. With `break=none` it passes, and the job
`would-publish` runs. With a broken file, `verify` fails, and
`would-publish` is skipped, as `publish` is in a release. A dry run
publishes nothing. For check 5 it takes the `install.sh` of that release:
the one of `main` installs no release before 0.16.0. The output begins with
one `note:` line for each thing that is not as in a release.

### If `build`, `upload`, `verify` or `publish` fails

The release stays a draft. Nothing is public.

1. **Look.** Open the failed job. For `verify`, the summary of the run
   lists each check with `ok` or `FAILED`.
2. **Re-run** only for a temporary failure, for example a network error.
   **Re-run failed jobs** uses the same commit and the same workflow file
   as the first run, so it does not help for any other problem.
3. **Fix** any other problem in a new `fix:` pull request.
4. **Delete the draft release** (Releases, the draft, Delete). The tag
   stays: the ruleset for `v*` tags does not let anybody delete it (see
   [Repository settings](#repository-settings)).
5. **Release again**: merge the next release pull request. That release
   gets a new version.

## Check a release candidate

Before you merge the release pull request, run the **Release check**
workflow on its branch. It checks that the candidate works with the last
two releases. Run it only when you want to release, not on each update
of the release pull request. It publishes nothing and needs no secret.

1. Open **Actions**, then **Release check**, then **Run workflow**.
2. In "Use workflow from", choose the branch
   `release-please--branches--main`. Then click **Run workflow**.

Or with gh:

```sh
gh workflow run release-check.yml --repo code6x/sealtap --ref release-please--branches--main
```

The candidate is the newest commit of that branch, and its version is
the one in `.release-please-manifest.json`. N-1 and N-2 are the two
highest published releases below it. A draft, a prerelease, or a tag
without a release do not count.

### The checks

| # | check | what passes |
|---|---|---|
| 1 | build | `scripts/build-release.sh` builds the candidate, and a second build gives the same files. They are the files of the candidate's version (`scripts/release-check/files.sh`): see [When the version is too low](#when-the-version-is-too-low). The pullgate tarball passes `scripts/release-check/recipe.sh`. |
| 2 | N-1 and N-2 | Both are found, and their files pass `SHA256SUMS` and the attestation check. |
| 3 | update path | In a container, the real N-1 and N-2 run `sealtap update`, and the `install.sh` of their own release, against a local HTTPS server with the candidate's files: both install the candidate. A wrong or missing checksum, a missing or changed file, and a failed attestation check are refused, each for its own reason, and the old binary stays. The candidate does the same with its own release, with `--reinstall`: nobody can leave a release whose own update does not work. The candidate has no attestation, so a fake bundle names its repository, its identity and its files, and a fake `gh` compares them. The release workflow checks the real one. The check also fails when one of the facts that it compares differs between the older release and the candidate (see [The facts about a release](#the-facts-about-a-release)). The one exception is an older release with the name nodkey: see [From nodkey to sealtap](#from-nodkey-to-sealtap). |
| 4 | configs | Each config in `test/compat/configs/` gives the same result with N-1 and the candidate (`sealtap broker check`). `ok-*` files must pass N-1, `bad-*` files must fail it. |
| 5 | audit log | The end-to-end test with N-1 as the first broker: N-1 writes the audit log and stops, and the candidate goes on with it with no alarm. `sealtap audit verify` of both versions passes, and both refuse a changed or a cut copy. |
| 6 | mixed versions | The end-to-end test three times: candidate broker and clients, N-1 broker with candidate clients, and candidate broker with N-1 clients. The test expects the exact notice and warning of each side about the version of the other. |
| 7 | stress | `go test -race -count=5 -cpu 1,2,4 ./...`, in parts that run at the same time. Each test has its 15 results: see [The parts of the stress test](#the-parts-of-the-stress-test). |
| 8 | changelog | Every pull request merged since N-1 is in the notes of the release pull request, or has a hidden type. Every `!` pull request has its section `## Updating from N-1` in [docs/updating.md](updating.md). |
| 9 | timing report | A login of agent-browser with a fake `bw` that takes 6 s per run: without a pre-approval, the pre-approval on a cold broker, and the login after it. It shows the times, the limit of the plugin (12 s) and the runs of `bw`. **It never fails the workflow.** Timing on shared runners is not stable, so you read it. |

The end-to-end test takes the binaries from these variables. Without
them it builds sealtap from the source:

- `SEALTAP_E2E_BROKER_BIN`: the broker;
- `SEALTAP_E2E_CLIENT_BIN`: the clients;
- `SEALTAP_E2E_FIRST_BROKER_BIN`: a broker for the first case only. Then
  the broker of `SEALTAP_E2E_BROKER_BIN` goes on with its audit log.

Each one is the absolute path of a sealtap binary, or of a binary of
nodkey, the old name of sealtap up to 0.15.x. The test asks each program
for its version, and expects the folders, the variables, the lines and the
notices of the name at that version. A program that prints a name which
does not fit its version fails the test, such as `sealtap 0.15.0` or
`nodkey dev`. For example, with a broker of 0.15.0 and clients of 0.16.0:

```sh
SEALTAP_E2E_BROKER_BIN=/srv/old/nodkey SEALTAP_E2E_CLIENT_BIN=/srv/new/sealtap \
  go test -race -count=1 -v -run '^TestEndToEnd$' -tags e2e ./test/e2e/...
```

### The parts of the stress test

Check 7 runs each test 15 times: 5 times with 1, 2 and 4 CPUs. For
0.16.0, one job needed 99 minutes for that. So the workflow runs it in
10 parts, each in a job of its own. The table in
[`scripts/release-check/stress.sh`](../scripts/release-check/stress.sh)
says which tests a part has. The slow packages have parts of their own,
and `rest` has all other packages. A part should need less than 30
minutes. go test stops a package after 45 minutes, and the job ends after 75.

No test can be left out:

- The table has a line for "all other tests" of each package that it
  names, and one for "all other packages". So a new test and a new package
  are always in a part. A line with the name of a test that is gone is an
  error.
- A part first asks go test for the names of its tests. At the end it
  fails when one of them does not have its 15 results, also when go test
  says that all is well. A fuzz test counts with its seeds. An example
  runs once: go test never repeats it. A test that skips itself has a
  result too, as before. The end of the log names such tests (`skipped:`).
- `go test ./...` checks that all parts together have each test of the
  module exactly once, and that the workflow runs all parts.
- Check 7 passes only when each part passed. A part without a result and a
  job that was cancelled count as failed.

You can run a part on a Linux computer, at the root of the repository:

```sh
sh scripts/release-check/stress.sh parts
sh scripts/release-check/stress.sh list rest
sh scripts/release-check/stress.sh run rest
```

The end of the log of a part has its slowest tests, with the time of all
their runs together. When a part gets too slow, move some of its slowest
tests to another part in the table. For a new part, also add its name to
the two lists in `.github/workflows/release-check.yml`; a test fails until
they fit.

### The facts about a release

The facts about a release are in one place, by version:
[`scripts/release-check/facts.sh`](../scripts/release-check/facts.sh). It
gives the GitHub repository, the identity of the build attestation, the
Go module path, the name of the program, the instances of the pullgate
recipe, the systems that have a binary, and the names of the files:

```sh
sh scripts/release-check/facts.sh 0.14.0 repository
sh scripts/release-check/facts.sh 0.14.0 linux_amd64
```

The Release check workflow, the Verify release workflow,
`scripts/verify-release.sh`, the weekly check of the newest release in
`ci.yml` ([Vulnerability checks](#vulnerability-checks)) and the scripts in
`scripts/release-check/` ask it. They use the file of the checked-out commit, never a value of a
downloaded release or of the environment. A malformed version, a version
that has no row there, and an unknown fact are errors, and the check
fails.

These have fixed values, because each is about one release only:
`install.sh`, the program, `scripts/build-release.sh`, the steps of
`release.yml`, and two scripts of the
pullgate recipe: `contrib/pullgate/host-get-recipe.sh` (the identity and
the repository) and `contrib/pullgate/host-lib.sh` (the repository). A
test checks that the newest row has the values of `install.sh`,
`scripts/build-release.sh`, `go.mod` and these two scripts.

**To change a fact**, for example the identity when the release workflow
moves to another file, add a row for the versions that are already
published, above the row of the newest versions, and change the newest
row. A published release keeps its facts: its files and its attestation
never change.

sealtap has two rows, because releases up to 0.16.x have no files for
macOS. The row with these files begins at 0.17.0. A new feature raises the
second number of the version, so the first release with them is 0.17.0 or
newer. Check 1 refuses a candidate 0.16.x with these files, before its tag
exists. The [verify gate](#the-verify-gate) would refuse it too, but only
after that.

**When an older release has other facts than the candidate**, a person
must decide before the release. Check 3 compares these facts of N-1 and
N-2 with those of the candidate: the repository, the identity, the
module, the program, the instances of the pullgate recipe, and the file
names of the amd64 tarball and of the bundle. When one differs, it fails
and says which one. With another repository, identity, program or file
name, `sealtap update` of the older release cannot install the candidate:
it looks for the files, and checks the identity, that it knows. Decide how
the users of the older release get the new one, and write it in
[docs/updating.md](updating.md).

### When the version is too low

Check 1 fails when the candidate has other files than `facts.sh` gives its
version. When it says that **the next version must be 0.17.0 or newer**, the
version is wrong, not the files: a pull request added the client for macOS,
but its title on `main` is not a `feat`. So release-please made 0.16.1, for
example, and not 0.17.0.

Do not merge the release pull request, and do not change the row of 0.16.x in
`facts.sh`. Correct the type of the merged pull request:

1. Find the merged pull request that added the files for macOS. Add this block
   to its description, with its own title and the type `feat`:

   ```text
   BEGIN_COMMIT_OVERRIDE
   feat(install): install.sh and the releases have the client for macOS
   END_COMMIT_OVERRIDE
   ```

2. Run release-please again: open **Actions**, then the newest run of
   **Release** on `main`, then **Re-run all jobs**. Or wait for the next merge
   to `main`.
3. Read the release pull request again: it must have the version 0.17.0, and
   the line under **Features**. Then run the **Release check** again.

A footer `Release-As: 0.17.0` in a description does not work alone: the squash
commit has only the title (see [Squash merges](#squash-merges)), and
release-please reads the description only between these two lines. With the
type `feat`, no such footer is needed.

### From nodkey to sealtap

For one step, this is decided: from a nodkey (up to 0.15.x) to a sealtap
(from 0.16.0 on). `nodkey update` cannot install sealtap, and a person runs
the `install.sh` of sealtap once by hand
([updating.md](updating.md#updating-from-0151-or-older)). `facts.sh` has
this decision as the fact `by_hand`: it is `yes` only from the row of
nodkey to a row of sealtap, one way.

When N-1 or N-2 is a nodkey, check 3 proves this for it. The server does
what GitHub does after the rename of the repository: it sends each address
of `code6x/nodkey` to `code6x/sealtap`, which has the files of the
candidate and the older releases of nodkey.

- `nodkey update --version X` of the newest nodkey still works through the
  redirect. This case comes first: so the server and the redirect are good,
  and the next cases are refused for their own reason.
- `nodkey update` and the old `install.sh` refuse the candidate behind the
  redirect, with and without `--version`.
- `nodkey update` also refuses when the old address has no redirect, and when
  the release has the files of sealtap under the old names. After each of
  these cases, the file `nodkey` is the same file as before.
- The `install.sh` of the candidate, next to nodkey, refuses a broken
  release, and a file that the workflow of nodkey built. With a good release
  it installs sealtap, and the file `nodkey` stays the same file.

Each fact that the check compares must differ in this step. When one is the
same, the check fails.

**Before the first release of sealtap**, a person does this, in this order:

1. Release nodkey 0.15.1, the last nodkey.
   Then put its commit on `main` into `old_commit` of
   `contrib/ansible/test/ci.sh` and into `move_last_commit` of
   `contrib/pullgate/test/ci.sh`. These tests build 0.15.1 from it.
   `test/move/ci.sh` stays at the commit of 0.15.0, so the move from both
   releases is tested.
2. Rename the repository on GitHub to `code6x/sealtap`. The attestation names
   the repository at the time of the build. Without the rename, the verify
   gate fails, and the release stays a draft.
3. Look at what the rename keeps: the rulesets, the secrets, the GitHub App
   and its installation ([One-time setup](#one-time-setup-a-github-app)).
4. In the pull request with the rename in the code, put its number `#N` into
   the section "Updating from 0.15.1 or older" of `docs/updating.md`. Check 8
   looks for it. The title has `!`.

**What can be seen only after the rename.** Do these by hand once, before you
merge the release pull request:

```sh
# the old addresses lead to the new repository
curl -fsSLo /dev/null -w '%{url_effective}\n' https://github.com/code6x/nodkey/releases/tag/v0.15.1
git ls-remote https://github.com/code6x/nodkey.git refs/tags/v0.15.1
gh release download v0.15.1 --repo code6x/nodkey --pattern SHA256SUMS --output -
# the verify gate on the last nodkey
gh workflow run verify-release.yml --repo code6x/sealtap -f version=0.15.1 -f break=none
```

Then check nodkey 0.15.1 as [A release of nodkey](#a-release-of-nodkey) says,
once with `--bundle` and once without it. After the release of 0.16.0, do the
check in [go install](#go-install). After 0.17.0, turn on the job
`pullgate-takeover` in `ci.yml` (it has `if: false`): it needs two releases
of sealtap.

### Read the result

The summary of the run has a table with each check: `pass`, `fail`, or
`report` for the timing report. Under it is the timing report. The
artifact `release-check-result` has `release-check.json`:

- `candidate`: the commit, the branch and the version that were checked;
- `n1`, `n2`: the versions of N-1 and N-2;
- `run`, `attempt`: the workflow run link and attempt number;
- `passed`: `true` when no check failed;
- `checks`: each check with its `result` and its `evidence`, the end of
  the log of the check.

The stress test has the row `7 stress` for all its parts together, and a
row for each part, such as `7 stress, rest`. When it fails, read the
evidence of the part that failed. The log of its job has the whole output of
each failed test.

A check that did not run counts as `fail`. The workflow fails when a
check fails, but never because of the timing report.

For the timing report, look at `login_after_preapproval`: it must be
`success: true`, well under `plugin_resolve_time_seconds`, with
`bw_calls: 0`. A slow `preapproval_cold` is normal: the tap waits for
the person, not for agent-browser.

When a check fails, do not merge the release pull request. Read the
evidence, fix the problem in a new pull request, and run the check
again on the updated release pull request.

### Read the release PR checklist

At the bottom of the release PR, **Release checklist** shows the candidate
commit and eight checkboxes. A box is checked when its check passes for
that commit. The mixed-versions box needs all three mixes to pass, and the
stress-tests box all parts of the stress test. Use the
run links to see the evidence and read the timing report.

A new candidate commit from release-please starts with empty boxes.
Run **Release check** on
the release PR branch to get results for that commit. The
`release-ready` status is green only when the latest run for the
candidate succeeds and all eight checks pass. While a run is going, the
boxes are empty and the status is pending. If the checklist fails to
refresh, open the **Release checklist** workflow log and rerun that
workflow after fixing the reported problem.

The **Release checklist** workflow starts only from `workflow_run`: when
a run of **Release** (on `main`) or **Release check** starts or ends.
release-please changes the release PR in a run of **Release**, so the
checklist refreshes when that run ends. It has no `pull_request_target`
trigger since 2026-12-06 (#247). If someone else pushes to the release
PR branch, nothing refreshes the checklist. The new commit has no
`release-ready` status, but the description still shows the old
Candidate line and the old boxes, the owner approval included. Compare
the Candidate commit with the head of the PR, and run **Release check**
on the new commit to refresh the checklist.

The owner checks **Owner: release approved** after reading the results.
The approval holds only for the commit, run and attempt on the
Candidate line: a new commit, a new run or a rerun clears it. Check that
the box is still checked after the checklist refreshes, and again if
release-please replaces the PR description.
Merging the PR is a separate step. **Draft verification** runs after the
merge. See [The verify gate](#the-verify-gate) for what it checks before
publication.

## Which types make a release

| Type | Section in the release notes | Makes a release? |
|---|---|---|
| `security` | Security (first) | yes |
| `feat` | Features | yes |
| `fix` | Bug Fixes | yes |
| `perf` | Performance Improvements | yes |
| `revert` | Reverts | yes |
| `docs` | Documentation | yes |
| `chore`, `ci`, `test`, `refactor`, `build`, `style` | not shown | no |

If `main` has only `chore`, `ci`, `test`, `refactor`, `build` or `style`
commits since the last release, release-please does not open a release pull
request. These changes go out with the next release, but the release notes
do not list them.

## Versions before 1.0

- The first release is `0.1.0`. This is `initial-version` in
  `release-please-config.json`.
- `feat` makes a minor release: `0.1.0` → `0.2.0`.
- A breaking change (`!`) also makes only a minor release before 1.0, not
  `1.0.0`. This is `bump-minor-pre-major` in `release-please-config.json`.
- `security`, `fix`, `perf`, `revert` and `docs` make a patch release:
  `0.1.0` → `0.1.1`.

## Dependency updates

Dependabot checks Go modules and GitHub Actions once a week. Its pull request
titles start with `chore(deps):` or `ci(deps):`, so they do not make a
release.

If an update fixes a security problem in a Go module that sealtap uses,
change the pull request title to `security(deps): ...` before you merge it.
Then the fix gets a release, and the release is marked as a security
release.

## Vulnerability checks

The **CI** workflow runs govulncheck on every pull request, on every push to
`main`, and every Monday:

- on the code, with the newest Go;
- on Mondays also on the binaries of the newest release. They contain the
  Go standard library of the Go version that built them.

A problem in the standard library of the published binaries does not go
away by itself. Only a new release fixes those binaries. Make a `fix:` pull
request, for example one that raises the `go` line in `go.mod` to a Go
release with the fix. Then merge the release pull request. The new release
is built with the newest Go.

GitHub turns off scheduled workflows in a public repository after 60 days
without activity. If this happens, turn on the CI workflow again in the
**Actions** tab.

## go install

`go install sealtap.dev/sealtap/cmd/sealtap@latest` builds the newest
release from its source. The page `https://sealtap.dev/sealtap` tells `go`
where the repository is, in its `go-import` tag. `TestGoInstall` checks our
side with no network: `@latest` takes the newest tag of sealtap, and not a tag
of nodkey, and `go.mod` has no line that `go install` refuses, such as
`replace`.

This way checks no build attestation, and the program says `sealtap dev`, not
its version. So it is for a try or for development. A host with a broker or
an agent gets a release with `install.sh`.

After the first release of sealtap, and after a change of the page, check the
real way by hand, as a normal user on a machine with Go:

```sh
D="$(mktemp -d)"
curl -fsSL 'https://sealtap.dev/sealtap/cmd/sealtap?go-get=1' | grep go-import
GOPROXY=direct GOMODCACHE="$D/mod" GOBIN="$D" GOFLAGS=-modcacherw \
  go install sealtap.dev/sealtap/cmd/sealtap@latest
go version -m "$D/sealtap" | grep sealtap.dev/sealtap
```

The last line must show the version of the newest release. Then do it again
without `GOPROXY=direct`: that asks proxy.golang.org, as most people do.
Go keeps a version there for good, so a tag never moves.

## Repository settings

These settings protect `main` and the releases:

- **Ruleset for `main`**: changes only through a pull request; the CI checks
  and the PR title check (with the gate of
  [Changes in behavior for callers](#changes-in-behavior-for-callers))
  must pass; no force push; `main` cannot be deleted.
- **Rulesets for `v*` tags**: nobody can move or delete a tag, not even the
  release App. Only the release App can create one.
- **Immutable releases**: on.
- **Actions**: every action must be pinned to a full commit SHA. Dependabot
  keeps these SHAs up to date.
- **Environment `release`**: only `main` can use it. It holds the private
  key of the GitHub App (see below).

## One-time setup: a GitHub App

Until this setup is done, the `release-please` job skips itself. In the
**Release** workflow runs it shows as "skipped". Nothing else breaks.

### Why not the default `GITHUB_TOKEN`

release-please could use the built-in `GITHUB_TOKEN`. But GitHub does not
start workflows for a pull request or a push that `GITHUB_TOKEN` made. So CI
and the PR title check would not run on the release pull request, and it
could not pass the required checks. A token from a GitHub App does start
workflows.

An App is also better than a personal access token: it does not belong to a
person, it has only the permissions it needs, and each token from it expires
after one hour.

### Steps

One App can serve several repositories of the organization. Give each
repository its own private key. Then you can delete one key without
breaking the others. The keys do not keep the repositories apart: any key
of the App can get a token for every repository the App is installed on.
If a repository must be kept apart, give it its own App.

If the organization already has a release App (for code6x it is
`code6x-release`), skip step 1.

1. Create the App. In the **code6x** organization, open
   **Settings → Developer settings → GitHub Apps → New GitHub App**.
   - **GitHub App name**: any free name, for example `<organization>-release`.
   - **Homepage URL**: `https://github.com/code6x/sealtap`.
   - **Webhook**: clear the **Active** box. The App needs no webhook.
   - **Repository permissions**:
     - **Contents**: Read and write. It creates the release branch, the tag
       and the release.
     - **Pull requests**: Read and write. It opens the release pull request
       and adds labels and comments to it.
     - Leave all other permissions at "No access". GitHub adds
       **Metadata: Read-only** by itself.
   - **Where can this GitHub App be installed?**: **Only on this account**.
   - Click **Create GitHub App**.
2. In the **code6x** organization, open the App page: **Settings →
   Developer settings → GitHub Apps → Edit** next to the App. Copy the
   **Client ID**. If the App already existed, check that its permissions
   match step 1.
3. Open **Credentials → Key pairs** and click **New key**. Your browser
   downloads a `.pem` file. Use this key only for this repository.
4. Find the key's fingerprint:

   ```sh
   echo "SHA256:$(openssl rsa -in path/to/key.pem -pubout -outform DER | openssl sha256 -binary | openssl base64 -A)"
   ```

   Check that the **Key pairs** page shows this exact value next to the new
   key. If it does not, stop: the path is wrong, or the file is not the new
   key.
5. Install the App: **Install App** → **code6x** →
   **Only select repositories** → add `code6x/sealtap` → **Install**
   (or **Save**, if the App is already installed on other repositories).
6. Save the Client ID and the fingerprint as repository variables, and the
   private key as a secret of the `release` environment:

   ```sh
   gh variable set RELEASE_APP_CLIENT_ID --repo code6x/sealtap --body '<Client ID>'
   gh variable set RELEASE_APP_KEY_FINGERPRINT --repo code6x/sealtap --body '<the line from step 4>'
   gh secret set RELEASE_APP_PRIVATE_KEY --repo code6x/sealtap --env release < path/to/key.pem
   ```

   On the web, the variables are under
   **Settings → Secrets and variables → Actions → Variables**, and the
   secret is under **Settings → Environments → release →
   Environment secrets**. Do not save the key as a repository secret: then
   workflow runs on other branches could read it too.
   `RELEASE_APP_KEY_FINGERPRINT` is not used by the workflow. It tells you
   which key on the **Key pairs** page belongs to this repository.
7. Delete the `.pem` file from your computer.
8. Protect the release tags with two rulesets. Open
   **Settings → Rules → Rulesets**:
   - **release tags** (tags `v*`): turn on **Restrict updates** and
     **Restrict deletions**. Leave the bypass list empty.
   - **release tag creation** (tags `v*`): turn on **Restrict creations**,
     and add the App to the bypass list. The App must be the only entry in
     that list.

   Two rulesets are needed because a bypass entry skips every rule of its
   ruleset. With one ruleset, the App could also move or delete tags.

The next push to `main` runs release-please with the App.

### Change the key

1. Write down the fingerprint of the key in use now:

   ```sh
   gh variable get RELEASE_APP_KEY_FINGERPRINT --repo code6x/sealtap
   ```

2. Make a new key and check its fingerprint (setup steps 3 and 4).
3. Save the new key and the new fingerprint (setup step 6).
4. Check that the new key works: open **Actions → Release**, open the
   latest run on `main`, click **Re-run jobs → Re-run all jobs**, and check
   that its `release-please` job passes. GitHub allows a re-run only up to
   30 days after a run. If there is no re-run button, merge any pull
   request and check that new run.
5. On the **Key pairs** page, delete the key with the fingerprint from
   step 1. First check that it is not the new key. Delete only that key:
   the other keys belong to other repositories.
6. Delete the `.pem` file.

If a key leaked (this repository's key, or the key of another repository
that uses the App), delete it on the **Key pairs** page at once. For
this repository's key, do step 1 first; releases then fail until you
finish steps 2 to 4. Then check sealtap for tags, releases and merged pull
requests that you did not expect. Tokens made with the key before you
deleted it can still work for up to one hour.

## Verify a download

This section is for sealtap, from 0.16.0 on. For an older release, see
[A release of nodkey](#a-release-of-nodkey). A release has these files:

- `sealtap_<version>_linux_amd64.tar.gz` and
  `sealtap_<version>_linux_arm64.tar.gz`: the binary, `LICENSE` and
  `README.md`;
- `sealtap_<version>_darwin_amd64.tar.gz` and
  `sealtap_<version>_darwin_arm64.tar.gz`: the same for macOS, where only
  the client runs (DESIGN.md section 22). Releases up to 0.16.x do not
  have them;
- `sealtap_<version>_pullgate.tar.gz`: the pullgate recipe, the files of
  `contrib/pullgate/` and `LICENSE` (docs/setup.md, "Change the config
  from git with pullgate"). It is a recipe for `pullgate bootstrap
  --recipe`, with the instances `sealtap-broker` and `sealtap-host`;
- `sealtap_<version>_ansible.tar.gz`: the Ansible recipe, the role, the
  playbooks and `check-data` of `contrib/ansible/`, with the `install.sh`
  and the unit of the tag in the role, and `LICENSE`
  (contrib/ansible/README.md);
- `SHA256SUMS`: the SHA-256 of all tarballs;
- `sealtap_<version>.sigstore.json`: the build provenance attestation of
  all tarballs, as a Sigstore bundle;
- `sealtap_<version>_pullgate.sigstore.json`: the same bundle, under the
  name that `pullgate recipe fetch` looks for.

Set the version you want, and your machine's arch: `amd64`, or `arm64`
on 64-bit ARM. On a Mac, take 0.17.0 or newer, and write `darwin` for `linux`
in each command below, and `shasum -a 256` for `sha256sum`.

```sh
VERSION=0.16.0
ARCH=amd64
```

Then download the tarball, `SHA256SUMS` and the bundle file, with `curl`
or with `gh`:

```sh
U="https://github.com/code6x/sealtap/releases/download/v$VERSION"
curl -fLO "$U/sealtap_${VERSION}_linux_${ARCH}.tar.gz"
curl -fLO "$U/SHA256SUMS"
curl -fLO "$U/sealtap_${VERSION}.sigstore.json"
```

```sh
gh release download "v$VERSION" --repo code6x/sealtap \
  --pattern "sealtap_${VERSION}_linux_${ARCH}.tar.gz" --pattern SHA256SUMS \
  --pattern "sealtap_${VERSION}.sigstore.json"
```

`curl` needs no login. For `gh release download`, gh older than 2.96.0
needs a login (`gh auth login`), even for this public repository.

1. Check the checksum:

   ```sh
   sha256sum -c --ignore-missing SHA256SUMS
   ```

   It must print `sealtap_<version>_linux_<arch>.tar.gz: OK`.
   `--ignore-missing` skips the tarballs that you did not download.

   The checksum alone is not enough. Whoever can publish a release can also
   publish a matching `SHA256SUMS`. Always do steps 2 and 3 too.

2. Check the build provenance attestation. It proves that the Release
   workflow on `main` of `code6x/sealtap` built this exact file, on a
   runner that GitHub hosts. With the bundle file of the release, gh needs
   no login. This is the way for a host that must have no GitHub login,
   such as the broker host:

   ```sh
   gh attestation verify "sealtap_${VERSION}_linux_${ARCH}.tar.gz" \
     --bundle "sealtap_${VERSION}.sigstore.json" \
     --repo code6x/sealtap \
     --cert-identity https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main \
     --deny-self-hosted-runners
   ```

   Without `--bundle`, gh gets the attestation from GitHub. Then it needs a
   login, even for this public repository:

   ```sh
   gh attestation verify "sealtap_${VERSION}_linux_${ARCH}.tar.gz" \
     --repo code6x/sealtap \
     --cert-identity https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main \
     --deny-self-hosted-runners
   ```

   Both forms check the same thing. Both still go online to get the
   Sigstore trusted root. Use gh 2.93.0 or newer: older versions have
   known bugs in `gh attestation verify`
   ([GHSA-fgw4-v983-mgp8](https://github.com/cli/cli/security/advisories/GHSA-fgw4-v983-mgp8),
   [GHSA-8xvp-7hj6-mcj9](https://github.com/cli/cli/security/advisories/GHSA-8xvp-7hj6-mcj9)).
   When no terminal is attached, gh prints nothing on success. Then check
   its exit code: 0 means the check passed.

3. Check the version. The attestation proves which workflow built the
   file, but not which version it is: the tarball of an older release
   passes step 2 under a newer name too. The attestation holds the file
   names that the workflow gave the tarballs. Run step 2 again with
   `--format json`, and check that the name of your file is in it. The form
   without `--bundle` takes the same `--format` and `--jq` lines.

   ```sh
   gh attestation verify "sealtap_${VERSION}_linux_${ARCH}.tar.gz" \
     --bundle "sealtap_${VERSION}.sigstore.json" \
     --repo code6x/sealtap \
     --cert-identity https://github.com/code6x/sealtap/.github/workflows/release.yml@refs/heads/main \
     --deny-self-hosted-runners \
     --format json --jq '.[].verificationResult.statement.subject[].name' |
     grep -Fx "sealtap_${VERSION}_linux_${ARCH}.tar.gz"
   ```

   It must print the name of your file. If it prints nothing, stop: the
   file is not the version that its name says. On the machine that the
   binary is for, `sealtap version` must also print the version, after you
   take it out of the tarball (`tar -xzf <tarball> sealtap`, then
   `./sealtap version`). Its first line is `sealtap` and the version, such
   as `sealtap 0.16.0`. On a terminal, it then asks
   GitHub for the newest release, from the machine where you check the
   binary, and prints one more line on stderr. To check it without that
   call, run `./sealtap version --offline`.

### A release of nodkey

The releases up to 0.15.x keep their old names for good: the files
`nodkey_<version>_...`, the program `nodkey`, and the repository and the
workflow in the build attestation, `code6x/nodkey`. Do the steps above with
these names. This check needs no login:

```sh
VERSION=0.15.1
ARCH=amd64
U="https://github.com/code6x/sealtap/releases/download/v$VERSION"
curl -fLO "$U/nodkey_${VERSION}_linux_${ARCH}.tar.gz"
curl -fLO "$U/SHA256SUMS"
curl -fLO "$U/nodkey_${VERSION}.sigstore.json"
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify "nodkey_${VERSION}_linux_${ARCH}.tar.gz" \
  --bundle "nodkey_${VERSION}.sigstore.json" \
  --repo code6x/nodkey \
  --cert-identity https://github.com/code6x/nodkey/.github/workflows/release.yml@refs/heads/main \
  --deny-self-hosted-runners \
  --format json --jq '.[].verificationResult.statement.subject[].name' |
  grep -Fx "nodkey_${VERSION}_linux_${ARCH}.tar.gz"
```

The last line must be the name of your file. If it is not there, stop.

With `--repo code6x/sealtap`, gh refuses it: the attestation names the
repository at the time of the build. `--bundle` asks GitHub nothing about the
repository, so the new name of the repository changes nothing here.

The bundle is in the releases from 0.2.0 on. For 0.1.0, leave out the
download of the bundle and the line `--bundle`, and log in first. nodkey 0.1.x
does not know `version --offline`, and never asks GitHub. The pullgate
recipe is in the releases from 0.7.0 on (its own bundle from 0.10.0 on), and
the Ansible recipe from 0.8.0 on.

GitHub redirects the old addresses of the repository, also those of the
release files, for `git`, `curl -L` and `gh`. This ends when somebody makes a
new repository `code6x/nodkey`, so never make one.
