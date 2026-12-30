# Working on sealtap

sealtap lets an AI coding agent use a secret or an SSH key only after a
person approves that one request on a phone. sealtap never puts the
secret into the agent's chat: the value goes only into the environment
of the one approved command, or with `--secret-file` into a private file
in memory for it, on the agent machine, and an SSH private key never
leaves the broker (the client gets only a signature). The agent writes
that command, so a bad command can still print or send the value, and
the agent can read it from the command's environment or file while it
runs (THREAT-MODEL.md section 5). Read [DESIGN.md](DESIGN.md) and
[THREAT-MODEL.md](THREAT-MODEL.md) before you change code. They are the
rules the code must follow.

## Layout

Planned. Each v1 issue adds its part.

- `install.sh` - the installer: it installs a release on a host, as root,
  after it checks the release (DESIGN.md section 18). `install.go`
  (package `sealtap`, at the root of the module) builds it into the
  binary with `go:embed`, for `sealtap update`. The tests of the script
  are in `install_linux_test.go`. CI checks it with shellcheck.
- `scripts/build-release.sh` - the one build of the release files. The
  release workflow and the Release check workflow both run it.
  `scripts/release-check/` has the checks of the Release check workflow
  (`.github/workflows/release-check.yml`, docs/releasing.md "Check a
  release candidate"). Their tests are in `scripts_linux_test.go`, at the
  root of the module. CI checks them with shellcheck.
  `scripts/release-check/stress.sh` has the table that divides the stress
  test into parts (docs/releasing.md "The parts of the stress test").
  `scripts/release-check/facts.sh` has the facts about a release (its
  repository, the identity of its attestation, its file names) in one
  place, by version. The other scripts there, `scripts/verify-release.sh`,
  the workflows of both and the weekly check of the newest release in
  `ci.yml` ask it (docs/releasing.md "The facts about a release").
  `scripts/verify-release.sh` is the verify gate of a release: release.yml
  runs it through `.github/workflows/verify-release.yml` on the files of
  the draft, before it publishes (docs/releasing.md "The verify gate").
- `goinstall_linux_test.go` (at the root of the module) - the test of
  `go install sealtap.dev/sealtap/cmd/sealtap@latest`, with no network
  (docs/releasing.md "go install").
- `cmd/sealtap/` - the one binary. Subcommands: `broker`, `try`, `run`,
  `ssh-agent`, `ssh-grant`, `preapprove`, `agent-browser-plugin`, `revoke`,
  `keygen`, `pair`, `audit verify`, `update`, `changes`, `version`, `doctor`,
  `setup`.
  `sealtap broker` starts the broker's parts in a fixed order, and stops
  them in a fixed order (DESIGN.md section 15). Its tests run it in a
  child process, with a fake Telegram server behind a fake HTTPS proxy.
  `sealtap try` (`try.go`, `tryapprover.go`, `trystore.go`) is the trial
  on one machine: the terminal approver and the test store live only
  there, and a test fails if any other file uses them (DESIGN.md section
  15, THREAT-MODEL.md T38).
- `internal/` - one package per part (config, transport, audit, approval,
  telegram, store, sshauth, client parts). Packages do not import
  `cmd/`.
  - `internal/api/` - the protocol between the clients and the broker:
    the paths, the headers, the request and answer types, and their caps.
  - `internal/version/` - versions of sealtap: the rule of a version that
    the other side sends, release versions, how two compare, and which name
    (nodkey or sealtap) a version has (DESIGN.md section 10).
  - `internal/grantkey/` - the token of a standing grant: make, parse,
    hash, and hide it in every format (DESIGN.md section 8).
  - `internal/pair/` - the one-time code and the proofs of a pairing:
    `sealtap broker pair` and `sealtap pair` (DESIGN.md section 10).
  - `internal/pause/` - the pause of the broker on disk: the file that
    `/pause` writes, and that goes only after `/resume` and a tap on its
    button. A file that cannot be read is a pause (DESIGN.md section 8,
    "The pause").
  - `internal/totp/` - TOTP codes made on the broker (RFC 6238) from the
    `login.totp` field of a Bitwarden item (DESIGN.md section 21).
  - `internal/loginmatch/` - the page URL of a website login and
    Bitwarden's URI match types (DESIGN.md section 21).
  - `internal/doctor/` - the checks of `sealtap doctor` (client) and
    `sealtap doctor broker`: read only, with the text and JSON form of
    the result (DESIGN.md section 15).
  - `internal/setup/` - `sealtap setup broker`: it makes what is missing on
    a broker host, and `--check` only looks; and `sealtap setup key NAME`:
    it makes an SSH key of the broker (DESIGN.md section 15,
    THREAT-MODEL.md T62). Also `sealtap setup move`, which moves a host from
    nodkey, the name up to 0.15.x (`move*.go`; DESIGN.md section 15, "The
    move from nodkey", THREAT-MODEL.md T69). Its tests use a fake root
    folder and fake commands, also a fake `nft`; never run it as root on
    your own machine to test it.
  - `internal/release/` - the newest release of sealtap on GitHub: the
    lookup for `sealtap version`, and the broker's check for a newer
    release, with its notice (DESIGN.md section 15). Its tests use a fake
    GitHub server; no test reaches the real GitHub.
  - `internal/broker/` - the broker's service: it answers each request in
    the order of DESIGN.md sections 5 and 6. `sealtap broker` makes its
    parts and runs it.
  - `internal/client/` - the client side: the requests to the broker
    (config, TLS key, deadline, short code, strict answer),
    `sealtap run` (DESIGN.md sections 5 and 15), `sealtap ssh-agent`
    (sections 6 and 15), `sealtap ssh-grant` (sections 13 and 15) and
    `sealtap preapprove` (sections 8 and 15), and `sealtap agent-browser-plugin`
    (section 21.10), with recorded requests of agent-browser in
    `testdata/`. `oldnames.go` has the names from before 0.16.0 that the
    client still knows (DESIGN.md section 14, "The old names").
- Files for one system: `*_linux.go`, `*_darwin.go`, `*_unix.go` (Linux and
  macOS, with a build tag) and `*_other.go`, which fails closed. The client
  runs on macOS too (DESIGN.md section 22); the broker runs on Linux only.
  The job `client on macOS` of ci.yml runs the tests of the client there,
  and `scripts/release-check/macos-install.sh`, which checks `install.sh`
  with the programs of macOS.
- `contrib/pullgate/` - the pullgate recipe: the broker host pulls its
  config from git, and the owner taps each change (docs/setup.md,
  "Change the config from git with pullgate"; THREAT-MODEL.md T52). It
  has two instances: the broker config (`check.sh`, `summary.sh`,
  `apply.sh`, `health.sh`, `lib.sh`) and the host instance (`host-*.sh`),
  with `setup.sh`, the templates `*.toml.in` and the manifest
  `pullgate-recipe.toml`, so `pullgate bootstrap --recipe` sets up both.
  `moved-lib.sh` stops both on a host that still has nodkey, and
  `move-host.sh` is what a person runs to move such a host, or back.
  Its tests are in `contrib_pullgate_linux_test.go`,
  `contrib_pullgate_host_linux_test.go` and
  `contrib_pullgate_moved_linux_test.go`, at the root of the module, and
  `contrib/pullgate/test/ci.sh`, which runs `pullgate bootstrap --recipe`
  in a container with systemd. With `move`, it runs `move-host.sh`, with
  the commands of docs/setup.md, on a broker host of nodkey. The
  release packs it (not `test/`) as `sealtap_VERSION_pullgate.tar.gz`;
  `scripts/release-check/recipe.sh` checks it.
- `contrib/ansible/` - the Ansible recipe: the role `roles/sealtap` (broker
  or agent side), the playbooks `broker-host.yml` and `agent-host.yml`
  for a data file, `check-data`, and `build.sh`, which makes the recipe
  of a release with the `install.sh` and the unit of the tag (DESIGN.md
  section 18, THREAT-MODEL.md T53). Its tests are in
  `contrib_ansible_linux_test.go`, at the root of the module, and
  `contrib/ansible/test/ci.sh`, which runs the role in a container with
  systemd, also on hosts of nodkey, the name up to 0.15.x. The release
  packs it as `sealtap_VERSION_ansible.tar.gz`.
- `contrib/systemd/` - the example systemd unit of the broker, with
  encrypted credentials and a sandbox (DESIGN.md section 16). `unit.go`
  builds it into the binary, for `sealtap setup broker`. Also the unit
  `sealtap-firewall.service`, which loads the firewall rules of the setup at
  boot (DESIGN.md section 15).
- `contrib/seal/` - the seal recipe: `sealtap-seal`, a script for
  `sealtap run` that puts one secret into an age or sops file
  (THREAT-MODEL.md T63). Its tests are in `contrib_seal_linux_test.go`, at
  the root of the module, and `test/e2e/seal_test.go`, with the real age
  and sops.
- `docs/` - the guides for people:
  - `docs/setup.md` - the setup guide: the broker host, the stores, the
    Telegram bot, the safety of the account and the host, the clients,
    upgrades and key changes. `README.md` has a short quick start that
    points to it.
  - `docs/manual-telegram-test.md` - the manual test with a real
    Telegram bot (issue #17), with a table for the results.
  - `docs/manual-ntfy-test.md` - the manual test with a real ntfy
    server, on Android and on an iPhone (issue #24), with a table for
    the results.
  - `docs/releasing.md` - how releases are made and checked, and the
    behavior-change gate.
  - `docs/updating.md` - one section per change in behavior for callers
    ("## Updating from X"): who is affected, what to do, a command.
  - `docs/agent-browser.md` - website logins with agent-browser: the
    plugin entry, the login steps and the `agents` Chrome profile.
  - `docs_test.go` (at the root of the module) checks that no shell
    block in a Markdown file at the root or in `docs/` ends a command line
    with a `#` comment: zsh does not treat it as a comment (#92).
- `test/e2e/` - the end-to-end test with `sshd` in a container (DESIGN.md
  section 17). Build tag `e2e`. The image of the container is
  `test/e2e/testdata/sshd`. `setup_test.go` runs `sealtap setup broker` in a
  container (`test/e2e/testdata/setup`), also with the real `nft`, only in
  the CI of GitHub.
- `test/move/` - the container test of `sealtap setup move`, with the real
  systemd: `sh test/move/ci.sh [IMAGE]` moves a broker of nodkey 0.15.0,
  built from its commit in this repository, kills both ways at each point of
  `ci.sh` (`killat.py` fails when it missed one), changes files as a person
  would, runs what the old Ansible role does, and goes back. IMAGE is
  another base image than the Debian 13 of its Dockerfile. CI runs it on
  Debian 12 and 13 and on Ubuntu 24.04 and 26.04. It needs Docker and Go,
  and removes what it makes.
- `test/compat/configs/` - broker configs that the last release accepts
  (`ok-*`) or refuses (`bad-*`). The Release check loads them with the
  candidate (docs/releasing.md).
- `tools/prgate/` - the behavior-change gate that the PR title workflow
  runs from the base commit of the pull request (docs/releasing.md,
  "Changes in behavior for callers"). `.github/pull_request_template.md` has its line.
- `test/contract/` - the contract tests (DESIGN.md section 17): what a
  caller of `sealtap run` sees. A change to one of them is a change in
  behavior for callers; see `test/contract/README.md`. Only that README
  and `*_test.go` files go in this folder.
- `.claude/agents/security-reviewer.md` - the security review every change
  gets. `.agents/skills/security-reviewer/SKILL.md` is its Codex form: a
  thin skill that only points to the agent file.
- `CONTRIBUTING.md` - the guide for contributors. It points to this file,
  `SECURITY.md` and `docs/releasing.md`; it does not copy them.
- `CODE_OF_CONDUCT.md` - the Contributor Covenant 2.1, with the contact
  for a report.
- `.github/ISSUE_TEMPLATE/` - the issue forms (bug report, feature request)
  and `config.yml`, with the link to the private security report.
- `.github/pull_request_template.md` - the checklist of a pull request.

## Commands

```sh
go test -race ./...
go vet ./...
# the tag adds the files of test/e2e
golangci-lint run --build-tags e2e
# needs Docker, ssh and git
go test -race -tags e2e ./test/e2e/...
```

The last one is the end-to-end test (DESIGN.md section 17). It builds
sealtap and a Docker image, and removes every container, network and image
that it makes.

## Rules

- **This repository is public.** Never add a real host name, domain name,
  IP address, MAC address, VPN or tailnet name, token, key, serial number,
  private name of a person, household or company, or a link to a private
  repository. Public product and project names are fine. Use example
  names: `laptop`, `web-1`, `db-1`, `example.com`, and IP addresses from
  `192.0.2.0/24`. Test keys and tokens are made by the test itself.
- **Never log, print or return a secret value**, not even in an error or a
  test failure. A type that holds a secret must hide it in `String` and
  `Format`.
- **Fail closed.** Every error, timeout, cancel or unclear case means deny.
- **The broker trusts nothing from the client** except what the pinned TLS
  key proves. Check every input on the broker side.
- **Every change has tests**, and they test the deny paths, not only the
  happy path.
- **Every change gets a security review** by the agent in
  `.claude/agents/security-reviewer.md` before it is committed. Fix what it
  finds. If you do not fix a finding, say why in the pull request.
  Claude Code: run it as the `security-reviewer` subagent. Codex: use the
  `security-reviewer` skill (it reads and applies the same file). The agent
  file is the one source: when you add or rename an agent, or change its
  `description`, change its skill in `.agents/skills/` the same way.
- **If a change alters** what a message shows, what the broker checks, or
  where a value goes, update DESIGN.md and THREAT-MODEL.md in the same pull
  request. If it changes the config, the example unit, a command, or a
  line that `docs/setup.md` or a `docs/manual-*-test.md` guide shows,
  update these guides too.
- **Dependencies:** the standard library, `golang.org/x/crypto`,
  `golang.org/x/net` (only `publicsuffix`, for website logins),
  `golang.org/x/sys` (only `unix`, for the client on macOS),
  `github.com/BurntSushi/toml` and `filippo.io/age` (for the
  credentials from the config repo of the pullgate recipe, DESIGN.md
  section 18). Anything else needs a reason in the pull
  request. The `1password` and `infisical` stores also link the official
  1Password and Infisical Go SDKs (DESIGN.md section 4).
- **Git:** one feature branch and one pull request per issue. Pull request
  titles follow [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`). Pull requests are
  squash merged. Never push to `main` directly.
- **Every pull request description** has the line
  `Changes behavior for existing callers: yes` or `no`. For `yes`, the
  title has `!` (`feat(run)!: ...`) and the pull request adds a section
  `## Updating from X` to `docs/updating.md`. A change to an existing
  file under `test/contract/` (not a new test, not its README) is
  always `yes`. CI checks it (docs/releasing.md).
- **Open work is a GitHub issue** with a "Done when" checklist, never a TODO
  file.
- **Every error says how to fix it.** Every error that a person or an
  agent sees says what is wrong, where (the file and line, the section and
  key, or the step), and how to fix it (a command, or a docs section). An
  error without a fix is a bug.
- **A hint is safe.** A hint never holds a secret value or text that the
  other side chose (T19, DESIGN.md section 15). It never tells the person to
  weaken a check, such as to copy a new pin without checking it. It says "as
  root", never `sudo`. On a client, it says only what the client may know
  about a refusal (#106).
- **A usage error is one line**, for example `sealtap run: give at least one
  --secret VAR=NAME; see "sealtap run --help" (exit 64)`. No usage text comes
  after it, so the error is the first and the last line.
- **Docs** use plain English and short sentences. Many readers are not
  native speakers. Dates are absolute (`2026-10-12`).
