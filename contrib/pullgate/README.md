# The pullgate recipe of sealtap

These files let the broker host pull its config and its host settings
from private git repos with [pullgate](https://github.com/code6x/pullgate).
The owner taps Apply on Telegram for each commit. Each release ships
them as `sealtap_VERSION_pullgate.tar.gz`, a pullgate recipe with two
instances, so one command sets up a broker host:

```sh
pullgate bootstrap --recipe https://github.com/code6x/sealtap/releases/download/vX.Y.Z/sealtap_X.Y.Z_pullgate.tar.gz \
    --instance sealtap-broker --repo ssh://git@github.com/owner/broker-config.git \
    --instance sealtap-host --repo ssh://git@github.com/owner/host-data.git
```

The steps are in [docs/setup.md](../../docs/setup.md), "Change the
config from git with pullgate" and "The host instance".

| file | runs as | what it does |
|---|---|---|
| `pullgate-recipe.toml` | - | the manifest: the two instances, their templates and their setup; the build writes the version |
| `sealtap-broker.toml.in` | - | the template of `/etc/pullgate/sealtap-broker.toml` |
| `sealtap-host.toml.in` | - | the template of `/etc/pullgate/sealtap-host.toml` |
| `setup.sh` | root | the setup of an instance at the bootstrap: the checks that were steps by hand; for the host instance on a host with no sealtap, the install of sealtap |
| `check.sh` | check user | broker config: checks a new commit |
| `summary.sh` | check user | broker config: the change list in the question |
| `apply.sh` | root | broker config: installs the two files, and the changed credentials of `credentials/`, and reloads or restarts the broker; puts the old files back on a failure |
| `health.sh` | root | both: waits for the broker to say that it runs the new config; with `--binary` (host), also that it runs the installed sealtap file. After a failed first apply, the broker instance puts the old config files back |
| `lib.sh` | - | broker config: the shared part, such as the one rule for "reload or restart", and the credentials from `credentials/NAME.age` |
| `moved-lib.sh` | - | both: is this host moved from nodkey, the old name of sealtap? |
| `settings.default.toml` | - | the default host settings of the broker config instance (`credential_signers`, `credential_with_key`, `approvers_from_repo`); `setup.sh` writes them once |
| `host-check.sh` | check user | host: `check-data` on `host.yml`, only the files of the data repo layout, the rules of the host |
| `host-summary.sh` | check user | host: the `⚠` lines first, then the changed keys |
| `host-apply.sh` | root | host: the recipes of a new version first, then `broker-host.yml`, then `pullgate recipe use` |
| `host-get-recipe.sh` | root | host: gets and checks the Ansible recipe of a release (and the pullgate recipe) |
| `host-lib.sh` | - | host: the shared part |
| `host-unit.py` | check user, root | host: the unit and its drop-ins against `sealtap_credentials`, `sealtap_memory_max` and `sealtap_ssh_keys`, for the check, the summary and setup |

Both `apply` commands take one lock, `/run/nodkey-broker-apply.lock`, so the
two instances never restart the broker at the same time. The lock keeps the
name from before the rename: so an instance with this recipe and one that
still has the recipe of nodkey never apply at the same time, and
`sealtap setup move` takes the same lock. A new version moves both instances
to the recipe of that version only after its playbook passed.

**A new host.** On a host with no sealtap, the setup of the host instance
installs sealtap: it gets and checks the Ansible recipe of its own version
(`host-get-recipe.sh`), runs `broker-host.yml` with no broker config, and
checks the version and the unit. It does not start the broker. The
credentials, the first `broker.toml` and the first start stay steps by
hand. Until the broker runs, `host-check.sh` fails each commit, so no
question comes. When the check cannot ask systemd, the question says what
Apply needs, and `host-apply.sh` stops before any change. The order: the
host instance alone, the broker by hand, the first Apply, then the broker
config instance with `--add` (docs/setup.md, "Set up a new host"). The setup of the broker config
instance refuses a host with no sealtap. So `pullgate-recipe.toml` does not
name `sealtap` in `requires`: pullgate checks the programs of all instances
before any setup runs.

**A takeover.** The host instance also sets up on a host whose sealtap A
is older than the recipe B, from 0.16.0 on (never a newer one). Until its
first Apply updates sealtap to B, its scripts run `check-data` of the
Ansible recipe of B with `--installed A`, take only `sealtap_version` B,
and the first question starts with
`⚠ sealtap A → B: Apply updates sealtap and restarts the broker; short grants end`.
The order: the host instance, its first Apply, then the broker config
instance, which needs the recipe of the installed version (docs/setup.md,
"Take over a host with an older sealtap").

**A host with nodkey.** sealtap had the name nodkey up to 0.15.x. This recipe
works only on a host that `sealtap setup move` moved. On any other host with
nodkey, `setup.sh`, both checks and both applies stop before any change, and
say how to move it: they never take such a host for a new, empty one. No
commit and no tap can move a host. The owner runs `move-host.sh` of this
recipe as root, first with `--check`. It finds the instances, installs
sealtap, runs the move, and gives the instances this recipe (docs/setup.md,
"A broker host with pullgate"). It runs only from the folder that `pullgate
recipe fetch` made, and only when nobody changed a file there. With `--back`,
it undoes the move, and gives the instances the recipe of nodkey again. After
the move:

- the instances keep their old names, such as `nodkey-broker`, with
  `--recipe-instance sealtap-broker`;
- `broker.toml` may keep the old paths, such as
  `known_hosts = "/etc/nodkey/known_hosts"`: the move leaves a link there;
- `host.yml` may keep the old key names, such as `nodkey_version`; the
  question then says that they are old.

Tests: `contrib_pullgate_linux_test.go`,
`contrib_pullgate_host_linux_test.go`,
`contrib_pullgate_newhost_linux_test.go`,
`contrib_pullgate_takeover_linux_test.go` and
`contrib_pullgate_moved_linux_test.go` at the root of the module, and
`test/ci.sh`: `pullgate bootstrap --recipe` of a pinned pullgate
release on a test build, in a Debian 13 container with systemd, with a
real broker (a fake bot token), a fake release server, a fake gh and a
fake Telegram:

```sh
sh scripts/build-release.sh 1.2.3 /tmp/dist
sh contrib/pullgate/test/ci.sh /tmp/dist 1.2.3
```

With a third argument OLD, `test/ci.sh` runs `test/takeover.sh`
instead: the takeover of a host with sealtap OLD, set up by hand. OLD is a
published release, or the folder of a test build of it. The version of the
test build must then be a published release, newer than OLD: the first Apply
gets it from GitHub with `sealtap update` of OLD.

```sh
sh scripts/build-release.sh 0.17.0 /tmp/dist
sh contrib/pullgate/test/ci.sh /tmp/dist 0.17.0 0.16.0
```

With `new-host` as the third argument, it runs `test/newhost.sh`: a host
with no sealtap. The version must be a published release here too: the
setup installs it from GitHub.

```sh
sh scripts/build-release.sh 0.16.0 /tmp/dist
sh contrib/pullgate/test/ci.sh /tmp/dist 0.16.0 new-host
```

With `fake-attestation` as the last argument, after OLD or `new-host`,
the version needs no published release: a local server in the container
plays GitHub. The real gh must refuse this build, as nobody signed it.
Then the test gives a fake gh with `--gh`, and goes on. So the check of
the attestation that passes there is a fake one; the two runs above do
the real one.

```sh
sh scripts/build-release.sh 9.9.8 /tmp/old
sh scripts/build-release.sh 9.9.9 /tmp/dist
sh contrib/pullgate/test/ci.sh /tmp/dist 9.9.9 /tmp/old fake-attestation
```

With `move` as the third argument, it runs `test/move.sh`: the real recipe
of nodkey 0.14.0 sets up a host, and the commands of docs/setup.md, with
`move-host.sh`, move it to sealtap, and back. The version must be the one in
these commands. The attestations of the releases are fake there too.

```sh
sh scripts/build-release.sh 0.16.0 /tmp/dist
sh contrib/pullgate/test/ci.sh /tmp/dist 0.16.0 move
```
