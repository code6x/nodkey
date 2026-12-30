# The Ansible recipe of sealtap

An Ansible role that installs sealtap on the broker host or on an agent
machine, as [docs/setup.md](../../docs/setup.md) says, with the same
checks as `install.sh`. Two fixed playbooks run it from a data file, for
a host that keeps only data in its repository. Why it works this way:
[DESIGN.md section 18](../../DESIGN.md#18-build-ci-and-releases) and
[THREAT-MODEL.md T53](../../THREAT-MODEL.md).

- `roles/sealtap/`: the role.
- `playbooks/broker-host.yml`, `playbooks/agent-host.yml`: the playbooks
  for a data file.
- `check-data`: checks a data file.
- `build.sh`: makes the recipe of one release. The release workflow runs
  it.

## What the role does

Both sides (`sealtap_side`):

- The first time, it runs the `install.sh` of the tag of
  `sealtap_version`. The role holds that file, and checks its SHA-256
  before it does anything. `install.sh` checks the SHA-256 of the
  release in `SHA256SUMS`, its build attestation with
  `gh attestation verify`, and the version of the new binary. If a check
  fails, nothing is installed.
- When sealtap is installed already, it updates it only with the
  installed binary: `sealtap update --version X.Y.Z`. That runs the
  installer that is built into the installed, checked sealtap, with the
  same checks. The role brings no check of its own for an update.
- Before it runs the installed `/usr/local/bin/sealtap`, it checks that
  only root can change it and each directory above it, and that it is no
  link, as `install.sh` does.
- **Forward only.** It refuses a version older than the installed one.
  It also refuses an installed sealtap that is not a release, such as a
  build from the source.
- After the install or the update, it checks that `sealtap version` prints
  the version.
- A host that still has nodkey, the old name of sealtap, stops it before
  any change, unless you say that it may move the host: see
  [From the role of nodkey](#from-the-role-of-nodkey).

`sealtap_side: broker` also makes:

- the system user and group `sealtap`, with the home `/var/lib/sealtap`
  and the shell `/usr/sbin/nologin` (setup.md section 3);
- `/etc/sealtap` (root, `0755`) and `/etc/sealtap/credentials` (root,
  `0700`), for the credentials;
- `/etc/systemd/system/sealtap.service`: `contrib/systemd/sealtap.service`
  of the same tag, unchanged.

It never writes `broker.toml`, `known_hosts` or a credential from
outside. It can make the SSH keys of the broker on the host: see
[SSH keys](#ssh-keys). Fit the unit to the host with a drop-in, such as
`/etc/systemd/system/sealtap.service.d/local.conf`. The role writes only
its own drop-ins there, `credentials.conf` and `ssh-keys.conf`. The
credentials and `MemoryMax=` of the unit are data: see
[Credentials and MemoryMax](#credentials-and-memorymax). Without these
keys, a drop-in of your own can still change them. For example, to load
only two credentials:

```ini
[Service]
LoadCredentialEncrypted=
LoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred
LoadCredentialEncrypted=telegram-token:/etc/sealtap/credentials/telegram-token.cred
```

The empty line removes the lines of the unit, and of drop-ins whose
names sort before this one. `ssh-keys.conf` of the role sorts after
`local.conf` and `override.conf`, so its lines stay. The role does not enable or
start the broker: do that once by hand, after the setup of setup.md
sections 4 to 10. After a change of the binary or the unit, it restarts
the broker only if it runs (`systemctl try-restart`). The restart ends
the grants of an "Approve N min" tap; `sealtap_restart: false` turns it off.

The restart is a handler at the end of the play, so a failed task, such
as a failed config check, restarts nothing. The role writes the mark
`/var/lib/sealtap-ansible/restart-due` as soon as the binary or the unit
changed, and removes it after the restart. So the next run that passes
does a restart that a failed run left due.

The restart is also due when the broker runs, but not the file
`/usr/local/bin/sealtap` (its `/proc/PID/exe` ends in ` (deleted)`, or is
another file): `sealtap update` or `install.sh` ran by hand, with no
restart. A broker that runs the file on disk is not restarted.

A broker that you set up by hand may have changes in
`/etc/systemd/system/sealtap.service`. Before the first run, move them to
a drop-in, and look at `--check --diff`. The role keeps the old unit as
a backup file next to it. Changes of only `LoadCredentialEncrypted=` and
`MemoryMax=` lines can move to the data instead: see
[Credentials and MemoryMax](#credentials-and-memorymax).

`sealtap_side: agent` with `sealtap_ssh_agent_user` also runs
`sealtap ssh-agent` as a user unit of that account (setup.md section 11).
The unit is `/etc/systemd/user/sealtap-ssh-agent.service`, owned by root,
with `ConditionUser=` set to the account, and enabled as with
`systemctl --global enable`. So the role never writes into the home
directory of the account, which the agent can change. The unit never runs
next to `nodkey-ssh-agent.service`, the one of the role of nodkey: when it
starts, systemd stops the old one. It turns on linger
for the account, so the agent starts at boot. The role does not write
the client config (setup.md section 11). With `sealtap_ssh_agent_user`
empty, the role removes the user unit. It never turns linger off: the
account may need it for other units.

## Get the role

Each release from 0.16.0 on has the file `sealtap_<version>_ansible.tar.gz`.
It is in `SHA256SUMS` and covered by the build attestation, as the
binaries are. Download and check it on a trusted machine or on the host,
as root, with the steps of
[docs/releasing.md, "Verify a download"](../../docs/releasing.md#verify-a-download),
with the name of this file. Then unpack it into a directory that only
root can change:

```sh
VERSION=0.16.0
install -d -o root -g root -m 0755 "/opt/sealtap-ansible-$VERSION"
tar -xzf "sealtap_${VERSION}_ansible.tar.gz" -C "/opt/sealtap-ansible-$VERSION" --no-same-owner
```

The role of release X.Y.Z installs only sealtap X.Y.Z: it holds the
`install.sh` and the unit of that tag. The source of the role in the
repository has neither, and it refuses to run. To try the source, build
it: `sh contrib/ansible/build.sh X.Y.Z TAGDIR OUTDIR`, where `TAGDIR` is
a checkout of the tag `vX.Y.Z`.

## Settings

The defaults are in `roles/sealtap/defaults/main.yml`.

| setting | default | what it does |
|---|---|---|
| `sealtap_side` | `agent` | `broker` or `agent`. |
| `sealtap_version` | the version of the role | The release to install, `X.Y.Z`. It must be the version of the role. |
| `sealtap_restart` | `true` | Restart the broker (only if it runs), or the user unit, after a change of the binary or the unit. |
| `sealtap_move` | `false` | Move a host from nodkey, the old name of sealtap. See [From the role of nodkey](#from-the-role-of-nodkey). It is no key of a data file. |
| `sealtap_broker_config` | `""` | Broker side: the path of the config that the host provides. The role checks it with `runuser -u sealtap -- sealtap broker check --config PATH`, and fails if the check fails. Empty: no check. A data file may name only a file in `/etc/sealtap/`. |
| `sealtap_ssh_keys` | `[]` | Broker side: the SSH keys that the role makes on the host. See [SSH keys](#ssh-keys). |
| `sealtap_ssh_key_with_key` | `auto` | Broker side: the `--with-key` of `systemd-creds encrypt` for a new key: `auto`, `host` or `host+tpm2`. `auto` takes `host+tpm2` when `systemd-creds has-tpm2` says yes, else `host`. |
| `sealtap_credentials` | `[]` | Broker side: the credentials that the broker loads. See [Credentials and MemoryMax](#credentials-and-memorymax). Empty: the lines of the unit. |
| `sealtap_memory_max` | `""` | Broker side: `MemoryMax=` of the broker, such as `"2G"`. Empty: the `1G` of the unit. |
| `sealtap_ssh_agent_user` | `""` | Agent side: the account that runs `sealtap ssh-agent`. Never `root`. Empty: no user unit. |
| `sealtap_ssh_agent_linger` | `true` | Agent side: turn on linger for that account. |

`roles/sealtap/vars/main.yml` is written by `build.sh`: the version of the
role, the SHA-256 of its `install.sh` and of its unit, and the SHA-256
of the stock units of the releases (`stock-units.txt`). There is no
setting to skip a check.

The role needs ansible-core 2.19 or newer. An example play, run as root
on the host:

```yaml
- name: sealtap broker
  hosts: example-host
  become: true
  roles:
    - role: /opt/sealtap-ansible-0.16.0/roles/sealtap
      vars:
        sealtap_side: broker
        sealtap_broker_config: /etc/sealtap/broker.toml
```

It works with `ansible-playbook --connection local` too, for a host that
applies its own config. `--check --diff` shows what would change. A
second run with the same version changes nothing.

## From the role of nodkey

sealtap had the name nodkey up to 0.15.x. The command
`sealtap setup move` moves a host
([docs/setup.md, "From nodkey to sealtap"](../../docs/setup.md#from-nodkey-to-sealtap)).
The role never moves a host by itself, because the move stops the broker for
a moment and ends the grants of an "Approve N min" tap. On a host with
nodkey, it stops before any change, and says so.

To let the role do it, change the path of the role in your play, and the
names of the settings from `nodkey_` to `sealtap_`. Then run it once with
`-e sealtap_move=true`. For an agent machine, for example:

```sh
cd /opt/sealtap-ansible-0.16.0
ansible-playbook -i localhost, --connection local playbooks/agent-host.yml \
  -e sealtap_data_file=/etc/config-repo/sealtap.yml -e sealtap_move=true
```

The role then installs sealtap, runs `sealtap setup move --check`, and runs
`sealtap setup move` only if the check passes. When the check refuses the
host, the role stops with the reason; nodkey runs as before. After the move,
`sealtap_move` does nothing: you may leave it in a play.

- **It is no key of the data file**, so a commit to the repository of a host
  can never move the host.
- **With `--check`**, the role says that it would move the host, and ends: it
  cannot show the changes after the move.
- **A move that stopped in the middle**, or a `sealtap setup move --back` that
  did, stops the role, also with `sealtap_move`. The error says which command
  goes on. The same is true when a file of nodkey comes back after the move.
- **Settings with the old name** in a play, such as `nodkey_side`: the role
  stops, because it does not read them, unless the setting with the new name
  has the same value. So one play can set both names while you move your
  hosts one by one. Only `nodkey_version` is left alone: each role has its own
  version, and stops with any other `sealtap_version`.
- **A data file with the old names** of the keys, such as `nodkey_version`,
  works as before, and so do paths in `/etc/nodkey/`. A file may use both, but
  not both names of one key. So the data can stay as it is on the day of the
  move, and nodkey can still read it if you go back. The old names work at
  least up to 0.17.x.
- **On an agent machine**, `sealtap setup move` renames the user unit of the
  role, and then the role starts the new agent, which stops the old one. The
  new agent also serves the old socket, `$XDG_RUNTIME_DIR/nodkey/agent.sock`,
  and `nodkey` is a link to sealtap, so the scripts of the account work as
  before. The role does not look into home directories. If the account has a
  unit of its own in `~/.config/systemd/user`, such as
  `nodkey-ssh-agent.service`, stop and remove it, or the two agents fight
  for the socket.

## The data file

For a host that keeps only data in its repository, such as a host that
applies its config with pullgate, run a fixed playbook of the installed
recipe, with the data file of the host. As root, on the host:

```sh
cd /opt/sealtap-ansible-0.16.0
ansible-playbook -i localhost, --connection local playbooks/broker-host.yml -e sealtap_data_file=/etc/config-repo/sealtap.yml
```

Give the path with `-e sealtap_data_file=PATH`, never as `-e @PATH`. With
`@`, each key of the file would become a variable of Ansible, and a key
could change a setting that the file must not set. The playbook first
copies the file to a private temporary directory, runs `check-data` on
the copy, and reads the copy only if the check passes, into one
variable. So the file cannot change between the check and the read.
Then it runs the role with the keys of the schema.

The data file is YAML: one map, with only these keys.

| key | side | type | required |
|---|---|---|---|
| `sealtap_version` | both | text `X.Y.Z`, such as `"0.16.0"` | yes |
| `sealtap_restart` | both | `true` or `false` | no |
| `sealtap_broker_config` | broker | the path of a file in `/etc/sealtap/`, or `""` | no |
| `sealtap_ssh_keys` | broker | a list of maps: `name` (required) and `type` (optional), as in [SSH keys](#ssh-keys) | no |
| `sealtap_ssh_key_with_key` | broker | `auto`, `host` or `host+tpm2` | no |
| `sealtap_credentials` | broker | a list of 1 to 64 names, as in [Credentials and MemoryMax](#credentials-and-memorymax) | no |
| `sealtap_memory_max` | broker | a size in quotes: 1 to 6 digits and `K`, `M`, `G` or `T`, such as `"512M"` or `"2G"` | no |
| `sealtap_ssh_agent_user` | agent | the name of an account, not `root`, or `""` | no |
| `sealtap_ssh_agent_linger` | agent | `true` or `false` | no |

The names from the time of nodkey, such as `nodkey_version`, are the same
keys: see [From the role of nodkey](#from-the-role-of-nodkey).

`check-data` fails on another key, a key that is there twice, a wrong
type, a version that is not `X.Y.Z`, and a version older than the
installed sealtap. A text value may hold only the characters of a path
or an account name, so no value is an Ansible template. The role still
checks that the version is the version of the role. Check a file before
you commit it:

```sh
./check-data --side broker --installed 0.16.0 sealtap.yml
```

`--installed` names the installed version; `--installed none` means
that no sealtap is installed. `check-data` never runs sealtap. It prints no
value of the file, and the name of a key only if it is a plain name.
Exit codes: 0 good, 1 not good, 64 wrong usage.

An example for the broker host:

```yaml
sealtap_version: "0.16.0"
sealtap_broker_config: /etc/sealtap/broker.toml
sealtap_restart: false
sealtap_ssh_keys:
  - name: deploy
```

## SSH keys

A broker SSH key must be made on the broker host, never on an agent
machine (docs/setup.md section 6). The role can do that for you. List
the keys on the broker side:

```yaml
sealtap_ssh_keys:
  - name: deploy
  - name: backup
    type: ecdsa-p256
```

A name has 1 to 32 characters: `a` to `z`, `0` to `9` and `-`, and does
not start with `-`. The type is `ed25519` (the default), `ecdsa-p256`,
`ecdsa-p384` or `ecdsa-p521`. For each name whose
`/etc/sealtap/credentials/ssh-NAME.cred` is not there, the role:

1. makes the key with `ssh-keygen` in a private directory in `/run`
   (tmpfs), with no passphrase and the comment `sealtap-NAME`;
2. encrypts it with `systemd-creds encrypt --name=ssh-NAME` and the
   `--with-key` of `sealtap_ssh_key_with_key`, to a temporary name;
3. writes the public key to `/etc/sealtap/ssh-NAME.pub` (`0644`);
4. links the credential to `ssh-NAME.cred` (`0600`, root). This is the
   last step, so a run that stops leaves no half key, and the next run
   makes it again. The private directory is removed, also when a step
   fails; a run that was killed leaves it in `/run`, in memory, and the
   next run removes it first.

One task does steps 1 to 4, with `no_log`: the private key never goes
into a variable or the output of Ansible. If it fails, the error says
only that the key was not made. Check then that
`systemd-creds encrypt` works on the host (docs/setup.md section 3).

Then the role writes `/etc/systemd/system/sealtap.service.d/ssh-keys.conf`
with a line for each listed key, such as
`LoadCredentialEncrypted=ssh-deploy:/etc/sealtap/credentials/ssh-deploy.cred`,
and restarts the broker, unless `sealtap_restart` is false. The stock
unit has the same line for `ssh-deploy`, with the same file; systemd
loads it once. The role
prints each new public key and its fingerprint: add the public key to
`authorized_keys` on the target hosts. It does not write `broker.toml`:
add a section for each key yourself (docs/setup.md section 7):

```toml
[key.deploy]
file = "${CREDENTIALS_DIRECTORY}/ssh-deploy"
clients = ["laptop"]
ask = "always"
```

Some rules:

- The role **never replaces or removes** a key that is there, also when
  its type in the list changed. To change a key, make a new one with a
  new name (docs/setup.md section 13).
- A name that leaves the list keeps its two files. The role takes its
  line out of `ssh-keys.conf` and prints a warning once. Remove
  `[key.NAME]` from the config too, or the broker does not start. With
  an empty list, the role removes `ssh-keys.conf`.
- If the unit already loads `ssh-NAME` from another file, such as a
  key made by hand, the role refuses to make the key `NAME`: that would
  replace the key for the broker. Use another name.
- A `.pub` without its `.cred` is what a run that stopped leaves: the
  next run makes a new key and writes a new `.pub`.
- `--check` makes nothing. It says which keys it would make.
- The host needs `ssh-keygen` (the package `openssh-client` on Debian)
  and `/run` on tmpfs.

## Credentials and MemoryMax

The stock unit loads nine credentials and sets `MemoryMax=1G`. A host
that needs other names, or another size, sets them in the data:

```yaml
sealtap_credentials:
  - broker-tls-key
  - telegram-token
  - ssh-deploy
sealtap_memory_max: "2G"
```

Each name `NAME` loads `/etc/sealtap/credentials/NAME.cred` as the
credential `NAME`. A name has 1 to 64 characters: `a` to `z`, `0` to `9`
and `-`, does not start with `-`, and is in the list once. The role
writes them into its drop-in
`/etc/systemd/system/sealtap.service.d/credentials.conf`:

```ini
[Service]
LoadCredentialEncrypted=
LoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred
LoadCredentialEncrypted=telegram-token:/etc/sealtap/credentials/telegram-token.cred
LoadCredentialEncrypted=ssh-deploy:/etc/sealtap/credentials/ssh-deploy.cred
MemoryMax=2G
```

- The empty `LoadCredentialEncrypted=` removes all lines of the unit,
  also `ssh-deploy`. List `ssh-deploy` here, or `deploy` in
  `sealtap_ssh_keys`. A key of `sealtap_ssh_keys` is not listed here
  again: `ssh-keys.conf` sorts after `credentials.conf` and loads it.
- Only `sealtap_memory_max`: the drop-in has only `MemoryMax=`, and the
  credential lines of the unit stay. Only `sealtap_credentials`: the
  `1G` of the unit stays.
- Neither key: the role writes no drop-in, and removes
  `credentials.conf` if an earlier run wrote it.
- A new or changed drop-in restarts the broker (only if it runs), as
  for a new binary. A credential that leaves the list is gone for the
  broker after the restart; the role never deletes its file.

With a key set, the role checks these before any change, so a failed
check changes nothing and restarts nothing:

1. Each `/etc/sealtap/credentials/NAME.cred` is a plain file of root,
   not a link. A missing one stops the play: the broker could not
   start without it.
2. No other drop-in of the unit sets the same setting
   (`LoadCredentialEncrypted=` for `sealtap_credentials`, `MemoryMax=` for
   `sealtap_memory_max`), such as a `local.conf` with the lines of the
   example above. It would win over the data, or load a credential that
   the data does not list. The role stops; remove those lines as root.
3. A unit that was changed by hand: `/etc/systemd/system/sealtap.service`
   is not the stock unit of a release. The role replaces it only when:
   - it differs from the unit of the role only in
     `LoadCredentialEncrypted=` and `MemoryMax=` lines (and comments).
     Another change, such as `Environment=`, stops the play: keep it in a
     drop-in such as `local.conf`. The error names the setting, never
     its value;
   - the data lists every credential that systemd loads for the unit
     and its drop-ins (`busctl`, systemd's own view): in
     `sealtap_credentials`, or `ssh-NAME` as `NAME` in `sealtap_ssh_keys`.
     Else the play stops with the names that are missing.

   A `MemoryMax=` of that unit goes back to the `1G` of the stock unit
   when `sealtap_memory_max` is not set; the run warns about it.

Without both keys, the role does what it did before: it replaces any
unit, and keeps the old one as a backup file.

On a new host, the credential files come after sealtap is installed (the
TLS key of the broker is made with `sealtap keygen`, docs/setup.md
section 3). So run the role without `sealtap_credentials` first, put the
files there as root, and then add the key to the data.

## Update

Get the recipe of the new release, and check it, as in "Get the role".
Then set `sealtap_version` to the new version in the data file or the
play, and run it with the new recipe. It runs `sealtap update --version`
of the installed sealtap, installs the unit of the new tag, and restarts
the broker if it runs. Read the changes first: `sealtap update --notes`
(setup.md section 13).

## Tests

`contrib/ansible/test/ci.sh DIST NEW OLD` runs the recipe in a Debian
stable container with systemd, for both sides: NEW is a build of the
commit (`scripts/build-release.sh NEW DIST`). It also moves two hosts that
the real role of nodkey OLD, from its release, set up. Its groups of tests
run at the same time, each with its own containers. CI runs it.
`contrib_ansible_linux_test.go`, at the root of the module, tests
`check-data` and `build.sh`.
