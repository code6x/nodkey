# Updating sealtap

This page lists each change in sealtap that can break a program or a
script that uses it: a new default, other output on stdout or stderr, a
new exit code, other signals, another process that runs the command, a
new meaning of a config key, or a new time limit. Before you update,
read every section from your version up to the new one.

Each section says who is affected, what to do, and gives a command that
shows the new way. The steps of an update itself are in
[docs/setup.md, section 13](setup.md#13-upgrades-and-key-changes).

From 2026-11-17 on, the release notes list such a change under
"⚠ BREAKING CHANGES", and its pull request adds a section here
([docs/releasing.md](releasing.md#changes-in-behavior-for-callers)).
Older releases listed it as a normal feature.

## Updating from 0.18.0 or older

**What changed.** On Linux, the client now refuses a token file of
`--grant-token` when another user can change a folder on the way to it.
Before, it checked only the file. Each folder on the way must belong to root
or to the user that runs sealtap, and group and others must not be able to
write to it. A folder with the sticky bit, such as `/tmp`, still passes when
root or that user owns it, but a symbolic link in it must belong to root or
to that user too. On macOS, nothing changes: the client already checked this.

`sealtap run`, `sealtap preapprove` and `sealtap ssh-agent` then stop with
exit code 64 before they ask the broker, and the error names the folder:
`group or others can write to this directory`, or `is owned by user ID`. The
token file and the grant stay as they are.

**Who is affected.** A job on Linux whose token file is in, or below, a
folder that its group or others can write to. Some systems make each new
folder so (mode `0775`, from a umask of `0002`). Also a job with a folder on
the way that belongs to another user, not root, or with a symbolic link of
another user in a folder such as `/tmp`. The folder of
[the guide](setup.md#a-job-that-runs-every-night-standing-grants),
`/var/lib/nightly-backup` with mode `0700`, is fine.

**What to do.** Look at each folder on the way, for example:

```sh
namei -l /var/lib/nightly-backup/token
```

Take the right to write away from group and others, for each folder that
the error names:

```sh
chmod go-w /var/lib/nightly-backup
```

If others must write to that folder, or it belongs to another user, move the
token file to a private folder, and give the new path to `--grant-token`.

## Updating from 0.17.0 or older

**The text after a Deny or a timeout (#402, #403).** When a request waited
for the person and was not approved, the client now says which of the two it
was. Before, it said `denied` for both:

- `denied by an approver`: a person tapped Deny.
- `denied: not approved in time; tell the approver before you ask again`:
  the time was over.

So the last line of `sealtap run` is, for example,
`sealtap: denied by an approver (exit 77)`. `sealtap ssh-grant`, `sealtap
preapprove`, the lines of `sealtap ssh-agent` and the errors of `sealtap
agent-browser-plugin` use the same texts. The exit code is still 77. Every
other refusal still says `denied`, or what it said before: for example a
secret that the client may not use, or a reload of the broker's config that
changed the request while it waited.

The broker sends the reason in a new header, `Nodkey-Denied`. The new texts
come only when the broker and the client are both newer than 0.17.0. With
one older side, the text is `denied`, as before.

**Who is affected.** A script or an agent that looks for the exact text
`sealtap: denied (exit 77)`, or for `): denied` at the end of a line of
`sealtap ssh-agent`.

**What to do.** Check the exit code 77, not the reason. When your command can
exit with 77 too, also check that the last line on stderr ends with
`(exit 77)`. Both stay as they were:

```sh
sealtap run --secret GH_TOKEN=github-token -- gh pr list
if [ "$?" -eq 77 ]; then echo "no approval" >&2; fi
```

If the text says `not approved in time`, tell the approver first, and then ask
again. If it says `denied by an approver`, ask the person why. Do not ask
again in a loop.

## Updating from 0.16.0 or older

Most people do not have to do anything: `sealtap run`, `ssh`, and programs that
start `ssh`, such as `git`, work as before.

**What changed (#373, #389).** `sealtap ssh-agent` gives a signature only
when it sees that the program that asked for it is still connected. Without
`--grant-token`, it already looked for this while the request waited. Now:

- With `--grant-token`, a program that closed its side for writing (`shutdown`
  with `SHUT_WR`) before it has the answer gets no signature. 0.16.0 gave it
  one. The agent looks before it sends the request to the broker, and again
  right before it gives the signature. A program that closes its side between
  these two looks gets no signature, but still spends a use of the grant. A
  second try can then be one use too many, which ends the grant. The agent
  writes the reason on stderr:
  `ssh closed its connection while the request waited`.
- When the agent cannot see whether the program is still connected, it gives
  no signature, with or without `--grant-token`. 0.16.0 went on with the
  request. This case is very rare. The reason on stderr is
  `the agent cannot see whether ssh still waits; start the login again`.

Smaller changes:

- At its start, `sealtap ssh-agent` removes an old socket that no program
  uses. When another program puts a new socket there at that moment, the agent
  now leaves it there and stops with exit code 1. When this happens at the old
  socket of nodkey, the agent does not stop. It runs without that socket.
- Two error texts are better. For a folder that all users share, such as
  `/tmp`, the error now says to use a private folder. Before, it said to use
  `chmod`. When the client config is missing, and a folder on its path is a
  link that works, the error now says to make the config. Before, it said to
  correct the link. The exit codes are the same.
- `sealtap help --h` and `sealtap audit --h` print the help and exit with 0, as
  `--help` does. Before, they were a usage error (exit 64).

**Who is affected.** A program of your own that uses the socket of
`sealtap ssh-agent --grant-token`, and closes its side for writing before it
has the answer. A script that reads these error texts, or that expects exit 64
from `sealtap help --h` or `sealtap audit --h`.

**What to do.** In such a program, call `shutdown` or `close` only after you
have the answer. To see if a login got no signature, and why, read the lines of
the agent. When a job starts the agent, they are in the journal of the job. For
`nightly-deploy`, the example job in
["A job that runs every night"](setup.md#a-job-that-runs-every-night-standing-grants),
run this as root:

```sh
journalctl -u nightly-deploy | grep 'no signature'
```

For the agent that runs as your user service, run this as your own user:
`journalctl --user -u sealtap-ssh-agent | grep 'no signature'`.

## Updating from 0.15.1 or older

**What changed (#367, #385).**
nodkey has the new name sealtap. The client knows the old
names too, so your scripts keep working while you change them. When both
the old and the new name are set, the new one wins:

| old name | new name | how the old one works |
|---|---|---|
| the program `nodkey` | `sealtap` | It stays the old program until you run `sealtap setup move` as root. Then `nodkey` is a link to sealtap. |
| `NODKEY_CONFIG`, `NODKEY_REASON` | `SEALTAP_CONFIG`, `SEALTAP_REASON` | They count when the new ones are not set or empty. If the two config variables name two files, a warning line on stderr says which one is used. |
| `~/.config/nodkey/` | `~/.config/sealtap/` | sealtap uses the old folder as long as the new one has no `client.toml`. This one stays for good. |
| `$XDG_RUNTIME_DIR/nodkey/agent.sock` | `$XDG_RUNTIME_DIR/sealtap/agent.sock` | Without `--socket`, `sealtap ssh-agent` listens on both, and says so in one more line on stderr. |
| `nodkey.list`, `nodkey.totp` | `sealtap.list`, `sealtap.totp` | The agent-browser plugin takes both. |

Except for the folder, the old names go away in a later release, but not
before 0.18.0. A section of this page will say when. Some names never
change, because old and new versions, or files that you signed, share them:
the headers `Nodkey-*` between client and broker, the texts in the proof of a
pairing, the start `nkg_` of a grant token, and `nodkey-credential:NAME`, the
namespace of a signed credential. On a moved host, the links `/etc/nodkey` and
`/var/lib/nodkey` and the mask of `nodkey.service` stay too. So does the
firewall of `nodkey setup broker`: the table `inet nodkey` and the unit
`nodkey-firewall.service`
([docs/setup.md, section 9](setup.md#a-firewall-for-the-broker-port)).

When the old names go away, `sealtap run` gives its command the config and the
reason under the new names, `SEALTAP_CONFIG` and `SEALTAP_REASON`, and no
longer under the old ones.

Some things have no old form. Each line of sealtap on stderr starts with
`sealtap: ` in place of `nodkey: `, also the last line with the exit code.
The exit codes are the same. The parent of a masked command has the process
name `sealtap`, or `nodkey` when the caller started it by the link.

`sealtap run` gives its command the config and the reason only under the
old names, `NODKEY_CONFIG` and `NODKEY_REASON`, as nodkey did, also when you
set the new ones. A `sealtap` and an old `nodkey` in the command both read
them. And a value that a script in the command sets for its own call wins,
under either name. When it sets `SEALTAP_CONFIG` to another file, that call
prints the warning line about two configs.

**Who is affected.** A program that reads the lines on stderr, or that checks
the name of its parent. A script that removes `NODKEY_CONFIG` or
`NODKEY_REASON` for a command: it must remove the new ones too, because
they win. A command of `sealtap run` that itself reads `$SEALTAP_CONFIG` or
`$SEALTAP_REASON`: they are not there, so it must read the old names too.
Each host: `nodkey update` cannot install sealtap, and a broker of nodkey
no longer says that a newer release is out: it asks for the release at the old
address on GitHub, and follows no redirect. A broker of 0.15.1 says so in one
notice at each start; an older one says nothing. A play with the Ansible
role, and a host with the pullgate recipe: the role and the recipe of sealtap
stop on a host with nodkey, and change nothing, until the host is moved.

**What to do.** Move one machine at a time, in any order: a nodkey and a
sealtap work together. Begin with an agent machine. By hand, first
[install sealtap next to nodkey](setup.md#first-on-each-machine): in a root
shell that does not go through the agent's account, download the new
`install.sh`, read it, and run it. Then find your kind of machine:

| machine | the way |
|---|---|
| agent machine | After the install, as root: `sealtap setup move --check`, then `sealtap setup move` ([steps](setup.md#an-agent-machine)). |
| broker host, by hand | First bring it to nodkey 0.15.1 (`nodkey update --version 0.15.1`) and start it once with it. After the install, as root: `sealtap setup move --check`, then `sealtap setup move` ([steps](setup.md#the-broker-host)). |
| either one, with the Ansible role | A broker host first needs nodkey 0.15.1, started once. Then take the role of the new release, change the settings in your play from `nodkey_` to `sealtap_`, and run it once with `-e sealtap_move=true` ([README](../contrib/ansible/README.md#from-the-role-of-nodkey)). The keys of a data file, such as `host.yml`, work with both names. |
| broker host with pullgate | Bring it to nodkey 0.15.1 with a commit and a tap. Then, as root, run the script of the new recipe, first with `--check` ([steps](setup.md#a-broker-host-with-pullgate)). |

The move keeps the standing and the scheduled grants. It ends the ones of
an "Approve N min" tap and the login pre-approvals. The step to 0.15.1 from a version before 0.15.0 ends
all grants. `sealtap setup move --back` goes back, and on a broker host with
pullgate, `move-host.sh --back` ([steps](setup.md#going-back)). Leave the paths with `/etc/nodkey` in `broker.toml`
as they are: they work. When you change the path of a store file, a store
program or an SSH key file there later, the standing and scheduled grants that
use this store or this key end.
Then find the old names in your scripts, units and configs, and change
them. To call sealtap with the default config, whatever is set:

```sh
env -u SEALTAP_CONFIG -u NODKEY_CONFIG sealtap doctor
```

## Updating from 0.14.0 or older: more variable names are refused

**What changed (#35, #371).** The broker and the client refuse more variable
names, because a compiler, a tool of macOS or Homebrew prints their value:
`CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`, `OBJC_INCLUDE_PATH`,
`OBJCPLUS_INCLUDE_PATH`, `LIBRARY_PATH`, `SOURCE_DATE_EPOCH`,
`DEVELOPER_DIR`, `SDKROOT`, `CCC_OVERRIDE_OPTIONS`, the six names that end
with `_DEPLOYMENT_TARGET`, and `HOMEBREW_*`
([DESIGN.md section 5](../DESIGN.md#variable-names-that-the-broker-refuses)).
Lower case is refused too. A `HOMEBREW_` name with `TOKEN`, `PASSWORD`,
`KEY`, `AUTH`, `COOKIE` or `PASSPHRASE` in it still passes, such as
`HOMEBREW_GITHUB_API_TOKEN`.

**Who is affected.** A call that puts a secret into one of these names, such
as `--secret HOMEBREW_MIRROR=mirror-url`.

**What to do.** Give the secret another name, one that the command reads for
a secret, for example:

```sh
nodkey run --secret GH_TOKEN=github-token --reason "list the issues" -- gh issue list
```

## Updating from 0.14.0 or older: `nodkey revoke --all` can fail

**What changed (#246, #315).** `nodkey revoke --all` exits 1 when the grants
ended but the audit log could not record it, such as on a full disk.
Before, it printed success and exited 0, and a restart opened the grants
again. After a run in which a write to the audit log failed, the next
start opens no grant from before, and sends an alarm. `nodkey ssh-grant`
is refused (exit 77) when a Deny or a `nodkey revoke --all` came between
the tap and the start of the grant. Before, it exited 0 with no grant.

**Who is affected.** A script that runs `nodkey revoke --all`.

**What to do.** Check the exit code, and do what the message says:

```sh
nodkey revoke --all || echo "a restart may open some grants again"
```

## Updating from 0.14.0 or older: grants must be approved again

**What changed (#246, #317).** After a restart, the broker opens a scheduled or
standing grant again only when the audit log shows that it started: the
new entry `grant_started`, which follows the `decision`. A log of 0.14.0
or older has no such entry, so the first start after the update drops
every grant from before, once. The notice after the start lists them.
The question of the pullgate recipe of 0.14.0 for this update says
`short grants end`. That is not true for this one update: all grants end.

**Who is affected.** Each client with a scheduled or standing grant, and
a program that reads the entries of the audit log.

**What to do.** Ask for each grant again after the update, for example:

```sh
nodkey preapprove --secret github-token --uses 1 \
  --from 2027-01-10T03:00 --until 2027-01-10T04:00 --reason "job nightly-backup"
```

## Updating from 0.14.0 or older: some lines of `config-diff` say more

**What changed (#311, #327).** Some lines of `nodkey broker config-diff` say
more: a new `[standing]` also has `warn_days` and `summary`; another
`collection` or `store` of a `[logins.*]`, or a removed item rule, also
says what happens to an item that another `[logins.*]` has too (the line
of a removed `[logins.*]` now says that the item "can get" the other
rule); and a
`field` of a 1Password item shows a second space as `\x20`, and its
letters that are not plain ASCII also as codes.

**Who is affected.** A script that reads the full text of these lines. The
start of each line, the `⚠` and the exit codes are the same. The pullgate
recipe takes the new lines with no change.

**What to do.** Read only the start of a line in such a script. To see the
new text, compare the live config with a copy that has a new `[standing]`:

```sh
nodkey broker config-diff /etc/nodkey DIR
```

## Updating from 0.14.0 or older: a restart ends a grant whose config changed

**What changed (#246, #326).** A scheduled or standing grant does not open again
after a restart when one of its names means something else now: another
store item or SSH key, a new or added host key of a host of the grant, or
a new TLS key of the client. Before, the grant followed the name. A reload
already ends such a grant, but not for an added host key, or for one that
moved to another host name that the key allows. The new
field `scope_sha256` of a `decision` in the audit log holds the digest
that the broker compares.

**Who is affected.** A client with such a grant, when you change what a
name means and restart the broker, and a program that reads the entries of
the audit log.

**What to do.** Ask for the grant again after such a change, for example:

```sh
nodkey preapprove --secret github-token --uses 1 \
  --from 2027-01-10T03:00 --until 2027-01-10T04:00 --reason "job nightly-backup"
```

## Updating from 0.14.0 or older

**What changed (#300, #301).** `nodkey broker config-diff` has other texts for a
change of the approvers, such as `new approver "Bea" (223456789); this
person can approve every request` in place of `approver ... added`, and
marks more of them with `⚠`: a removed approver, another first one, and a
first name or no name any more. With Telegram, the bot now answers `/id` in
a private chat with the user ID of the person who sends it. With
`user_ids`, the broker also asks Telegram after its start whether the bot
can write to each approver, and tells the others when it cannot.

**Who is affected.** A script that reads the lines of `config-diff` about
`[telegram]`. The exit codes are the same. With the pullgate recipe, a
commit still cannot change the approvers, unless you turn that on
([Approvers from the config repo](setup.md#approvers-from-the-config-repo)).

**What to do.** Change such a script to the new texts. With the pullgate
recipe, update nodkey first, then the recipe. To see the new lines,
compare the live config with a copy that has one more approver:

```sh
nodkey broker config-diff /etc/nodkey DIR
```

## Updating from 0.13.0 or older

**What changed (#111, #232).** A broker restart no longer ends scheduled
and standing grants: the broker opens them again from the audit log. A
restart still ends the grants of an "Approve N min" tap, the login
pre-approvals and the requests that wait for a tap. `SIGUSR1` to the
broker now ends every grant; before, it stopped the broker.

**Who is affected.** Anyone who restarts the broker to end all grants.
The update itself still ends every grant one last time, because the old
broker ends them when it stops. Make those grants again.

**What to do.** To end every grant, run this as root on the broker host,
or send `/grants` to the bot and tap **Revoke all** (with more than one
approver, only the first of `user_ids` has this button):

```sh
nodkey revoke --all
```

## Updating from 0.10.0

**What changed (#250, #251).** The client and the broker refuse a variable
name that starts with `NODKEY_` in `--secret VAR=NAME` and
`--totp VAR=NAME`. A `nodkey` call inside the command reads
`NODKEY_CONFIG` and `NODKEY_REASON`, so a secret value there could be
printed or shown in a message. The client commands now also read
`NODKEY_CONFIG` as the path of the client config.

**Who is affected.** A caller that puts a secret into a `NODKEY_`
variable, and a caller that already has a variable `NODKEY_CONFIG` in
its environment for some other use. Callers that use neither see no
change: without `--config` and `NODKEY_CONFIG`, the config is
`~/.config/nodkey/client.toml`, as before, and the command gets no
`NODKEY_CONFIG`.

**What to do.** Use another name for the variable, and unset a
`NODKEY_CONFIG` that is not the absolute path of a client config:

```sh
nodkey run --secret APP_TOKEN=github-token -- my-tool
```

## Updating from 0.10.0 or older

**What changed (#242).** Broker startup, reload and `broker check`
refuse a `${CREDENTIALS_DIRECTORY}/` path whose suffix is empty,
absolute or leaves the directory when cleaned.

**Who is affected.** Broker configs with such a path.

**What to do.** Give the credential its own name in the systemd unit
and use `${CREDENTIALS_DIRECTORY}/NAME` in the config. Check the corrected
config before applying it:

```sh
nodkey broker check --config ./broker.toml
```

## Updating from 0.8.0 or older

**What changed (#225).** A client may ask for a secret of a
`[project.*]` section by its ID in Bitwarden, as `SECTION/ID`. When the
part after the `/` is a UUID, the broker now matches it only with the
IDs of the secrets of the project, never with their keys. Before, it was
matched with the keys.

**Who is affected.** Only a caller that asks for a project secret whose
key in Bitwarden is itself a UUID, such as
`ci/0a1b2c3d-0000-4000-8000-00000000a002`. That name now asks for the
secret with that ID. If no secret of the project has that ID, the
request is denied, as for an unknown key.

**What to do.** Give the secret a key that is not a UUID in Bitwarden,
or ask for it by its ID. The tap message shows which secret it is: its
key and the last 8 characters of its ID. For example:

```sh
nodkey run --secret TOKEN=ci/0a1b2c3d-0000-4000-8000-00000000a002 -- my-tool
```

## Updating from 0.7.0 or older

**What changed (#214).** Nothing that a caller sees. The harness of the
contract tests in `test/contract/` (#209, new after 0.7.0) now stops
the trial broker (`nodkey try`) with SIGTERM alone. Before, it closed the
stdin of `nodkey try` first, and sometimes `nodkey try` saw the end of
its input before the signal and ended with exit status 1. No release had
the old harness. A change to the harness
counts as a change in behavior for callers
([test/contract/README.md](../test/contract/README.md)), so it has this
section. `nodkey run` and `nodkey try` did not change.

**Who is affected.** No caller of `nodkey run`. A person who runs the
contract tests gets the same tests, without the random failure at the
end.

**What to do.** Nothing. To run the contract tests:

```sh
go test -race -count=1 ./test/contract/
```

## Updating from 0.5.0 or older

**What changed (0.6.0, #171).** `nodkey run` masks the values that it
fetched: it replaces each one with `***` in the command's stdout and
stderr. This is now the default whenever stdout or stderr of
`nodkey run` is not a terminal. A masked `nodkey run` stays as the parent
of the command: it does not replace itself with the command, as 0.5.0
did. On a terminal (stdout and stderr both a terminal), nothing changed.

**Who is affected.**

- A program that reads the output of `nodkey run` through a pipe, such
  as a mail client with a password command like
  `nodkey run --secret P=mail-read -- printenv P`. It now gets `***`, and
  its login fails.
- A script that checks that its parent is the process that started
  `nodkey run`. Its parent is now a process named `nodkey`.

**What to do.** Keep the mask on. With `--no-mask`, even a plain
`printenv` or a debug line of the command shows the value.

- For a password command: run the program itself inside `nodkey run`,
  and let its password command read the value from the program's own
  environment. For example, with `password.cmd = "printenv MAIL_READ"` in
  the program's config:

  ```sh
  nodkey run --secret MAIL_READ=mail-read --reason "read the mail" -- mail-client sync
  ```

- For a parent check: accept a parent named `nodkey`, and look at that
  process's parent. nodkey is not dumpable, so read `/proc/PID/stat`, not
  `/proc/PID/exe`:

  ```sh
  parent=$PPID
  name=$(sed 's/^[0-9]* (\(.*\)) .*/\1/' "/proc/$parent/stat")
  if [ "$name" = nodkey ]; then
    parent=$(awk '{print $4}' "/proc/$parent/stat")
  fi
  ```

  A process name is not proof: any program of the same user can take
  the name `nodkey`. Use this only where the parent check is a
  convenience, not a security boundary.

The full text, with what a masked command gets (stdin, file descriptors)
and the risks of each way, is in
[docs/setup.md, "Keep the mask on"](setup.md#keep-the-mask-on-password-commands-and-wrappers).
