# Set up sealtap

This guide sets up sealtap from the start: the broker on a trusted
machine, a Telegram bot (or an ntfy server) for the approvals, the
secret stores, and the client on the machine where the AI agent works.

[DESIGN.md](../DESIGN.md) says how sealtap works, and
[THREAT-MODEL.md](../THREAT-MODEL.md) says what it protects against.
Please read
[section 5 of the threat model](../THREAT-MODEL.md#5-what-sealtap-does-not-promise)
before you rely on sealtap.

The examples use these names. Use your own names instead.

| name | what it is |
|---|---|
| `broker-host` | the trusted machine that runs the broker |
| `192.0.2.10` | the address of the broker host on your private network |
| `laptop` | the agent machine, and the name of its client key in the broker config |
| `web-1`, `web-2` | SSH hosts that the agent may log in to |
| `deploy` | the remote user on these hosts, and the name of the broker's SSH key |
| `github-token` | a secret that the agent may ask for |
| `123456789` | the Telegram user ID of the approver: you |

Run the commands for the broker host as root, for example in a shell
from `sudo -i`, on its console or from a trusted computer
([section 1](#where-you-do-the-setup)). Run the commands for the agent
machine as the user who runs the agent. Only the install of sealtap is
different: run it as root on each host, also on the agent machines, from
a root shell that does not come through the agent's account
([section 2](#2-get-sealtap)).

## Contents

1. [Before you start](#1-before-you-start)
2. [Get sealtap](#2-get-sealtap)
3. [The broker host](#3-the-broker-host)
4. [The Telegram bot](#4-the-telegram-bot)
5. [Stores](#5-stores)
6. [SSH keys and the broker's known_hosts](#6-ssh-keys-and-the-brokers-known_hosts)
7. [The config file](#7-the-config-file)
8. [The systemd unit](#8-the-systemd-unit)
9. [Account and host safety](#9-account-and-host-safety)
10. [Start the broker](#10-start-the-broker)
11. [A client on the agent machine](#11-a-client-on-the-agent-machine)
12. [Check the audit log](#12-check-the-audit-log)
13. [Upgrades and key changes](#13-upgrades-and-key-changes)
14. [When something does not work](#14-when-something-does-not-work)

**The guided setup** (new in 0.15.0). Once sealtap is installed on the
broker host ([section 2](#2-get-sealtap)), run this there as root, in a
terminal:

```sh
sealtap setup broker
```

It goes step by step, and asks for what it needs. Have these ready:

- the token of a new Telegram bot from BotFather
  ([section 4](#4-the-telegram-bot), step 1), and the phone;
- if you use Bitwarden Secrets Manager, the access token of a machine
  account ([section 5](#bws-bitwarden-secrets-manager), steps 1 to 3);
- the address of the broker host on your private network;
- the pin that `sealtap keygen` printed on the agent machine
  ([section 11](#the-key-and-the-config-of-the-client)). You can add it
  later too.

| what the setup does | by hand |
|---|---|
| the user, the directories and the TLS key of the broker; it prints the pin that each client needs as `broker_pin` | [section 3](#3-the-broker-host) |
| the bot token, and your user ID: you send the bot a code that the setup shows | [section 4](#4-the-telegram-bot) |
| `bws`, a pinned release, and its token | [section 5](#5-stores) |
| the first config, and an empty `known_hosts` | [section 7](#7-the-config-file) |
| the systemd unit of your version, with a line for each credential | [section 8](#8-the-systemd-unit) |
| firewall rules for the port of the broker, with nftables: it asks for the address of each agent machine | [section 9](#a-firewall-for-the-broker-port) |

These stay with you: the other stores, SSH keys (`sealtap setup key NAME`)
and their hosts ([section 6](#6-ssh-keys-and-the-brokers-known_hosts)), a `[secret.NAME]`
section for each secret, the safety of the accounts and the host
([section 9](#9-account-and-host-safety)), and the start
([section 10](#10-start-the-broker)). At the end, the setup lists what is
still to do.

You type a token with hidden input. The setup tries it at once, and stores
it only when it works. For `bws`, it then lists the names and the IDs of
the secrets that the token can read, never a value.

You can stop the setup at any time and run it again: it goes on with what
is missing. It never replaces a key, a credential, a config or a
directory, and it stops when something is there but different. After you
make a credential by hand, run it again: it adds the line to the unit. A
unit with other settings is replaced only with `--replace-unit`; the old
one is kept as `sealtap.service.old-1`. On a host that has a broker of
nodkey, the name of sealtap up to 0.15.x, it makes nothing:
[move that broker](#from-nodkey-to-sealtap) instead.

**Where am I in the setup?** At any time, run this as root on the broker
host:

```sh
sealtap setup broker --check
```

It changes nothing. For each step of sections 2 to 10 it says `done`,
`missing` or `different`, and for a step that is not done, how to fix it
and which section to read. `different` means that something is there, but
it does not work or is not as this guide makes it. It opens each
credential to see that it works on this machine, and shows only its
length, never the value.

## 1. Before you start

You need:

- **A broker host.** A Linux machine that is always on, with systemd 250
  or newer (`systemctl --version`; for example Debian 12, or Ubuntu
  24.04) and cgroup v2. No AI agent runs on it, and only you have root
  there. It uses no swap, or only encrypted swap, and no hibernation
  ([section 9](#swap-and-hibernation)). If it has a TPM2 chip, the keys
  of sealtap can be bound to it.
- **One or more agent machines.** The machines where the agent works, with
  Linux, or with macOS 13 or newer ([On a Mac](#on-a-mac): tested only in
  CI). For SSH logins, they need OpenSSH 8.9 or newer (`ssh -V`).
- **A private network** between them, such as your LAN or a VPN, and a
  fixed address of the broker host on it. The clients connect to one
  TCP port of the broker: 7743 in the examples.
- **Telegram on your phone.** This Telegram account approves the
  requests.
- **A store for the secret values**: Bitwarden Secrets Manager (`bws`),
  a separate account of the Bitwarden Password Manager (`bw`), a vault
  of 1Password (`1password`), a project of Infisical (`infisical`), a file
  encrypted with sops (`sops`), or a program of your own (`command`). If
  you use sealtap only for SSH logins, you need no store.

The broker host is the root of trust. Root on it, or a copy of its
memory, gives every key and token (THREAT-MODEL.md section 5, item 5).
[DESIGN.md section 4](../DESIGN.md#4-the-parts) shows how the parts fit
together.

**Never log in to the approving Telegram account on a machine where an
agent runs.** Whoever can use that account can approve
([section 9](#the-approvers-telegram-account)).

**On a machine where an agent runs, never log in to a Bitwarden account
that can read the secrets.** Whoever can use such an account can read
them without sealtap
([section 9](#the-bitwarden-accounts-that-can-read-the-secrets)).

### Where you do the setup

The agent machine is not trusted. The agent may read its clipboard, its
terminals, its browser and its files. A token that passes through it
may be the agent's from then on. With the `bws` token alone, the agent
could read every secret of its project, without a tap (THREAT-MODEL.md
section 5, item 8). So:

- **Do the setup of the broker host on its console, or from a trusted
  computer where no agent runs.** Do not log in to the broker host from
  an agent machine.
- **Make and copy tokens and passwords only on that trusted computer,
  or on your phone**: the bot token, the `bws` access token, the
  master password of each Bitwarden account that can read the secrets,
  and the API key of a `bw` account. Never let them pass through an
  agent machine: not its clipboard, not its terminal, not its browser.
  Do not save them in a password manager that is open on an agent
  machine.
- **Keep no way to get root on the broker host on an agent machine**:
  no SSH key for the broker host, no SSH agent or `ControlMaster`
  socket that reaches it, no saved password.
- **The user of the agent never downloads, builds or copies the sealtap
  binary**, on any machine: the agent could change the file before it is
  installed. Install sealtap as root on each host, with the installer. Or
  copy it straight from a trusted machine where you built or downloaded
  it, not through an agent machine, and check its SHA-256 on the broker
  host ([section 2](#2-get-sealtap)).

## 2. Get sealtap

Install the same version of sealtap on the broker host and on each agent
machine, as `/usr/local/bin/sealtap`, owned by root. When the versions
differ, sealtap says so ([section 13](#a-new-version-of-sealtap)). **Do it
as root on each host, never as the user of the agent.** The agent can
change what its own user downloads, builds or copies
([section 1](#where-you-do-the-setup)). Get the root shell in a way that
does not go through the agent's account:

- **On the broker host:** on its console, or from a trusted computer, as
  for the rest of the setup. Never set it up or update it through an
  agent machine.
- **On an agent machine:** on its console, or with SSH as an admin user
  from a trusted computer. If you can, do not type `sudo` in the terminal
  where the agent works, or in the agent's account. The agent can put its
  own `sudo` there (a program of that name earlier in `PATH`, an alias or
  a function), or type into that terminal.

This has a limit. On an agent machine that the agent controls, sealtap
cannot keep its own client safe. But sealtap's promises come from the
broker, which trusts nothing from the client: a changed client binary
gets no more than what you approve on the phone
([THREAT-MODEL.md T20](../THREAT-MODEL.md)).

There are three ways to install: the installer, the Ansible role, or by
hand. On a Mac, use the installer as [On a Mac](#on-a-mac) says.

### The installer

`install.sh` in the repository installs the newest release, or the
version of `--version X.Y.Z`. It needs `curl`, `tar`, `gzip`,
`sha256sum`, `install`, `mktemp`, `stat` and `uname`, and no GitHub
login. Before it installs anything, it checks the SHA-256 and the build
attestation of the release, and that the new sealtap says it is the
version that you want
([DESIGN.md section 18](../DESIGN.md#18-build-ci-and-releases)). If a
check fails, it installs nothing. It restarts nothing. As root, it also
refuses a directory or a file that another user than root can change:
`/usr/local/bin`, the old `sealtap` in it, and the temporary directory
(`TMPDIR`, or `/tmp`).

The first time, on each host: download the script as root, read it, and
run it as root. In a root shell that you got as above:

```sh
export HOME=/root
curl -q --proto '=https' --tlsv1.2 -fsSL -o /root/install.sh https://raw.githubusercontent.com/code6x/sealtap/main/install.sh
less /root/install.sh
sh /root/install.sh
sealtap version
```

The first line is there because a root shell can have the home directory of
another user, such as after `su -m` or `sudo -E -s`. That user can change the
settings that programs read from there: `less` can even run a command from
them. `-q` as the first option says that curl reads no `.curlrc`: such a file
can turn off the checks of the download.

On the broker host, where no agent runs, the short form works too, in
the same root shell. But it runs the script before you can read it:

```sh
curl -q --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/code6x/sealtap/main/install.sh | sh
```

To check the attestation, the installer downloads gh 2.102.0, and
checks it against the SHA-256 in the script. To use a gh that is
installed already, 2.93.0 or newer, add `--gh /usr/bin/gh`. Only root may
be able to change that gh and its directories: root runs it. The
installer needs the Sigstore bundle of the attestation in the release,
`sealtap_<version>.sigstore.json`.

The first release with the name sealtap is 0.16.0. Before it, sealtap was
nodkey, and its release files have other names, so the installer refuses
an older version. On a machine that has nodkey, the installer puts sealtap
next to it, and changes nothing of nodkey: that goes on as before. Then
[move the host](#from-nodkey-to-sealtap).

When that version is installed already, the installer does nothing. It
does not check the installed file then. To replace it with a checked
copy, add `--reinstall`.

Later, `sealtap update` runs the copy of the installer that is built into
the installed sealtap ([section 13](#a-new-version-of-sealtap)). It takes
`--version`, `--gh` and `--reinstall` too.

### The Ansible role

For hosts that you run with Ansible, the release file
`sealtap_<version>_ansible.tar.gz` holds a role that
does the steps of this guide: it installs sealtap with the installer of
the same tag, and the same checks. On the broker host, it also makes the
user `sealtap`, `/etc/sealtap`, `/etc/sealtap/credentials` and the
unit of section 8. On an agent machine, it can add the `sealtap ssh-agent`
user unit of section 11. Later, it updates sealtap only with
`sealtap update` of the installed sealtap, and never to an older version.
It never writes the config or a credential from outside, but it can
make the SSH keys of the broker on the host
([section 6](#the-ssh-keys-of-the-broker)). Two fixed playbooks run it
from a data file, for a host that keeps only data in its repository.
How to get it, check it and use it:
[contrib/ansible/README.md](../contrib/ansible/README.md).

### By hand

Use a trusted machine for this, never an agent machine
([section 1](#where-you-do-the-setup)). Get sealtap from a release, or
from the source.

**From a release.** Download the tarball for your machine,
`sealtap_<version>_linux_amd64.tar.gz` (`sealtap_<version>_linux_arm64.tar.gz`
on 64-bit ARM), `SHA256SUMS`, and the bundle `sealtap_<version>.sigstore.json`,
from the
[release page](https://github.com/code6x/sealtap/releases). Check it, as
[docs/releasing.md](releasing.md#verify-a-download) says, with all the
steps there. From gh 2.96.0 on, `gh release download` needs no GitHub
login, and `gh attestation verify` needs none with `--bundle`. Then take the
file `sealtap` out of the tarball:

```sh
# the version you downloaded
VERSION=0.17.0
tar -xzf "sealtap_${VERSION}_linux_amd64.tar.gz" sealtap
```

**From the source.** Build sealtap with Go 1.26 or newer. Never build it
on an agent machine: the agent could change the build.

```sh
git clone https://github.com/code6x/sealtap.git
cd sealtap
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(git rev-parse --short HEAD)" -o sealtap ./cmd/sealtap
```

The `-ldflags` part is optional. It puts the commit into
`sealtap version` and into the `broker_started` entry of the audit log.

**Then, for both ways:** copy the file `sealtap` straight from the
trusted machine to each machine, never through an agent machine
([section 1](#where-you-do-the-setup)). On the broker host, check that it
is the same file: `sha256sum sealtap` must print the same SHA-256 as on
the trusted machine. Then install it, and check it:

```sh
install -o root -g root -m 0755 sealtap /usr/local/bin/sealtap
sealtap version
```

On a terminal, `sealtap version` of a release also asks GitHub whether a
newer release is out, and says so in one more line. `--offline` skips
that.

## 3. The broker host

`sealtap setup broker` does the steps of this section
(see the guided setup at the top of this guide). This is how to do them by hand.

### The user and the directories

The broker runs as a system user of its own, `sealtap`:

```sh
useradd --system --home-dir /var/lib/sealtap --shell /usr/sbin/nologin sealtap
install -d -o root -g root -m 0755 /etc/sealtap
install -d -o root -g root -m 0700 /etc/sealtap/credentials /run/sealtap-setup
```

- `/etc/sealtap` holds the config file and the broker's `known_hosts`.
  Only root may change them. The broker only reads them.
- `/etc/sealtap/credentials` holds the encrypted credentials. Only root
  reads them: systemd opens them for the broker at each start.
- `/run/sealtap-setup` is a work directory in memory: `/run` is a tmpfs.
  Plain keys and tokens stay there only for a moment. They do not reach
  the disk, unless the machine moves them to swap. So before you make
  any key, make sure that the machine has no swap, or only encrypted
  swap ([section 9](#swap-and-hibernation)). The directory is gone after
  a reboot; then make it again with the same command. Use it only for
  secrets: `/run` is small (on Debian, 10 % of the RAM by default), so
  large files that hold no secret, such as the downloads of `bws` and
  `bw` in [section 5](#where-bws-and-bw-come-from), go to a directory
  on disk.
- `/var/lib/sealtap` is the state directory: the audit log, and a home
  directory for each store. systemd makes it at the first start
  (`StateDirectory=` in the unit). For some store steps, you make it
  earlier by hand ([section 5](#5-stores)).

### Encrypted credentials

Every key, token and password of the broker is a systemd credential: a
file that `systemd-creds` encrypted. At each start, systemd decrypts the
credentials and gives them to the broker in `$CREDENTIALS_DIRECTORY`, a
directory in memory that only the broker can read. The config names
each one as `${CREDENTIALS_DIRECTORY}/NAME`
([DESIGN.md section 11](../DESIGN.md#11-decision-2-loading-keys-after-a-restart)).

Check whether the machine has a TPM2 chip that systemd can use:

```sh
systemd-creds has-tpm2
```

If the first line of the output is `yes`, bind the credentials to the
TPM2 chip and to this installation:

```sh
WITH_KEY=host+tpm2
```

Otherwise, use the key of this installation only:

```sh
WITH_KEY=host
```

Without the TPM2 chip, anyone with a full copy of the disk can decrypt
the credentials: the key is in `/var/lib/systemd/credential.secret`. So
can anyone with a backup that holds both that file and the credentials.
With `host+tpm2`, they also need the TPM2 chip of this machine. On a
disk without encryption, `systemd-creds` warns that this file "is not
located on encrypted media"; that is the risk just described. Set
`WITH_KEY` again in each new shell; the commands below use it.

Before systemd 258, `host+tpm2` also binds each credential to PCR 7 of
the TPM2 chip: the state of Secure Boot. A firmware update or a change
of the Secure Boot settings can change PCR 7. Then no credential can be
decrypted any more, and systemd does not start the broker
([section 14](#14-when-something-does-not-work)). That fails closed, but
you must make the credentials again. If you did not update the firmware
or change Secure Boot, find out why before you make new credentials:
someone may have changed how the machine starts. systemd 258 and newer bind to no
PCR by default. To get that on an older systemd, add `--tpm2-pcrs=`
(with nothing after `=`) to each `systemd-creds encrypt`. Then the
credentials survive such updates, but the TPM2 chip no longer checks
how the machine was started.

Each credential has a name. `systemd-creds` writes the name into the
file, and systemd refuses the file under another name. The example
config and the example unit use these names:

| name | what it holds | made in |
|---|---|---|
| `broker-tls-key` | the TLS key of the broker | [this section](#the-tls-key-of-the-broker) |
| `telegram-token` | the token of the bot | [section 4](#4-the-telegram-bot) |
| `bws-token` | the access token of a Secrets Manager machine account | [section 5](#bws-bitwarden-secrets-manager) |
| `bws-token-backup` | the access token of a second machine account | [section 5](#bws-bitwarden-secrets-manager) |
| `bw-master-password` | the master password of a separate Bitwarden account | [section 5](#bw-a-separate-bitwarden-account) |
| `ssh-deploy` | the SSH key `deploy` | [section 6](#the-ssh-keys-of-the-broker) |

There are two ways to make a credential:

- From a file, such as a key. Then remove the plain file:

  ```sh
  systemd-creds encrypt --with-key="$WITH_KEY" --name=NAME FILE /etc/sealtap/credentials/NAME.cred
  ```

- From what you type, for a token or a password. `systemd-ask-password`
  shows a `*` for each character, never the text, and the value never
  goes to a file, a command line or the shell history. It waits at most
  90 seconds. `-n` leaves out the newline at the end:

  ```sh
  systemd-ask-password -n "NAME:" |
    systemd-creds encrypt --with-key="$WITH_KEY" --name=NAME - /etc/sealtap/credentials/NAME.cred
  ```

To check a credential without showing it, count its bytes:

```sh
systemd-creds decrypt --name=NAME /etc/sealtap/credentials/NAME.cred - | wc -c
```

### The TLS key of the broker

The clients and the broker connect over mutual TLS. Each side pins the
key of the other side; there is no certificate authority
([DESIGN.md section 10](../DESIGN.md#10-decision-1-how-client-and-broker-connect)).
Make the key of the broker:

```sh
sealtap keygen --out /run/sealtap-setup/broker-tls-key
```

`sealtap keygen` prints the pin of the new key, such as
`sha256:Q2b9...`. Write it down: each client needs it as `broker_pin`.
The broker also logs it at each start. Now make the credential, and
remove the plain key:

```sh
systemd-creds encrypt --with-key="$WITH_KEY" --name=broker-tls-key \
  /run/sealtap-setup/broker-tls-key /etc/sealtap/credentials/broker-tls-key.cred
rm /run/sealtap-setup/broker-tls-key
```

## 4. The Telegram bot

The broker sends each request to you as a Telegram message from a bot
of your own. Only your taps count.

1. **Make the bot.** Use Telegram on your phone, or on a trusted
   computer where no agent runs: **never use BotFather on an agent
   machine.** Open the chat with [@BotFather](https://t.me/BotFather)
   and send `/newbot`. Choose a name and a user name for the bot.
   BotFather answers with the bot token. Use this bot for this one
   broker only: Telegram lets only one program read the answers of a
   bot.
2. **Start the chat.** Open the new bot in Telegram, and tap **Start**.
   A bot cannot write to you before you do this.
3. **Save the token as a credential.** On the broker host:

   ```sh
   systemd-ask-password -n "Telegram bot token:" |
     systemd-creds encrypt --with-key="$WITH_KEY" --name=telegram-token - /etc/sealtap/credentials/telegram-token.cred
   ```

   Never paste the token into a chat, an issue, a file in a repository,
   or a command line.
4. **Find your user ID.** The tap on **Start** sent the message
   `/start` to the bot. On the broker host, before the first start of
   the broker:

   ```sh
   # paste the token, then press Enter; it is not shown
   read -rs TOKEN
   printf 'url = "https://api.telegram.org/bot%s/getUpdates"\n' "$TOKEN" |
     curl -q -sS --config - -H 'Content-Type: application/json' \
       -d '{"allowed_updates":["message","my_chat_member"]}'
   unset TOKEN
   ```

   Your user ID is the number in `"from":{"id":123456789`. `printf` is
   part of the shell, and curl reads the address from its input, so the
   token is not in the list of processes.

   Never call `getUpdates` while the broker runs. Telegram lets only one
   program read the updates of a bot. The broker would see a conflict,
   send an alert that the token may be stolen, and stop (exit code 76).
5. **A chat for notices (optional).** A "never ask" rule
   ([section 7](#7-the-config-file)) sends a silent notice for each use.
   By default, the notices go to your chat with the bot. To keep that
   chat for approvals only, make a Telegram group with only you in it,
   and add the bot. Nobody else may join this group: its members see
   the names of the secrets, the clients and the hosts. Then run the
   `getUpdates` command again. The ID of the group is the negative
   number in `"chat":{"id":-...`. It starts with `-100` for a
   supergroup. It goes into `notice_chat_id`.
6. **Keep the bot out of other groups (optional).** If the bot is in no
   group, send `/setjoingroups` to BotFather and choose **Disable**.
   Then nobody can add the bot to a group.

### More than one approver

A broker that a small team shares can ask each person: list up to 10
Telegram user IDs in `user_ids`, in place of `user_id`. Each request
then goes to the private chat of each person, one message each. The
first valid tap decides. The other messages then say who decided, such
as "👍 approved for 15 min by Bea at 12:00:00", and lose their buttons.
Your own message says "by you".

**Any person in the list can approve any request of this broker**,
unless an `[access.*]` block names its own approvers (see
[Approvers of a block](#approvers-of-a-block)). So the weakest Telegram
account in the list decides how safe the broker is. List only people
who must approve, and check each account as in
[The approver's Telegram account](#the-approvers-telegram-account).

1. **Each person sends `/start` to the bot.** Each person opens the bot
   in Telegram and taps **Start**. A bot cannot write to a person who did
   not. Then find each user ID. When the broker runs, the person sends
   `/id` to the bot, and the bot answers with the ID of that person (a
   broker newer than 0.14.0; at most 3 answers in a minute). Before the
   first start of the broker, use the `getUpdates` command of step 4
   above: one `"from":{"id":...` for each person. **Take the ID from the
   person in person or on a call**, not from a message: whoever has the
   ID in your list can approve your requests.
2. **Make a chat for notices.** With two or more people, `notice_chat_id`
   is required, so that each notice is one message. Make a group with
   only these people in it, add the bot, and find its ID as in step 5.
3. **Write the list.** In `[telegram]`:

   ```toml
   user_ids = [123456789, 223456789]
   names = ["Ana", "Bea"]
   notice_chat_id = -1001234567890
   ```

   `names` is optional: one name for each user ID, in the same order.
   A name is 1 to 16 letters, digits, spaces, `.`, `_` or `-`, with at
   least one letter, starts and ends with a letter or digit, and is not
   "you".
   A message shows this name for the person who decided; without it, it
   shows the user ID. It never shows the name that the person set in
   Telegram, because each person chooses that name. Never set both
   `user_id` and `user_ids`.

A change of the list needs a restart of the broker. Before it, run
`sealtap broker config-diff` ([section 7](#see-what-a-config-change-means)):
it marks an added person with ⚠. Alerts, such as a stolen bot token, go
to each person. If a message cannot reach one person (for example, that
person did not send `/start`, or blocked the bot), the request still
goes to the others, and the audit log gets an `error` entry with that
user ID. If it reaches nobody, the request is denied. After each start,
the broker also asks Telegram whether the bot can write to each person of
`user_ids`, and sends an alert to the others when it cannot.

### Approvers of a block

Who should approve often depends on the machine and on the secret. A
personal machine: only its owner. A shared machine: the team approves
the team's secrets, but a secret of one person only that person. Put
`approvers` on an `[access.*]` block
([Move to access blocks](#move-to-access-blocks)). It lists names from
`[telegram] names`, or user IDs from `user_ids`:

```toml
[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_ids = [111111111, 222222222]
names = ["Ana", "Bea"]
notice_chat_id = -1001111111111

[access.ana-laptop]
clients = ["ana-laptop"]
approvers = ["Ana"]
ask = "always"

[access.server-team]
clients = ["server"]
approvers = ["Ana", "Bea"]
ask = "window"
window = "15m"

[access.server-ana]
clients = ["server"]
approvers = ["Ana"]
ask = "always"

[secret.team-token]
access = ["ana-laptop", "server-team"]

[secret.ana-token]
access = ["server-ana"]
```

(The `store` and `id` of each secret are left out here.)

- The requests of a block go only to its approvers, each in a private
  chat, and only their taps count. A tap by another person is written
  to the audit log as `foreign_tap` with cause `not_approver`.
- A block without `approvers` has every approver, as before.
- When one request asks for secrets with different approvers, such as
  `team-token` and `ana-token` from `server`, it is split in **parts**:
  one message for each set of approvers. Ana gets two messages here, one
  for each part, and taps each. Each message shows the whole request,
  and who must approve the other part, such as
  `✅ part 2: ana-token (access server-ana): Ana`. The request passes
  only when every part is approved. Any Deny denies all of it. A tap
  that approves a part shows "Approved. The request waits for its other
  parts." At the end every message shows who approved each part.
- "Approve N min" is per part: only when every secret of the part has
  `window`. A grant ends at its own tap time plus N.
- A request has at most 5 parts; one with more is denied at once.
- Revoke, Renew, `/grants`, the warning before the end of a standing
  grant and the weekly summary follow the approvers of the grant. When a
  grant has approvers, each person gets the weekly summary in the
  private chat, with only their grants.
- `approvers` does not work with ntfy: ntfy has one topic for everyone.

A change of `approvers` can be loaded with `sealtap broker reload`. It
ends the grants of the rows it changes, and denies their waiting
requests, so a person you remove cannot approve a request that already
waits. Before it, run `sealtap broker config-diff`: it marks each row
whose approvers change with ⚠.

### A group chat for a block

A shared machine: several people use it, and any of them may approve
its requests. One message in a group chat of these people can be
easier to follow than one private message each. Put `request_chat_id`
on the block:

```toml
[access.server-team]
clients = ["server"]
approvers = ["Ana", "Bea"]
request_chat_id = -1001234567890
ask = "window"
window = "15m"
```

- The block's part of a request goes as **one message to that group**,
  not to private chats. The message has the line `✅ approvers: Ana or
  Bea; only their taps count`.
- **Only the block's approvers' taps count** (every approver of the
  broker when the block has no `approvers`), checked by user ID. A tap
  of anyone else in the group, a tap on a forwarded copy, in another
  chat, on an edited message, or by a bot changes nothing. The audit log
  gets a `foreign_tap` entry with the `user_id` and the `chat_id`.
- The first valid tap decides. When the request ends, the message says
  who decided, such as "👍 approved for 15 min by Bea at 12:00:00", and
  loses its buttons. A second tap of the same person shows "Your tap
  already counted."
- Revoke on the message of a scheduled grant in the group counts only
  from an approver of the grant: the block's approvers, and, for a
  request in parts, also the approvers of its other parts (their own
  messages have no Revoke button). A Revoke only takes access away. The warning before the end of a standing
  grant, with its Renew button, goes privately to them, as before.
  `/grants` works only in your private chat with the bot. Notices still
  go to `notice_chat_id`, and alerts to each approver privately.
- A request with secrets of a block with a group and of another block
  is split in parts: one message to the group, and private messages for
  the other part.

**Who sees a request.** Every member of the group sees each request:
the machine, the secret names and the lines that the agent wrote (never
a value). Members who join later see the new requests, and the older
ones unless the group hides its history. The messages name the
approvers by `[telegram] names`, or else by their user IDs, so set
`names`. So:

- **Keep a request group to the block's people and bots.** Invite
  nobody else. Turn off invite links. When a person leaves the team,
  remove them from the group and from `approvers` at once.
- **Keep the bot's privacy mode on**, and do not make the bot an admin.
  The bot needs only the right to post in the group. Telegram sends
  button taps to the bot also with privacy mode on. With privacy mode
  off, every message of the group comes to the bot, and a busy or
  hostile member could slow down the taps.

**Set it up:**

1. Make a Telegram group with the block's approvers, and add the bot.
2. Make it a supergroup. Telegram does this when you change some
   settings of the group, such as "Chat history for new members". The
   ID of a supergroup starts with `-100`. Then set "Chat history for new
   members" to **Hidden**, so that a person who joins later does not see
   the older requests.
3. Find the ID as for the notice chat (step 5 of
   [The Telegram bot](#4-the-telegram-bot)): stop the broker, send a
   message in the group, run the `getUpdates` command, and read
   `"chat":{"id":-100...`. With privacy mode on, the bot sees only
   commands, so send `/start@` and the name of your bot.
4. Put the ID into `request_chat_id`, and run `sealtap broker
   config-diff`: it marks a new or changed request chat with ⚠.
5. Start or reload the broker. It asks Telegram for each
   `request_chat_id` (`getChat`). If the chat is not a supergroup that
   the bot can open, the broker refuses the config, and the error names
   the block and the key, such as `[access.server-team]
   request_chat_id: Telegram cannot open the chat -1001234567890 (...);
   add the bot to the group, check the ID, and try again`. `sealtap
   doctor broker` checks the form of the ID, but never calls Telegram.

A reload that changes a row's `request_chat_id` (new, changed or
removed) ends the grants of that row and denies its waiting requests.
For a block of a `[logins.*]` section, such a change needs a restart.
`request_chat_id` does not work with ntfy: ntfy cannot tell who tapped.

### N of M approvals

One tap approves a request. So one approver's Telegram account, if it
is stolen or misused, is enough. For a strong secret, such as a
production deploy key, ask for taps by more than one person. Put
`required_approvals` on the block:

```toml
[access.prod-deploy]
clients = ["deploy-box"]
approvers = ["Ana", "Bea", "Cem"]
required_approvals = 2
ask = "always"
```

- The block's part of a request passes only after taps by **2
  different approvers** of the block. Without the key, one tap is
  enough, as before.
- The message says it from the start: `✅ needs: 2 approvals, each by
  another of Ana, Bea, Cem; one Deny denies`. A tap that counts shows
  "Approved 1 of 2. Waits for 1 more." The message does not change
  while the request waits, so its buttons stay for the others.
- **The same person counts once.** A second tap of the same person
  changes nothing, also with another button, and shows "Your tap already
  counted."
- **One Deny denies**, from any approver of the block, also from one
  who approved before.
- All the taps must come before the request expires. A request whose
  message did not reach enough approvers (for example, one of them
  never started the bot) is denied at once.
- **The grant ends at the earliest end of the taps.** If Ana taps
  "Approve 15 min" at 12:00 and Bea taps it at 12:02, the grant ends at
  12:15. If one of them taps "Approve once", there is no grant.
- When the request ends, every message says who approved, such as
  "👍 approved once by Ana and Bea at 12:02:10", or, if it did not pass,
  `approvals: Ana, 1 of 2`.
- It works in private chats and in a group chat (`request_chat_id`).
- Scheduled and standing grants need the same taps, and so does
  **Renew**: each of the 2 approvers taps Renew on their warning. Only
  a person who approves every block of the grant may renew it; if fewer
  than 2 people do, make a new grant instead. Any one approver can
  **Revoke** a grant.
- A `never` block asks outside its `hours` and over its `max_per_day`;
  those asks need the same taps.
- `required_approvals` is at least 1, and at most the number of the
  block's approvers (all approvers in `[telegram] user_ids` when the
  block has no `approvers`). A larger number is an error that names the
  block and the key. A reload that would leave fewer approvers than
  `required_approvals`, such as one that removes a person from
  `user_ids`, is refused.
- A reload that changes `required_approvals`, up or down, ends the
  grants of the block's rows and denies their waiting requests. For a
  block of a `[logins.*]` section, such a change needs a restart.
  `sealtap broker config-diff` marks a lower number with ⚠.
- Each tap that counts has an `approval` entry in the audit log, and the
  `decision` entry lists every approver who approved (`approved_by`).
- Choose N so that the block still works when one person is away:
  with 2 of 3, two people can approve while the third is on holiday.
- `required_approvals` does not work with ntfy: ntfy cannot tell who
  tapped.

### Pause the broker: /pause and /resume

New in 0.15.0. `/pause` is the emergency stop on your phone. Use it when
you doubt an agent, an agent machine or an approval. Send it to the bot,
in your private chat with it. It works at once, with no second step. An
older broker does not answer it.

If someone else may use the Telegram account of the first approver,
`/pause` is not enough: that person can also send `/resume`. Then
[stop the broker on its host](#if-no-paused-alert-comes), and end the
other sessions in Telegram under **Settings → Devices**.

| command | who may use it | what it does |
|---|---|---|
| `/pause` | every approver (`user_id` or `user_ids`) | pauses the broker for everyone |
| `/resume` | only the first approver of `user_ids` (or `user_id`) | answers with a **▶️ Resume** button; only a tap on it ends the pause |

After the tap, the button goes, and the message shows the result. If it
says `Still paused`, do what it says, then send `/resume` again. Each
button works once, and only the one of the newest answer.

While the broker is paused:

- It refuses every new request, also one that a "never ask" rule or the
  token of a standing grant would allow.
- It denies the requests that wait for a tap.
- It pairs no new client: `sealtap broker pair` refuses, and an open pairing
  ends.
- On the agent machine, the client says that an approver paused the
  broker, and exits with 77.

`/pause` also ends every grant: of "Approve N min", of `sealtap
ssh-grant`, the login pre-approvals, and the scheduled and standing
grants. They do **not** come back after `/resume`: ask for them again.
"Never ask" rules work again after `/resume`.

`/pause` does not take back what a client already has. A secret value
that a command got stays with it: if you think it leaked, change it at
its service. An open SSH connection goes on, and can start new sessions
without a tap. End it on the host, and check `authorized_keys` there: the
agent may have added a key of its own.

**The pause stays** after a restart, a crash or an update of the broker.
The broker keeps it in a file next to the audit log, such as
`/var/lib/sealtap/audit.jsonl.paused`. So do not change `audit_log`, and do
not install an older sealtap, while the broker is paused: the pause would
be lost.

**Is the broker paused?**

- Each approver gets an alert `PAUSED` at the pause, and `RESUMED` at its
  end. After a start of a paused broker, the alert says `STILL PAUSED`.
- `/grants` says that the broker is paused.
- To be sure, run `sudo sealtap doctor broker` on the broker host. It reads
  the file of the pause, so it does not show a pause that could not be
  saved. `sealtap setup broker --check` does **not** show the pause.
- `sealtap doctor` on an agent machine shows it too, but do not trust it on
  a machine that you doubt.

Read the alert: it says when something did not work, such as a pause that
could not be saved on the disk.

#### If no PAUSED alert comes

The command may not have reached the broker. With ntfy, there is no
`/pause` at all. Then stop the broker. Do this on the broker host, as
root, in this order:

1. Run `sealtap revoke --all`. It needs the running broker, so it comes
   before the stop. If it fails, go on with step 2.
2. With the pullgate recipe, run `pullgate status sealtap-broker --pause`:
   an **Apply** starts a stopped broker.
3. Run `systemctl disable --now sealtap`. After a plain `systemctl stop`,
   the broker starts again at the next boot.

**This is a stop, not a pause.** After the next start, "never ask" rules
answer again. If step 1 failed, scheduled and standing grants open again
too. So before that start, remove the client that you doubt from the
config ([section 13](#a-new-key-for-a-client-or-a-client-that-must-go)).

More: [DESIGN.md section 8, "The pause"](../DESIGN.md#the-pause).

### One message for many SSH logins

New in 0.15.0. Some programs log in to many hosts at once with one key,
such as a deploy to five hosts. Each login then sends its own message,
and you tap five times. To get one message for them:

```toml
[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = 123456789
merge_ssh_logins = true             # default false
```

**One tap then approves all the lines of the message.** The buttons say
how many, such as **Approve all 5 once** and **Deny all 5**. "Approve all
5 for 15 min" gives a grant for each host and remote user in the list.
So read every line before you tap.

- Only logins of one client with one key, that need a tap and arrive
  within 1 second, share a message. At most 5 share one.
- The message shows the command line of `ssh` itself, for example
  `ssh deploy@web-1 uptime`. It leaves out the command lines of the programs
  that started `ssh`, such as the shell of the agent, and says how many:
  `not shown: 2 command lines of parent programs`. The audit log has
  them, shortened.
- A login has its own message when its command line of `ssh` or its reason is
  longer than 150 characters, or when it uses a [strong key](#strong-keys).
  The command lines of the parents do not count for this.
- A single login gets its message 1 second later than without the key.
- A client can then ask for up to 5 times as many logins in a minute.
- It does not work with ntfy. A change of this key needs a restart of the
  broker.

If you know the hosts before the job starts, you can also use
[`sealtap ssh-grant`](#many-hosts-at-once-sealtap-ssh-grant). More:
[DESIGN.md section 7, "Merged SSH logins"](../DESIGN.md#merged-ssh-logins).

### ntfy in place of the Telegram bot

The broker can send its requests through an [ntfy](https://ntfy.sh)
server instead of Telegram. A broker has one channel: `[telegram]` or
`[ntfy]`, never both. Skip the steps above if you use ntfy.

ntfy is weaker than Telegram: it does not say who pressed a button, and
the server can change a message without the broker seeing it. Read
[THREAT-MODEL.md T40](../THREAT-MODEL.md#6-threats-and-answers) first.
Two limits follow from it:

- **Run the ntfy server yourself.** This guide does not use the public
  server ntfy.sh: whoever runs the server can approve.
- **No standing grants.** A config with `[ntfy]` and `[standing]` does
  not load. Scheduled grants (`sealtap preapprove`) work.

The examples use the server `https://ntfy.example.com`, the request
topic `sealtap-requests` and the answer topic `sealtap-answers`. The broker
sends each request to the request topic, and your phone reads it there.
A button on the phone sends its answer to the answer topic, which only
the broker reads.

1. **The server.** Set up ntfy on a machine that you trust
   ([install](https://docs.ntfy.sh/install/)), with `https`. In its
   `server.yml`:

   ```yaml
   base-url: "https://ntfy.example.com"
   auth-file: "/var/lib/ntfy/user.db"
   auth-default-access: "deny-all"
   upstream-base-url: "https://ntfy.sh"
   ```

   `deny-all` means that nobody may read or write a topic without an
   access rule. `upstream-base-url` is for iOS: without it, a message can
   take hours to reach an iPhone. Only the message ID and a hash of the
   topic address go to ntfy.sh; the phone then fetches the message from
   your server. Leave the line out if you use only Android.
2. **The users and the access rules.** On the ntfy server
   ([access control](https://docs.ntfy.sh/config/#access-control)):

   ```sh
   # asks for a password
   ntfy user add sealtap-broker
   ntfy user add phone
   ntfy access sealtap-broker sealtap-requests write-only
   ntfy access sealtap-broker sealtap-answers read-only
   ntfy access phone sealtap-requests read-only
   ntfy access everyone sealtap-answers write-only
   ```

   The buttons send no token, so anyone may write to the answer topic.
   An answer counts only with the random value of its button, and only
   the broker can read the answers. Give no other user access to these
   two topics.
3. **The token of the broker.** On the ntfy server:

   ```sh
   ntfy token add --label="sealtap broker" sealtap-broker
   ```

   On the broker host, save the token as a credential:

   ```sh
   systemd-ask-password -n "ntfy token:" |
     systemd-creds encrypt --with-key="$WITH_KEY" --name=ntfy-token - /etc/sealtap/credentials/ntfy-token.cred
   ```

   Never paste the token into a chat, an issue, a file in a repository,
   or a command line. The example unit already has the line
   `LoadCredentialEncrypted=ntfy-token:`; remove the line of
   `telegram-token` ([section 8](#8-the-systemd-unit)).
4. **The config.** In place of `[telegram]`
   ([section 7](#7-the-config-file)):

   ```toml
   [ntfy]
   server = "https://ntfy.example.com"
   request_topic = "sealtap-requests"   # the phone subscribes here
   answer_topic = "sealtap-answers"     # the buttons answer here; only the broker reads it
   token_file = "${CREDENTIALS_DIRECTORY}/ntfy-token"
   timeout = "120s"
   ssh_timeout = "90s"
   ```

   `timeout` and `ssh_timeout` are as in `[telegram]`. There is no
   `notice_chat_id`: notices go to the request topic too, with a low
   priority.
5. **The phone.** Install the ntfy app (Android or iOS). In its
   settings, add the user `phone` with its password for
   `https://ntfy.example.com`. Then subscribe to `sealtap-requests` on
   that server. On Android, turn on instant delivery for the
   subscription. Never subscribe to `sealtap-answers`.
6. **Keep the request topic off agent machines.** Anyone who can read
   the request topic can approve. **Never subscribe to it on a machine
   where an agent runs**: not in the ntfy web app, not in a desktop
   client, not with `curl`. Never log in as `phone` or
   `sealtap-broker` there.

**A new token.** Make a new one with `ntfy token add`, make the
credential again as in step 3, and restart the broker. Then remove the
old one with `ntfy token remove sealtap-broker <old token>`. When the
server refuses the token, the broker stops with exit code 77, and
systemd does not start it again until you do.

## 5. Stores

For each value, the broker runs the program of the store: `bws` or `bw`
([DESIGN.md section 16](../DESIGN.md#store-programs)). The program gets
a token or the master password from the broker, so it must be the real
program, and nobody else may change it. A `1password` store runs no
program: see [1password](#1password-a-vault-only-for-sealtap). Nor does an
`infisical` store: see
[infisical](#infisical-a-project-only-for-sealtap). A `sops` store reads an
encrypted file with `sops`, and a `command` store runs a program that you
choose: see [sops](#sops-an-encrypted-file) and
[command](#command-your-own-program).

### Where bws and bw come from

- Take them only from the official releases: `bws` from the `bws-v...`
  releases of
  [bitwarden/sdk-sm](https://github.com/bitwarden/sdk-sm/releases), and
  the standalone `bw` from the `cli-v...` releases of
  [bitwarden/clients](https://github.com/bitwarden/clients/releases).
  The broker also accepts `bw` from npm (`@bitwarden/cli`), but see
  below. Check each download.
- Install them owned by root, with mode `0755`, in a directory that only
  root can write to, such as `/usr/local/bin`. The broker checks this at
  start, and again before each run: the program and every directory on the
  way to it must be owned by root (or by `sealtap`), and group and others
  must not be able to write to them.
- A `bw` from npm is a Node.js script. The broker runs `bw` with
  `PATH=/usr/local/bin:/usr/bin:/bin`, and the script starts the `node`
  that it finds there. That `node` must be owned by root, below
  directories that only root can write to, also after its links. The
  broker checks this at start, and again before each run. A `node` from
  nvm in a home directory is not found there.
- There must be no directory named `bw-data` next to `bw`, next to the
  file that `bw` links to, or next to that `node`. With it, bw keeps its
  login and its copy of the vault there, not in the home directory of
  the store, so the broker refuses to start.

An example with bws 2.1.0 on x86-64 (take the newest release, and
`aarch64` instead of `x86_64` on 64-bit ARM). The checksum file of the
release lists the SHA-256 of each file. The downloads hold no secret,
so they do not need `/run/sealtap-setup`, and they may not fit there:
the standalone `bw` zip is about 46 MB, and the unpacked `bw` about
140 MB. So unpack them in a private directory on disk, and remove it
after the install:

```sh
install -d -o root -g root -m 0700 /root/bw-setup
cd /root/bw-setup
curl -q -fLO https://github.com/bitwarden/sdk-sm/releases/download/bws-v2.1.0/bws-x86_64-unknown-linux-gnu-2.1.0.zip
curl -q -fLO https://github.com/bitwarden/sdk-sm/releases/download/bws-v2.1.0/bws-sha256-checksums-2.1.0.txt
sha256sum -c --ignore-missing bws-sha256-checksums-2.1.0.txt
unzip bws-x86_64-unknown-linux-gnu-2.1.0.zip bws
install -o root -g root -m 0755 bws /usr/local/bin/bws
cd / && rm -r /root/bw-setup
```

`sha256sum` must print `OK` for the zip file. An example with the
standalone bw 2026.9.1 (`bw-linux-arm64-...` on 64-bit ARM). Its release
has no checksum file, so compare the SHA-256 with the `sha256:` value
that GitHub shows next to the file on the release page:

```sh
install -d -o root -g root -m 0700 /root/bw-setup
cd /root/bw-setup
curl -q -fLO https://github.com/bitwarden/clients/releases/download/cli-v2026.9.1/bw-linux-2026.9.1.zip
sha256sum bw-linux-2026.9.1.zip
unzip bw-linux-2026.9.1.zip bw
install -o root -g root -m 0755 bw /usr/local/bin/bw
cd / && rm -r /root/bw-setup
```

With [gh](https://cli.github.com/), this prints the value from the
release page:

```sh
gh release view cli-v2026.9.1 --repo bitwarden/clients --json assets \
  --jq '.assets[] | select(.name == "bw-linux-2026.9.1.zip") | .digest'
```

Prefer the standalone `bw`. `npm install --global` runs the install
scripts of every package in the tree as root, on the most trusted
machine that you have. If you still want the `bw` from npm, install the
`node` of your distribution (in `/usr/bin`), and an exact version of the
package, as root:

```sh
npm install --global @bitwarden/cli@2026.9.1
ls -l /usr/local/bin/bw "$(readlink -f /usr/local/bin/bw)" "$(command -v node)"
```

All of them must be owned by root. A bad version of `@bitwarden/cli` was
on npm for about 90 minutes on 2026-04-22 (THREAT-MODEL.md T20). So
choose the version, and read the release notes before an upgrade.

### bws: Bitwarden Secrets Manager

**Use a Bitwarden account that is never logged in on an agent machine**:
no web app in a browser, no browser extension, no desktop app and no CLI
there. Every owner and admin of the organization can read every secret
in Secrets Manager, and so can each member that you give access to the
project ([THREAT-MODEL.md T32](../THREAT-MODEL.md#6-threats-and-answers)).
If your main Bitwarden account is logged in on an agent machine, make
the organization for Secrets Manager with a separate account, and do not
add your main account to it.

Bitwarden offers Secrets Manager for Free, Teams and Enterprise
organizations. Its Free plan is for up to 2 users, 3 projects and 3
machine accounts. With a Families plan, Bitwarden says to make a new
Free organization for Secrets Manager
([Secrets Manager plans](https://bitwarden.com/help/secrets-manager-plans/),
seen 2026-10-16).

In the web app of Secrets Manager, with that account, on a trusted
computer ([section 1](#where-you-do-the-setup)):

1. Make a project for the secrets that sealtap may hand out. Put these
   secrets into it.
2. Make a machine account. Give it read access to this project only.
3. Make an access token for the machine account. It is shown only
   once.
4. Copy the ID of each secret, a UUID. It goes into `id` in the config.
   sealtap hands out the value of the secret.

On the broker host, make the credential:

```sh
systemd-ask-password -n "bws access token:" |
  systemd-creds encrypt --with-key="$WITH_KEY" --name=bws-token - /etc/sealtap/credentials/bws-token.cred
```

bws logs in with the token at each run, so there is no login step. Its
state is in the home directory of the store,
`/var/lib/sealtap/stores/NAME`, where `NAME` is the name of the
`[store.NAME]` section: `main` in the example.

**Bitwarden's EU cloud or your own server.** Set the server once for
each `bws` store, as the broker runs bws: as the user `sealtap`, with
only `HOME` in the environment, in the home directory of the store. Do
this while the broker is stopped. `umask 077` makes the new files
private, as `UMask=0077` does for the broker. Without it, the files get
the umask of your shell, often `022`. For the store `main`:

```sh
(
umask 077
install -d -o sealtap -g sealtap -m 0700 /var/lib/sealtap /var/lib/sealtap/stores /var/lib/sealtap/stores/main
sudo -u sealtap env -i -C /var/lib/sealtap/stores/main HOME=/var/lib/sealtap/stores/main \
  /usr/local/bin/bws config server-base https://vault.bitwarden.eu
)
```

The parentheses keep `umask 077` inside this one block, so later files,
such as the unit, get their normal mode.

bws answers `Profile updated successfully!`.

**A second machine account.** A job with a "never ask" rule
([DESIGN.md section 12](../DESIGN.md#12-decision-3-unattended-runs))
should get its secret through a machine account of its own. Put the
secret into a project of its own, and give the new machine account
access to that project only. Then give it a store section of its own:
in the example config, `[store.backup-job]` with the credential
`bws-token-backup`. Now even a mistake in the config cannot hand out
another secret through that store. Its token can read only that one
project.

### bws: allow a whole project

A `[project.NAME]` section allows every secret of one Secrets Manager
project, with one rule
([DESIGN.md section 14, "Projects"](../DESIGN.md#projects)). To let agents
use a new secret, you then put it into the project. You do not edit the
config, and you do not reload the broker.

So anyone who can write to the project decides what agents can get
([THREAT-MODEL.md T49](../THREAT-MODEL.md#6-threats-and-answers)). In the
web app of Secrets Manager:

1. Make a project only for the secrets that agents may get. Keep it
   small: the broker reads the list of the whole project, with all
   values, for each request, and it refuses a list of more than 1 MiB.
   Split a big project into two.
2. Give the broker's machine account **"Can read"** on this project, and
   nothing more. Never "Can read, write".
3. Only you may write to the project. Do not give another person or
   machine account write access to it.
4. Give each secret a **key** of letters, digits, `.`, `_` and `-`, at
   most 64 characters, such as `GITHUB_TOKEN`. A secret with another key
   cannot be asked for. Give each secret its own key: when two secrets of
   the project have one key, the broker refuses both.
5. Copy the ID of the project, a UUID. It goes into `project` in the
   config.

In the config:

```toml
[access.laptop-window]
clients = ["laptop"]
ask = "window"
window = "15m"

[project.ci]
store = "main"
project = "00000000-0000-0000-0000-000000000000"
access = ["laptop-window"]
```

- `store` must be a store of type `bws`.
- A block with `ask = "never"` is not allowed here. For a job without a tap, use a
  `[secret.*]` section for that one secret.
- One project may be in one `[project.*]` section only.

A client asks for a secret of the project as `SECTION/KEY`:

```sh
sealtap run --secret GH_TOKEN=ci/GITHUB_TOKEN -- gh pr list
```

The key must be written exactly as in Bitwarden, also in upper and lower
case. The tap message shows `ci/GITHUB_TOKEN (project rule, ID …1a2b3c4d)`:
the end of the secret's ID tells you which secret it is.

A client may also ask for the secret by its ID, as the Bitwarden web app
shows it: `SECTION/ID`. This is the only way to a secret whose key has
spaces or other characters, or more than 64 bytes:

```sh
sealtap run --secret TOKEN=ci/0a1b2c3d-0000-4000-8000-00000000a002 -- my-tool
```

The same rule applies as for the key. The tap message shows the key when
it is a valid name, else the ID.

**A different rule for one secret.** Give the secret a `[secret.*]`
section with its ID, in any store of type `bws`. That section's rule then
applies to the secret completely, also when a client asks for
`ci/GITHUB_TOKEN`. It may be stricter or looser than the project's rule.
Do not give one secret two `[secret.*]` sections: the broker then refuses
it.

### 1password: a vault only for sealtap

The `1password` store uses the official 1Password SDK inside the broker.
There is no program to install. The SDK is version 0.x and carries a
WebAssembly core of about 9.5 MB, so the `sealtap` binary is about 34 MB
(DESIGN.md section 4 has the details). The core may reach only the hosts
of 1Password. It uses Go's HTTP client, so `HTTPS_PROXY` applies.

**Use a vault only for sealtap.** 1Password does not let a service account
read the built-in Personal, Private or Employee vault, or the default
Shared vault
([service accounts](https://www.1password.dev/service-accounts/get-started/),
seen 2026-10-29). Everyone who can open the vault in 1Password's own
apps reads its items with no tap, so give it to no more people than
needed ([section 9](#the-1password-vault-and-who-can-open-it)).

In 1Password, on a trusted computer ([section 1](#where-you-do-the-setup)):

1. Make a vault for sealtap. Put into it only the items that sealtap may
   hand out.
2. Make a service account. Give it the permission `read_items` only, on
   that vault only, and set an expiry. **These permissions cannot change
   later.** If you need a change, make a new service account and a new
   token, then revoke the old one.
3. Copy the token. It is shown only once.
4. Copy the ID of the vault and the ID of each item. An ID is 26 small
   letters and digits. A name does not work. The vault goes into `vault`,
   and the item into `id`, in the config.

On the broker host, make the credential, as for bws:

```sh
systemd-ask-password -n "1Password service account token:" |
  systemd-creds encrypt --with-key="$WITH_KEY" --name=op-token - /etc/sealtap/credentials/op-token.cred
```

Add `LoadCredentialEncrypted=op-token:/etc/sealtap/credentials/op-token.cred`
to the unit ([section 8](#8-the-systemd-unit)). The config
([section 7](#7-the-config-file)) is:

```toml
[store.op]
type = "1password"
vault = "VAULT_ID"
token_file = "${CREDENTIALS_DIRECTORY}/op-token"

[secret.github-token]
store = "op"
id = "ITEM_ID"
field = "password"   # optional
```

A `1password` store has no `program`; that is an error. `field` is the ID
or the title of a field of the item, and the default is `password`. If two
fields have the same title, the broker denies the request: name the field
by its ID. A value that is empty is denied too. The broker hands out the
value of that one field. An item over 1 MiB is denied.

The broker logs in at start. If the login fails, the broker still starts,
and the next request tries again. When 1Password refuses a request, or
cannot be reached, the error is always the same text, whatever the cause:
a missing item, a wrong or expired token, or the network. The broker
never shows the text of the SDK, because it can repeat the token. Check
the vault ID, the item ID and the expiry of the token first.

**Rate limits.** 1Password limits the requests of a service account (seen
2026-10-29,
[rate limits](https://www.1password.dev/service-accounts/rate-limits/)):

| plan | limit |
|---|---|
| Individual and Families | 1,000 requests a day for the whole account, and 1,000 reads an hour for each token |
| Teams | 5,000 requests a day |
| Business | 50,000 requests a day |

At the limit, the broker denies the request, and the log says why. The
broker also sends one alert to your phone for each store in each hour.
One fetch can cost more than one request. To see how many, run
`op service-account ratelimit` before and after a fetch
([docs/manual-telegram-test.md](manual-telegram-test.md), check 16).

**Not tested with a real account.** The tests of the `1password` store use
a fake 1Password; nobody has run it against a real account yet (decided
2026-11-28, issue #126). So these points are not proven:

- the number of requests for one fetch, and so how many fetches a day your
  plan allows;
- which plans let you make a service account: the rate-limit page lists
  Individual and Families, but no 1Password page says plainly that these
  plans have service accounts;
- the exact answers of the real service for a wrong or expired token, a
  rate limit or a missing item: the broker maps each of them to a denial
  with a fixed text, but only the fake checks that. If the real service
  gives a rate limit in another form, the request is still denied, but
  the log shows a general failure or a time-out, and no alert comes to
  your phone.

Before you rely on it, run check 16 of
[docs/manual-telegram-test.md](manual-telegram-test.md) with a throwaway
vault, and write the results in a new issue.

### infisical: a project only for sealtap

The `infisical` store uses the official Infisical SDK inside the broker.
There is no program to install. The SDK adds about 5 MB to the `sealtap`
binary (DESIGN.md section 4 has the details). It works with the Infisical
cloud (US or EU) and with your own server. The broker logs in with a
machine identity (Universal Auth) and keeps the access token only in
memory.

**Use a project only for sealtap.** Put into it only the secrets that
sealtap may hand out. Everyone who can read the project in Infisical's own
apps reads them with no tap, and everyone who can write to it can change
what a name holds
([section 9](#the-infisical-project-and-who-can-read-it)).

In Infisical, on a trusted computer ([section 1](#where-you-do-the-setup)):

1. Make a project for sealtap. Put into it only the secrets that sealtap
   may hand out.
2. Make a machine identity with Universal Auth. Give it the built-in
   **Viewer** role on the project: read-only, and it covers every
   environment of the project. A custom role for one environment or one
   path, and trusted IPs, need a paid plan (seen 2026-10-29). sealtap works
   with both.
3. Set a short **access token TTL** for the identity.
4. Make a client secret. Set a **TTL** on it: by default it never ends.
   Copy it. It is shown only once.
5. Copy the client ID of the identity, the ID of the project, the slug of
   the environment, the path of the folder and the name of each secret.
   The IDs are UUIDs.

On the broker host, make the credential, as for bws:

```sh
systemd-ask-password -n "Infisical client secret:" |
  systemd-creds encrypt --with-key="$WITH_KEY" --name=infisical-secret - /etc/sealtap/credentials/infisical-secret.cred
```

Add
`LoadCredentialEncrypted=infisical-secret:/etc/sealtap/credentials/infisical-secret.cred`
to the unit ([section 8](#8-the-systemd-unit)). The config
([section 7](#7-the-config-file)) is:

```toml
[store.inf]
type = "infisical"
server = "https://app.infisical.com"   # or the EU cloud, or your own server
client_id = "CLIENT_ID"
client_secret_file = "${CREDENTIALS_DIRECTORY}/infisical-secret"

[secret.ci-token]
store = "inf"
project = "PROJECT_ID"
environment = "prod"
path = "/"
name = "CI_TOKEN"
```

An `infisical` store has no `program`; that is an error. All four keys of
the secret are required. `path` has no default, so that a secret of the
same name in another folder is never picked by mistake. A value that is
empty, or that has `${` (a reference to another secret), is denied: the
tap must show every secret that goes out. An answer over 1 MiB is denied.

The broker logs in at start. If the login fails, the broker still starts,
and the next request tries again. It logs in again when the access token
ends. The error texts are fixed, and they never show the client secret,
the access token or the text of the server. If a request is denied, check
the IDs, the environment, the path, the name, the Viewer role and the TTL
of the client secret first. When Infisical limits the requests (a 429),
the broker denies the request, and sends one alert to your phone for each
store in each hour.

Without trusted IPs, the client secret gets an access token from
anywhere. So keep it on the broker host only.

**Not tested with a real account.** The tests of the `infisical` store use
a fake Infisical server; nobody has run it against a real machine identity
yet (decided 2026-11-28, issue #127). So these points are not proven:

- that the login and the read work with the real cloud (US or EU) and with
  a self-hosted server, and with the Viewer role;
- that a new login works when the real access token ends;
- the exact answers of the real server for a refused login, a secret that
  the identity may not read, a missing secret or a rate limit: the broker
  maps each of them to a denial with a fixed text, but only the fake checks
  that. If the real server answers in another form, the request is still
  denied, but the log shows another fixed text (a refused login, a
  refused read, a missing secret, or a general failure), and no rate-limit alert comes to
  your phone;
- the rate limits of the free plan.

Before you rely on it, run check 17 of
[docs/manual-telegram-test.md](manual-telegram-test.md) with a throwaway
project, and write the results in a new issue.

### sops: an encrypted file

A `sops` store reads secrets from one file that
[sops](https://github.com/getsops/sops) encrypted to an age key. Use sops
3.9 or newer from its official release, checked and installed as
[bws](#where-bws-and-bw-come-from): owned by root, mode `0755`.

1. Make an age key only for this file, on the broker host, as root. The
   command prints the public key, and the private key goes only into the
   credential:

   ```sh
   age-keygen | systemd-creds encrypt --with-key="$WITH_KEY" --name=sops-age-key - /etc/sealtap/credentials/sops-age-key.cred
   ```

   Keep a second age key of your own, away from this host, and encrypt the
   file to both. Without it, a lost broker host means a lost file.
2. Encrypt the file to the public keys, on a trusted computer
   ([section 1](#where-you-do-the-setup)):

   ```sh
   sops encrypt --age "$BROKER_PUBLIC_KEY,$MY_PUBLIC_KEY" secrets.yaml > secrets.enc.yaml
   ```

3. Copy only `secrets.enc.yaml` to `/etc/sealtap/` on the broker host, owned
   by root with mode `0644`. Do not make it a credential of the unit: the
   broker refuses a `file` in `${CREDENTIALS_DIRECTORY}`. It is encrypted, so
   anyone may read it.
4. Add
   `LoadCredentialEncrypted=sops-age-key:/etc/sealtap/credentials/sops-age-key.cred`
   to the unit ([section 8](#8-the-systemd-unit)), and the store to the
   config ([section 7](#7-the-config-file)):

   ```toml
   [store.files]
   type = "sops"
   program = "/usr/local/bin/sops"
   file = "/etc/sealtap/secrets.enc.yaml"
   age_key_file = "${CREDENTIALS_DIRECTORY}/sops-age-key"

   [secret.db-password]
   store = "files"
   key = "db/password"     # password: in db:
   access = ["laptop"]
   ```

Things to know:

- `key` must name one text. Write a number in quotes in the file
  (`port: "5432"`). A name with a space or a `/` in it does not work.
- The broker reads the file again for each request. A new file needs no
  reload. `config-diff` does not show a change of the file. So when a tool of
  yours copies the file from a git repo, read each change of it first: who
  can change that repo can also put a copy of one file in place of another
  one, and then its secrets follow the rules of the other one.
- Only UTF-8 text works. Store binary data as base64 text.
- Only age keys work, not PGP or a cloud key service.
- Each fetch opens the whole file in the memory of the broker. Put only
  secrets for sealtap into it.

### command: your own program

A `command` store runs a program that prints one secret to stdout, for
example the CLI of another password manager, or a small script. The program
runs as the broker's user and can read what the broker can read. So use
only a program that you trust as much as sealtap.

```toml
[store.tool]
type = "command"
program = "/usr/local/bin/get-secret"
args = ["show", "{id}"]                            # {id} is the id below
token_file = "${CREDENTIALS_DIRECTORY}/tool-token" # optional, with token_env
token_env = "TOOL_TOKEN"

[secret.tool-secret]
store = "tool"
id = "infra/db"
access = ["laptop"]
```

The rules for the program:

- It is owned by root, and only root can change it (mode `0755`).
- It prints only the secret, and exits with 0. sealtap cuts one line break
  at the end. When it does not find the secret, it must exit with another
  code: sealtap cannot check that the answer is the right secret.
- It gets only `HOME`, its own directory (`/var/lib/sealtap/stores/tool`
  here), and the token in `token_env`. There is no `PATH`: in a script, call
  each program by its absolute path. There is no shell and no terminal, so
  it cannot ask for a password.
- It takes the `id` only as the name of a secret. Do not use a program
  that reads the file of that name, such as `cat`: a change of the `id` in
  the config could then hand out any file that the broker can read.
- An `id` cannot start with `-` or `@` or end with `/`, and no part between
  two `/` can be empty, `.` or `..`. So an address such as `op://vault/item`
  is no `id`: use `vault/item`, and let a small script put `op://` before it.
- When the program knows one secret by two names, such as a name and a UUID,
  sealtap cannot see that they are the same. If you use both, set `strong` on
  both, and `ask = "never"` on at most one of them.
- When the token chooses the account, such as one token for prod and one for
  dev, and you keep the tokens in a config repo, set
  [`credential_signers`](#credentials-from-the-config-repo). Else a commit
  can put a copy of the prod token in place of the dev token, and the prod
  secret comes out under the rule of the dev secret.
- It has 30 seconds and 1 MiB of output.
- Never put a secret into `args`: other users of the host can see the
  arguments of a program. Use `token_file`, a credential as for bws.

When a request fails, the journal has the exit code, never the output:
`store "tool": the program of the store: the program failed (exit code 1)`.

### bw: a separate Bitwarden account

The Password Manager CLI cannot unlock the vault without the master
password, so the broker must keep the password. Anyone who breaks into
the broker host gets the whole vault
([DESIGN.md section 11](../DESIGN.md#11-decision-2-loading-keys-after-a-restart),
THREAT-MODEL.md T24). So use `bw` only with a **separate Bitwarden
account** that holds nothing but the items that sealtap may hand out.

**Never log in to this account on an agent machine**: no web app in a
browser, no browser extension, no desktop app and no CLI there. Whoever
can use the account can read every item in it, without sealtap
([THREAT-MODEL.md T32](../THREAT-MODEL.md#6-threats-and-answers)).
Share its items with no other account, and give no account emergency
access to it: such an account could read them too.

1. **Make the account**, on a trusted computer
   ([section 1](#where-you-do-the-setup)). Give it a long random master
   password, for example from `openssl rand -base64 24`.
2. **Add the items.** Each secret is a **login item**, and sealtap hands
   out its password. sealtap refuses an item of another type, and an
   item in the trash or in the archive. Note the ID of each item, a
   UUID. One way: on a trusted computer where you use bw with this
   account, `bw get item "NAME OF THE ITEM" | jq -r .id` prints only the
   ID.
3. **Check the KDF settings.** The KDF settings are in the security
   settings of the account in the web vault. An unlock computes the key
   of the vault from the master password with them, and the broker gives
   each run of bw 30 seconds. Start with the default settings, and check
   the unlock after the first start (step 7). If it takes too long, such
   as on a small ARM board, lower them. With a long random master
   password, lower settings are still safe.
4. **Make the credential of the master password:**

   ```sh
   systemd-ask-password -n "bw master password:" |
     systemd-creds encrypt --with-key="$WITH_KEY" --name=bw-master-password - /etc/sealtap/credentials/bw-master-password.cred
   ```

   bw reads only the first line of this file, so the password must be
   one line.
5. **Log in once, with exactly the environment of the broker.** The
   broker runs bw as the user `sealtap`, with only `HOME` and a fixed
   `PATH` in the environment, in the home directory of the store. Run
   the login and the server setup in the same way, or bw keeps the
   login in another place
   ([DESIGN.md section 16](../DESIGN.md#store-programs)). Do this while
   the broker is stopped, on the console of the broker host or from a
   trusted computer. `umask 077` keeps the new files private, as for
   bws. For the store `vault`:

   ```sh
   # new files private; run `umask 022` before you copy the unit (section 8)
   umask 077
   install -d -o sealtap -g sealtap -m 0700 /var/lib/sealtap /var/lib/sealtap/stores /var/lib/sealtap/stores/vault
   # Only for Bitwarden's EU cloud or your own server:
   sudo -u sealtap env -i -C /var/lib/sealtap/stores/vault HOME=/var/lib/sealtap/stores/vault \
     PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/bw config server https://vault.bitwarden.eu
   sudo -u sealtap env -i -C /var/lib/sealtap/stores/vault HOME=/var/lib/sealtap/stores/vault \
     PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/bw login --apikey
   sudo -u sealtap env -i -C /var/lib/sealtap/stores/vault HOME=/var/lib/sealtap/stores/vault \
     PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/bw status
   ```

   `login --apikey` asks for the personal API key of the account,
   `client_id` and `client_secret`. You find it in the security
   settings of the account in the web vault. bw shows the
   `client_secret` on the screen while you paste it. `clear` does not
   remove it from the scrollback of tmux or screen, or from a log of
   the terminal. So log in on the console of the broker host, or clear
   the scrollback too, for example with `tmux clear-history`. Then
   `bw status` must show the separate account in `userEmail`, and
   `"status":"locked"`. Do not unlock: the broker does it.
6. **Never run `bw lock`, `bw unlock` or `bw logout` by hand in the
   home directory of a store.** Each unlock makes a new session key, and
   ends the key of the broker. A lock locks the vault for the broker
   too. Then the next request is denied, and the broker unlocks again.
   After a logout, every request for that store is denied until you log
   in again as in step 5.
7. **Check the unlock after the first start**
   ([section 10](#10-start-the-broker)). The journal must show
   `a store started` with `store=vault`. If it says that a store could
   not start, and the error has `bw unlock` and `took too long`, the
   unlock took more than 30 seconds: lower the KDF settings (step 3).

### Website logins: a shared collection

> The browser part is the agent-browser plugin: see
> [docs/agent-browser.md](agent-browser.md) after these steps.

Agents can log in to websites with logins from your own Bitwarden vault.
You choose the logins: you put them into one shared collection. The
separate account of the `bw` store (above) can read only that
collection. You still see, fill and change these logins in your normal
vault. A password that you change there is used on the next request.

The Free plan of Bitwarden allows an organization with 2 users and 2
collections ([organizations](https://bitwarden.com/help/what-is-an-organization/),
seen 2026-10-21). That is enough: your main account and the separate
account.

1. **Make the organization.** Log in to the web app with your main
   account. Choose **New organization**, give it a name, and choose the
   Free plan.
2. **Make the collection.** In the organization, open **Collections**
   and make one named, for example, `agents`.
3. **Invite the separate account.** In **Members**, invite the email
   address of the separate account of the `bw` store, with the role
   **User**. Give it access to the `agents` collection only, with the
   permission **Can view**. It must not be able to change items. Do not
   give it "Can view, except passwords": then the broker cannot read the
   password. Accept the invitation as the separate account, and confirm
   the member with your main account.
4. **Move the logins.** In your main vault, open each login that agents
   may use, and choose **Assign to collections** (or **Move to
   organization**) and `agents`. Only these logins. Check the URIs of
   each item: the broker hands out a login only for an `https` page that
   matches a URI of the item, with Bitwarden's match type of that URI.
   A URI with no match type is read as **Base domain**, the loosest
   type. When other people run other hosts of the same domain, set the
   match type to **Host**. Regular expressions never match.
5. **The TOTP seed, if any.** When a login has an "Authenticator key",
   the broker makes the codes itself. It reads a base32 secret, or an
   `otpauth://totp` URI with SHA1, SHA256 or SHA512, 6 to 8 digits and
   any period. It refuses `steam://` and other forms. For a site whose
   second factor matters more, leave the key out of the item and type
   the code yourself.
6. **Find the ID of the collection.** On the broker host, as the user of
   the store, after a sync:

   ```sh
   bw list collections --nointeraction
   ```

   The config names the collection by its `id`, never by its name.
7. **Add the collection to `broker.toml`** (DESIGN.md section 21.2):

   ```toml
   [access.web-window]
   clients = ["laptop"]
   ask = "window"
   window = "15m"
   preapprove = true

   [access.web-always]
   clients = ["laptop"]
   ask = "always"
   preapprove = true

   [logins.web]
   store = "vault"
   collection = "00000000-0000-0000-0000-000000000000"
   access = ["web-window"]

   [[logins.web.items]]
   id = "11111111-1111-1111-1111-111111111111"
   access = ["web-always"]
   ```

   `store` is a store of type `bw`. A block with `ask = "never"` is
   refused for logins. An item's own `access` replaces the one of the
   collection completely. A change of `[logins.*]`, also of a block that
   it lists, needs a restart of the broker: a reload refuses it. Putting an item into the collection needs no
   change of the config.

8. **One login after one tap, for a browser that waits only a short
   time.** On the client:

   ```sh
   sealtap preapprove --login 11111111-1111-1111-1111-111111111111 --url https://example.com/sign-in
   ```

   It waits for your tap as long as any other request (the `timeout`
   of the broker). After the tap, the next login to that item, from that
   machine, for that origin, gets the login without a new tap. It works
   once, and only in the 60 seconds after the tap. The rule of the item
   needs `preapprove = true`.

9. **Set up agent-browser** on the client, as
   [docs/agent-browser.md](agent-browser.md) shows.

**Never unlock your main vault in a browser or an app that an agent can
drive**: not in agent-browser, not in a browser that an agent reaches
over the Chrome DevTools Protocol, and not in a browser profile that
such a browser uses. With the unlocked extension, the agent can open the
extension's own page in a tab and read every item
(THREAT-MODEL.md T32 and T46). Keep the separate account off agent
machines, as above.

## 6. SSH keys and the broker's known_hosts

Skip this section if you use sealtap only for secrets. The broker still
needs a `known_hosts` file then. Make an empty one:

```sh
install -o root -g root -m 0644 /dev/null /etc/sealtap/known_hosts
```

### The SSH keys of the broker

Make a new key on the broker host for each purpose. Do not use a key
that was ever on an agent machine: the agent may have a copy
(THREAT-MODEL.md section 5, item 8). The broker refuses a key with a
passphrase; the encrypted credential protects the key instead.

After the guided setup (`sealtap setup broker`), run this as root on the
broker host, with a name for the key (new in 0.15.0):

```sh
sealtap setup key deploy
```

It makes an Ed25519 key in memory and stores it only as the encrypted
credential `/etc/sealtap/credentials/ssh-deploy.cred`. It writes the public
key to `/etc/sealtap/ssh-deploy.pub` and adds the line to the unit. Then it
prints the public key, its fingerprint, the `[key.deploy]` section for the
config ([section 7](#7-the-config-file)) and the commands that check the
config and restart the broker. It does not change the config, and does not
restart the broker. A second run changes nothing and prints the public key
again; it never replaces a key.

It stops, and makes nothing, when a drop-in sets the credentials of the
unit but not this one. With the Ansible role, do not use this command: add
the name to `sealtap_ssh_keys` (below). The role writes the unit again on
each run, so a line that this command added is gone after it.

**By hand**, for example for another type of key. The broker takes Ed25519,
ECDSA (P-256, P-384 and P-521) and RSA keys with at least 2048 bits.

```sh
ssh-keygen -t ed25519 -N '' -C sealtap-deploy -f /run/sealtap-setup/ssh-deploy
systemd-creds encrypt --with-key="$WITH_KEY" --name=ssh-deploy \
  /run/sealtap-setup/ssh-deploy /etc/sealtap/credentials/ssh-deploy.cred
install -o root -g root -m 0644 /run/sealtap-setup/ssh-deploy.pub /etc/sealtap/ssh-deploy.pub
rm /run/sealtap-setup/ssh-deploy /run/sealtap-setup/ssh-deploy.pub
```

If your unit does not have it yet, add a
`LoadCredentialEncrypted=ssh-deploy:/etc/sealtap/credentials/ssh-deploy.cred`
line to the unit ([section 8](#8-the-systemd-unit)), run
`systemctl daemon-reload`, and restart the broker.

With the Ansible role ([section 2](#the-ansible-role)), list the names
in `sealtap_ssh_keys` instead. For each name that has no
`/etc/sealtap/credentials/ssh-NAME.cred` yet, the role does the steps
above on the broker host: it makes the key in a private directory in
`/run`, encrypts it with the `--with-key` of
[section 3](#encrypted-credentials), writes `/etc/sealtap/ssh-NAME.pub`,
adds the line to its drop-in `sealtap.service.d/ssh-keys.conf`, and
restarts the broker (unless `sealtap_restart` is false). The private key
never leaves the host and never shows in the output of Ansible. The role
never replaces or removes a key. It prints each new public key and its
fingerprint. You still add `[key.NAME]` to the config
([section 7](#7-the-config-file)). How:
[contrib/ansible/README.md, "SSH keys"](../contrib/ansible/README.md#ssh-keys).
Without the role, use `sealtap setup key` or the steps above.

Add the public key, `/etc/sealtap/ssh-deploy.pub`, to
`~deploy/.ssh/authorized_keys` on each target host. Manage
`authorized_keys` with your configuration management, so that a key
that the agent adds there is removed again (THREAT-MODEL.md section 5,
item 2).

### The broker's known_hosts

The broker finds the name of a host in its own `known_hosts`, never on
the agent machine. The name is what the message shows, so the file has
stricter rules than the `known_hosts` of OpenSSH
([DESIGN.md section 14](../DESIGN.md#14-configuration)):

- one plain host name on each line: no list of names, no wildcards, no
  hashed names, no `[host]:port`, and no `@cert-authority` or
  `@revoked`;
- plain host keys only, no certificates;
- at most one key of each key type for a name. A name may be on several
  lines, one for each key type;
- each host key only once. Two hosts with the same host key, such as
  cloned machines, are refused. Give each clone new host keys.

The name is the name in the messages, in the `hosts` lists of the
config, and in `sealtap ssh-grant --host`. It does not need to be the DNS
name.

Get the host keys in a safe way. Never copy them from the `known_hosts`
of an agent machine: the agent can change that file.

1. On each target host, list the fingerprints of its host keys. Use the
   console of the host, or an SSH session that you already trust:

   ```sh
   for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
   ```

2. On the broker host, fetch the host keys, and give each line the plain
   name. `-p` gives the port, if it is not 22:

   ```sh
   ssh-keyscan -t ed25519,ecdsa,rsa web-1.example.com 2>/dev/null |
     awk '$1 !~ /^#/ {print "web-1", $2, $3}' >> /run/sealtap-setup/known_hosts
   ssh-keyscan -t ed25519,ecdsa,rsa -p 2222 web-2.example.com 2>/dev/null |
     awk '$1 !~ /^#/ {print "web-2", $2, $3}' >> /run/sealtap-setup/known_hosts
   ```

   `ssh-keyscan` also prints a comment line for each host, such as
   `# web-1.example.com:22 SSH-2.0-OpenSSH_9.8`. Since OpenSSH 9.8 it
   prints these lines on stdout, not on stderr
   ([commit 1e84d0c](https://github.com/openssh/openssh-portable/commit/1e84d0cf40e94ae3a77d6a7ca8c036d8e3d55a40)),
   so `2>/dev/null` does not remove them. (The message of that commit
   says the opposite, but its code moves the lines to stdout.) The `awk` drops every line
   that starts with `#`, so the file gets only key lines with each
   version.

3. Show the fingerprints of the fetched keys, and compare them with the
   list from step 1. Each one must be the same. If one differs, stop:
   something between the broker host and that host may change the keys.

   ```sh
   ssh-keygen -lf /run/sealtap-setup/known_hosts
   ```

   `ssh-keygen -lf` skips a line that is not a key, and says nothing.
   So also check that the file has one line for each fingerprint. The
   two numbers must be the same:

   ```sh
   wc -l < /run/sealtap-setup/known_hosts
   ssh-keygen -lf /run/sealtap-setup/known_hosts | wc -l
   ```

   If the first number is bigger, a line is not a key. This command
   shows each such line with its number. Remove them, and run the check
   again:

   ```sh
   awk '$2 !~ /^(ssh-|ecdsa-|sk-)/ {print NR ": " $0}' /run/sealtap-setup/known_hosts
   ```

4. Install the file:

   ```sh
   install -o root -g root -m 0644 /run/sealtap-setup/known_hosts /etc/sealtap/known_hosts
   rm /run/sealtap-setup/known_hosts
   ```

Keep all host keys of a host in the file: ssh may use any of them. When
a host gets a new host key, check its fingerprint in the same way,
change the file, and reload the config: `sealtap broker reload`, as root
([section 10](#change-the-config-without-a-restart)).

## 7. The config file

The config file is `/etc/sealtap/broker.toml`. A complete example, the
same as in
[DESIGN.md section 14](../DESIGN.md#14-configuration):

```toml
listen = "192.0.2.10:7743"          # an address on your private network only
tls_key = "${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = "/var/lib/sealtap/audit.jsonl"
known_hosts = "/etc/sealtap/known_hosts"

[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = 123456789                 # the approver; or user_ids = [...] (section 4, "More than one approver")
notice_chat_id = 123456789          # optional; default: the approver's chat; required with two or more approvers
timeout = "120s"                    # secrets
ssh_timeout = "90s"                 # SSH signatures

[updates]
check = true                        # optional; false: never ask GitHub for a newer release

# [preapprove], [standing] and preapprove = true are new in 0.3.0; leave them out for 0.2.0
[preapprove]                        # optional; the limits of scheduled grants
max_ahead = "168h"                  # how far ahead a grant may start; default 7 days
max_open = "8h"                     # the longest time from start to end
max_uses = 10                       # the most uses of one grant
max_grants = 5                      # the most per client: approved, not ended, plus waiting

[standing]                          # optional; the limits of standing grants (DESIGN.md section 8)
summary = "mon 09:00"               # the weekly list of standing grants, in broker local time

[client.laptop]
pin = "sha256:Yf3c...base64..."     # printed by `sealtap keygen`

[store.main]                         # any name; `type` picks the program
type = "bws"
program = "/usr/local/bin/bws"
token_file = "${CREDENTIALS_DIRECTORY}/bws-token"

[store.backup-job]                   # a second machine account, one project
type = "bws"
program = "/usr/local/bin/bws"
token_file = "${CREDENTIALS_DIRECTORY}/bws-token-backup"

[store.vault]
type = "bw"
program = "/usr/local/bin/bw"
password_file = "${CREDENTIALS_DIRECTORY}/bw-master-password"

[store.op]                           # 1Password: no `program`
type = "1password"
vault = "abcdefghijklmnopqrstuvwxyz" # the ID of the vault, 26 small letters and digits
token_file = "${CREDENTIALS_DIRECTORY}/op-token"

[store.inf]                          # Infisical: no `program`
type = "infisical"
server = "https://app.infisical.com"
client_id = "00000000-0000-0000-0000-000000000000" # of the machine identity
client_secret_file = "${CREDENTIALS_DIRECTORY}/infisical-secret"

[access.laptop]                     # a block: these machines, this rule
clients = ["laptop"]
ask = "always"

[access.laptop-window]
clients = ["laptop"]
ask = "window"
window = "15m"
preapprove = true                   # optional; default false: allows `sealtap preapprove`

[secret.github-token]
store = "main"
id = "00000000-0000-0000-0000-000000000000"
access = ["laptop-window"]          # the blocks that may ask for it

[secret.deploy-token]
store = "op"
id = "abcdefghijklmnopqrstuvwxyz"   # the ID of the item, never its name
field = "password"                  # optional; a field's ID or title; default "password"
access = ["laptop"]

[secret.ci-token]
store = "inf"
project = "00000000-0000-0000-0000-000000000000" # the ID of the project
environment = "prod"                # the slug
path = "/"                          # required; no default
name = "CI_TOKEN"
access = ["laptop"]

[key.deploy]
file = "${CREDENTIALS_DIRECTORY}/ssh-deploy"
access = ["laptop-window"]
hosts = ["web-1", "web-2"]          # optional; empty means any known host
```

Leave out what you do not use, such as a store or a key.

**The top.** `listen` is one IP address and port of the broker host on
the private network. A host name, `0.0.0.0` and `::` are refused: the
broker must not listen on every network. `tls_key` is the credential
from [section 3](#the-tls-key-of-the-broker). The home directories of
the stores are in `stores`, next to `audit_log`.

**`[telegram]`.** `token_file` and `user_id` come from
[section 4](#4-the-telegram-bot). `notice_chat_id` is optional, except
with two or more approvers in `user_ids`
([section 4](#more-than-one-approver)). For
ntfy, use `[ntfy]` in its place
([section 4](#ntfy-in-place-of-the-telegram-bot)).
`timeout` is how long a request for secrets waits for your tap: 15
seconds to 10 minutes, 120 seconds by default. `ssh_timeout` is the same
for an SSH login: 15 to 110 seconds, 90 seconds by default. sshd drops a
login that takes longer than its `LoginGraceTime` (120 seconds by
default). `merge_ssh_logins` is in
[section 4](#one-message-for-many-ssh-logins).

**New in 0.3.0.** `[preapprove]`, `[standing]`, `preapprove`, `standing`
and the command `sealtap preapprove` are new in 0.3.0. nodkey 0.2.0
refuses a config with them (`unknown key`), so leave them out for 0.2.0.

**`[preapprove]` and `preapprove`.** A secret or key with
`preapprove = true` lets a client ask for a scheduled grant with
`sealtap preapprove` ([section 11](#a-job-that-runs-later-sealtap-preapprove)).
It is off by default, and it is an error with `ask = "never"`. The four
limits are optional. Their defaults are in the example above. They are
safe, so leave them unless you need more.

**`[standing]` and `standing`.** A secret with `standing = true` lets a
client ask for a standing grant: daily or weekly windows, for weeks
([section 11](#a-job-that-runs-every-night-standing-grants)). It is a
separate flag from `preapprove`, off by default, and an error with
`ask = "never"`. Without a `[standing]` section, no standing grant is
allowed. Its keys and defaults are in section 11.

**`[updates]`.** `check` is optional, `true` by default. Then the broker
asks GitHub 10 minutes after its start, and then once a day, whether a
newer release of sealtap is out, and sends you a silent notice when one
is ([section 13](#a-new-version-of-sealtap)). For this, the broker host
needs outbound HTTPS to `api.github.com`. The check uses the proxy of
`HTTPS_PROXY`, as the calls to Telegram do
([section 8](#8-the-systemd-unit)). GitHub sees the address of the
broker host, or of its proxy, and the version of sealtap
([THREAT-MODEL.md T34](../THREAT-MODEL.md#6-threats-and-answers)). If
the broker host cannot reach GitHub, or GitHub should not see this, set
`check = false`. Otherwise the journal gets a line about the failed
check every hour.

**`[client.NAME]`.** One section for each agent machine, with the pin of
its TLS key. Make that key on the agent machine first
([section 11](#the-key-and-the-config-of-the-client)). The name shows in
each message as `machine:`.

**`[store.NAME]`.** `type` is `bws` with a `token_file`, `bw` with a
`password_file`, `1password` with a `vault` and a `token_file`, `infisical` with a `server`, a `client_id` and a `client_secret_file`,
`sops` with a `file` and an `age_key_file`
([sops](#sops-an-encrypted-file)), or `command` with `args`, a `token_file`
and a `token_env`, all optional ([command](#command-your-own-program)).
`program` is the absolute path of the program; a `1password` or
`infisical` store has none. Each path of a `sops` or `command` store has at
most 498 characters (500 with the quotes of `config-diff`), and fewer when it
has other characters than plain ASCII.

**`[secret.NAME]`.** The name is what the client asks for, and what the
message shows. `store` names a store section, and `id` is the UUID of
the item in that store (for `1password`, the 26-character ID of the
item, and `field` may name the field; for `infisical`, no `id`, but
`project`, `environment`, `path` and `name`; for `sops`, no `id`, but
`key`; for `command`, `id` is what the program gets). `access` lists the
`[access.*]` blocks that may ask for it.

**`[key.NAME]`.** `file` is the credential with the SSH key. `access`
lists the blocks that may use it. `hosts` lists the names in the
broker's `known_hosts` that it may log in to; without `hosts`, it may
log in to every host there. `hosts` stays on the key, not on a block.

**`[access.NAME]`.** A block: a set of clients and one rule
([DESIGN.md section 8](../DESIGN.md#access-blocks)). Each
`[secret.*]`, `[key.*]`, `[project.*]` and `[logins.*]` section, and each
logins item, lists the blocks it allows with `access = [...]`. A client
may be in only one of the blocks that a section lists; nothing is
merged between blocks. Each (client, section) pair is one row, with the
rule of its block. One edit of a block changes the rows of every section
that lists it: check the change with `sealtap broker config-diff`
([below](#see-what-a-config-change-means)), which lists each row. A
block that no section lists is a warning, not an error.

The old form, `clients` and the rule keys directly on a section, still
works, but it is deprecated: the broker logs a warning for each such
section at the start and at each reload, and `sealtap doctor broker`
shows it. A section has either `access` or the old form, never both.
See [Move to access blocks](#move-to-access-blocks).

**The rule of each block, `ask`**
([DESIGN.md section 8](../DESIGN.md#8-rules-and-grants)):

- `"always"`: ask for each request. The buttons are **Approve once** and
  **Deny**.
- `"window"`: ask, and also offer **Approve N min**, where N is the
  `window`: 1 minute to 8 hours. A tap on it allows the same client the
  same secret, or the same key, host and remote user, for N minutes.
- `"never"`: do not ask. This is an open door for that one secret or key
  ([DESIGN.md section 12](../DESIGN.md#12-decision-3-unattended-runs)).
  A `"never"` block needs exactly one client, and a key with a `"never"`
  row needs `hosts`. One store item may have one `"never"` row, in all
  sections. A project, a logins section and a logins item cannot list a
  `"never"` block. It can have `hours`, `max_per_day` and `notify`.
  `hours` and `max_per_day` count per (client, section): two secrets
  that share a block do not share their uses.

Two more examples. A secret in the `bw` store, and one person with two
machines who wants one script on both: the desktop runs a nightly job
that gets the secret without a tap, and the laptop asks each time. Both
ask for `crm-read`, and each gets the rule of its own block:

```toml
[secret.npm-token]
store = "vault"
id = "11111111-1111-1111-1111-111111111111"   # a login item; sealtap hands out its password
access = ["laptop"]

[client.desktop]
pin = "sha256:...base64..."

[access.desktop-nightly]
clients = ["desktop"]     # "never": exactly one client
ask = "never"
hours = "03:00-03:20"     # local time of the broker; outside these hours, it asks
max_per_day = 1           # more uses in a day ask again
notify = true             # the default: a silent notice for each use

[secret.crm-read]
store = "backup-job"
id = "22222222-2222-2222-2222-222222222222"
access = ["laptop", "desktop-nightly"]
```

A second laptop that should also ask each time is one change: add it to
`clients` of `[access.laptop]`. No secret changes. But the new laptop
then gets a row in every section that lists `[access.laptop]`, here also
`deploy-token`, `ci-token` and `npm-token`. Check the rows with `sealtap
broker config-diff` before the reload
([below](#see-what-a-config-change-means)).


The broker is strict, so that a typo never turns a rule off. An unknown
key, a key in upper case, or a key that is not below the header of its
own section stops the start. The error names the line or the key, never
a value. Paths are absolute. Only `${CREDENTIALS_DIRECTORY}/` and `~/` at
the start of a path are expanded. Use `${CREDENTIALS_DIRECTORY}/NAME`
for a credential in the unit. Startup, reload and `broker check` refuse
an empty suffix, an absolute suffix or a suffix that leaves the
credentials directory when cleaned.

Write the file as root, and make it owned by root, so that only root can
change it:

```sh
chown root:root /etc/sealtap/broker.toml
chmod 0644 /etc/sealtap/broker.toml
```

The file holds no secret, but it lists your secret names, hosts and item
IDs. To hide it from other users, use group `sealtap` and mode `0640`
instead.

### Strong keys

New in 0.15.0. `strong` marks a secret or key that can do very much harm.
Use it only for the few keys that can change a whole account or open
every host, such as an admin token of a cloud account. If many keys are
strong, you stop reading the warning.

This block and secret go into a config like the one above:

```toml
[access.laptop-strong]
clients = ["laptop"]
ask = "always"

[secret.cloud-admin]
store = "main"
id = "33333333-3333-3333-3333-333333333333"
access = ["laptop-strong"]
strong = "Can change access for the whole account"
```

The message of such a request starts with `🔴 STRONG KEY:` and your text
(1 to 100 characters, one line). Each approver must tap twice: **Approve
once**, then **Yes, I expect this**. The first tap releases nothing.

- `strong` goes where `ask` goes: `[secret.*]`, `[key.*]`, `[project.*]`,
  `[logins.*]`, `[[logins.*.items]]` or `[access.*]`.
- Every rule that gives this secret or key must have `ask = "always"`,
  without `preapprove` and `standing`. So there is no "Approve N min", no
  scheduled or standing grant, and no `sealtap ssh-grant`.
- One strong secret makes the whole request strong.
- It needs `[telegram]`: a config with `[ntfy]` and `strong` does not
  load.

**Set it on both.** A `[project.*]` or `[logins.*]` section can contain
an item that also has its own `[secret.*]` section. If the project or the
logins section is strong, put `strong` on that `[secret.*]` too. Without
it, a request for the `[secret.*]` name has no warning, and its rule and
grants stay as they are. The broker does not read the content of a
project or a collection at start, so it cannot warn you about this.

More: [DESIGN.md section 8, "Strong keys"](../DESIGN.md#strong-keys).

### Check a config before you use it

`sealtap broker check` checks a config without a start. It makes the
checks of a start on the config file and on the files that it names. It
starts nothing, opens no port, uses no network, and needs no root. On
the broker host, run it as root like this, so that it runs as the
broker's user:

```sh
runuser -u sealtap -- sealtap broker check --config /etc/sealtap/broker.toml
```

It exits with 0 when the config is good, 1 when it is not (it prints
why), and 64 on wrong usage. It never reads a credential. It skips each
`${CREDENTIALS_DIRECTORY}/` file and says so. `sealtap doctor broker`
([section 14](#14-when-something-does-not-work)) checks that the unit
has each of them. With `--credentials DIR`, the check looks for a file
with the name, or the name and `.cred`, in DIR. It opens none of them.
The user that runs the check must be able to enter DIR, and only root
can enter `/etc/sealtap/credentials`.

To check a new config before you copy it to `/etc/sealtap/`, such as in
CI, put `broker.toml` and `known_hosts` in one directory and use
`--files`. It reads `known_hosts` from that directory, by the base name
of its path in the config, and not from `/etc/sealtap/`. It does not check the files of the broker host then:
the TLS key, the token and key files, the store programs, the encrypted
file of a `sops` store and the audit log. In CI, run it as the user of the job:

```sh
sealtap broker check --files ./broker-config
```

The directory and the files must be owned by the user that runs the
check, or by root, and others must not be able to change them. On the
broker host, root can run it with `--files` too, on a directory that
root owns, such as `/etc/sealtap/new`. Then it can also look for the
credentials:

```sh
sealtap broker check --files /etc/sealtap/new --credentials /etc/sealtap/credentials
```

A config that passes the check can still fail at a start or a reload, on
a check that needs a credential, such as a key file that does not parse.

### See what a config change means

`sealtap broker config-diff` lists the changes from one config to another
by what they mean: who gets which secret or key, and with or without a
tap. Comments, order and spaces are not changes. Give it two
directories, each with `broker.toml` and `known_hosts`. You can also give
a config file: then it reads the `known_hosts` next to that file.

```sh
sealtap broker config-diff /etc/sealtap ./broker-config
```

It prints one line per change. A line that starts with `⚠` widens access
or weakens a control, such as a new client, a "never ask" rule, a longer
`window`, or a new host key. A change that the command does not know as
narrowing gets the sign too. Read every such line before you apply the
change. An example:

```text
⚠ client "build-1": new client, pin sha256:...
⚠ secret "mail-password": new secret in store "main", item …3f9a1c2e, ask = "always"
⚠ secret "github-token": item changed from …1111aaaa to …2222bbbb
⚠ secret "backup-token": new rule: never ask (ask changed from "always" to "never")
  SSH key "deploy": host "web-2" removed
```

When a section lists `[access.*]` blocks, in the old or the new config,
config-diff compares its rows: one line for each (client, section) row
that is added, removed or changed. One change of a block can change many
rows, and each of them gets its line. A row that goes to `"never"` gets
its own line with NO tap:

```text
⚠ secret "crm-read": client "laptop" may now ask for it (access "laptop"), ask = "always"
⚠ secret "crm-read": client "desktop" may now ask for it (access "desktop-nightly"), ask = "never"
⚠ secret "crm-read": client "desktop" gets it with NO tap (access "desktop-nightly"), with notify true, max_per_day 1, hours "03:00-03:20"
⚠ secret "crm-write" client "desktop": notify changed from true to false
  secret "npm-token" client "laptop": now through access "laptop" (was the old form)
```

A row that changes to `"never"` gets the NO tap line and the line of the
rule change (`new rule: never ask ...`). When the block of a new row has
`approvers` or `required_approvals`, the line also says who approves and
how many taps it needs, such as `by "Bea" (222), 1 tap`. The number is the
Telegram user ID: a name can go to another person. Without this part,
every approver can approve with one tap.

Check what a new section stands for, not only its name:

- a new client: its pin is the one that `sealtap keygen` printed there;
- a new SSH key: its `file` is the key that you mean. One key file can
  get a new name;
- a new host in `known_hosts`: its host key. The line says when that key
  had another name before;
- a removed `[secret.*]` with `⚠`: when its item is in a `[project.*]`,
  the rule of the project applies to it now. A removed `[logins.*]`, or
  a removed item rule in it, works the same way;
- another `collection` of a `[logins.*]`, when the config has a second
  one: an item in the collections of both was denied. Now the rule of the
  other section can apply to it, and the line says so. With only another
  `store`, such an item is still denied.

A line about a new or changed secret, `[project.*]` or `[logins.*]`
names what it reads in the store: the item ID (or the project ID or
collection ID), shortened to its last 8 characters, such as `…3f9a1c2e`.
Check that it is the item you made. A secret can keep a name that you
trust and read another item: that line is `⚠` too. For a secret in
Infisical, the line names the project ID, the environment, the path and
the name. For a field of a 1Password item, `\x20` stands for one more
space, and a field with letters that are not plain ASCII is followed by
their codes, such as `"é" ("\u00e9")`, because some letters look the same.
When two IDs end with the same 8 characters, the line shows both IDs in
full.

`--short` gives a short form for one Telegram message, at most
`--max-chars` characters (3500 by default). It puts the lines with `⚠`
first. If they do not all fit, it says how many there are, and you must
read the full list.

It exits with 0 when the two configs mean the same, 1 when they differ,
and 2 when a config cannot be read or is not valid. It reads no
credential, needs no root, and uses no network. Like `sealtap broker
check --files`, it needs the files to be owned by the user that runs it,
or by root.

### Move to access blocks

A config in the old form, with `clients` and the rule keys directly on
each section, still works. But the broker warns about each such section
at the start, at each reload, and in `sealtap doctor broker`, and a later
release removes the old form. `sealtap broker config-migrate` prints the
whole config with `[access.*]` blocks: one block for each set of clients
and rule that is the same in several sections. It changes no file, and
it does not keep the comments of the old file.

For example, before: one secret for two machines needed two sections,
with two names, so each machine had to ask for its own name:

```toml
[secret.crm-read]
store = "vault"
id = "11111111-1111-1111-1111-111111111111"
clients = ["desktop"]
ask = "never"
hours = "03:00-03:20"
max_per_day = 1

[secret.crm-read-laptop]
store = "vault"
id = "11111111-1111-1111-1111-111111111111"
clients = ["laptop"]
ask = "always"
```

After: one section, and both machines ask for `crm-read`:

```toml
[access.laptop]
clients = ["laptop"]
ask = "always"

[access.desktop-nightly]
clients = ["desktop"]
ask = "never"
hours = "03:00-03:20"
max_per_day = 1

[secret.crm-read]
store = "vault"
id = "11111111-1111-1111-1111-111111111111"
access = ["laptop", "desktop-nightly"]
```

`config-migrate` makes the blocks but does not merge sections: merge
them by hand, as above, and change the name in the scripts of the
laptop. The steps, as root on the broker host:

```sh
mkdir -m 700 /etc/sealtap/new
cp /etc/sealtap/known_hosts /etc/sealtap/new/
runuser -u sealtap -- sealtap broker config-migrate --config /etc/sealtap/broker.toml > /etc/sealtap/new/broker.toml
sealtap broker config-diff /etc/sealtap /etc/sealtap/new
sealtap broker check --files /etc/sealtap/new --credentials /etc/sealtap/credentials
```

config-diff must show no line with `⚠`: the rows stay the same, and
only their block changes (`now through access ...`). Then copy the new
`broker.toml` to `/etc/sealtap/` and reload the broker
([section 10](#change-the-config-without-a-restart)). Every row moves
to a block, so every grant ends at this reload, standing and scheduled
grants too: the next request asks again. Ask for the standing grants of
nightly jobs again (`sealtap preapprove`, section 11) before their next
run. A
change of a `[logins.*]` section needs a restart.

## 8. The systemd unit

Copy the example unit
[contrib/systemd/sealtap.service](../contrib/systemd/sealtap.service), of
the same version as your sealtap, to `/etc/systemd/system/sealtap.service`.
Never copy it through an agent machine: whoever can change the unit can
run a program as root on the broker host. After a build from the source,
the unit is in your copy of the repository. The release tarball does not
hold it. Take it from the tag of your version in the repository
(`contrib/systemd/sealtap.service` at the tag `vX.Y.Z`), on the broker
host or on the trusted machine. For a release, on the broker host, this
takes the unit of the installed version:

```sh
VERSION=$(/usr/local/bin/sealtap version | cut -d' ' -f2)
curl -q -fL -o /etc/systemd/system/sealtap.service "https://raw.githubusercontent.com/code6x/sealtap/refs/tags/v$VERSION/contrib/systemd/sealtap.service"
```

Then change it to fit your setup:

- Keep one `LoadCredentialEncrypted=` line for each credential that you
  made, and remove the others. systemd does not start the unit when one
  of these files is missing.
- Change the paths if yours are different.
- Put other settings of your own into a drop-in (`systemctl edit
  sealtap`), so that the unit itself stays the one of your version, and
  `sealtap setup broker --check` can compare it.
- If the broker must reach Telegram through a proxy, set it as the
  comments in the unit say. Never use a proxy that inspects TLS: it sees
  the bot token. The check for a newer release
  ([section 7](#7-the-config-file), `[updates]`) uses the same proxy to
  reach `api.github.com`.

Check the unit. No output means no problem:

```sh
systemd-analyze verify /etc/systemd/system/sealtap.service
```

systemd older than 253 warns that it does not know `MemoryZSwapMax=`.
You can ignore that: `MemorySwapMax=0` alone is enough.

What the settings do:

| setting | what it does |
|---|---|
| `Wants=` and `After=network-online.target` | Start the broker after the network is up. |
| `Conflicts=` and `After=nodkey.service` | On a host that was [moved from nodkey](#from-nodkey-to-sealtap), the old broker never runs next to this one. On any other host, they do nothing. |
| `After=nodkey-firewall.service` | On such a host, this unit can still load the [firewall rules](#a-firewall-for-the-broker-port) at boot, and the broker starts after it. On any other host, it does nothing. |
| `Type=exec` | systemd sees a failure when the program cannot start. |
| `User=sealtap`, `Group=sealtap` | Run as the user of the broker, not as root. |
| `ExecStart=` | The program and the config file. |
| `LoadCredentialEncrypted=NAME:FILE` | Decrypt one credential at each start. The broker reads it as `${CREDENTIALS_DIRECTORY}/NAME`. |
| `StateDirectory=sealtap sealtap/stores`, `StateDirectoryMode=0700` | Make `/var/lib/sealtap` (the audit log) and `/var/lib/sealtap/stores` (the home directories of the stores), owned by `sealtap`, with mode `0700`. The broker refuses a store directory with another mode or owner. |
| `UMask=0077` | New files of the broker and of the store programs are private. |
| `Restart=on-failure`, `RestartSec=5s` | Start the broker again 5 seconds after a crash or an error. |
| `RestartPreventExitStatus=64 76 77` | Do not start it again after wrong usage (64), a polling conflict at Telegram (76) or a bot token that Telegram refuses (77). Only a person can fix these. |
| `TimeoutStopSec=90s`, `KillMode=control-group` | The broker stops in at most 80 seconds. After 90 seconds, systemd kills it and every process of the unit, also a store program that left its process group. |
| `LimitCORE=1` | No core dumps. A crashed `bws` or `bw` starts no core handler that could copy its token into the journal ([section 9](#core-dumps)). The broker sets this limit itself too. |
| `MemoryMax=1G` | A memory limit for the broker and its store programs. |
| `MemorySwapMax=0`, `MemoryZSwapMax=0` | The memory of the broker, with keys and tokens, never goes to swap. |
| `LogRateLimitIntervalSec=0` | journald never drops a line of the broker. The anchors of the audit log are in these lines ([section 12](#12-check-the-audit-log)). The broker limits its own lines. |
| `Environment=`, `EnvironmentFile=` (as comments) | An optional proxy for Telegram, and for the check for a newer release at GitHub. A proxy with a password goes into a file that only root can read. |
| `NoNewPrivileges=yes` and the lines after it | The sandbox: no new privileges or capabilities, a read-only system, no access to `/home`, a private `/tmp`, no devices, kernel settings, other namespaces or raw sockets, and only the system calls of a normal service. |
| `WantedBy=multi-user.target` | `systemctl enable` starts the broker at boot. |

What the unit leaves out on purpose:

- `MemoryDenyWriteExecute=yes`: bw runs on Node.js, and the 1Password SDK
  runs its core with wazero. Both need memory that is writable and
  executable.
- `PrivateUsers=yes`: the credentials and the config, owned by root,
  would look owned by `nobody`, and the broker would refuse them.
- `PrivateNetwork=`, `IPAddressDeny=` and the like: the broker must
  reach Telegram, and GitHub for the check for a newer release, and
  `bws` and `bw` must reach Bitwarden, the 1Password SDK must reach
  1Password, and the broker must reach your Infisical server. Do not add
  them.

After `systemctl daemon-reload`, `systemd-analyze security sealtap` shows
how much the sandbox limits the broker.

## 9. Account and host safety

### The approver's Telegram account

Anyone who can use your Telegram account can approve
([THREAT-MODEL.md T7](../THREAT-MODEL.md#6-threats-and-answers)).

- **Never log in to the approving Telegram account on a machine where an
  agent runs**: no Telegram Desktop, and no Telegram Web in a browser
  there. The agent could tap **Approve** itself, or copy the session and
  use it from anywhere. The same holds for any other way to control the
  phone from that machine, such as `adb` or KDE Connect.
- In Telegram, open **Settings → Devices**, and end every session that
  you do not need. Better: use an account that is logged in only on the
  phone.
- Turn on two-step verification (**Settings → Privacy and Security**),
  and a passcode for the app.
- With more than one approver (`user_ids`), each person in the list must
  do all of this: each account can approve every request alone, or with
  `approvers` on the blocks, every request of that person's blocks.

### The ntfy request topic

With ntfy, anyone who can read the request topic can approve
([THREAT-MODEL.md T40](../THREAT-MODEL.md#6-threats-and-answers)). Run
the server yourself, with `auth-default-access: deny-all`. Never
subscribe to the request topic on a machine where an agent runs, and
never keep an ntfy login there
([section 4](#ntfy-in-place-of-the-telegram-bot)).

### The Bitwarden accounts that can read the secrets

Anyone who can use a Bitwarden account that can read the secrets can
read them in Bitwarden's own apps, with no tap and no entry in the audit
log ([THREAT-MODEL.md T32](../THREAT-MODEL.md#6-threats-and-answers)).
For `bws`, these are at least the owners and admins of the organization,
and the members with access to the project. For `bw`, it is at least the
separate account. T32 has the full lists.

- **Never log in to such an account on a machine where an agent runs**:
  no web app in a browser, no browser extension, no desktop app and no
  CLI there. The agent could read the secrets itself, or record the
  master password when you type it. The same holds for a phone that the
  agent machine can control, such as through `adb` or KDE Connect.
- Do not save the master password, the API key or the key of the
  two-step login of these accounts in a password manager that is open on
  an agent machine, such as your main Bitwarden account. With them, the
  agent could log in to the account from anywhere.
- If your main Bitwarden account is logged in on an agent machine, it
  must not be able to read the secrets. Make the organization for Secrets
  Manager with a separate account, and do not add your main account to it
  ([section 5](#bws-bitwarden-secrets-manager)).
- After each change to the organization, check who is an owner or an
  admin, and who is on the People tab of the project, its secrets and its
  machine accounts.
- Turn on two-step login for these accounts, with an authenticator app or
  a security key
  ([Bitwarden's guide](https://bitwarden.com/help/setup-two-step-login/)).
  A code by email does not help if you read that email on an agent
  machine.

### The 1Password vault and who can open it

Anyone who can open the sealtap vault in 1Password's own apps reads its
items with no tap and no entry in the audit log
([THREAT-MODEL.md T39](../THREAT-MODEL.md#6-threats-and-answers)). So can
everyone who holds the token of its service account: a leaked token reads
the whole vault until it expires or is revoked.

- Use a vault only for sealtap, with only the items that sealtap may hand
  out, and give it to no more people and groups than needed.
- Never log in to an account that can open the vault on a machine where
  an agent runs. Do not add your main account to the vault if it is
  logged in there.
- The service account has `read_items` only, on that vault only, and an
  expiry. Its permissions cannot change later.
- The token is an encrypted systemd credential on the broker host, never
  a file on an agent machine.
- After each change, check who is a member of the vault and which service
  accounts can read it.
- Turn on two-step login for the accounts that can open the vault.

### The Infisical project and who can read it

Anyone who can read the sealtap project in Infisical's own apps reads its
secrets with no tap and no entry in the audit log
([THREAT-MODEL.md T41](../THREAT-MODEL.md#6-threats-and-answers)). Anyone
who can write to it can change what a name holds. So can everyone who holds
the client secret of its machine identity: a leaked client secret gets
access tokens until it ends or is revoked.

- Use a project only for sealtap, with only the secrets that sealtap may
  hand out. Give it to no more people than needed, and write access to
  few.
- Never log in to an account that can open the project on a machine
  where an agent runs. Do not add your main account to the project if it
  is logged in there. The admins of the organization may read it too.
- The machine identity has the Viewer role, a short access token TTL and a
  TTL on its client secret.
- The client secret is an encrypted systemd credential on the broker host,
  never a file on an agent machine.
- After each change, check who is a member of the project and which
  machine identities can read it.
- Turn on two-step login for the accounts that can open the project.

### Swap and hibernation

The memory of the broker holds the keys, the tokens and, for a moment,
the secret values. Swap and hibernation write memory to the disk, where
a copy of the disk can give them.

- Check for swap with `swapon --show`. Use no swap, or encrypted swap,
  such as a swap device in `/etc/crypttab` with a new random key at each
  boot. zram keeps its swap in memory, which is fine. The unit also
  keeps the memory of the broker out of swap (`MemorySwapMax=0`).
- Turn off hibernation:

  ```sh
  systemctl mask hibernate.target hybrid-sleep.target suspend-then-hibernate.target
  ```

### Core dumps

A core dump of a crashed `bws` or `bw` would hold its environment, with
the token or the session key. The unit sets `LimitCORE=1`, and the
broker sets the same limit for itself and its store programs. With a
limit of exactly 1, the kernel writes no core file and starts no core
handler, but only when `kernel.core_pattern` is a pipe (`|`) or a file
name. The newer socket form (`@`) passes the dump to a program whatever
the limit
([DESIGN.md section 16](../DESIGN.md#16-implementation-rules)).

```sh
sysctl kernel.core_pattern
```

- `kernel.core_pattern = |/usr/lib/systemd/systemd-coredump ...` (the
  default of systemd), `|/usr/share/apport/apport ...` or `core`: good.
- A value that starts with `@`: change it. Find the file that sets it
  with `grep -rs core_pattern /etc/sysctl.conf /etc/sysctl.d
  /usr/lib/sysctl.d /run/sysctl.d`. Remove that line, or override it
  with a file such as `/etc/sysctl.d/90-sealtap-core-pattern.conf` that
  sets a pipe or the plain `kernel.core_pattern = core`. Then run
  `sysctl --system`, and check again.

### A firewall for the broker port

Only the agent machines should reach the broker port. Any other machine
can at least make the broker do TLS handshakes
([THREAT-MODEL.md T28](../THREAT-MODEL.md#6-threats-and-answers)).

**With the setup** (new in 0.15.0). `sealtap setup broker`, as root on a
terminal, offers the rules when the config is there and the machine has
`nft` (the package `nftables`). It asks for the address of each agent
machine, one by one, as the broker sees it. Then it shows the whole rules,
and does nothing without a yes. While a broker runs with another config than
the saved one, it does not ask, and its last lines say what to do. After a
yes:

1. It checks the rules with `nft -c`, writes them to
   `/etc/sealtap/firewall.nft`, and loads them.
2. It makes the unit `sealtap-firewall.service`, which loads them at boot.
   Your `/etc/nftables.conf` stays as it is. It often starts with `flush
   ruleset`, which removes these rules too, so the unit loads them again
   when the service `nftables` restarts or reloads. Until then, the rules
   are away for a moment: about a second in our test. In that
   moment every address can connect to the port, but the broker still asks
   for the TLS key of a client that it knows.

The rules can still go. Then load them again as root with `systemctl
restart sealtap-firewall`:

- after `systemctl stop nftables`, which removes all rules on Debian and
  Ubuntu;
- after `systemctl start nftables` while `sealtap-firewall` is active
  already, for example the first start since the boot;
- after `nft flush ruleset` or `nft -f /etc/nftables.conf` by hand.

The rules are in a table of their own and only about the port of the
broker, so your other rules and SSH go on working. They are for this port
on every address of the machine: another program with the same port number
on another address is behind them too. An agent machine that is
not in the list cannot reach the broker any more. To add one, put its
address into the file and load it: `nft -f /etc/sealtap/firewall.nft`.

**Check the rules and load them again.** Before you load the file by hand, look
at it as root:

```sh
ls -l /etc/sealtap/firewall.nft
cat /etc/sealtap/firewall.nft
```

Only root may own it and write to it. It must let in only your agent machines,
to the port in `broker.toml`. On a host that still runs nodkey, the file is
`/etc/nodkey/firewall.nft`, here and in the next part. Then check it and load
it:

```sh
nft -c -f /etc/sealtap/firewall.nft &&
  nft -f /etc/sealtap/firewall.nft
```

**Make the file of the rules a plain file.** `sealtap setup move` and its
`--back` refuse a file that is a link, because the link can lead nowhere when
the folder has its other name. As root, look at the file as above, and then put
a copy in place of the link:

```sh
cd /etc/sealtap &&
  test ! -e firewall.new &&
  cat firewall.nft >firewall.new &&
  nft -c -f /etc/sealtap/firewall.new &&
  mv -T firewall.new firewall.nft
```

Each command runs only when the one before it worked. When one stops, look at
`firewall.new`, and remove it before you try again. The file that the link led to
stays, and counts no more: from now on, change the copy. When the link leads
nowhere, there is nothing to copy. Then remove the link, and write the file as
in "By hand" below, with the name of the table, the port and the addresses that
`nft list table` shows.

**Remove the firewall.** Look at `/etc/sealtap/firewall.nft` first. When it
holds nothing but the rules of the setup, do this as root and in this order:

1. Remove the line `include "/etc/sealtap/firewall.nft"` from
   `/etc/nftables.conf` and from `/etc/sysconfig/nftables.conf`, if it is
   there. On a host that was moved from nodkey, the line can also have the path
   `/etc/nodkey/firewall.nft`. With the line and without the file, the service
   `nftables` loads none of its rules, also none of your other ones.
2. Run `systemctl disable --now sealtap-firewall`, then `nft delete table inet
   sealtap`.
3. Remove the file and the unit
   `/etc/systemd/system/sealtap-firewall.service`, and run `systemctl
   daemon-reload`.

When the file also has rules of your own, keep the file, the unit and the
`include` line. Take only the rules for the port of the broker out of the
file, run `nft delete table inet sealtap`, and load the rest of the file as
you did before. But `sealtap setup move` and its `--back` start no broker while
this file is there and no table of sealtap or nodkey is loaded. So before them,
give the file another name, and load it from `/etc/nftables.conf`.

**Before you restart the broker.** A broker that runs refuses a config with a
fault, and goes on with the old one. But a restart ends it, and it does not start
with such a config. So when you changed the config, ask the broker first, as
root: run `sealtap broker reload`. Its answer says how to go on:

- It loaded the config: you need no restart for it.
- It names a fault in the config: correct that, and run it again.
- It says that a part is changed and needs a restart, such as `listen`. Or it
  does not find a file in `/run/credentials/sealtap.service`, and you made this
  credential after the broker started: only a start loads it. In both cases it
  looked at nothing after that part. So put the old value of this part back, or
  take out the new part and all that names it, and run it again until it loads
  the config. Then put your change in again.
- It gives another answer, for example about its status file: it did not ask the
  broker, so nobody checked the config. Do not restart the broker yet, also when
  the answer says so. When you changed `audit_log`, put the old value back and
  run it again, as above. Else check the config with `sealtap broker check`
  ([section 7](#check-a-config-before-you-use-it)). It uses no network, so it
  does not see a fault in a chat.

The last step is the restart, when the firewall rules are right for the config:
`systemctl restart sealtap`. When the broker does not start, `journalctl -u
sealtap` says why.

**Change the port or the address.** When you change `listen` in
`broker.toml`, change the file too: put the new port into both rules. When
the address changes between IPv4 and IPv6, also put the new addresses of the
agent machines into it, with `ipv6_addr` and `ip6 saddr` for IPv6, or
`ipv4_addr` and `ip saddr` for IPv4.

When the broker runs, first do "Before you restart the broker" above, with the
commands below in place of its last step.

Then look at the file, as in "Check the rules and load them again" above. Check
the rules, stop the broker, load the rules, and start the broker, as root and in
this order:

```sh
nft -c -f /etc/sealtap/firewall.nft &&
  systemctl stop sealtap &&
  nft -f /etc/sealtap/firewall.nft &&
  systemctl start sealtap
```

Each command runs only when the one before it worked. When `nft` prints an
error, correct the file and run them again; do not start the broker with the
new port before its rules are loaded. Do not load the rules of a new port
while the broker runs either: it listens on the old port until it stops, and
every address can reach that port then. `--check` says when the running
broker does not use the saved config.

Three cases have another order:

- There are no rules yet: stop the broker, run `sealtap setup broker` on a
  terminal, and start the broker.
- ufw or firewalld is active: allow the new port there, as below, and restart
  the broker.
- The new address is a loopback address, such as `127.0.0.1`: stop the
  broker, remove the firewall as above, and start the broker. The rules let
  in only the agent machines, so they also drop the connections from the
  broker host itself.

The setup never replaces a file, a table or a unit that has something else.
`sealtap setup broker --check` compares the loaded rules with the file, and
says which addresses they let in. When it says that the rules are NOT
loaded, do what its `fix:` line says. When the unit does not start,
`systemctl status sealtap-firewall` says why. At boot, when the unit fails,
or when its own load hangs for 30 seconds, the broker still starts, and its
port is open. A start of `nftables.service` that hangs still holds back the
network and the broker, as on any host.

With **ufw** or **firewalld** active, the setup changes nothing. For each
agent machine, run the command for that firewall, for example:

```sh
ufw allow proto tcp from 192.0.2.21 to any port 7743
```

```sh
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.0.2.21" port port="7743" protocol="tcp" accept'
firewall-cmd --reload
```

This helps only when that firewall refuses the port for all others: look
that no other rule opens it.

**By hand.** An example with the agent machines `192.0.2.21` and
`192.0.2.22`. It only adds rules for port 7743, and leaves your other
rules as they are. Save it as `/etc/sealtap/firewall.nft`:

```text
# The first two lines remove the old version of this table, if there is one.
table inet sealtap
delete table inet sealtap

table inet sealtap {
  set agents {
    type ipv4_addr
    elements = { 192.0.2.21, 192.0.2.22 }
  }
  chain input {
    type filter hook input priority filter; policy accept;
    tcp dport 7743 ip saddr @agents accept
    tcp dport 7743 drop
  }
}
```

Load it with `nft -f /etc/sealtap/firewall.nft`. To load it at boot,
for example with the `nftables` service of Debian and Ubuntu, add the
line `include "/etc/sealtap/firewall.nft"` at the end of
`/etc/nftables.conf`, after any `flush ruleset`. Or run `sealtap setup broker` once more: it finds the
file, and offers its unit for the load at boot.

**On a host that was moved from nodkey**, the firewall of `nodkey setup
broker` stays as it was: the table `inet nodkey` and the unit
`nodkey-firewall.service`. `sealtap setup broker --check` checks them like the
new ones. In the commands of this section, use the names that this host has:
`nodkey-firewall` for `sealtap-firewall`, and `inet nodkey` for `inet sealtap`.
The file is `/etc/sealtap/firewall.nft`. The unit loads it as
`/etc/nodkey/firewall.nft`, through the link `/etc/nodkey`, so keep this link.
An `include` line with this path works in the same way. On a host that still
runs nodkey, all names are the old ones, and the file is
`/etc/nodkey/firewall.nft`.

You need no new names. But the table must have one name only: the same in the
file and in what is loaded. `--check` says when two tables are loaded, or when
the file has another name. Until that is corrected, it does not look at the port
and the addresses in the rules. A second name alone opens nothing: a connection
must pass each loaded table. Take one name, `inet nodkey` or `inet sealtap`, and
do this as root and in this order, so that the rules are loaded all the time.
When you may go back to nodkey, take `inet nodkey`: its `--check` knows only this
name.

1. Look at both tables: `nft list table inet nodkey` and `nft list table inet
   sealtap`. When one has a rule of your own, put this rule into another table
   or save it now. The next steps lose it: a load replaces the table with the
   name in the file, and the other table goes.
2. Write the name into the file: in the first two lines and in the table. Look
   that the file has the port in `broker.toml` and all your agent machines.
3. Check it and load it, as in "Check the rules and load them again" above.
4. Look that `nft list table` with this name shows the rules. Only then remove
   the other table, with `nft delete table` and its name.
5. Run `sealtap setup broker --check`.

### The journal

The broker writes a hash of each audit entry to its log, which systemd
keeps in the journal. These anchors find changes to the audit log
([section 12](#12-check-the-audit-log)), but only while the journal
keeps them.

- Keep the journal on the disk: the directory `/var/log/journal` must
  exist, or set `Storage=persistent` in `/etc/systemd/journald.conf`.
- Keep it long enough. journald removes old entries when it uses more
  than `SystemMaxUse=`: by default 10 % of the file system, at most
  4 GiB.
- Better: send the journal to another machine, for example with
  `systemd-journal-upload`. Then not even root on the broker host can
  change the copies later.

Without a working log, the broker stops. When a write to stderr fails,
for example because the program that reads it ended, the broker stops in
its normal order and exits with code 1. The example unit then starts it
again after 5 seconds. The entry whose anchor did not reach the journal
is on disk. At the next start, the broker writes an `audit open` line at
that entry, and `sealtap audit verify --anchors` then reports that
entries were added while the broker was stopped. A failed sync and a
power cut can do the same: journald may lose its last minutes of lines.
Then look at the log near that entry and at the time of the stop. If you
are sure the gap has a cause like this, check the log with only the
journal lines after that start: `journalctl -u nodkey -u sealtap -o cat
--since TIME`, where TIME is a moment after that start. This works once the
broker has written at least one entry after that start.

## 10. Start the broker

Write the config file first ([section 7](#7-the-config-file)). It needs no
client yet: the broker then refuses every machine until you add one
([section 11](#11-a-client-on-the-agent-machine)). Then:

```sh
systemctl daemon-reload
systemctl enable --now sealtap
journalctl -u sealtap -f
```

A good start looks like this. Here, the `time=` at the start of each
line, and some lines, are left out:

```text
level=INFO msg="sealtap broker: starting" version=0.2.0 config=/etc/sealtap/broker.toml
level=INFO msg="sealtap broker: the config and the files it names passed their checks"
level=INFO msg="sealtap broker: core dumps are off: the soft and the hard limit of core dumps are 1, and the process is not dumpable"
level=INFO msg="sealtap broker: the TLS key is loaded" pin=sha256:Q2b9...
level=INFO msg="sealtap broker: an SSH key is loaded and can sign" key=deploy fingerprint=SHA256:3SMw...
level=INFO msg="sealtap broker: the audit log is open" path=/var/lib/sealtap/audit.jsonl
audit open 0:0000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000000
level=INFO msg="sealtap broker: a store started" store=main
level=INFO msg="sealtap broker: the listen address is open; nothing reads from it yet" address=192.0.2.10:7743
audit anchor 1:8318bd865cb1923faea0c3a1837f636ad1f8781898606701949120d612c85da0 8318bd865cb1923faea0c3a1837f636ad1f8781898606701949120d612c85da0
level=INFO msg="sealtap broker: the approver runs: it polls Telegram for the answers"
level=INFO msg="sealtap broker: listening; the broker is ready" address=192.0.2.10:7743
```

The last line, `the broker is ready`, means that the broker takes
requests, and that `sealtap broker reload` works
([Change the config without a restart](#change-the-config-without-a-restart)).
If an error line before it says `cannot write the reload status file`,
`sealtap broker reload` does not work: fix the directory of the audit log,
such as a full disk, then restart the broker.

The lines `audit anchor SEQ:HASH LOGID` and `audit open SEQ:HASH LOGID`
are the anchors of the audit log
([section 12](#12-check-the-audit-log)). LOGID names the log. On a new
log, the open line has a zero head and a zero LOGID, and comes before the
first anchor. When something is wrong, the
broker logs why ([section 14](#14-when-something-does-not-work)).

A restart of the broker denies the requests that wait for a tap. It
ends the grants of "Approve N min", of `sealtap ssh-grant` and the login
pre-approvals. Scheduled and standing grants stay: the next start opens
them again from the audit log.

```sh
systemctl restart sealtap
```

### End every grant at once

When you doubt an agent machine or the broker host, end every grant of
every client at once. To also stop every new request, send
[`/pause`](#pause-the-broker-pause-and-resume) to the bot. If someone else
may control the broker host, neither is enough: take the host off the
network, and change its tokens, keys and secrets. To only end the grants,
run this as root on the broker host:

```sh
sealtap revoke --all
```

It asks the broker to end every grant (with `SIGUSR1`), and waits for
the result. Each scheduled grant, standing grant and login pre-approval
gets a `grant_ended` entry with the cause `revoked`, and you get one
alert. After it, each new request needs your
tap again, **unless a "never ask" rule allows it**: such a rule still
answers without a tap. `/pause` stops those too; with ntfy, [stop the
broker](#if-no-paused-alert-comes). A request that already
waits for a tap stays: tap **Deny** on it. With Telegram, the
**Revoke all** button under the answer to `/grants` does the same from
your phone. If the audit log cannot be written, such as on a full disk,
the command exits 1 and the alert says that a restart may open grants
again. Then check the disk, restart the broker, and run the command
again. With more than one approver, only the first of `user_ids` gets
this button. A broker older than this command refuses: update it first
([section 13](#a-new-version-of-sealtap)). Until then,
`systemctl stop sealtap` ends every grant of the old broker.

### Change the config without a restart

After most changes of the config or of `known_hosts`, a restart is not
needed. Run this as root on the broker host:

```sh
sealtap broker reload
```

It asks the broker to load the config again (with `SIGHUP`), and waits
for the result. The broker checks the new config as at a start.
To check a config before you use it, run `sealtap broker check`
([section 7](#check-a-config-before-you-use-it)).

- When the new config is good, the broker uses it at once, and the
  command exits with 0. Grants that the new config still allows stay,
  with the same uses left and the same end. Grants of a client, secret or
  key that you removed or changed end at once. A removed client, or a
  client with a new pin, cannot go on with a connection that it opened
  before.
- When the new config is not good, the broker goes on with the old one.
  The command prints why, and exits with 1. The journal says why too. Fix
  the config, and run the command again.

A reload can change `[client.*]`, `[access.*]`, `[secret.*]`, `[key.*]`,
`[project.*]`, `known_hosts`, and `timeout` and `ssh_timeout` of
`[telegram]` or `[ntfy]` (from the version after 0.13.0 on). A request
that waits already keeps its old time. A change of a block that a `[logins.*]`
section or item lists is a change of `[logins.*]`: it needs a restart. A change of `listen`, `tls_key`, `audit_log`,
any other key of `[telegram]` or `[ntfy]`, `[updates]`, `[preapprove]`,
`[standing]` or a `[store.*]` section needs a restart: the reload refuses
it, and says so.
A new key file in `${CREDENTIALS_DIRECTORY}` also needs a restart, because
systemd loads the credentials only at the start.

To ask before you change the live config whether a reload can take a new
one, run:

```sh
sealtap broker config-diff --reload /etc/sealtap ./broker-config
```

It exits 0 when a reload can take it, and 1 with the part that needs a
restart. It compares only the two configs: it does not check for new
key files, and it takes `/etc/sealtap` for the config that the broker runs.

The broker writes the result of each reload to `reload-status.json`, next
to the audit log (`/var/lib/sealtap/reload-status.json`). Each reload that
the broker took has a `config_reloaded` entry in the audit log
([DESIGN.md section 14](../DESIGN.md#reload)).

Check the setup with `sudo sealtap doctor broker`
([section 14](#14-when-something-does-not-work)).

### Change the config from git with pullgate

With [pullgate](https://github.com/code6x/pullgate), the broker host
pulls its config from a private git repo by itself. You change the
config with a commit, not with an SSH login to the broker host. For each
new commit, pullgate asks you on Telegram, with the change list of
`sealtap broker config-diff`. It applies the commit only after you tap
**Apply**. If the new config does not work, it goes back to the last
good one by itself.

pullgate uses its own Telegram bot, not the broker's. The broker gets no
new port and no new network path: pullgate fetches the repo with a
read-only deploy key.

The recipe is in `contrib/pullgate/` of this repository. Each release
ships it as `sealtap_<version>_pullgate.tar.gz`, a pullgate recipe with
two instances: `sealtap-broker`, the broker config (this part), and
`sealtap-host`, the host settings ([The host instance](#the-host-instance)).
One `pullgate bootstrap --recipe` command sets up one or both
([Install](#install)). The scripts of the broker config instance:

- `check.sh` runs as the check user, before the question. Both files
  must be plain files (no symlinks), and `known_hosts` and `audit_log`
  must each be one plain line at the top. It runs `sealtap broker check
  --files` on the commit. A commit may not change the parts of the gate
  itself (see "What stays a step on the host"). A commit that fails gets
  no question, only a notice.
- `summary.sh` runs as the check user. Its output is the change list in
  the question: `sealtap broker config-diff --short --max-chars 1200` from
  the live config in `/etc/sealtap`: these are the files that Apply
  replaces. When a reload cannot take the change, the line
  `⚠ needs a broker restart: short grants end` comes before the list. The
  changes of the approvers are also at the top of the question.
- `apply.sh` runs as root after your tap. It checks the new files again,
  with the names of the credentials, and the parts of the gate again, and
  installs both in `/etc/sealtap`.
  Then it runs `sealtap broker reload`, or `systemctl restart sealtap` when
  a reload cannot take the change. If that fails, it puts the old files
  back, reloads or restarts again, and fails. Then pullgate rolls back.
  When the broker does not run, it starts it: to keep a stopped broker
  stopped, pause the instance first.
- `health.sh` runs as root after `apply.sh`. It waits up to 60 seconds
  for the broker to say, in its status file `reload-status.json`, that
  the process that runs now uses the new `broker.toml`. A failure starts
  the rollback. On the first apply there is no earlier commit. On timeout
  the script puts back `broker.toml` and `known_hosts` and restarts the
  broker, unless you changed one of them after the apply. If the health
  check was interrupted, or if you changed one, compare
  `/etc/sealtap/pullgate-old` with `/etc/sealtap` as root. Restore the right files, restart the broker and
  check its status before removing the backup. If the commit also changed
  credentials, do the same with `/etc/sealtap/credentials/pullgate-old`.
  Then run `pullgate status sealtap-broker --resume --ask-again`.
- `lib.sh` holds the one rule for "reload or restart" that the scripts
  share. It asks `sealtap broker config-diff --reload`, which uses the
  check of the broker itself: what a reload can change is in
  [Change the config without a restart](#change-the-config-without-a-restart).
  A new SSH key or a new key file, any other change, or a failed compare
  means a restart. A new order of a list in `[logins.*]` needs a restart
  too, but the change list has no line for it: it means the same. A
  sealtap that is older than the recipe may not know `--reload`: then each
  commit restarts the broker.
- `setup.sh` runs once, as root, when `pullgate bootstrap --recipe`
  sets up an instance, before it writes the instance config. It checks
  what were steps by hand: the installed sealtap is the version of the
  recipe (the host instance also takes an older one, from 0.16.0 on:
  [Take over a host with an older sealtap](#take-over-a-host-with-an-older-sealtap),
  and installs sealtap on a host that has none: [Set up a new host](#set-up-a-new-host));
  the host does not run nodkey, the old name of sealtap
  ([A broker host with pullgate](#a-broker-host-with-pullgate));
  for the host instance, the unit is the unit of the release, or
  differs from it only in `LoadCredentialEncrypted=` and `MemoryMax=`
  lines ("The host instance" below); `/etc/sealtap/broker.toml` and `known_hosts` are plain files,
  with the `known_hosts` line and one `audit_log` line at the top; the
  check user can read them; `health.sh` passes. Each problem is a line
  `PROBLEM:` with its fix. Then bootstrap writes no config and enables
  no unit: fix it, and run the same command again.

The `apply` commands of both instances take one lock
(`flock` on `/run/nodkey-broker-apply.lock`), so they never restart the
broker at the same time. The lock keeps this old name for good: the recipe
of nodkey and `sealtap setup move` take the same one. The broker config
instance waits up to 46 minutes for it, longer than an apply of the host
instance may run.

#### What stays a step on the host

These changes still need root on the broker host. `check.sh` and
`apply.sh` refuse a commit that makes them. They are the gate itself: a
commit that changes them could send a credential to another server, or
approve its own requests.

- `listen`, `tls_key`, and the paths of `known_hosts` and `audit_log`;
- `[telegram]` and `[ntfy]`: the approvers and their names (but see
  [Approvers from the config repo](#approvers-from-the-config-repo)), the
  bot, the notice chat, the server, the topics and the token file. Only `timeout` and `ssh_timeout`
  may come from a commit: they say how long a request waits, not who may
  approve it. A commit that changes one of them and another key of the
  section is refused (but for the approvers, when you let commits change
  them). The broker that runs must be as new as the recipe:
  an older one refuses the reload, and the old files go back
  (`sealtap_restart: false` can leave an old one running: restart it
  first);
- a new or changed `[store.*]`. A commit may remove a store. When the
  health check of that commit fails, the rollback brings the store back,
  but only when `broker.toml` and `known_hosts` were the ones of the last
  applied commit before the apply, and nobody changed them by hand after
  it. Else, or when the rollback itself fails, put the store back on the
  host, as root. On the first apply,
  `health.sh` puts the old files back itself;
- a new credential name, such as a new SSH key file
  ([Encrypted credentials](#encrypted-credentials)), and a change of
  the unit. A new **value** for a name that the unit loads can come
  from the repo ([Credentials from the config repo](#credentials-from-the-config-repo));
- a new version of sealtap or of the recipe, unless the host instance
  runs ([The host instance](#the-host-instance)).

The scripts also refuse a change that they do not know, and one whose
line in `sealtap broker config-diff` is too long to show in full (it says
`[hidden: too long]`, or ends with `…`). Shorten the value, or split the
change into more commits.

Make such a change by hand (see the way back below), then commit the
same files to the repo.

#### Approvers from the config repo

By default, only root on the broker host can add or remove an approver.
You can let commits do it. **Then whoever can tap Apply decides who
approves every request**, and only your reading of the question stops a
commit that adds a wrong person. Turn it on only if each person who can
tap Apply may decide that.

1. Update sealtap first, then the recipe, both to a version that has this
   (newer than 0.14.0). An older recipe takes the line below for an
   error, so remove the line before you go back to one. With an older
   sealtap, the recipe refuses a change of the approvers.
2. As root on the broker host, add this line to
   `/etc/pullgate-recipes/sealtap-broker/settings.toml` (owned by root,
   mode 0644). No commit of the config repo can change this file:

   ```toml
   approvers_from_repo = true
   ```

To add a person:

1. The person opens the broker's bot, taps **Start** and sends `/id`. They
   tell you the number in person or on a call.
2. Commit the new ID in `user_ids` and the new name in `names`.
3. In the question, compare the name and the number of the `⚠` line with
   what the person told you, then tap **Apply**:

   ```text
   ⚠ [telegram] user_ids: new approver "Bea" (223456789); this person can approve every request
   ```

   When blocks name other `approvers`, the line says so: `, but not of
   access "ana-laptop"`. A person whom you did not expect: tap **Skip**.
   **Only the number counts**: two names can look the same.

To remove a person, commit the list without them. A commit can remove
anyone, also the first person of the list and yourself, but at least one
approver must stay: the list may not be empty. When the first person
changes, the question says who can end all grants with one tap now. Then
also remove the person from the notice group and from each group of a
`request_chat_id`: a member reads every message there. When the notices
go to the private chat of that person, a `⚠` line says so; change
`notice_chat_id` on the host.

What a commit still cannot do:

- change or remove the name of a person who stays, or give the name of a
  person who left to a new one in the same commit: a block can name its
  `approvers` by these names. To rename a person, remove them with one
  commit and add them with the next one. A name with two spaces in a row,
  or with a letter that does not show, is refused too. When the host has
  such a name, change it there first;
- change `notice_chat_id`, the token file or the channel. A broker with
  one approver needs `notice_chat_id` before a second one: set it once,
  on the host, commit the same change and tap **Apply**. The next commit
  can add a person. Without it, the notices go to the one approver. A commit
  can then replace that person only with `notice_chat_id` set to their
  user ID, so that person still gets the notices until you change it on
  the host;
- make more than 10 changes of the approvers at once: the question could
  not show them all.

When you change the approvers by hand on the host, wait until no apply
runs, and commit the same change next. The question for it lists the
change too. Until then, every commit with other approvers than the host is
refused, also one whose question is already open: so no tap brings back a
person whom you removed. When such a commit is refused after your tap, or the
commit of your change fails, the way back is refused too, and pullgate
says that the instance is broken. The broker goes on with the files of
the host. Push a new commit that has the approvers of the host.

#### The config repo

Make a **private** git repo. Put two files at its root:

- `broker.toml`: the config, the same as `/etc/sealtap/broker.toml`;
- `known_hosts`: the broker's `known_hosts`, the same as
  `/etc/sealtap/known_hosts`.

**Never put a secret value in the repo.** The config names its secrets
only by paths in `${CREDENTIALS_DIRECTORY}` and by item IDs, and
`known_hosts` holds only public host keys. Start the repo from the live
files, so that the first change list is empty. Other files, such as a
README or a CI check with `sealtap broker check --files`, are fine:
apply.sh installs only the two files.

The recipe needs `known_hosts = "/etc/sealtap/known_hosts"` in
`broker.toml`, and `audit_log = "..."` as one plain line at the top.
That is the form of [section 7](#7-the-config-file). On a host that was
[moved from nodkey](#a-broker-host-with-pullgate), the old path
`/etc/nodkey/known_hosts` is good too: it leads to the same file.

#### Install

You need a sealtap release whose pullgate tarball is a recipe (the
release after 0.9.0, or newer), pullgate 0.4.0 or newer, and gh 2.93.0
or newer as a file of root (`/usr/bin/gh`, such as from GitHub's Debian
package, or give `--gh PATH`): pullgate checks the attestation of the
recipe with it. Run every step on the broker host, as root.

A host with no sealtap yet: go to [Set up a new host](#set-up-a-new-host).
A host that runs nodkey, the old name of sealtap: go to
[A broker host with pullgate](#a-broker-host-with-pullgate).

1. Install sealtap and set up the broker as sections 2 to 10 say. The
   broker must run with `/etc/sealtap/broker.toml`, and
   `/etc/systemd/system/sealtap.service` must be the unit of the release
   (keep your changes in a drop-in). For the host instance, set the
   broker up with the Ansible role (section 2, "The Ansible role").

2. Install pullgate with its `install.sh`, as its README says. Make a
   Telegram bot for pullgate with BotFather: not the bot of the broker.

3. Run the one command, with the recipe of the sealtap version that the
   host runs, and the URL of each repo:

   ```sh
   VERSION=1.2.3
   pullgate bootstrap \
     --recipe "https://github.com/code6x/sealtap/releases/download/v$VERSION/sealtap_${VERSION}_pullgate.tar.gz" \
     --instance sealtap-broker --repo ssh://git@github.com/owner/broker-config.git \
     --instance sealtap-host --repo ssh://git@github.com/owner/host-data.git
   ```

   Leave out the `--instance sealtap-host` line to set up only the broker
   config. pullgate checks the recipe (`SHA256SUMS` and the build
   attestation) before it writes anything, and prints the repo, the
   file, its SHA-256 and the signer. It asks for the token of its bot,
   and prints a pairing code: send it to the bot. For each repo, it
   prints a deploy key: add it to that repo as a **read-only** deploy
   key, and compare the fingerprint of the git host's key that it prints
   with the one that the git host publishes. Then it runs `setup.sh` of
   each instance; a `PROBLEM:` line says what to fix, and you run the
   same command again. At the end it runs `pullgate doctor`, and enables
   the units.

4. Send `/check sealtap-broker` to pullgate's bot. The first question
   compares the commit with the live config. If the repo was made from
   the live files, the change list says `no change`. Tap **Apply**, and
   check the result: `pullgate status sealtap-broker`, and
   `journalctl -t pullgate`. Do the same for `sealtap-host`.

The configs are `/etc/pullgate/sealtap-broker.toml` and
`/etc/pullgate/sealtap-host.toml`, made from the templates of the recipe
(`*.toml.in`), in `ask` mode. The scripts stay in the folder of the
recipe, `/usr/local/lib/pullgate/recipes/code6x/sealtap/<version>/`, owned
by root: never take them from a repo, they run as root. `pullgate status
NAME` shows the recipe and its version in the line `recipe:`.

**Updates.** With the host instance, a new `sealtap_version` in
`host.yml` updates sealtap and moves both instances to the recipe of the
new version ([The host instance](#the-host-instance)). A host with an
older sealtap (from 0.16.0 on) can start with the host instance of a newer
recipe: [Take over a host with an older sealtap](#take-over-a-host-with-an-older-sealtap). Without it, after
you update sealtap (section 13), move the instance to the recipe of the
same version, as root:

```sh
pullgate recipe update sealtap-broker --version 1.2.4
```

A host that installed the scripts by hand, before the recipe: run the
command of step 3 with `--replace-config`. pullgate keeps the old config
as `/etc/pullgate/NAME.toml.bak-…`. Then remove
`/usr/local/lib/sealtap-pullgate`.

#### Read the question

The question shows the commit, and then the change list of
`summary.sh`. The lines with `⚠` come first. Read each one before you
tap **Apply**:

- `⚠ needs a broker restart: short grants end`: the change needs a
  restart, so the grants of an "Approve N min" tap and the login
  pre-approvals end, and requests that wait for a tap are denied.
  Standing and scheduled grants come back, but not when the broker still
  runs nodkey 0.14.0 or older: then all grants end. The question says so
  in the next line.
- A line about a secret names its item by the last 8 characters of its
  ID, such as `item …3f9a1c2e`. Check that it is the item you made
  ([See what a config change means](#see-what-a-config-change-means)).
- `⚠ the live config in /etc/sealtap is not the applied commit`: someone
  changed `/etc/sealtap` by hand. The list also shows what the commit takes
  back of that change. Find out why before you apply. A change by hand
  after the question was sent is not in it: pause the instance first.
- **The change list must be complete.** pullgate lists the commits and
  the changed files before the summary, and cuts a long message from
  the end. If the question has no "Summary:" block, or says that lines
  are left out, tap **Skip**. Then read the full list on the host:
  `sealtap broker config-diff /etc/sealtap DIR`, with the commit's two
  files in DIR. Keep commits few and their subjects short.
- **A ⚠ line that you did not ask for: tap Skip.** A writer of the repo
  can add a line to a change that you expect. Each `⚠` line widens
  access, or is a change that sealtap does not know.

- `⚠ credential "NAME": ...`: a value from `credentials/` of the repo
  ([Credentials from the config repo](#credentials-from-the-config-repo)).
  Read it as any other `⚠` line.

pullgate reports each apply, rollback and failure on its bot. After a
failed rollback, the instance is broken: look at the broker host as root.
pullgate then asks only about a newer commit that fixes it.
The way back by hand: `pullgate status sealtap-broker --pause` first, so
that pullgate does not undo the edit; then edit `/etc/sealtap` and run
`sealtap broker reload` or `systemctl restart sealtap`; then commit the
same files to the repo, and run `pullgate status sealtap-broker --resume`.

### Credentials from the config repo

The broker config instance can also install the **values** of the
broker credentials from the config repo: the bot token, the ntfy token,
the TLS key, the store tokens and the SSH keys. Each value is in
`credentials/NAME.age`, next to `broker.toml`, encrypted with
[age](https://age-encryption.org) to a key that only the broker host
has. The ciphertext is of no use to anyone else, so git, a pull request
and pullgate's question can carry it. You rotate a token with a commit
and a tap, with no shell on the broker host.

A repo with no `credentials/` folder works as before.

**What you need:** age 1.3.0 or newer on the device where you encrypt
(a laptop, or a phone with a shell app, such as Termux on Android). The
host key is of age's post-quantum type (`age1pq1...`): a ciphertext stays
in the git history for good. Older age versions do not know it.

#### Set it up once

1. `setup.sh` of `pullgate bootstrap --recipe` makes the age identity of
   the host once, as the systemd credential
   `/etc/sealtap/credentials/age-identity.cred`, and prints its
   recipient (the public key, a long line that starts with `age1pq1`).
   It keeps an identity that is there. On a host that has the recipe
   already, run the same `pullgate bootstrap` again
   ([Install](#install)): `setup.sh` also writes the host settings and
   `/etc/sealtap/age-recipient`, which `check.sh` needs. To print the
   recipient again, as root:

   ```sh
   sealtap broker age-recipient
   ```

2. Put the recipient into `credentials/recipient.txt` of the config
   repo, and commit it. `check.sh` refuses a `recipient.txt` that is not
   the recipient of the host: else a writer of the repo could swap it for
   a key of their own, and read the next value that you encrypt.

3. Check the host settings, as root:
   `/etc/pullgate-recipes/sealtap-broker/settings.toml`. `setup.sh`
   wrote it with the defaults. `credential_with_key` is the
   `--with-key` of each new `.cred` (`host+tpm2` or `host`, see
   [Encrypted credentials](#encrypted-credentials)). `credential_signers`
   is below, and `approvers_from_repo` is in
   [Approvers from the config repo](#approvers-from-the-config-repo). The
   repo can never change this file.

The names are the names of the `LoadCredentialEncrypted=NAME:` lines of
the unit (or a drop-in) whose file is `/etc/sealtap/credentials/NAME.cred`,
such as `telegram-token` or `bws-token`. A new name is still a step on
the host: add the line to the unit first.

#### Rotate a credential

1. Make the new value at its service (such as `/revoke` in BotFather,
   [A new bot token](#a-new-bot-token)).
2. On your own device, in a clone of the config repo, encrypt it. age
   reads the value from what you type (or paste); end with Enter and
   Ctrl-D. The value never goes to a file, a command line or the shell
   history:

   ```sh
   age -a -R credentials/recipient.txt -o credentials/telegram-token.age
   ```

   sealtap drops one line break at the end of the value. For a key file,
   give the file: `age -a -R credentials/recipient.txt -o
   credentials/ssh-deploy.age deploy.key`, then remove the plain file.
3. Commit the file and push it (or open a pull request, and merge it).
   Never commit the plain value: `check.sh` refuses any file in
   `credentials/` but `NAME.age`, `NAME.age.sig`, `recipient.txt` and
   `README.md`.
4. pullgate asks you. The question shows one line per change, by name
   only, and `⚠ needs a broker restart` first:

   ```text
   ⚠ needs a broker restart: short grants end
   All grants end if the broker still runs nodkey 0.14.0 or older.
   ⚠ credential "telegram-token" (the approval bot): changed
   ```

   Tap **Apply** only when you made this change. `apply.sh` decrypts the
   file in memory, makes `/etc/sealtap/credentials/NAME.cred` with
   `systemd-creds encrypt`, and restarts the broker. When the broker
   does not start with the new value, `health.sh` puts the old `.cred`
   files back and restarts again, and pullgate rolls back.
5. Revoke the old value at its service.

The other lines: `new in the repo` (no value from the repo before; it
replaces a value that you placed by hand), `removed from
the repo (the host keeps it)` (to remove the credential, remove the file
on the host, as root), and `changed back to a value that was in use
before`. That last one is an older ciphertext, for example from a
revert: it holds an older value, which may be revoked, or known to
someone who could read it then. Tap **Skip** when you did not ask for
it.

#### Who may change a credential

The recipient is public: anyone who can write the repo can encrypt a
value of their own, such as their own bot token, which would send the
approval questions to their bot. Your tap is the guard. When other
people or tools can write the repo, also set signers: list the public
SSH keys that may sign, as root, in the host settings:

```toml
credential_signers = ["ssh-ed25519 AAAAC3Nza... owner-laptop"]
```

Then each `NAME.age` needs `NAME.age.sig`, signed for its name:

```sh
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n nodkey-credential:telegram-token credentials/telegram-token.age
```

`check.sh`, and `apply.sh` again as root, refuse a file with no
signature, with a signature by another key, or for another name. A
signature does not stop an old ciphertext with its old signature: read
the `changed back` line.

#### Rebuild a broker host

A new host has a new identity: values encrypted to the old one cannot be
decrypted there.

1. Set up the broker host by hand first (sections 2 to 10), or let the
   host instance install sealtap
   ([Set up a new host](#set-up-a-new-host)). The broker
   must start before the bootstrap of `sealtap-broker`, so place at least
   the credentials that the live config names (the TLS key, the bot or ntfy token, the
   store tokens) with `systemd-creds encrypt`, as root. Then set up the
   recipe as above. `setup.sh` prints the new recipient.
2. Put it into `credentials/recipient.txt`, and encrypt each value
   again to it (step 2 of "Rotate a credential"). If the old host was
   lost or stolen, make new values first: whoever has its disk and the
   git history may have the old ones.
3. Commit, and tap **Apply**. Every credential is `new in the repo` on
   the first apply: it replaces the value that you placed by hand.

The host keeps two things for this, both without a secret: its
recipient in `/etc/sealtap/age-recipient`, and the SHA-256 of each
applied file in `/etc/sealtap/pullgate-credentials`. Back up neither the
identity nor the `.cred` files with the git history in the same place.

### The host instance

The host instance, `sealtap-host`, keeps the settings of the broker host
itself in a private **data repo**: the version of sealtap, and the other
keys of the broker side of the Ansible role (contrib/ansible/README.md,
"The data file"). For each commit, pullgate asks you, and after your tap
it runs `playbooks/broker-host.yml` of the Ansible recipe of a checked
release, as root, with `--connection local`. The data repo holds only
data; every program comes from a release.

#### The data repo of the host instance

The data repo may hold only these files. Any other file, also a
submodule, fails the check, and you get a notice, no question:

- `host.yml`: the data file (required);
- `README.md`;
- `schema/host.schema.json`;
- `.github/workflows/check.yml`;
- `.github/pull_request_template.md`.

`host.yml` for the broker host, for example:

```yaml
sealtap_version: "1.2.3"
sealtap_broker_config: /etc/sealtap/broker.toml
sealtap_restart: true
```

- `sealtap_broker_config` must be `/etc/sealtap/broker.toml`: the role
  checks this config with the new sealtap before a restart.
- A commit that changes `sealtap_version` may change no other key.
  Change the other keys in a later commit.
- `sealtap_version` never goes back: an older version is refused.
- The old names of the keys, such as `nodkey_version`, still work, but not
  both names of one key in one file.
- Only the keys of the broker side of the installed sealtap are allowed
  (`check-data`). A key that a newer release adds comes in a commit
  after the commit of that version.

A CI check in the data repo can run `check-data` of the Ansible recipe
on `host.yml`. It is only a help: the gate is your tap.

The credentials and the memory limit of the broker are data too
(contrib/ansible/README.md, "Credentials and MemoryMax"):

```yaml
sealtap_credentials: [broker-tls-key, telegram-token, ssh-deploy]
sealtap_memory_max: "2G"
```

- `sealtap_credentials` loads only these credentials, each NAME from
  `/etc/sealtap/credentials/NAME.cred`. It replaces all lines of the
  unit, also `ssh-deploy`: list `ssh-deploy` here, or `deploy` in
  `sealtap_ssh_keys`. Leave it out to keep the lines of the unit.
- `sealtap_memory_max` sets `MemoryMax=`. Leave it out to keep `1G`.
- A change of either key restarts the broker. You still put each
  `.cred` file on the host as root (section 5): a missing file stops the
  apply before any change.
- Set them in the data, not in a drop-in of your own: an apply stops
  when another drop-in sets the same setting.

**A unit that was changed by hand.** If `/etc/systemd/system/sealtap.service`
differs from the unit of the release only in `LoadCredentialEncrypted=`
and `MemoryMax=` lines, setup takes it, and lists its credentials and
its size. Put them into `host.yml` before the first apply:
`sealtap_credentials` with every credential that it loads (an SSH key
`ssh-NAME` may be `NAME` in `sealtap_ssh_keys`), and `sealtap_memory_max`
for its size. The first apply then replaces the unit with the unit of
the release. If a credential is missing from the list, the check fails,
and you get no question; the role would stop before any change too. A
size that you leave out goes back to `1G`, and the question says so with
a `⚠` line. Any other change of the unit, such as `Environment=`, fails
the setup: keep it in a drop-in, such as `local.conf`.

#### What the host instance does

- `host-check.sh` (check user): the files of the layout above, `check-data`
  of the installed sealtap's Ansible recipe (on a takeover: of the
  recipe's version, with `--installed` of the installed sealtap), and the
  rules above. It also
  fails when the apply would stop before any change (another drop-in that
  sets a setting of the data, a unit changed by hand in another setting),
  or would replace a unit changed by hand and lose a credential.
- `host-summary.sh` (check user): the change list. The `⚠` lines come
  first:
  - `⚠ the last apply failed part way: a broker restart may be due`: a
    commit failed, and is held. The next apply finishes the work.
  - `⚠ sealtap A → B: Apply updates sealtap and restarts the broker; short
    grants end`: the first question of a takeover. With
    `sealtap_restart: false`, the line says only `Apply updates sealtap`,
    and the next line says that the restart is due, and you do it by hand.
  - `⚠ broker restart: short grants end`: a new version, a new unit, or an
    Apply that changes the drop-in `ssh-keys.conf` on the host (its text,
    owner or mode is not the one that the role writes for
    `sealtap_ssh_keys`). The grants
    of an "Approve N min" tap and the login pre-approvals end, and
    requests that wait for a tap are denied. With
    `sealtap_restart: false` the line says that the restart is due, and
    you do it by hand. The line says `all grants end` when the last
    applied version is 0.14.0 or older, and `short grants end; all grants
    if the broker still runs nodkey 0.14.0 or older` when the broker may
    run an older binary, or the check cannot ask systemd. The line also comes when the broker started
    before `/usr/local/bin/sealtap` last changed (such as after
    `sealtap update` by hand, with no restart): it may run an older
    binary. The question says so in a line of its own. When the check
    cannot ask systemd (such as in pullgate's check sandbox), the
    question says that it cannot tell, with no `⚠`; the Apply still
    restarts a broker that runs an older binary.
  - `⚠ SSH keys that the broker loses at the restart: NAMES (their files
    stay on the host)`: the drop-in `ssh-keys.conf` on the host loads them
    now, and nothing loads them after the Apply, also when no commit ever
    listed them. To keep a key, add its name to `sealtap_ssh_keys`.
  - `⚠ SSH keys of the last applied commit that the broker does not load
    after the next restart: NAMES`: a commit is held, or the drop-in
    cannot be read. So the question knows these keys only from the last
    applied commit: the broker may have lost them already.
  - `⚠ SSH keys that ssh-keys.conf, changed by hand, loads from another
    file now: NAMES`: the role loads `ssh-NAME.cred` in
    `/etc/sealtap/credentials` again. That can be another key: check it as
    root. When this file is not there, the Apply stops part way.
  - `⚠ cannot read the drop-ins in …` or `⚠ cannot read
    …/ssh-keys.conf`: the check user cannot see which SSH keys the broker
    loads, so the question cannot name the ones that it loses. The line
    says how to fix it.
  - `This question cannot tell whether an earlier run of the role stopped
    before its broker restart`: `ssh-keys.conf` on the host is already the
    one of the new data, but no applied commit made it so. Only root can
    see whether that run left a restart that is still due.
  - `⚠ new SSH keys for the broker: NAMES`: the role makes a new SSH
    key on the broker for each new name, or loads the old key again when
    its file is still there. For a new name that `ssh-keys.conf` has
    already, a line with no `⚠` says that the key stays, unless its file
    is gone.
  - `⚠ credentials that the broker loses at the restart: NAMES`: the
    broker loads them now, and `sealtap_credentials` does not list them.
  - `⚠ MemoryMax goes back to 1G of the unit`: a unit changed by hand
    has another size, and `sealtap_memory_max` is not set.
  - The broker restart line also comes for a change of
    `sealtap_credentials` or `sealtap_memory_max`, and the question says
    what the drop-in `credentials.conf` does.
  - Then the changed keys, old → new. On the first apply, all values.
- `host-apply.sh` (root): for a new version, it first gets the recipes
  of that release and checks them: the Ansible recipe into
  `/opt/sealtap-ansible-<version>` (`host-get-recipe.sh`: `SHA256SUMS`
  and `gh attestation verify`, with the gh of `install.sh`), and the
  pullgate recipe with `pullgate recipe fetch`. Then it runs the
  playbook, which runs `sealtap update --version` with the installed
  sealtap. Only after the playbook passed, it moves both instances to the
  recipe of the new version (`pullgate recipe use`): a script of a new
  version never runs with an older sealtap. When the playbook fails, both
  instances stay on the recipe they had, and the instance pauses at that
  commit (`on_failure = "pause"`): fix it with a new commit.
- `health.sh --binary` checks that the broker runs
  `/etc/sealtap/broker.toml` after the apply, and that its process runs
  the installed `/usr/local/bin/sealtap`, not a file that was replaced
  since it started. It fails with a fix, and the instance pauses.
  With `sealtap_restart: false` in `host.yml` it passes, with a note:
  you restart the broker by hand.
- The role, as root, compares the broker's process with
  `/usr/local/bin/sealtap` (`/proc/PID/exe`). When it runs an older file
  (`sealtap update` or `install.sh` by hand, with no restart), the role
  restarts the broker at the end of the play, or says that the restart
  is due with `sealtap_restart: false`. With no change, it never
  restarts the broker.

#### Set up a new host

A host with no sealtap needs no install by hand: the setup of the host
instance installs sealtap. It needs the recipe of a release after 0.14.0.
(An older recipe says in its manifest that it needs `sealtap`, so pullgate
refuses it on such a host, also with `pullgate recipe fetch`.)

The order, as root on the host:

1. Install what the recipe needs: Python 3.11 or newer with PyYAML
   (`python3-yaml` on Debian), `ansible-core`, `curl`, `tar` and `flock`.
   Then pullgate and gh, as [Install](#install) says.
2. Bootstrap the host instance **alone**:

   ```sh
   VERSION=1.2.3
   pullgate bootstrap \
     --recipe "https://github.com/code6x/sealtap/releases/download/v$VERSION/sealtap_${VERSION}_pullgate.tar.gz" \
     --instance sealtap-host --repo ssh://git@github.com/owner/host-data.git
   ```

   pullgate checks the recipe. Its `setup.sh` gets the Ansible recipe of
   the same version and checks it (`SHA256SUMS` and the build
   attestation). Then it runs `playbooks/broker-host.yml`, as an Apply
   does, but with no broker config. This installs sealtap with the
   `install.sh` of the release, the user `sealtap`, `/etc/sealtap`,
   `/etc/sealtap/credentials` and the unit. You started this command as
   root, so there is no question on the phone for this install. Setup
   then checks the version and the unit. It does not start the broker.
3. Set up the broker by hand. These steps stay yours: they are the gate
   itself.
   - The work directory for plain keys. The user `sealtap` and the folders
     in `/etc/sealtap` are there already, so of
     [The user and the directories](#the-user-and-the-directories) you
     need only this:

     ```sh
     install -d -o root -g root -m 0700 /run/sealtap-setup
     ```

   - The credentials ([section 3](#encrypted-credentials)), at least the
     TLS key and the bot token ([section 4](#4-the-telegram-bot)).
   - A drop-in that loads only the credentials that you made. The unit of
     the release names more, and systemd does not start the broker when
     one of the files is missing. Leave the unit itself as it is. For the
     TLS key and the bot token, write
     `/etc/systemd/system/sealtap.service.d/credentials.conf`:

     ```ini
     [Service]
     LoadCredentialEncrypted=
     LoadCredentialEncrypted=broker-tls-key:/etc/sealtap/credentials/broker-tls-key.cred
     LoadCredentialEncrypted=telegram-token:/etc/sealtap/credentials/telegram-token.cred
     ```

     Commit the same names, in the same order, to `host.yml` of the data
     repo:

     ```yaml
     sealtap_version: "1.2.3"
     sealtap_broker_config: /etc/sealtap/broker.toml
     sealtap_credentials: [broker-tls-key, telegram-token]
     ```

     Without `sealtap_credentials`, the commit is refused: Apply would
     remove the drop-in, and the broker could fail to start. The first
     Apply writes this file again from `host.yml`, so it restarts the
     broker, and short grants end.
   - `/etc/sealtap/broker.toml`, with at least one `[client.NAME]`, and
     `/etc/sealtap/known_hosts` ([section 7](#7-the-config-file)).
   - The first start: `systemctl daemon-reload`, then
     `systemctl enable --now sealtap` ([section 10](#10-start-the-broker)).
4. Ask for the first commit of the data repo:

   ```sh
   pullgate status sealtap-host --ask-again
   ```

   While there is no `broker.toml`, or the broker does not run, a commit
   gets a notice that says what is missing, and no question. When the
   check cannot ask systemd (such as in pullgate's check sandbox), a
   question can come before the broker runs. It then starts with
   `⚠ a new host: Apply stops with no change if you did not start the
   broker yet`.
5. After the first Apply of `sealtap-host`, add the broker config
   instance. The host is paired already, so `--add` asks for no token:

   ```sh
   VERSION=1.2.3
   pullgate bootstrap --add \
     --recipe "https://github.com/code6x/sealtap/releases/download/v$VERSION/sealtap_${VERSION}_pullgate.tar.gz" \
     --instance sealtap-broker --repo ssh://git@github.com/owner/broker-config.git
   ```

Do not give both instances in step 2. The setup of `sealtap-broker` needs a
broker that runs, so it fails, and then pullgate writes the config of
neither instance. With `sealtap-broker` first, sealtap is not installed
either.

Setup installs sealtap only on a host that never had a broker. It installs
nothing when `sealtap.service` runs or systemd tries to start it, when
`/etc/sealtap/broker.toml`, `/etc/sealtap/known_hosts` or `/var/lib/sealtap`
is there, when `/etc/systemd/system/sealtap.service` is there but is not
the unit of this release, or when a drop-in of an earlier setup is there
(`credentials.conf` or `ssh-keys.conf`). Install sealtap by hand on such a
host ([section 2](#2-get-sealtap)). If the install was cut off, run
the same command again, with the recipe of the same version: it goes on.
The file
`/etc/pullgate-recipes/sealtap-host/new-host` marks a new host. The first
Apply whose playbook passed removes it.

#### Take over a host with an older sealtap

A broker host that was set up by hand, on an older sealtap, moves to the
host instance with no root shell after the setup. The host instance
takes an installed sealtap A that is older than the recipe B, from 0.16.0
on, the first release with this name. Never a newer one: the role never
goes back. A host that still runs nodkey moves to sealtap first
([A broker host with pullgate](#a-broker-host-with-pullgate)). The broker
config instance still needs the recipe of the installed version.

The order:

1. The host instance first. Run `pullgate bootstrap --recipe` with the
   recipe of B, the version that you want, and only the line
   `--instance sealtap-host`. Its setup says
   `ok: sealtap A is installed; the first Apply updates it to B (the
   broker restarts, short grants end)`, and gets the Ansible recipe of B.
   The broker opens the scheduled and standing grants again. This text and
   the question of step 2 add `all grants if the broker still runs nodkey
   0.14.0 or older` when the broker may run an older binary than A.
   It takes the stock unit of any release from 0.16.0 on, and says that
   the first Apply replaces it with the unit of B. A unit changed by hand
   follows the rules of
   [The data repo of the host instance](#the-data-repo-of-the-host-instance):
   put its credentials and `MemoryMax` in `host.yml` first.
2. The first commit of the data repo: `sealtap_version` must be B. A
   newer version comes in a later commit. The question starts with
   `⚠ sealtap A → B: Apply updates sealtap and restarts the broker; short
   grants end`. Tap **Apply**: the playbook of B runs
   `sealtap update --version B` with the installed sealtap A, installs the
   unit of B, and restarts the broker. `health.sh --binary` checks that
   the broker runs the new file.
3. Then the broker config instance: run `pullgate bootstrap --recipe`
   with the recipe of B and only the line `--instance sealtap-broker`.

If the broker runs an older binary than the file on disk (you ran
`sealtap update` or `install.sh` by hand, with no restart), the next
Apply of the host instance restarts it.

Read the question as in [Read the question](#read-the-question): tap
**Skip** on a `⚠` line or a version that you did not ask for. When an
apply failed, read `journalctl -t pullgate` and `pullgate status
sealtap-host`.

## 11. A client on the agent machine

### The key and the config of the client

There are two ways: pair the machine with a code, or copy the pins by
hand. Both give the same config.

**With a code.** The broker must run, and it must not be
[paused](#pause-the-broker-pause-and-resume). On the broker host, as root:

```sh
sealtap broker pair laptop
```

It prints a code that is valid once and for 5 minutes, and waits. On the
agent machine, as the user who runs the agent, give it the code when it
asks. Use the address at which this machine reaches the broker:

```sh
sealtap pair --broker 192.0.2.10:7743
```

It makes the TLS key of the machine, `~/.config/sealtap/client.key`, and
prints its pin. On a machine that has its files in the old folder
`~/.config/nodkey`, the key and the config stay there
([section 13](#from-nodkey-to-sealtap)). Your phone then shows `Pair a new client`, the name, and a
pin. **Tap Approve only if the two pins are the same.** When `sealtap pair`
fails, and the phone asks, tap **Deny**: someone else
used the code. When `sealtap pair` says that it is paired, but you did not tap
Approve, or `sealtap broker pair` does not say that it is done, delete the
config that `sealtap pair` named (`the config is ...`): it may pin a false
broker.

Then the machine has its `client.toml`, and the broker config has the
section of the new client. The client may ask for nothing yet: add its name
to an `[access.*]` block, or to the `clients` lists of the secrets and keys
that it may use, and run `sealtap broker reload` as root.

`sealtap broker pair` changes `/etc/sealtap/broker.toml` itself. When a tool or
a git repo writes your config, add `--print`: it then prints the section, and
you add it. It does that by itself when the config is a symbolic link or when
the pullgate recipe writes it. The broker must use the config that is in the
file: after a change by hand, reload first. `sealtap pair` never replaces a
client config that is there.

Then go on at `sealtap doctor` below.

**By hand.** On the agent machine, as the user who runs the agent, make the
TLS key of the client:

```sh
install -d -m 0700 ~/.config/sealtap
sealtap keygen --out ~/.config/sealtap/client.key
```

`sealtap keygen` prints the pin of the new key. On the broker host, add a
section for the client to `/etc/sealtap/broker.toml`, add its name to the
`clients` lists of the secrets and keys that it may use, and reload the
config with `sealtap broker reload`, as root
([section 10](#change-the-config-without-a-restart)):

```toml
[client.laptop]
pin = "sha256:Yf3c...base64..."
```

The agent can copy this key. With it, someone can only ask, like the
agent (THREAT-MODEL.md T11). They get what this client gets: what needs
a tap still needs your tap, but a grant or a "never ask" rule of this
client works for them too. To block a stolen key, remove its pin from
the broker config, and run `sealtap broker reload` as root. Each machine needs its own
key: the broker refuses two clients with the same pin.

Write the client config, `~/.config/sealtap/client.toml`, with the
address of the broker and the pin of the broker's key
([section 3](#the-tls-key-of-the-broker)):

```toml
broker = "192.0.2.10:7743"
broker_pin = "sha256:Q2b9...base64..."
tls_key = "~/.config/sealtap/client.key"
```

The pin is the only trust of the client in the broker, so other users
must not be able to change the file. The client refuses it then:

```sh
chmod 0600 ~/.config/sealtap/client.toml
```

Check the setup with `sealtap doctor`
([section 14](#14-when-something-does-not-work)).

### The first request

```sh
sealtap run --secret GH_TOKEN=github-token --reason "test the setup" -- \
  sh -c 'echo "the command got ${#GH_TOKEN} characters"'
```

The client prints `sealtap: waiting for approval (request 7qd2)`. On the
phone, a message comes from your bot with the same short code. Check the
lines with ✅: they come from the broker. The lines below
"claimed by the agent" come from the agent machine. Tap **Approve once**.
The command prints how many characters the secret has, never the value.

sealtap never prints a value. The value goes only into the environment of
the one command (or into a private file for it, see "A tool that wants a
file" below). For real work, the agent runs, for example:

```sh
sealtap run --secret GH_TOKEN=github-token --reason "publish the release the user asked for" \
  -- gh release create v1.2.0
```

Tell the agent about it, for example in its instructions for a project:
"For a command that needs a secret, use
`sealtap run --secret VAR=NAME --reason TEXT -- COMMAND`." Some variable
names are refused, because programs print or run their values
([DESIGN.md section 5](../DESIGN.md#variable-names-that-the-broker-refuses)).

The command itself may print a value, for example in a debug line. So,
by default, sealtap replaces each value in the command's stdout and stderr
with `***`. It masks a value only as it is, not in another form such as
base64. The command's stdout and stderr are then pipes, not a terminal.

When stdout and stderr of `sealtap run` are both a terminal, a person
reads the output, so sealtap does not mask it: the command owns the
terminal, and editors, `ssh` and prompts work. `--mask` masks also on a
terminal. `--no-mask` turns masking off, for a value that is also a
common word, for example: then normal output would show `***`.

#### Keep the mask on: password commands and wrappers

Since nodkey 0.6.0, masking is the default whenever stdout or stderr is
not a terminal. Two kinds of setup need a change for it. Keep the mask
on in both: with `--no-mask`, even a plain `printenv` or a debug line
shows the value. (The mask only stops a value that is printed as it is,
not one in another form such as base64.)

**A password command that prints the secret.** Some programs read a
password from a command, such as a mail client with
`password.cmd = "sealtap run --secret P=mail-read -- printenv P"`. The
program reads that output through a pipe, so with the mask it gets
`***`, and the login fails. Instead, run the program itself inside
`sealtap run`, and let its password command read the value from the
program's own environment:

```sh
sealtap run --secret MAIL_READ=mail-read --reason "read the mail" -- mail-client sync
```

with `password.cmd = "printenv MAIL_READ"` in the program's config. The
value then goes only from the program to its own child. It never goes
through the output of `sealtap run`, and the output of the program to the
agent stays masked. A small wrapper script can choose the secrets for
each command: for example, a read-only secret for `sync` and a
send-only secret for `send`. Note: the program, and every process that
it starts, now has the value in its environment for as long as the
program runs, not only for one `printenv`
([THREAT-MODEL.md section 5](../THREAT-MODEL.md#5-what-sealtap-does-not-promise)). Keep such runs
short.

**A wrapper that checks its parent.** With the mask, sealtap does not
replace itself with the command: it stays as the command's parent
([DESIGN.md section 5](../DESIGN.md#5-flow-secrets-for-one-command), "What
the command gets"). A script that checks that its parent is the process
that started `sealtap run` must accept a parent named `sealtap` and look
at that process's parent. When a caller starts it as `nodkey run`, the
parent has the name `nodkey`: so accept both names until each caller has
changed. sealtap is not dumpable, so `/proc/PID/exe`
cannot be read; read the name and the parent's process ID from
`/proc/PID/stat`:

```sh
parent=$PPID
name=$(sed 's/^[0-9]* (\(.*\)) .*/\1/' "/proc/$parent/stat")
if [ "$name" = sealtap ] || [ "$name" = nodkey ]; then
  parent=$(awk '{print $4}' "/proc/$parent/stat")
fi
```

A process name is not proof: any program of the same user can take one of
these names. Use this only where the parent check is a convenience,
not a security boundary.

A masked command gets sealtap's stdin, and its stdout and stderr are
pipes to sealtap. sealtap opens no other file descriptor for it, except the
file of each `--secret-file` (see "A tool that wants a file" below), but it
does not close the ones that it got: a descriptor that you pass to
`sealtap run`, such as fd 3, reaches the command too.

**`--no-mask` is the last resort**, for a case that the two ways above
do not cover, or for a short value that is also a common word. It costs
the mask: the command replaces sealtap, and even a plain `printenv` or a
debug line of the command then shows the value.

`sealtap run` exits with the exit code of the command. When sealtap
itself stops, its last line on stderr is
`sealtap: <reason> (exit <code>)`: 77 when the request was denied or
expired, 69 when the broker cannot be reached, 64 for wrong usage
([DESIGN.md section 15](../DESIGN.md#15-commands-and-exit-codes)).
With 77, the reason says how the request ended:

- `denied by an approver`: a person tapped Deny.
- `denied: not approved in time; tell the approver before you ask again`:
  the time was over. Tell the person first, then run the command again.
- `denied`: a check or a rule refused the request. Or a reload of the
  broker's config changed something in the request while it waited, such as
  its approvers: run the command again. Or the broker is 0.17.0 or older:
  then it says `denied` also for a Deny and for a timeout.
- `denied by a limit of the broker`: too many requests, or the pause of 60
  seconds after a Deny. Also a request that waited in the queue behind other
  messages until too little time was left for its own message.

Tests pin each of these patterns, with stdout and stderr on pipes and on
a terminal, masked and with `--no-mask`. They are in
[test/contract](../test/contract/README.md), in
`contract_linux_test.go`. A change to one of them is a change in
behavior for callers:

| pattern | test |
|---|---|
| a password command that prints the secret gets `***` | `TestPasswordCommandThroughPipeGetsMask` |
| the program runs inside `sealtap run` and reads its own environment | `TestPasswordCommandInsideRunGetsValue` |
| the parent of the command, and `/proc/PID/stat` and `/proc/PID/exe` of sealtap | `TestParentProcess` |
| the exit code of the command | `TestExitCode` |
| a command that dies of a signal | `TestDeathBySignal` |
| `SIGTERM` and `SIGHUP` reach the command | `TestSignalsReachCommand` |
| stdin, fd 3, and what stdout and stderr of the command are | `TestStdinAndFileDescriptors` |
| a denied request: exit 77, and the command does not run | `TestDenied` |

### SSH: sealtap ssh-agent

`sealtap ssh-agent` is an SSH agent without keys. For each login, it asks
the broker for a signature. Start it in a terminal of its own. It
prints the short code of each request there:

```sh
sealtap ssh-agent
```

Or run it as a user service. Save this as
`~/.config/systemd/user/sealtap-ssh-agent.service`:

```ini
[Unit]
Description=sealtap ssh-agent: SSH logins with the keys of the broker

[Service]
ExecStart=/usr/local/bin/sealtap ssh-agent

[Install]
WantedBy=default.target
```

Then run `systemctl --user enable --now sealtap-ssh-agent`. The short
codes are in `journalctl --user -u sealtap-ssh-agent -f`. If the machine has
the service `nodkey-ssh-agent`, from the old name of sealtap, stop it first
([section 13](#from-nodkey-to-sealtap)).

In the shell of the agent, for example in `~/.profile`:

```sh
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/sealtap/agent.sock"
```

Without `--socket`, `sealtap ssh-agent` also listens on
`$XDG_RUNTIME_DIR/nodkey/agent.sock`, the socket of its old name. So an old
`SSH_AUTH_SOCK` or `IdentityAgent` still works for a time
([updating.md](updating.md)).

Check it:

```sh
# the keys that this client may use, with their names
ssh-add -l
# a message comes for the login
ssh deploy@web-1 true
```

`ssh`, `git` and Ansible work through it with no changes. Some things to
know:

- ssh must send `session-bind@openssh.com`: OpenSSH 8.9 or newer.
  Paramiko and Go's own SSH client do not, so the broker refuses them.
  For Ansible, use its default `ssh` connection.
- The broker refuses host certificates. If a host offers one, ssh may
  use it. Then allow only plain host keys for that host in
  `~/.ssh/config`:

  ```text
  Host web-1 web-2
      HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256
  ```

- The message shows `SEALTAP_REASON` from the environment of `ssh` as the
  reason, or `NODKEY_REASON`, its old name.
- An approved login is one SSH session. That session can stay open, and
  ssh can share it with later commands (`ControlMaster`,
  `ControlPersist`), without a new tap.

### Many hosts at once: sealtap ssh-grant

One Ansible run logs in to each host, so it needs one tap for each host.
`sealtap ssh-grant` asks once for a list of hosts. The key needs
`ask = "window"`:

```sh
sealtap ssh-grant --key deploy --user deploy --host web-1 --host web-2 \
  --for 15m --reason "apply the nginx fix"
ansible-playbook site.yml
```

The message lists the key, the remote user, each host and the end of
the grants. After **Approve**, logins as `deploy` to these hosts need no
tap until that time. Other hosts and users still ask. A **Deny** for
the key ends its grants at once.

`--for` must be at most the key's `window`. A longer one gets no
message: sealtap prints `denied by a rule: --for 1h is longer than the
key's window (30m); no prompt was sent` and exits with 77. Any other
check that fails before a message, such as a host that is not in
`known_hosts`, prints `denied by a rule of the broker; no prompt was
sent`. After the `waiting for approval` line it prints `denied by an
approver`, or `denied: not approved in time; tell the approver before you
ask again`. It prints the plain `denied` when a check stopped the request
after that line, such as a reload of the broker's config that changed it.
With a broker of 0.17.0 or older, it prints the plain `denied` for all of
these.

### A tool that wants a file: sealtap run --secret-file

Some tools read a secret only from a file, for example a kubeconfig. Put
the whole text file into the store as one secret, at most 64 KiB, and use
`--secret-file` in place of `--secret`:

```sh
sealtap run --secret-file KUBECONFIG=kubeconfig -- kubectl get pods
```

`KUBECONFIG` then holds the path of a private file, such as
`/proc/self/fd/100`. The message shows `as: KUBECONFIG (file)`. When a tool
takes the path as an option, use a shell:

```sh
sealtap run --secret-file KEY=signing-key -- sh -c 'cosign sign --key "$KEY" IMAGE'
```

Things to know:

- **The file is only in memory.** It has no name in any directory, and it
  is gone when the command and the programs that it started have ended.
  After a crash or `kill -9` of the command, nothing is left. If `kill -9`
  ends only sealtap, the command can go on, and it keeps its file until it
  ends. The memory can go to swap: use encrypted swap or none.
- **Only text.** A value with a NUL byte is refused, so a binary file, such
  as a Java keystore, does not work.
- **It is read-only.** A tool that wants to change its file, such as
  `kubectl config set-context`, gets an error.
- **Every program that the command starts gets the open file**, also with an
  empty environment (`env -i`), where a variable does not go, or as another
  user (`setpriv --reuid`). Only the path is closed to another user, not the
  open file. If the tool can read a variable, use `--secret`.
- **Some programs close inherited files**, and then they or the programs that
  they start say "No such file or directory": `ssh` (use `sealtap ssh-agent`
  for SSH keys), `sudo`, Python's `subprocess` without `close_fds=False`, and
  Java's `ProcessBuilder`. A container does not see the file either.
- **Some variables are refused** (exit 64), such as `INPUTRC` or `MAKEFILES`:
  their program runs the file, or prints parts of it. The list is in
  [DESIGN.md section 5](../DESIGN.md#variable-names-that-the-broker-refuses).
- **The mask covers only the whole content.** If the tool may print a part
  of the file, such as a token, the agent sees that part.
- **`cannot make a private file in memory` (exit 69)** means that this system
  has no such file. sealtap never writes a secret to the disk in its place.
  `--secret-file` needs Linux on amd64 or arm64, with `/proc`, a limit
  of open files (`ulimit -n`) over 132, and a file size limit (`ulimit -f`)
  of 64 KiB or more. Nobody was asked.
- The broker must know `--secret-file` too: update the broker first
  (section 2).

### A 2FA code for a CLI tool: sealtap run --totp

Some CLI tools ask for a 2FA code on a write. For example `npm publish`
of a new package and `npm trust` fail with `EOTP` without `--otp CODE`.
sealtap can hand one code to such a command, after a tap. The broker
makes the code from the TOTP seed of a Bitwarden login item. The seed
never leaves the broker: the command gets only the code.

1. **Put the seed into the item.** In Bitwarden, the login item of the
   account has the TOTP seed in its "Authenticator key" field
   (`login.totp`): a base32 secret or an `otpauth://totp/` URI. The item
   must be in a collection that the `bw` store can read (see "bw: a
   separate Bitwarden account" in section 5).
2. **Allow it in `broker.toml`.** It is off by default. A `[logins.*]`
   collection does not allow it.

   ```toml
   [secret.npm-otp]
   store = "vault"                     # a store of type bw
   id = "11111111-1111-1111-1111-111111111111"   # the ID of the login item
   totp = true
   access = ["laptop-otp"]

   [access.laptop-otp]
   clients = ["laptop"]
   ask = "always"                      # needed: one tap per code
   preapprove = true                   # optional: a batch with one tap
   ```

   `totp = true` works only with a `bw` store, and takes only blocks with
   `ask = "always"` and no `standing = true`. Name the section after what
   the code is for: the message shows the name.
3. **Use it**, on the agent machine:

   ```sh
   sealtap run --secret NPM_TOKEN=npm-token --totp NPM_OTP=npm-otp -- \
     sh -c 'npm publish pkg.tgz --otp "$NPM_OTP"'
   ```

   The message shows `npm-otp` and the command. After **Approve once**,
   the broker runs `bw sync --force` and `bw get item`, makes the code
   of now, and the command gets it in `NPM_OTP`. At most one `--totp` in
   one command.
4. **Many packages with one tap:** a scheduled grant with one use per
   package. Each `sealtap run` in its time takes one use and gets its own
   fresh code. The grant must name every secret of the command, so here
   `npm-token` too, and both need `preapprove = true` (see "A job that
   runs later" below):

   ```sh
   sealtap preapprove --secret npm-token --secret npm-otp \
     --until 2026-11-19T18:00 --uses 8 \
     --reason "publish the 8 new packages"
   ```

Things to know:

- A code works for **any** write of that account, for its time step
  (about 30 s), not only for the command in the message. The command
  line is what the agent claims (THREAT-MODEL.md T54). Tap only when the
  agent should make a write with that account now.
- Two runs in the same 30 s get the same code. Some sites take a code
  only once: then wait 30 s between two runs.
- An item with no seed, or a seed in a form that sealtap does not read,
  denies the request. The journal says which secret and what to fix.

### A secret for an encrypted file in git: sealtap-seal

A git repo often keeps secrets encrypted with age or sops. With the script
`sealtap-seal`, the agent can put a value from your store into such a file
and never see it in its chat or its logs:

```sh
sealtap run --secret SEAL_VALUE=db-password --reason "seal the new password of db-1" -- \
  sealtap-seal --recipient age1HOST_KEY --recipient age1RECOVERY_KEY secrets/db-1.age
```

[contrib/seal/README.md](../contrib/seal/README.md) says how to install it,
and what to check before you tap. Its limit: it does not stop a hostile
agent that gets a tap. The command on the phone is what the agent claims,
and the value is in the environment of a process on the agent machine for
a short time (THREAT-MODEL.md T63).

### A job that runs later: sealtap preapprove

New in 0.3.0: nodkey 0.2.0 does not have it.

A timer or a job runner cannot tap a button at 03:00. Ask for the grant
when the job is planned, while you are awake. Then the job gets what it
needs without a tap, inside the time you approved, and the grant ends by
itself. First turn it on for the secret or key, in `broker.toml`. It is
off by default:

```toml
[secret.backup-token]
# ...
ask = "always"
preapprove = true
```

Then, when the job is planned (for example in the script that sets up
tomorrow's job):

```sh
sealtap preapprove --secret backup-token \
  --from 2026-10-28T03:00 --until 2026-10-28T04:00 --uses 1 \
  --reason "job nightly-backup"
```

`--from` is optional (default: now): without it, the grant starts when
you run the command. The message shows the secret, the uses and the
time, in the broker's local time. After **Approve**, the command prints
the ID of the grant and ends. The message keeps one **Revoke** button.
At 03:00 the job runs `sealtap run` as usual, and gets the secret without
a tap. Each use sends a silent notice to the notice chat. When the uses
are gone, or at 04:00, the grant is gone, and the message shows how and
when it ended. If the job did not run, or ran late, and a use is left at
04:00, a silent notice says `not used`. To end the grant earlier, tap
**Revoke** on the phone. The client can also cancel it, for example when
the job is removed:

```sh
sealtap preapprove --cancel ID
```

Things to know:

- Anything on that machine can use the grant inside its time, not only
  the job. Keep the span short and the uses few. If something else uses
  the grant up, the real job fails, and that shows it.
- For a key, use `--key`, `--user` and `--host` as for `sealtap ssh-grant`.
  **Each SSH connection takes one use.** A tool that opens many
  connections, such as Ansible, needs more uses, or `ControlPersist` in
  the ssh config so that the connections are shared.
- A time without an offset is read in the broker's local time. Near the
  change to summer time, write the offset
  (`2026-10-28T03:00:00+02:00`). The broker refuses a local time that the
  clock skips or shows twice.
- The `window` of the rule does not cap a grant. The limits are in
  `[preapprove]`: how far ahead it may start (`max_ahead`, 7 days), how
  long it is open (`max_open`, 8 hours), how many uses (`max_uses`, 10)
  and how many grants a machine holds (`max_grants`, 5).
- A scheduled grant survives a broker restart: the broker opens it again
  from the audit log, with the same uses left and the same end. After the
  start, one notice lists the grants that are open again and those that
  were dropped, with the reason. To end every grant at once, use
  `sealtap revoke --all` (see "End every grant at once"). A **Deny** for the
  same secret or key ends the grant, also before its start; the message
  of the grant says so.

### A job that runs every night: standing grants

New in 0.3.0: nodkey 0.2.0 does not have it.

A scheduled grant covers one time span. A job that runs every night for
weeks would need a new grant, and a tap, each day. A standing grant lets
you approve it once: this client may use these secrets in these daily or
weekly windows, N times in each window, until a date. It works for an
SSH key too: see "An SSH key in a nightly job" below.

Turn it on in the block of the secret, in `broker.toml`. It is off by
default, and it is a separate flag from `preapprove`. The rule must have
`ask = "always"` or `ask = "window"`. The `[standing]` section must be there,
also when it is empty: without it, no standing grant is allowed. These
are its keys and their defaults:

```toml
[access.backup-standing]
clients = ["backup"]
ask = "always"
standing = true

[secret.backup-token]
# ...
access = ["backup-standing"]

[standing]
max_days = 90                       # from now to the end date; at most 366
max_window = "8h"                   # one window; at most 8h
max_uses = 1                        # uses in each window; at most 10
max_grants = 3                      # standing grants of one client; at most 20
warn_days = 7                       # the first warning before the end; less than max_days
summary = "mon 09:00"               # the weekly list, in broker local time
```

**Run the job as its own system user.** Anything that runs as the same
user can read the token file and use the grant. Give the job its own
user, with its home folder in `/var/lib`, and its own client key and
config ([section 11](#the-key-and-the-config-of-the-client)), with its
own `[client.backup]` section on the broker. Then the agent's user
cannot read the token or the key, if it cannot use `sudo` or become root. On the agent machine, as root:

```sh
useradd --system --home-dir /var/lib/nightly-backup --shell /usr/sbin/nologin nightly-backup
install -d -m 0700 -o nightly-backup -g nightly-backup /var/lib/nightly-backup
sudo -H -u nightly-backup sh -c 'install -d -m 0700 ~/.config ~/.config/sealtap &&
  sealtap keygen --out ~/.config/sealtap/client.key'
```

Write `~nightly-backup/.config/sealtap/client.toml` as before, owned by
`nightly-backup`, with mode 0600.

**Ask for the grant** as that user. `--until` is a must. `--uses` is
the uses in each window (default 1). `--from` is optional (default:
now). Give `--daily HH:MM-HH:MM`, or `--weekly DAYS HH:MM-HH:MM` (such as
`--weekly mon,thu 03:00-05:00`), not both. A window is in broker local
time, and does not pass midnight. `--grant-token FILE` is a must:

```sh
sudo -H -u nightly-backup sealtap preapprove --secret backup-token \
  --daily 03:00-05:00 --until 2026-12-31T00:00 \
  --grant-token /var/lib/nightly-backup/token --reason "job nightly-backup"
```

The message shows the windows, the uses in each window and the end, with
**Approve** and **Deny**. After **Approve**, the command writes the token
to the file and prints the ID of the grant. It never prints the token.
The file must be a new file, or a file that the user owns with mode 0600.
The client refuses a token file that is not its own, or that other users
can read or write. It also refuses one when another user could remove or
replace the file, because of a folder on the way. The error names the
folder. If the folder is yours, `chmod go-w FOLDER` repairs it. If others
share it, or it belongs to another user, use a private folder. Keep the file
in a private folder, not in `/tmp`.

**The job.** A systemd service and a timer. The timer starts the job
inside the window:

```ini
# /etc/systemd/system/nightly-backup.service
[Unit]
Description=Nightly backup

[Service]
Type=oneshot
User=nightly-backup
Group=nightly-backup
StateDirectory=nightly-backup
StateDirectoryMode=0700
Environment=HOME=/var/lib/nightly-backup
ExecStart=/usr/local/bin/sealtap run --grant-token /var/lib/nightly-backup/token \
  --secret BACKUP_TOKEN=backup-token --reason "job nightly-backup" -- /usr/local/bin/backup
```

```ini
# /etc/systemd/system/nightly-backup.timer
[Unit]
Description=Nightly backup

[Timer]
OnCalendar=*-*-* 03:30

[Install]
WantedBy=timers.target
```

```sh
systemctl daemon-reload
systemctl enable --now nightly-backup.timer
```

`OnCalendar` is in the local time of the agent machine, and the window
is in the local time of the broker. If the two differ, add the zone of
the broker, such as `OnCalendar=*-*-* 03:30 UTC`. Do not add
`Persistent=true` to the timer: a missed run would start
later, outside the window, and that gives an alarm. Each use needs no
tap and sends a silent notice. `sealtap run` writes a new token to the
file before it runs the command. If it cannot save the file, the command
does not run (exit 77).

**An SSH key in a nightly job.** A standing grant can also cover one SSH
key, for one remote user and the hosts you list. Each SSH login is one
use, so `--uses` is the number of SSH connections in one window. A job
that runs `git fetch` and then `git push` needs `--uses 2`. Turn it on
for the key, in `broker.toml`:

```toml
[key.deploy]
# ...
access = ["backup-standing"]        # the block above, with standing = true
hosts = ["web-1"]
```

Ask for the grant as the job user, with `--key`, `--user` and `--host`:

```sh
sudo -H -u nightly-backup sealtap preapprove --key deploy --user deploy --host web-1 \
  --daily 03:00-05:00 --uses 2 --until 2026-12-31T00:00 \
  --grant-token /var/lib/nightly-backup/ssh-token --reason "job nightly-deploy"
```

The job starts `sealtap ssh-agent --grant-token FILE` and points ssh to
its socket. The agent sends the token with each signature, and saves the
new token before ssh gets the signature. It never asks for a tap: a
login that the grant does not cover is denied. Use one token file for
one grant, and one agent for one token file.

```ini
# /etc/systemd/system/nightly-deploy.service
[Unit]
Description=Nightly deploy

[Service]
Type=oneshot
User=nightly-backup
Group=nightly-backup
StateDirectory=nightly-backup
StateDirectoryMode=0700
RuntimeDirectory=nightly-deploy
RuntimeDirectoryMode=0700
Environment=HOME=/var/lib/nightly-backup
Environment=SSH_AUTH_SOCK=/run/nightly-deploy/agent.sock
ExecStart=/usr/local/bin/nightly-deploy
```

```sh
#!/bin/sh
# /usr/local/bin/nightly-deploy
set -eu
sealtap ssh-agent --socket "$SSH_AUTH_SOCK" \
  --grant-token /var/lib/nightly-backup/ssh-token &
agent=$!
trap 'kill "$agent"' EXIT
while [ ! -S "$SSH_AUTH_SOCK" ]; do sleep 0.1; done
cd /var/lib/nightly-backup/site
git fetch origin
git push deploy main
```

The timer is as for the backup job above. If the job needs more SSH
connections than `--uses`, the next login gets the alarm "more uses than
allowed in one window", and the grant ends. To use fewer logins, let
`ssh` share one connection, with `ControlMaster auto` and
`ControlPersist 60` in the job user's `~/.ssh/config`.

Things to know:

- **The client never retries a request with a token.** An old token
  ends the grant with an alarm, because it looks like a stolen token. So
  if a run failed in the middle (for example the network broke after
  the broker sent the answer), the next run has an old token. Then make
  a new grant: one tap.
- Alarms come with sound. These end the grant: an old token, more uses
  in a window than allowed, and the token of another machine's grant.
  These only alarm, and the grant stays: a valid token outside the
  windows, an unknown token, and a window that ended with no use.
- `warn_days` (default 7) before the end, a warning with a **Renew**
  button comes, with sound. Renew makes a new grant of the same length,
  from now, with the same secrets and windows. The job keeps its token
  file: its next use gets the token of the new grant. The button works for
  up to two days: after that Telegram no longer shows the message to the
  broker, so a tap does not count. If nobody renewed the grant, a last
  warning with a new button comes 2 days before the end. Only the button of
  the newest warning counts. So with `warn_days = 7` you can renew on days
  7 to 5 before the end, and on the last 2 days. With `warn_days` of 1 or
  2, only one warning comes, and its button works until the end. After the end, make a new
  grant with `sealtap preapprove`. A grant can be renewed once (the new grant
  gets its own warnings), and a grant that is not longer than `warn_days`
  gets no warning.
- The message of the grant has a **Revoke** button: it ends the grant at
  once. `sealtap preapprove --cancel ID`, as the job user, ends it too. A
  **Deny** of another request does not end a standing grant.
- Send `/grants` to the bot, in your private chat with it: it lists each
  standing grant, with the machine, the secrets, the windows, the last
  use and the end. Once a week, at `summary`, the same list comes as a
  silent message. The list never shows a token.
- A standing grant survives a broker restart, as a scheduled grant does:
  the same token, uses and end. It is dropped when the approvals that it
  got are not enough for the approvers in the config of now, or when a
  name of it means something else now: another store item or SSH key, a
  new or added host key, or a new TLS key of the client. To end every
  grant at once, use `sealtap revoke --all`.

### One machine, two brokers

One machine can be a client of two brokers: for example your own
broker, and a broker that a small team shares. Each broker has its own
client config, and each config has its own `tls_key`. Make the second
key and config as in
[The key and the config of the client](#the-key-and-the-config-of-the-client),
with other file names, and ask the owner of the second broker to add
the pin of the new key:

```sh
sealtap keygen --out ~/.config/sealtap/team.key
```

`~/.config/sealtap/team.toml`, mode `0600`:

```toml
broker = "192.0.2.20:7743"
broker_pin = "sha256:H7k1...base64..."
tls_key = "~/.config/sealtap/team.key"
```

Choose the config of a command with `--config FILE` or the variable
`SEALTAP_CONFIG=FILE`. The path must be absolute. The flag wins over the
variable, and the variable wins over `~/.config/sealtap/client.toml`. The
old name of the variable, `NODKEY_CONFIG`, works too. If both are set to two
files, `SEALTAP_CONFIG` wins, and a warning line says so. The client
commands `run`, `ssh-grant`, `ssh-agent`, `preapprove` and `doctor` take
both:

```sh
sealtap run --config ~/.config/sealtap/team.toml --secret GH_TOKEN=github-token -- gh repo list
SEALTAP_CONFIG=~/.config/sealtap/team.toml sealtap doctor
```

The shell expands `~` in these two forms. In a quoted path, or in a
file such as the systemd unit, write the full path.

When `--config` or a variable chose the config, `sealtap run` gives
the command its path in the variable `NODKEY_CONFIG`, and never in
`SEALTAP_CONFIG`. A `sealtap` and an old `nodkey` inside the command both
read the old name, so they ask the same broker. A script in the command can
choose another config for a call, with either name: its own value wins.
With `SEALTAP_CONFIG`, that call also prints the warning line about two
configs; `NODKEY_CONFIG` or `--config` gives no line. With the default
file, the command gets neither variable.

`sealtap doctor` says which config it checks and what chose it, for example
`ok   config: /home/agent/.config/sealtap/team.toml (chosen by SEALTAP_CONFIG)`.
With the default file, it shows only the path.

For SSH, run one `sealtap ssh-agent` per broker, each with its own
socket. A second user service,
`~/.config/systemd/user/sealtap-ssh-agent-team.service`:

```ini
[Unit]
Description=sealtap ssh-agent for the team broker

[Service]
ExecStart=/usr/local/bin/sealtap ssh-agent --config %h/.config/sealtap/team.toml --socket %t/sealtap/team.sock

[Install]
WantedBy=default.target
```

Then run `systemctl --user enable --now sealtap-ssh-agent-team`. Its
short codes are in `journalctl --user -u sealtap-ssh-agent-team -f`.
`sealtap ssh-agent` also reads `SEALTAP_CONFIG` and `NODKEY_CONFIG` from
its own environment. So do not set them for all user services (in
`environment.d`), and give each agent unit its own `--config` when you
use two.

Then tell ssh which agent to use for each host, with `IdentityAgent` in
`~/.ssh/config`. A host without it uses `SSH_AUTH_SOCK`:

```text
Host db-1 db-2
    IdentityAgent ${XDG_RUNTIME_DIR}/sealtap/team.sock
```

A grant is for the broker that approved it. Use the same config for
`sealtap preapprove` and for the command that uses the grant; for a
website login, see docs/agent-browser.md, "A second broker".

The broker commands (`sealtap broker`, `broker check`, `broker reload`,
`doctor broker`) and `sealtap try run` never read `SEALTAP_CONFIG` or
`NODKEY_CONFIG`.

The agent can choose either broker for each command. It gains nothing
by it: it could already do this with another `HOME`, and each broker
trusts only the pins in its own config, and asks you for each request
as before (THREAT-MODEL.md T55).

### On a Mac

The client runs on macOS, on Apple silicon and Intel: `sealtap run`,
`ssh-agent`, `ssh-grant`, `preapprove`, `agent-browser-plugin`, `keygen`,
`pair` and `doctor`. **It is tested only in CI: nobody has used it on a real
Mac yet.** The broker needs a Linux host ([section 3](#3-the-broker-host)).
**The client needs macOS 13 or newer** (`sw_vers` shows your version): the
files of release 0.18.0 are built for macOS 13.0. On macOS 10.15, sealtap does
not start and says `dyld: Symbol not found`.
What is weaker than on Linux: [DESIGN.md section 22](../DESIGN.md#22-the-client-on-macos).

**Install.** Releases up to 0.16.x have no files for macOS; the installer
says so and stops. As root, in a root shell that does not come from the
agent's account ([section 2](#2-get-sealtap)):

```sh
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
mkdir -p /opt/sealtap/bin
curl -q --proto '=https' --tlsv1.2 -fsSL -o /var/root/install.sh https://raw.githubusercontent.com/code6x/sealtap/main/install.sh
less /var/root/install.sh
sh /var/root/install.sh --bin-dir /opt/sealtap/bin
```

The first two lines are there because a root shell can have the `PATH` and the
home directory of another user, such as after `sudo -s`. That user can change
the programs in this `PATH`, such as those of Homebrew, and the settings that
programs read from the home directory. `-q` as the first option says that curl
reads no `.curlrc`: such a file can turn off the checks of the download.
`/opt/sealtap/bin` is a directory that only root can change. `/usr/local/bin`
often is not: Homebrew gives it to its user, and then the installer refuses
it. It also refuses a directory with an access list (ACL) that gives someone
access, and a volume that ignores owners. Then add the directory to the `PATH`
of the agent's user, for example in `~/.zprofile`:

```sh
export PATH="/opt/sealtap/bin:$PATH"
```

Later, `/opt/sealtap/bin/sealtap update` as root installs a new version.

sealtap had the name nodkey up to 0.15.x. nodkey had no release for macOS, so
there is no machine to move, and `sealtap setup move` runs on Linux only. If
you built nodkey on a Mac yourself, sealtap uses its config in
`~/.config/nodkey`, as on Linux. Its agent socket has another path: see below.

**The key and the config** are made as [above](#the-key-and-the-config-of-the-client),
with `sealtap pair` or by hand. The config is `~/.config/sealtap/client.toml`,
as on Linux, not a file in `~/Library`. Do not keep the key or the config in a
folder that iCloud Drive or another program copies, such as `~/Documents` or
`~/Desktop`: sealtap cannot see that. When sealtap says that a file has an
access list, look at it with `ls -lde FILE`, and remove it with
`chmod -N FILE`.

**The SSH agent.** The default socket is `~/.sealtap/agent.sock`. To start
`sealtap ssh-agent` at login, save this as
`~/Library/LaunchAgents/sealtap.ssh-agent.plist`, with your own home
directory in place of `/Users/me`, twice:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>sealtap.ssh-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/sealtap/bin/sealtap</string>
    <string>ssh-agent</string>
    <string>--socket</string>
    <string>/Users/me/.sealtap/agent.sock</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/Users/me/.sealtap/agent.log</string>
</dict>
</plist>
```

Then make the directory and start it. The short codes are in the log:

```sh
mkdir -m 700 ~/.sealtap
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/sealtap.ssh-agent.plist
tail -f ~/.sealtap/agent.log
```

macOS sets `SSH_AUTH_SOCK` to its own agent. So tell `ssh` which one to use,
in `~/.ssh/config`. This also works for programs that no shell started:

```text
Host web-1 web-2
    IdentityAgent ~/.sealtap/agent.sock
```

After an update, start it again:

```sh
launchctl kickstart -k "gui/$(id -u)/sealtap.ssh-agent"
```

**What is different:**

- `--secret-file` does not run: macOS has no safe private file in memory.
- The message of an SSH login can show no reason: macOS can hide
  `SEALTAP_REASON` of its own `ssh`. An `ssh` from Homebrew shows it.
- A Mac is often also the computer where you use Telegram. The approver's
  Telegram account must not be logged in there: the agent could approve its
  own requests ([section 9](#9-account-and-host-safety)).

## 12. Check the audit log

The broker writes each request and each decision to the audit log,
`/var/lib/sealtap/audit.jsonl`. Each entry holds the hash of the entry
before it, and the broker writes the hash of each entry to the journal:
`audit anchor SEQ:HASH LOGID`. When it opens the log, it writes
`audit open SEQ:HASH LOGID`, the last entry that it found. LOGID is the
SHA-256 of line 1 of the log
([DESIGN.md section 9](../DESIGN.md#9-audit-log)). Check the log with
every anchor since the log began, as root:

```sh
journalctl -u nodkey -u sealtap -o cat | sealtap audit verify /var/lib/sealtap/audit.jsonl --anchors -
```

`nodkey` is the name of the unit up to 0.15.x. On a host that was
[moved from it](#from-nodkey-to-sealtap), the older anchors are
in the journal of that unit, and without them the check fails. On any other
host, `-u nodkey` adds nothing.

A good log gives:

```text
ok: 1234 entries (torn lines: 0)
anchors: 1234 checked, all match; the newest is entry 1234
log ID: 5c2e0b8f4a1d7e3396b0c1f2a8d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6
open lines: 12 checked, all match the anchor before them; new log starts: 1
last entry: 1234:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

It exits with 0 when the log passed, and with 65 when it found a
problem. Then it prints the line number, never the text of the line. A
changed entry shows as an anchor that does not match. A log that someone
cut shows as an anchor whose entry is missing. An entry that someone
added, removed or changed while the broker was stopped shows as an open
line that does not match the last anchor before it. The check lists every
open line that does not match, each on its own line. It does not stop at
the first one.

- Entries after the newest anchor are not proven.
- An open line that does not match can also come from a crash: the
  entry was on disk, but the power went before its anchor reached the
  journal. `sealtap audit verify` cannot tell. Look at the log around that
  entry and at the time of the crash. If you know that the gap is
  harmless, accept it with the head of that `audit open` line (see
  below).
- If journald removed its oldest lines (`SystemMaxUse=` or its age
  limits), the first line of the log in the journal can be an `audit
  open` line with no anchor before it, and the check fails. Keep the
  journal for as long as the log, or copy it to another machine. If you
  know why the lines are gone, you can accept that open line (see below).
- Anchor lines without a log ID come from an earlier version. Each one
  takes the log ID of the first `audit open` line with a log ID after it,
  so old anchors of earlier logs do not fail the check of a newer log. You
  do not need `--since` for that. Only if old anchors of two logs come
  before the same open line, the check of that log can fail: with "two
  anchors for entry N have different hashes", with an anchor whose hash
  does not match its entry, or with an anchor whose entry is not in the
  log. Then check the log with only the lines
  since it began, with `--since`.
- If the journal holds lines of another log, `sealtap audit verify` prints
  `other log in the journal: ID …, up to entry N; if no person moved it
  away, it was deleted or replaced`. If you moved the log away, this is
  expected: the broker started a new log at entry 1. If you did not,
  someone deleted or replaced the log. Keep the old file. It does not
  fail the check, and its exit code is still 0. A moved log is normal.
  A script can look for the line `other log in the journal`.
- To accept a gap, give the head of the `audit open` line that does not
  match, as `SEQ:HASH`. You can repeat the flag. For example:

  ```sh
  journalctl -u nodkey -u sealtap -o cat | sealtap audit verify /var/lib/sealtap/audit.jsonl \
    --anchors - --accept-open 41:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
  ```

  Use it only after you found out why the open line does not match, for
  example a power cut. You vouch for the gap: it is not proven, and it does
  not count in `anchors: N checked`. Entry 41 must still have that hash.
  An open line with no anchor before it can be accepted only when it is
  the first `audit` line in the journal copy. The result then has the line `accepted gaps: 1
  open lines that do not match, accepted with --accept-open`. If no
  failing open line has that head, `--accept-open` is an error (exit 65);
  remove it. The same error comes when that open line has no anchor before
  it and is not the first `audit` line: then check with the journal since
  the log began (`--since`).
- `jq` shows the entries in short, for example the last ten:

  ```sh
  tail -n 10 /var/lib/sealtap/audit.jsonl |
    jq -c '{seq, event, client, secrets, key, hosts, answer, cause, code} | with_entries(select(.value != null))'
  ```

## 13. Upgrades and key changes

### A new version of sealtap

The broker tells you when a newer release is out, unless `[updates]`
says `check = false` ([section 7](#7-the-config-file)). It asks GitHub 10
minutes after its start, and then once a day. For each newer release, it
writes a line in its journal, and sends you one silent notice in each
start:

```text
ℹ️ sealtap: A newer release is out: sealtap 0.17.0. The broker runs sealtap 0.16.0. To update the broker, run as root on the broker host: sealtap update. Then restart it: systemctl restart sealtap. The restart ends the grants of an Approve tap; standing and scheduled grants come back. Update the agent machines too: run sealtap update as root. A machine that still runs nodkey, the old name of sealtap, has no sealtap update: install sealtap there as docs/setup.md section 13, "From nodkey to sealtap", says. What is new: sealtap update --notes. Release notes: https://github.com/code6x/sealtap/releases/tag/v0.17.0
```

If the check or the notice fails, the journal says why, and the broker
tries again after 1 hour. On a terminal, `sealtap version` says it too, on
each machine. A build from the source never asks.

If the release fixes a security problem, the notice is different. It
starts with `SECURITY UPDATE`, it makes a sound, and it comes again at
each daily check until the broker runs that release or a newer one. It
lists at most 3 advisory IDs. On a terminal, `sealtap version` prints a
red `SECURITY UPDATE` line (no colour when `NO_COLOR` is set), also when
the security release is older than the newest release. The flag comes
from GitHub's answer and sealtap does not check it. So read the checked
notes before you decide. An agent machine that is older than a security
release prints a `SECURITY UPDATE` line when it uses the broker, and you
get a silent notice that names that client.

1. Read the changes. `sealtap update --notes`, as root, downloads the
   release and checks it as `sealtap update` does, but installs nothing.
   Then it prints the changes since your version, security fixes first.
   If there is none, it says `No security fixes after sealtap X.Y.Z, up to
   sealtap A.B.C.` and lists the changes under `# CHANGES`.
   `sealtap changes --since 0.16.0` prints the same from the changelog that
   is built into the sealtap that you run. A normal `sealtap update` prints
   the changes after it installs. A host that still runs nodkey has no
   `sealtap update`: see [From nodkey to sealtap](#from-nodkey-to-sealtap).
2. On the broker host, as root, set `VERSION` to the new version, such
   as `0.17.0`, and install it:

   ```sh
   VERSION=0.17.0
   sealtap update --version "$VERSION"
   ```

   It runs the installer that is built into the installed sealtap, and
   checks the new release in the same way ([section 2](#2-get-sealtap)).
   It also takes an older version, from 0.16.0 on. Or get the new version
   by hand, check it, and install it with
   `install -o root -g root -m 0755 sealtap /usr/local/bin/sealtap`.
3. Get the example unit of the same version from its tag, as in
   [section 8](#8-the-systemd-unit), but save it as `sealtap.service`, not
   over your unit. After a build from the source, use the unit in your
   copy of the repository instead. Compare it with your unit, and take
   over the changes:

   ```sh
   curl -q -fL -o sealtap.service "https://raw.githubusercontent.com/code6x/sealtap/refs/tags/v$VERSION/contrib/systemd/sealtap.service"
   diff -u /etc/systemd/system/sealtap.service sealtap.service
   ```
4. Restart the broker:

   ```sh
   systemctl daemon-reload
   systemctl restart sealtap
   journalctl -u sealtap -n 30
   ```

5. On each agent machine, in a root shell as in
   [section 2](#2-get-sealtap), install the same version, such as with
   `sealtap update --version 0.17.0`. Then restart `sealtap ssh-agent`
   there.

With the Ansible role ([section 2](#the-ansible-role)), get the role of
the new release, and run it instead of steps 2 to 5. It runs
`sealtap update`, installs the unit of the new tag, and restarts the
broker and `sealtap ssh-agent`, unless you set `sealtap_restart: false`. Keep your changes to the unit in a
drop-in, as its README says. The role also restarts a broker that runs
an older file than `/usr/local/bin/sealtap` (after an update by hand,
with no restart).

With the host instance of the pullgate recipe, change `sealtap_version`
in `host.yml` instead ([The host instance](#the-host-instance)). A host
that runs sealtap 0.16.0 or newer, set up by hand, moves to the host
instance with a takeover: the host instance first, its first Apply
updates sealtap, then the broker config instance
([Take over a host with an older sealtap](#take-over-a-host-with-an-older-sealtap)).

A restart ends the grants of an "Approve N min" tap and the login
pre-approvals; standing and scheduled grants come back
([section 8 of DESIGN.md](../DESIGN.md)), but not at the first start after
nodkey 0.14.0 or older: then all grants end
([updating.md](updating.md)). Rarely, right after a restart, Telegram
reports a polling conflict, and the broker stops with exit code 76: a
poll of the old broker was still on its way
([DESIGN.md section 7](../DESIGN.md#telegram-details)). If no other
program uses the token, start the broker again with
`systemctl start sealtap`.

Until every machine runs the new version, sealtap tells you. Each client
sends its version to the broker, and the broker sends its own back.
nodkey 0.1 sends no version. A version up to 0.15.x is one of nodkey, the
old name: the texts below then say `nodkey`, and point to
[From nodkey to sealtap](#from-nodkey-to-sealtap).

- On the agent machine, `sealtap run`, `sealtap ssh-grant` and
  `sealtap ssh-agent` print a warning on stderr. It says which side is
  older, and what to do there:

  ```text
  sealtap: warning: the broker runs sealtap 0.16.0, which is older than sealtap 0.17.0 on this machine; to update the broker, run "sealtap update" as root on the broker host
  ```

  With a broker of nodkey 0.1, the warning says that the broker sent no
  valid version.
- The broker writes a line in its journal, once in each start for each
  client that runs another version, or that sends none. It also sends
  you one silent notice for such a client:

  ```text
  ℹ️ sealtap: The client laptop says that it runs sealtap 0.16.0, which is older than sealtap 0.17.0 on the broker. To update it, run as root there: sealtap update
  ```

  If the notice cannot go out, such as while Telegram cannot be reached
  after a power cut, the journal says so, and the next request of that
  client a minute later or more tries again. Rarely, the same notice
  comes more than once.

The steps above make both go away. A machine that still runs another
version works as before, unless the two versions do not understand each
other's requests: then the request fails, for example with
`the answer of the broker is not valid`. The version of a client is only
what the client says: the broker allows and denies nothing because of
it. A build from the source, such as one with the version `dev` or a
commit, gets no warning and no notice.

**An update from nodkey 0.5.0 or older.** Since 0.6.0, `sealtap run`
masks the output by default when stdout or stderr is not a terminal, and
then it stays as the parent of the command. Before you update the agent
machines, check each `sealtap run` whose output another program reads,
such as a password command, and each script that checks its parent.
[Section 11, "Keep the mask on"](#keep-the-mask-on-password-commands-and-wrappers)
shows how to change them, with the mask still on.

**Changes in behavior.** [docs/updating.md](updating.md) lists each
change that can break a program or a script that uses sealtap, with what
to do. Read its sections from your version up to the new one before you
update.

### From nodkey to sealtap

Up to 0.15.x, sealtap had the name nodkey. `nodkey update` cannot install
sealtap: it looks for release files with the old name. So a machine with
nodkey needs the new installer once, and then one command,
`sealtap setup move`. After that, `sealtap update` works as above.

A nodkey client works with a sealtap broker, and a sealtap client with a
nodkey broker. So you can change one machine at a time, in any order.
Begin with an agent machine. Until you change the last one, sealtap tells
you which one still runs nodkey.

A nodkey does not know the new name. When the other side is a newer
sealtap, a nodkey broker or client calls it `nodkey 0.16.0`, and tells you
to run `nodkey update`. That command cannot do it: follow the steps below.

With the Ansible role, one run of the new role with `-e sealtap_move=true`
does the steps below on a machine
([contrib/ansible/README.md](../contrib/ansible/README.md#from-the-role-of-nodkey)).
Without it, the role stops on a machine with nodkey, and changes nothing.

#### First, on each machine

1. Get a root shell as in [section 2](#2-get-sealtap). Download the new
   installer, read it, and run it:

   ```sh
   export HOME=/root
   curl -q --proto '=https' --tlsv1.2 -fsSL -o /root/install.sh https://raw.githubusercontent.com/code6x/sealtap/main/install.sh
   less /root/install.sh
   sh /root/install.sh
   ```

   It checks the release and puts `/usr/local/bin/sealtap` next to
   `/usr/local/bin/nodkey`. It does not change, stop or restart nodkey.
2. In the same root shell, look at what the move would do. This changes
   nothing:

   ```sh
   sealtap setup move --check
   ```

   It lists each step, everything that stands in the way with a way to fix
   it, and what is left for you after the move. It exits with 0 when the
   move can start.

#### An agent machine

1. As the user of the agent, check the setup:

   ```sh
   sealtap doctor
   ```

   sealtap uses the config and the key that you have in `~/.config/nodkey`.
   So the pin of the machine stays the same, and the broker config needs no
   change.
2. As root, run the move:

   ```sh
   sealtap setup move
   ```

   `/usr/local/bin/nodkey` is then a link to sealtap, so your old scripts go
   on. The old program is kept in `/var/lib/sealtap-move`. A unit
   `nodkey-ssh-agent.service` in `/etc/systemd/user`, from the Ansible role,
   becomes `sealtap-ssh-agent.service`. The move restarts nothing, and never
   writes into a home directory. It names what it finds there.
3. If `nodkey ssh-agent` runs as a user service, it goes on with the old
   program until it stops. With the unit of the Ansible role, run the new
   role now ([README](../contrib/ansible/README.md#from-the-role-of-nodkey)),
   which stops the old agent and starts the new one. Or run this as the user
   of the agent:

   ```sh
   systemctl --user stop nodkey-ssh-agent
   systemctl --user daemon-reload
   systemctl --user start sealtap-ssh-agent
   ```

   With a unit of your own in the home directory, write the new unit
   `sealtap-ssh-agent.service` as in [section 11](#ssh-sealtap-ssh-agent).
   Then stop the old service, and after it start the new one, as the user of
   the agent:

   ```sh
   systemctl --user disable --now nodkey-ssh-agent
   systemctl --user daemon-reload
   systemctl --user enable --now sealtap-ssh-agent
   ```

   `sealtap ssh-agent` also listens on the old socket,
   `$XDG_RUNTIME_DIR/nodkey/agent.sock`, so shells that are open keep
   working. It never takes this socket from a nodkey ssh-agent that still
   runs: then it says so in its journal. Stop the old one, and restart the
   new one.
4. Change your scripts and configs to the new names when you have time.
   [docs/updating.md](updating.md) lists the old names that still work, and
   says for how long.

**The config folder.** You may keep `~/.config/nodkey` for good. sealtap
uses it as long as `~/.config/sealtap` has no `client.toml`, and
`sealtap pair` writes there too. When both folders have a `client.toml`,
sealtap uses the new one, and `sealtap doctor` names the old one. A nodkey
that still runs on this machine uses the old one, so remove it only when
none does. When `~/.config/sealtap` is a link that leads nowhere, or
sealtap cannot look at it, that is an error: the old folder does not take
its place. To move the folder, move all of it at once, as the user of the agent:

```sh
mv ~/.config/nodkey ~/.config/sealtap
```

If `~/.config/sealtap` is there already, this command puts the old folder
into it. So look first. Then change the paths in the files that name the
old folder: `tls_key` in each client config, `--config` in units and in the
agent-browser config, and `NODKEY_CONFIG`. `sealtap doctor` shows whether
the config and the key load.

#### The broker host

When pullgate manages this host, use
[the script for it](#a-broker-host-with-pullgate) in place of these steps.

Its folders, its user and its unit have the old name, and the move renames
them. The nodkey broker runs until then. Before the move:

1. Stop everything that writes the unit or the config of nodkey: a timer
   with the old Ansible role, or
   [a playbook of your own](#a-playbook-of-your-own). The new role and the
   new pullgate recipe change nothing before the move: they stop, and say so.
2. The broker must run nodkey 0.15.x, and must have started once with it. If
   `nodkey version` says an older one, run `nodkey update --version 0.15.1`
   and `systemctl restart nodkey` first. **This restart ends all grants**,
   also the standing ones and the scheduled ones: a broker before 0.15 did
   not write what 0.15 needs to bring them back. Approve again what you
   still need. The move itself then keeps these grants.
3. With the pullgate recipe, pause each instance, such as with
   `pullgate status nodkey-broker --pause`, and wait until no apply is in
   progress.
4. Run `sealtap setup move --check` as root, and fix what it names. It
   also checks the whole audit log with the journal. If it says that an open
   line does not match, and you know why, such as a power cut, add
   `--accept-open` with the head of that line, here and to the move
   ([section 12](#12-check-the-audit-log)).

Then run the move, as root:

```sh
sealtap setup move
```

It looks at everything again before it stops the broker, so when something
stands in the way, it says so and changes nothing. Then it stops the broker
of nodkey, renames `/etc/nodkey`, `/var/lib/nodkey`, the
user and the unit with its drop-ins, starts `sealtap.service`, and checks the
audit log again. The old names of the folders and of the program stay as
links, and `nodkey.service` is masked, so it cannot start.

How long the broker is away: from the stop of the old broker to the start
of the new one, every request is refused. In our test with a small audit
log, that was about 2 seconds. In this time, the move also checks the whole
audit log once. That takes about as long as `--check` does, so with a log of
some years, it can be minutes. If a request is open, the old broker can need
up to 90 seconds more to stop.

What stays: the pin of the broker, all credentials, `broker.toml`, the audit
log, a pause, and the standing and scheduled grants. The firewall rules for
the port stay loaded all the time, with their old names
([section 9](#a-firewall-for-the-broker-port)). No client needs a
change. What ends: the grants of an "Approve N min" tap and the login
pre-approvals, as at each restart.

**When it stopped in the middle**, such as after a power cut, run
`sealtap setup move` again. It goes on where it stopped. Until then, no
broker runs, also after a restart of the machine, and nothing is lost.
`sealtap doctor broker`, as root, says so too. Two brokers never run at once.

**When it says that the firewall rules are not loaded**, their file is there,
and no table of them is loaded. It can be so after a power cut at one short
moment. Do "Check the rules and load them again" in
[section 9](#a-firewall-for-the-broker-port), with the file that the text names,
or, when you do not want the rules any more, "Remove the firewall" there. When
it says that nft is missing or fails, correct that first: nobody knows then
whether the rules are loaded. Then run the same command again.

When `/etc/nftables.conf` includes the file of the rules, the service `nftables`
loaded none of your other rules either: after the move, run `systemctl restart
nftables`, or restart the machine. The move does not look whether the rules fit
your config. For that, run `sealtap setup broker --check` after it.

**When it says that a file is new, or that it changed**, a person or a program
changed the unit, a drop-in or another file since the move began. The move
does not guess what you want, so it changes nothing, and a broker that runs
goes on. The text has the command that puts the file back as the move knows it.
Before you run it, copy your file to another place, such as
`/root/local.conf`. After the move, write your change again.

**When the new broker does not start**, the error names the journal. Fix what
it says: the config, or the unit `sealtap.service` with its drop-ins. After a
change of the unit, run `systemctl daemon-reload`. Then run
`sealtap setup move` again. It takes your repair, and says that the files
differ, as long as only root can change them and the sandbox is as before: you
can take a drop-in away, or give a file in `EnvironmentFile=` another name, but
not write `ProtectSystem=no`, and not name a plain file in `LoadCredential=`:
encrypt it again ([section 3](#encrypted-credentials)).
If you started the broker yourself, the move starts it once more, so that it
runs with the files that the move has checked.

The move waits 2 minutes for the broker. If it still runs then, and is only
slow, the move says so, and waits until 10 minutes are over. After that, it
stops and disables the broker, and no request is answered. Look in
`journalctl -u sealtap -b` for what took so long. If it was only a busy
machine, run the same command again: it starts the broker again, and waits
again. `--back` does the same with the broker of nodkey.

If you cannot repair it, run
`sealtap setup move --back`. For this way, put the files of the unit back
first, as its text says.

A power cut can take the last lines of the journal. Then the move stops at the
check of the audit log, because the last entry has no anchor. In this case,
as root:

1. Run `sealtap setup move --back`. The broker of nodkey runs again.
2. Run `sealtap setup move --check`. It says that the open line of this
   start does not match. See the line with
   `journalctl -u nodkey -u sealtap -o cat | grep "audit open"`.
3. If the power cut is the reason, run the move with the head of that line:
   `sealtap setup move --accept-open SEQ:HASH`.

If the move had started `sealtap.service` already, leave out step 1: the new
broker runs, and only this check is left. `--accept-open` also works when a
move goes on. The move remembers each head that you gave, so give only the new
one. It refuses a head that no open line with a gap has, and changes nothing.

After the move, check the host, and make one request from a client:

```sh
sealtap doctor broker
```

With pullgate, the instances stay paused, because their recipe is the one
of nodkey. Give them the recipe of sealtap before you resume them: step 3 of
[the script](#a-broker-host-with-pullgate) does it.

**After the move, run no old Ansible role and no old recipe on this host.**
The role of 0.15.0 stops at the program, because `/usr/local/bin/nodkey` is a
link now, and changes nothing. But if something puts `nodkey.service` back
and starts it, that stops sealtap. The old unit does not start either: the
file `/etc/systemd/system/nodkey.service.d/sealtap-move.conf`, which the move
leaves there, keeps it off. Then every request is refused, and nothing is
lost. Leave this file there. Without it, the old unit can run on Ubuntu 24.04,
when there is a user `nodkey` again: then it is the only broker, but without
your drop-ins, and the files in `/var/lib/sealtap` belong to that user until
sealtap starts again.
`sealtap doctor broker` says that the old unit is there again. Find out what
put it back, and stop that. Then, as root:

```sh
systemctl disable --now nodkey.service
mv /etc/systemd/system/nodkey.service /root/
systemctl mask nodkey.service
systemctl start sealtap.service
```

If the folder `/etc/systemd/system/nodkey.service.d` has more files than
`sealtap-move.conf`, move them away in the same way. Never remove
`/etc/sealtap` or `/var/lib/sealtap`: they have the live config, the keys and
the audit log.

An old role can also make the user `nodkey` again, with another user ID.
sealtap does not use it, but `--back` refuses to start as long as it is
there. Start sealtap first, as above: that takes back its files in
`/var/lib/sealtap`. Then look at what this user has, and remove it, as root:

```sh
ps -u nodkey
find / -xdev -user nodkey
userdel nodkey
```

Never use `userdel -r` here. The home directory of this user is
`/var/lib/nodkey`, a link to the live files. If `getent group nodkey` still
prints a line, run `groupdel nodkey` too.

#### A broker host with pullgate

A script of the pullgate recipe moves a broker host whose broker config, and
maybe its host settings, come from git with this recipe. You run it once, as
root. It needs no tap. Before you run it:

1. The host must have nodkey 0.15.1. Update it as always, with a commit that
   sets `nodkey_version: "0.15.1"`, and a tap. Its broker must run:
   `systemctl is-active nodkey`.
2. Do you have a playbook of your own that writes files of nodkey or of
   pullgate on this host? Then read
   [A playbook of your own](#a-playbook-of-your-own) first.
3. Answer or skip the open questions of both instances, and merge nothing
   into their two repos until the script says `DONE`.
4. pullgate must find `gh` without `--gh PATH`: at `/usr/bin/gh`, or as the
   copy that its own `install.sh` keeps. The first look says when it does not.
5. Both instances must have `mode = "ask"` in `/etc/pullgate/NAME.toml`, or no
   `mode`, which means the same: pullgate writes this mode with the new recipe.
   If you use another mode, write it there again after `DONE`.

**First look.** This gets the recipe of sealtap, looks at the host, and
changes nothing on it:

```sh
pullgate recipe fetch https://github.com/code6x/sealtap/releases/download/v0.16.0/sealtap_0.16.0_pullgate.tar.gz &&
  /usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh --check
```

pullgate checks the SHA-256 and the build attestation of the recipe before the
script is on the host. The script shows the pullgate instances that it found,
what the move does, and at the end one line that begins with `READY` or
`STOPPED`. Are these the right instances? If one is missing or wrong, or the
script is not sure, it says so, and you give the names by hand, here and to
the move. The kind is needed only when pullgate has no record of it:

```sh
/usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh --check NAME=broker NAME=host
```

**Then move the host:**

```sh
/usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh
```

It is safe to run it again: it goes on where it stopped, and changes nothing
on a host that is moved already.

**What it runs.** Only commands of pullgate and sealtap. The checked recipe
gets the Ansible recipe with the same checks as at each update. The
`install.sh` in it installs sealtap, when this version is not installed yet,
and checks it too. So it installs nothing that was not checked. Then
`sealtap setup move` moves the host, and one command gives both instances the
new recipe:

```sh
pullgate bootstrap --add --recipe URL --replace-config \
  --instance nodkey-broker --recipe-instance sealtap-broker --repo CONFIG_REPO \
  --instance nodkey-host --recipe-instance sealtap-host --repo HOST_REPO
```

It runs the setup of both instances first. Only when both pass, it writes
their configs. The instances keep their names, their repos, their deploy
keys, their approvers and what they applied last.

**What you see.** The lines of the three steps, and at the end one line that
begins with `DONE` or `STOPPED`. The phone gets the message of the new
broker that it started. No client can get a secret between the stop of the
old broker and the start of the new one
([The broker host](#the-broker-host) says how long). The grants of an
"Approve N min" tap end. When the git host does not answer in step 3, pullgate
waits up to 30 minutes for each instance, and asks for a deploy key that is
there already; sealtap runs meanwhile.

**If the connection dies**, nothing happens to the move: systemd runs it, not
your shell. Log in again, and see how far it is:

```sh
tail /root/sealtap-move-host.log
```

When the last line does not begin with `DONE` or `STOPPED`, run the same
command again. While the move runs, that only shows the rest of its lines.
When it does not run any more, such as after a restart of the machine, it
goes on.

**If the line with `DONE` names a problem**, the host is moved, and both
instances have the new recipe. A problem that `sealtap doctor broker` names
can be from before the move, such as a swap that is not encrypted. pullgate
had no problem before the move. The lines above say how to fix each one.

**If it says `STOPPED`:**

| it stopped in | what runs now | what to do |
|---|---|---|
| `--check` | what ran before: it changes nothing | do what the line says, run the same command again |
| step 1, first run | nodkey, and pullgate as before | fix what it says, run the same command again |
| step 1, when an earlier run began the move | what the line says; maybe no broker | run `sealtap setup move`, then the same command again; or [go back](#going-back) |
| step 2, `cannot pause`, or `is broken` | what the line says; maybe pullgate is paused | do what the line says. When the move began, leave no instance resumed before the script says `DONE`: its old recipe does not know the move |
| step 2, `the move did not begin` | nodkey, and pullgate as before | fix what it says, run the same command again |
| step 2, `the move is not done` | maybe no broker | do what the lines above it say, run the same command again; or [go back](#going-back) |
| step 3 | sealtap; pullgate is paused, maybe with the new recipe | fix what it says, or wait until GitHub or the git host answers; then run the same command again; or [go back](#going-back) |
| any step, `the run ended in the middle` | maybe no broker | run the same command again; or [go back](#going-back) |

**If the move does not begin because of an open line of the audit log**, and
you know why the line does not match, such as a power cut, run the move by
hand with the head of this line ([The broker host](#the-broker-host)). Then
run `move-host.sh` again: it goes on with step 3. The last line needs
sealtap. `move-host.sh` without `--check` installs it before it stops, so run
that once first.

```sh
pullgate status nodkey-broker --pause
pullgate status nodkey-host --pause
sealtap setup move --accept-open SEQ:HASH
```

**After `DONE`:**

1. Change the version in `host.yml`, with nothing else in this commit, and tap
   Apply. Until then, `host.yml` names an older version than the installed
   one, and each commit of this repo is refused:

   ```yaml
   nodkey_version: "0.16.0"
   ```

   The old key names go on to work, and so do the old paths, such as
   `nodkey_broker_config: /etc/nodkey/broker.toml`. Change `nodkey_` to
   `sealtap_` in all keys in a later commit, when you are sure that you will
   not go back: the recipe of nodkey refuses the new names.
2. The config repo needs no change. Leave `known_hosts` and `audit_log` in
   `broker.toml` as they are, with the old paths: the links of the move lead to
   the files, and a commit may not change these two lines. If you want the new
   paths, change them in the live file and in the repo in the same way, as in
   [What stays a step on the host](#what-stays-a-step-on-the-host).
   A new path of a store has a price: when the file of a `sops` store, or
   the program, an argument or the token file of a `command` store, gets
   another path in `broker.toml`, all standing and scheduled grants for the
   secrets of this store end, also when it is the same file. The same is true
   for the grants of an SSH key, when its `file` gets another path. Such a
   change is one from `/etc/nodkey/secrets.yaml` to
   `/etc/sealtap/secrets.yaml`. Make it when you can approve these grants
   again.
3. Change the CI of the two repos to the release files of sealtap, if it uses
   the ones of nodkey.

#### A playbook of your own

These are the cases where a tool of your own, outside of our role and our
recipe, writes files on the broker host. Stop it before the move, such as its
timer, and start it again only with the changes.

**It writes a drop-in** such as `/etc/systemd/system/nodkey.service.d/local.conf`,
or restarts `nodkey.service`. The move renames the drop-in that is there, and
changes the names in it. After the move, your tool must write
`/etc/systemd/system/sealtap.service.d/local.conf`, with `/etc/sealtap` and
`/var/lib/sealtap`, and must restart `sealtap.service`. In this order:

1. Stop the tool.
2. Move the host.
3. Look at the new file, and make your tool write the same one:
   `cat /etc/systemd/system/sealtap.service.d/local.conf`.
4. Start the tool again.

If it runs with the old names after the move, it writes a drop-in for a unit
that is masked, so your change does nothing. Remove this file again: `--back`
refuses files that it does not know.

**It writes the config of the pullgate listener**,
`/etc/pullgate/listener.toml`. pullgate keeps a record of this file, and
`pullgate bootstrap --add` refuses to work when the file is another one. The
script sees this before it changes anything, also with `--check`: `pullgate
doctor` says `bootstrap drift`. First, before the move, check that every line of
the file is yours. Then run this as root, in a terminal, and answer it
(pullgate 0.16.0 or newer):

```sh
pullgate listener accept
```

The move does not change what your tool writes there. The script adds no
instance, so the list of instances stays.

**It runs our role of nodkey** in a play. Change the path of the role and the
names of its settings, and set `sealtap_move: true` for one run, or move the host
by hand: [contrib/ansible/README.md](../contrib/ansible/README.md#from-the-role-of-nodkey).

#### Going back

On an agent machine and on a broker host without pullgate, also in the middle
of a move, run this as root:

```sh
sealtap setup move --back
```

It puts every name and every old file back. On the broker host, it stops
sealtap first, and starts the broker of nodkey at the end. The audit log
goes on, with the entries that sealtap wrote. When something stands in the
way, the command says so before it stops sealtap.

It also refuses when systemd shows other settings for the unit than before the
move. If no file changed, a package did it: a new version of libseccomp can
change `SystemCallFilter=`. Install the version from before the move again,
run `systemctl daemon-reexec`, and then `--back`. Or stay with sealtap, which
works as before.

If you changed the unit, a drop-in or their modes after the move, that stands
in the way too: `--back` would lose the change. It names each such file.
Copy the file to another place, and run the command that the text has, which
puts the file of the move back. Do the same with a new drop-in: move it
away. After `--back`, write your change into the unit of nodkey, with the old
names. A change in `broker.toml` stays, and needs nothing, but `audit_log`
must be the same file as before.

It also refuses after an update to a newer sealtap than the one that made the
move: nodkey may not know what that one wrote, and then all grants end.
With 0.16.x, the grants stay. Only a grant for a secret of a `command`
store that you approved after the move ends.

**Go back when the firewall uses the new names.** The command also refuses when
something loads the firewall rules from `/etc/sealtap` at boot. After the way
back, this folder is gone, and the port would be open after a restart. So give
it the old names first. The rules stay loaded all the time.

First look whether the saved rules are right. Without a file
`/etc/sealtap/firewall.nft`, there is nothing to look at: go on with the next
part. The commands below load the file
`/etc/sealtap/firewall.nft` in place of the loaded rules. So an old port in it
would open the port of the broker that runs. Run this as root:

```sh
sealtap setup broker --check
nft list table inet sealtap
cat /etc/sealtap/firewall.nft
```

The loaded table can also have the name `inet nodkey`. Go on only when the file
has the port of the broker that runs, and the same port and addresses as the
table. The step `firewall` can still name a second unit, the start at boot, or
rules of your own. Do not run the setup for that now: it would make a new unit
that stands in the way.

When the unit `sealtap-firewall.service` is there, `sealtap setup broker` made
it after the move. As root, make the unit of nodkey from it, and move it away.
Each command runs only when the one before it worked, and none writes over a
file that is there:

```sh
cd /etc/systemd/system &&
  test -f sealtap-firewall.service &&
  test ! -e nodkey-firewall.service &&
  test ! -e /root/sealtap-firewall.service &&
  sed s/sealtap/nodkey/g sealtap-firewall.service >nodkey-firewall.service &&
  systemctl daemon-reload &&
  systemctl enable --now nodkey-firewall &&
  systemctl disable --now sealtap-firewall &&
  mv -n sealtap-firewall.service /root/ &&
  systemctl daemon-reload
```

When a `test` line stops them, nothing is printed: a file is there already. Look
at it first. When it is the `nodkey-firewall.service` of nodkey, leave out its
`test` line and the line with `sed`. When `systemctl cat sealtap-firewall` shows
another folder or a drop-in, the setup did not make this: change it by hand in
the same way. When you removed the firewall and only this unit is left, remove
it and run `systemctl daemon-reload`: then the way back needs no more.

When `nftables.service` loads the rules, `systemctl cat nftables` shows in
`ExecStart=` which file it loads: `/etc/nftables.conf`, or on Fedora
`/etc/sysconfig/nftables.conf`. Write `/etc/nodkey/` in place of `/etc/sealtap/`
into this file, and into `ExecStart=` if it is there. It is the same folder, now
and after the way back. Look that `nft -c -f` with this file prints no error.
After a change of the unit, run `systemctl daemon-reload`. When the command
cannot find the file in `ExecStart=`, or cannot read it, such as when there is
no `/etc/nftables.conf`, look yourself that nothing there names
`/etc/sealtap/`. Then run `systemctl disable nftables`, go back, and run
`systemctl enable nftables`. This stops nothing, and the rules stay loaded.

Then run `sealtap setup move --back` again. A table with the name `inet
sealtap` goes on to work, but `nodkey setup broker --check` does not know this
name. [Section 9](#a-firewall-for-the-broker-port) says how to change it.

**When the broker of nodkey does not start at the end**, read
`journalctl -u nodkey -b`, repair its config or its unit, run
`systemctl daemon-reload`, and then `sealtap setup move --back` again. If it
does not take your repair, start the broker yourself, as root: all but this
start is undone then. But when the text says that the firewall rules are not
loaded, or that nobody knows it, correct that first: this command does not look
at them.

```sh
systemctl enable --now nodkey.service
```

When it runs well, remove `/var/lib/sealtap-move`, and the way back is done.

**On an agent machine**, the command restarts nothing. If `sealtap ssh-agent`
runs with the unit of the Ansible role, run this after it, as the user of the
agent:

```sh
systemctl --user stop sealtap-ssh-agent
systemctl --user daemon-reload
systemctl --user start nodkey-ssh-agent
```

With a unit of your own in the home directory, disable the new one and enable
the old one, as the user of the agent:

```sh
systemctl --user disable --now sealtap-ssh-agent
systemctl --user daemon-reload
systemctl --user enable --now nodkey-ssh-agent
```

nodkey reads only `~/.config/nodkey`. If you renamed this folder to
`~/.config/sealtap`, rename it back, with the paths in the files.

**On a broker host with pullgate**, pullgate must go back too. Run this command
as root, and not the first one of this part. It works after `DONE`, in the
middle of a move, and after a way back that stopped:

```sh
/usr/local/lib/pullgate/recipes/code6x/sealtap/0.16.0/move-host.sh --back
```

If you gave the move the names of the instances by hand, give them here too.
The script gets the recipe of nodkey, with the checks of pullgate, before it
stops anything. Then it pauses the instances, runs `sealtap setup move
--back`, gives the instances the recipe of nodkey again, and resumes them. It
goes on when the connection dies, and its last line begins with `DONE` or
`STOPPED`, as with the move. It waits for the git host in step 3 as the move
does, and nodkey runs meanwhile. After `STOPPED`, do what the line says, and run
the same command again: it goes on. The line says which broker runs.

What you must do with the two repos:

- **`broker.toml`** needs no change when it still has the old paths. If you
  changed one to `/etc/sealtap` or `/var/lib/sealtap`, the script names the
  line, and stops before it stops sealtap. Put the old path back with a commit
  and a tap, and run the script again. For `known_hosts` and `audit_log`,
  change the live file and the repo in the same way.
- **`host.yml`** must have `nodkey_version: "0.15.1"` again, and the old names
  of the keys, if you changed them. Do that after `DONE`, in the next commit.
  The instance does not ask again for a commit that is applied. It may ask
  for one that is not applied yet and still has 0.16.0: skip it. An Apply
  would fail, because nodkey has no such version.

**When the script cannot get the recipe of nodkey**, such as when GitHub does
not answer, and you cannot wait, bring back the broker by hand:

```sh
pullgate status nodkey-broker --pause
pullgate status nodkey-host --pause
sealtap setup move --back
```

Leave the instances paused, and run the script with `--back` later. It does
the rest. Do the same when you had to start the broker of nodkey yourself, as
above.

When you are sure that you will not go back, you may remove
`/var/lib/sealtap-move`, with the old program and the old unit in it. Leave
the links and the mask: your scripts, `broker.toml` and the pullgate config
can still name the old paths.

### New versions of bws and bw

Install them in the same way as the first time
([section 5](#where-bws-and-bw-come-from)): from the official release,
checked, owned by root. Then check that the next request for a secret
works. The login of bw stays in the home directory of the store.

The 1Password SDK and the Infisical SDK are part of the `sealtap` binary,
so they change with sealtap
([A new version of sealtap](#a-new-version-of-sealtap)).

### A new TLS key for the broker

Make a new key and its credential as in
[section 3](#the-tls-key-of-the-broker), and restart the broker. Then
put the new pin into `broker_pin` on each client, and restart
`sealtap ssh-agent` there. Until then, the clients refuse the broker.

### A new key for a client, or a client that must go

To give a client a new key, make it with `sealtap keygen` in a new file,
put its pin into the `[client.NAME]` section, run `sealtap broker reload`
as root, and
change `tls_key` in the client config. Remove the old key file. Restart
`sealtap ssh-agent` too: it reads the config and the key only when it
starts.

To block a client, for example after a strange request, remove its
`[client.NAME]` section, and its name from every `clients` list, and
run `sealtap broker reload` as root. Its key no longer works, also on a
connection that is open, and its grants end. The grants of the other
clients stay.

### A new bot token

Make a new token with `/revoke` in BotFather. If BotFather says the bot
is invalid, send its user name with the `@`, for example
`@my_sealtap_bot`, or use `/mybots`, choose the bot, then **API Token**,
then **Revoke current token**. Then make the credential again as in
[section 4](#4-the-telegram-bot), and restart the broker. With the
pullgate recipe, you can do this with a commit instead
([Credentials from the config repo](#credentials-from-the-config-repo)). Do this
at once when the token may have leaked. When Telegram no longer takes
the old token, the broker stops with exit code 77, and systemd does not
start it again until you do.

### A new 1Password token

The permissions of a service account cannot change. So for a new token,
or a change of vault or permission, make a new service account first, with
`read_items` only, on the sealtap vault only, and with an expiry. Make the
credential `op-token` again, restart the broker, check that the next
request works, and then delete the old service account in 1Password. Put
the date of the expiry in your calendar: after it, every request for the
store is denied.

### A new Infisical client secret

Make a new client secret for the machine identity in Infisical, with a
TTL. Make the credential `infisical-secret` again, restart the broker,
check that the next request works, and then delete the old client secret
in Infisical. Put the date of the TTL in your calendar: after it, every
request for the store is denied.

### A new bws token or bw master password

For bws, make a new access token for the machine account, make the
credential again, restart the broker, and then revoke the old token in
Secrets Manager.

For bw, change the master password of the separate account, make the
credential again, and restart the broker. If bw is logged out after the
change, log in again as in [section 5](#bw-a-separate-bitwarden-account),
step 5.

### A new SSH key

Make a new key and its credential as in
[section 6](#the-ssh-keys-of-the-broker), with a new name, such as
`ssh-deploy-2`, or with the Ansible role, add the name `deploy-2` to
`sealtap_ssh_keys`. Add its public key to the target hosts. Change `file`
of the `[key.NAME]` section and the `LoadCredentialEncrypted=` line of
the unit. Then run `systemctl daemon-reload`, so that systemd reads the
changed unit, and restart the broker. At the end, remove the old public
key from the target hosts.

## 14. When something does not work

First run `sealtap doctor` on the agent machine, as the user of the agent,
and `sudo sealtap doctor broker` on the broker host. They only read: they
change nothing and show no secret value. Each check prints one line. A
check that fails says what is wrong, why it matters, how to fix it, and
which part of the docs to read. A check is `skip` when one that it needs
failed. The exit code is 0 only when every check is `ok`. For a script,
add `--json`. On a machine with no access to GitHub, add `--offline` to
`sealtap doctor`.

```
$ sealtap doctor
ok   version: sealtap 0.17.0; the newest release
ok   config: /home/agent/.config/sealtap/client.toml
FAIL broker: cannot connect to the broker at 192.0.2.10:7743: connect: connection refused
     why: sealtap run, ssh-agent, ssh-grant and preapprove need the broker
     fix: check that the broker runs (systemctl status sealtap on the broker host, or nodkey for a broker with the old name), broker and broker_pin in the client config, and that the pin of this client's TLS key is in the broker config
     see: docs/setup.md section 14
skip broker version: needs broker
ok   ssh: OpenSSH 9.6
ok   ssh agent: the socket of sealtap ssh-agent
```

The broker logs each problem in the journal: `journalctl -u sealtap`. An
error names the file, the section or the key, never a secret value.

| what you see | what it means, and what to do |
|---|---|
| The broker stopped with exit code 76, and an alert says that another program reads the updates of the bot. | Another program polls with the bot token, or a webhook is set. The token may be stolen. Make a new token ([section 13](#a-new-bot-token)), then start the broker. Right after a restart, see [section 13](#a-new-version-of-sealtap). |
| The broker stopped with exit code 77. | Telegram does not take the bot token, such as after `/revoke`. Make the credential with the new token, then start the broker. |
| The installer or `sealtap update` ends with `nothing was installed (exit 1)`. | The last line says which step failed. After a network error, try again later. After a failed SHA-256, attestation or version check, do not install that release in another way: someone may have changed it. Report it ([SECURITY.md](../SECURITY.md)). |
| The installer or `sealtap update` cannot download: a TLS or certificate error, behind a proxy. | The installer removes `SSL_CERT_FILE`, `SSL_CERT_DIR` and `CURL_CA_BUNDLE`, so curl and gh trust only the certificates of the system. If the proxy inspects TLS, put its CA into the system store: on Debian, copy it to `/usr/local/share/ca-certificates/NAME.crt` and run `update-ca-certificates`. Then every program on the host trusts the proxy with its TLS traffic: on the broker host, that includes the calls to Telegram, which hold the bot token. `sealtap update` passes on only `HTTPS_PROXY`, `https_proxy`, `NO_PROXY` and `no_proxy`, not `ALL_PROXY` or `all_proxy`: gh does not read these. Set `HTTPS_PROXY`. |
| The installer says that `group or others can write to` a directory or a file, or that a path `is owned by user`. | As root, the installer runs programs from these places, so only root may be able to change them, and each directory above them. Fix the owner or the mode, such as with `chmod go-w /usr/local/bin`, or choose another place with `--bin-dir`, `--gh` or `TMPDIR`. `sealtap update` does not pass `TMPDIR` on and always uses `/tmp`: to use another `TMPDIR`, run `install.sh` as root. A Debian system that was set up long ago may still have `/usr/local/bin` writable by the group `staff`. |
| systemd does not start the broker: `systemctl status sealtap` shows `status=243/CREDENTIALS`. | systemd cannot decrypt a credential, so the broker does not run, and nothing is handed out. Check that each file of a `LoadCredentialEncrypted=` line is there, and was made with that name. After a firmware update or a change of the Secure Boot settings, the TPM2 chip may refuse credentials that are bound to PCR 7 ([section 3](#encrypted-credentials)). If you did not update the firmware or change Secure Boot, find out why first: someone may have changed how the machine starts. Then make each credential again, as in [section 13](#13-upgrades-and-key-changes): a new TLS key (and its pin on each client), the bot token, a new `bws` token, the `bw` master password, and new SSH keys. |
| The journal says that the bot may not send to this chat. | You did not tap **Start** in the chat with the bot, or you blocked it. |
| The client prints `sealtap: warning: ...` with the versions of this machine and the broker. | They run different versions of sealtap. Update the older side, as the line says ([section 13](#a-new-version-of-sealtap), and for a side that runs nodkey [From nodkey to sealtap](#from-nodkey-to-sealtap)). Requests can fail until then, for example with `the answer of the broker is not valid`. |
| A silent notice says that a client runs another version of sealtap, or sent no version. | Update sealtap on the older side, as the notice says ([section 13](#a-new-version-of-sealtap), and for a side that runs nodkey [From nodkey to sealtap](#from-nodkey-to-sealtap)). The broker sends one such notice for each client in each start, rarely more than one, and the journal has a line about it. |
| `a store could not start` | The broker runs without that store, denies requests for its secrets, and tries again with each request. The error names the store and the step. For bw: check the login ([section 5](#bw-a-separate-bitwarden-account)). For bw, the error ends with the check `env -i -C HOME HOME=HOME PATH=PATH PROGRAM status`: run it as the broker's user, never `bw unlock`, `bw lock` or `bw logout`. For bws, it points to section 5: the token goes in the environment, never in an argument. |
| The broker does not start, and the error says `unknown key ... the key may be from a newer release`. | The config has a key that this sealtap does not know. It is a typo, or the key is from a newer release ([section 13](#a-new-version-of-sealtap)). The error names the version that runs. |
| The client says `warning: SEALTAP_CONFIG and its old name NODKEY_CONFIG name two client configs`. | It uses the file of `SEALTAP_CONFIG`. If that is the right one, unset `NODKEY_CONFIG`; if not, unset `SEALTAP_CONFIG`, or give `--config FILE`. Inside a command of `sealtap run`, `NODKEY_CONFIG` has the config of that `sealtap run`, so the line is normal there when your script sets its own `SEALTAP_CONFIG` ([section 11](#one-machine-two-brokers)). |
| `sealtap ssh-agent` says that it `does not listen on` the socket of nodkey. | Its own socket works. An ssh with the old path in `SSH_AUTH_SOCK` does not reach it. The line says why: most often a `nodkey ssh-agent` still runs. Stop it, and restart `sealtap ssh-agent` ([section 13](#from-nodkey-to-sealtap)). |
| The client says `config: ... no such file or directory` and points to section 11 (exit 69). | There is no client config. Make it as in [section 11](#11-a-client-on-the-agent-machine). |
| A command prints one line that ends with `see "sealtap CMD --help" (exit 64)`. | You used the command wrongly. The line says how. Run `sealtap CMD --help` for the usage. |
| The broker refuses a file: the owner, the mode, or a directory that group or others can write to. | The broker checks every file that it reads, and every directory on the way ([DESIGN.md section 14](../DESIGN.md#14-configuration)). Fix the owner or the mode that the error names. |
| `cannot listen on ...` | The `listen` address is not on the broker host yet, such as before the VPN is up. systemd tries again every 5 seconds. |
| The client says `the broker's TLS key is not the pinned key` (exit 69). | `broker_pin` in the client config is not the pin of the broker's key. The broker logs its pin at each start. |
| The client says that the broker `refused the TLS connection` (exit 69). | The broker does not know the key of this client. The broker logs `refused a client key that no [client.*] section pins`, with the pin. Put the pin into a `[client.NAME]` section and run `sealtap broker reload` as root, or pair the machine with `sealtap broker pair NAME` ([section 11](#11-a-client-on-the-agent-machine)). |
| The client says `cannot connect to the broker` (exit 69). | Check the address in the client config, the firewall, and that the broker runs. |
| The client says `the broker answered 503 Service Unavailable` (exit 69). | The broker could not finish the request: Telegram, a store or the audit log failed, or the broker was starting or stopping. Its journal says why: the error says `journalctl -u sealtap`. |
| The client says `denied` or `denied by a limit of the broker` (exit 77) at once, without a message. | A check or a limit denied the request: a secret or key that this client may not use, or the pause of 60 seconds after a Deny. The journal of the broker says which. |
| The client says `denied: not approved in time; tell the approver before you ask again` (exit 77). | The request waited, but did not get its approval before its time was over (`timeout`, and `ssh_timeout` for SSH logins). In rare cases, the time was over before the message went out. Tell the approver that a message comes, then run the command again. If no message was on the phone, check its notifications. |
| ssh asks for a password, or says `agent refused operation`. | `sealtap ssh-agent` prints why. Check `SSH_AUTH_SOCK`, that the host is in the broker's `known_hosts`, and that ssh does not use a host certificate ([section 11](#ssh-sealtap-ssh-agent)). |
