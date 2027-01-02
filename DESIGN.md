# sealtap design

Status: accepted for version 1 on 2026-10-12.

sealtap lets an AI coding agent use a secret or an SSH key only after a
person approves that one request on a phone. The secret goes to the one
command that the agent runs, not to the agent.

The keys and the access to the secret stores live on a trusted machine. The
agent never holds them. A secret value goes only into the environment of
one approved command, or into a private file in memory for it, and sealtap never puts it into the agent's chat. The
agent writes that command, so a bad command can still print or send the
value, and the agent can read it from the command's environment while it
runs ([THREAT-MODEL.md section 5](THREAT-MODEL.md#5-what-sealtap-does-not-promise)).

When the agent needs a secret or a key, it asks. The person gets a
Telegram message with buttons. Nothing happens until the person taps
**Approve**. No answer means **no**.

This file says how version 1 works. [THREAT-MODEL.md](THREAT-MODEL.md) says
what it protects against, and what it does not.

## 1. Words

| word | meaning |
|---|---|
| agent | An AI coding agent, for example Claude Code. |
| agent machine | The machine where the agent runs. We do not trust it. The agent may be effectively root there, for example through the `docker` group. |
| broker | The `sealtap broker` daemon. It runs on a trusted, always-on machine that is not the agent machine. It holds the SSH keys and the secret-store access. |
| client | The `sealtap` command on the agent machine: `sealtap run`, `sealtap ssh-agent` and `sealtap ssh-grant`. |
| approver | The person who taps the buttons. Version 1 has exactly one. |
| request | One ask: a set of secrets for one command, one SSH signature, or one SSH pre-approval. |
| grant | A short permission. It comes from an "Approve N min" tap. |
| rule | The setting per secret or key: always ask, ask with a time window, or never ask. |
| store | Where secret values live: Bitwarden Secrets Manager (`bws`), the Bitwarden Password Manager (`bw`) a vault of 1Password (`1password`), a project of Infisical (`infisical`), a file encrypted with sops (`sops`) or a program of the owner's choice (`command`). |
| verified | Shown in a message and checked by the broker. The agent cannot fake it. |
| claimed | Shown in a message but sent by the client. The agent can write anything there. |

## 2. Goals

1. A command the agent runs gets a secret, and the agent gets an SSH
   signature, only when the approver tapped **Approve** for that request,
   or a grant or a rule the approver wrote allows it.
2. An SSH private key never leaves the broker. The broker signs; the client
   only forwards.
3. sealtap never prints a secret value. A value goes only into the
   environment of the one command that asked for it, or, with
   `--secret-file`, into a private file in memory for that command.
4. Each message shows what the broker checked (verified) apart from what the
   agent says (claimed).
5. Plain `ssh`, `git` and Ansible work through `sealtap ssh-agent` with no
   changes, only `SSH_AUTH_SOCK`.
6. Every request and every decision goes into an audit log. The broker only
   appends to it. Each entry holds the hash of the entry before it.
7. Fail closed. An error, a timeout, a restart or an unclear answer all mean
   **deny**. A restart still ends every waiting request, every grant from an
   "Approve N min" tap and every one-use login pre-approval. Only standing
   grants and scheduled grants are open again, rebuilt only from the audit
   log (section 8, "Grants after a restart").

## 3. Not in version 1

- A passkey web page, a phone app.
- An HTTP proxy that injects credentials.
- An MCP server.
- Windows, and the broker on macOS. The client runs on macOS too
  ([section 22](#22-the-client-on-macos) says what each system can do).
- Signing anything that is not an SSH login (for example git commit signing).
- SSH agent forwarding.
- SSH clients that do not send `session-bind@openssh.com` (OpenSSH older
  than 8.9, Paramiko, Go's own SSH client).
- SSH certificates, for hosts and for users. The broker's `known_hosts`
  holds plain host keys, and the broker signs only with plain keys.
- Keys in hardware (TPM or YubiKey) through an upstream agent.
- Masking a value in another form in the command's output, such as in
  base64 or split between stdout and stderr (`sealtap run` masks it only
  as it is, section 5).
- A pseudo-terminal for a masked command. On a terminal, `sealtap run`
  does not mask by default (section 5).
- Telegram and ntfy on one broker at once, and more than one approver on
  ntfy (an ntfy tap does not say who tapped). More than one Telegram
  approver is built (section 7, "More than one approver"), and so are
  approvers for each `[access.*]` block (section 7, "Approvers of a
  block"). N of M approvals (more than one tap for one part) are not.

Each of these can become a GitHub issue later.

## 4. The parts

```
 agent machine (not trusted)                trusted machine
┌────────────────────────────┐            ┌──────────────────────────────┐
│ agent                       │            │ sealtap broker               │
│  ├─ sealtap run ... -- cmd  │  mTLS      │  ├─ SSH private keys (memory) │
│  └─ ssh / git / ansible     │ ─────────▶ │  ├─ runs bws / bw             │
│       │ SSH_AUTH_SOCK       │            │  ├─ audit log                 │
│       ▼                     │            │  └─ Telegram or ntfy ────────┼──▶ Telegram or ntfy ──▶ phone
│  sealtap ssh-agent          │            │                              │
└────────────────────────────┘            └──────────────────────────────┘
```

One static Go binary holds all parts. The subcommand picks the role:

| command | runs on | job |
|---|---|---|
| `sealtap broker` | trusted machine | The daemon. |
| `sealtap run` | agent machine | Get secrets, then start one command with them. |
| `sealtap ssh-agent` | agent machine | Serve an SSH agent socket. Send each signature request to the broker. |
| `sealtap ssh-grant` | agent machine | Ask once for SSH logins to a list of hosts for N minutes (see [decision 4](#13-decision-4-ssh-approval-scope)). |
| `sealtap try` | one machine | A trial with fake secrets and approval in its own terminal, for a first look. It is not a setup (section 15). |
| `sealtap keygen` | both | Make a TLS key pair for the broker or a client. Print its pin. |
| `sealtap audit verify` | trusted machine | Check the hash chain of an audit log. |
| `sealtap update` | both, as root | Install a release in place of this binary, with the install script that is built into it (section 18). |
| `sealtap setup broker` | trusted machine, as root | Make what is missing of the setup, or with `--check` only look (section 15). |
| `sealtap setup move` | both, as root | Move a machine from nodkey, the name of sealtap up to 0.15.x, to sealtap, once (section 15, "The move from nodkey"). |
| `sealtap doctor` | both | Check the setup, read only, and say how to fix what is wrong (section 15). |
| `sealtap version` | both | Print the version. On a terminal, also say if a newer release is out. |
| `sealtap agent-browser-plugin` | agent machine | The credential plugin of agent-browser. agent-browser runs it; a person does not (section 21.10). |

`sealtap try` runs the real broker parts on `127.0.0.1` of one machine,
but with its own approver (the terminal) and its own store (three fake
values). Both live only in the code of `sealtap try`. `sealtap broker`
cannot use them: no flag, config key or variable turns them on
(THREAT-MODEL.md, T38).

Inside the broker, the approver and the stores sit behind small Go
interfaces. There are two approvers, Telegram and ntfy (section 7), and
six stores (`bws`, `bw`, `1password`, `infisical`, `sops`, `command`). A broker uses one approver: its
config has `[telegram]` or `[ntfy]` (section 14). With `[telegram]`, that
one approver can send each request to up to 10 people (section 7, "More
than one approver"). Others can be added later without changing the rest.

Dependencies are kept small on purpose: the Go standard library,
`golang.org/x/crypto` (`ssh`, `ssh/agent`) and one TOML parser. The
Telegram client is our own small HTTP code. We do not link the Bitwarden
SDK; its license is not a standard open-source license. The ntfy client is
our own small HTTP code too. We run the `bws`
and `bw` programs instead. We do not link sops either: the broker runs the
`sops` program (issue #26).

The `1password` store is the one exception, and it is the owner's choice
(issue #126). The broker links the official 1Password Go SDK,
`github.com/1password/onepassword-sdk-go` v0.4.1 (MIT license). Its cost:

- **Size.** The SDK carries a prebuilt WebAssembly core of about 9.5 MB.
  It runs inside the broker with wazero and Extism. The binary grew from
  15,223,920 to 33,967,096 bytes (Go 1.27.1, linux/amd64). Every client
  carries this too, because sealtap is one binary.
- **A 0.x API.** The SDK may change in a minor version. The store hides it
  behind one small interface (`opItems`, section 17), so a change stays in
  one file. Update it on purpose, never by accident, and read the change
  log first.
- **Foreign code in the broker's process.** The WebAssembly core runs in
  the broker's memory, next to the keys and the tokens. wazero keeps it in
  a sandbox of its own, and the SDK lets the core reach only the hosts of
  1Password: `*.1password.com`, `*.1password.ca`, `*.1password.eu` and
  1Password's own test domains. We trust the SDK and its core (THREAT-MODEL.md,
  section 3). The core makes its requests with Go's HTTP client, so
  `HTTPS_PROXY` applies (checked in the source of Extism's `http_request`
  host function, go-sdk v1.7.1).
- **Names sent out.** The SDK tells 1Password an integration name,
  `sealtap`, and the version of sealtap. This is like the `User-Agent` that
  the check for a newer release sends to GitHub (THREAT-MODEL.md, T34).

The `infisical` store is the second exception, also the owner's choice
(issue #127). The broker links the official Infisical Go SDK,
`github.com/infisical/go-sdk` v0.9.1 (MIT license), and `resty` v2.13.1
for its HTTP code. Its cost:

- **Size.** The binary grew from 26,727,592 to 31,711,336 bytes (+18.7 %;
  `-trimpath -ldflags="-s -w"`). The `go` line of `go.mod` moved to 1.26.10,
  which the SDK needs. The SDK's `packages/util` pulls in 42 more modules
  (the AWS SDK, Google Cloud, gRPC and others) for its other login
  methods, though sealtap uses two calls only.
- **How it is used.** The SDK's client takes no `http.Client` and no
  context, reads the client ID and secret from the environment when they
  are empty, and logs to stderr. So the store calls only its exported
  request functions, `CallUniversalAuthLogin` and `CallRetrieveSecretV3`,
  with its own `resty` client: no retry, no redirect, no log, no cache, no
  refresh goroutine, the context of the call on each request, and a cap of
  1 MiB on each answer. `HTTPS_PROXY` applies.
- **Updates.** Update the SDK on purpose, never by accident. The fallback
  is our own small HTTP code, as for Telegram.
- **Names sent out.** The `User-Agent` is `sealtap/` and the version.

## 5. Flow: secrets for one command

```
sealtap run --secret GH_TOKEN=github-token \
            --reason "publish the release the user asked for" \
            -- gh release create v1.2.0
```

1. The client checks its arguments: 1 to 32 `--secret` options, each
   variable name valid, not on the deny list (see "Variable names that the
   broker refuses" below) and there only once, and the command after `--`.
   It looks for the command in `PATH`, as a shell does, and takes the
   absolute path of the file that it found: a relative path starts from
   the real working directory, not from `$PWD`, and the path is not
   cleaned, so `..` stays and names the same file as for the shell. A
   name without `/` that `PATH` finds only through a relative directory,
   such as `.`, is refused. A program that is a symbolic link shows as the
   link, and the kernel follows the link at `execve`: if the link changes
   while the request waits, its new target runs. Whoever can change the
   link, its directory or the file already controls that program (for
   `/usr/bin`, only root). If the command is not there, or cannot be
   run, the client exits at once (127 or 126, section 15), and nobody is
   asked. Then it reads its config (`~/.config/sealtap/client.toml`, or
   the file of `--config` or `SEALTAP_CONFIG`; section 14, also for the old
   names) and its TLS key, and connects to the broker over mutual
   TLS (see [section 10](#10-decision-1-how-client-and-broker-connect)).
2. The client sends `POST /v1/secrets` (section 10): for each variable, its
   name and the name of the secret, and the command line, the working
   directory and the reason. In the command line, the program is the
   absolute path of step 1, the file that will run, and the arguments are
   as the agent gave them. So a `gh` that `PATH` finds in another
   directory first, such as `node_modules/.bin`, shows as that path. The
   reason comes from `--reason`, or else from the `SEALTAP_REASON`
   environment variable, or its old name `NODKEY_REASON`. Section 10 limits their size: a longer field
   becomes `[hidden: too long]`. The client does not send the local user
   name: no message (section 7) and no audit entry (section 9) has a
   place for it. Before it sends the request, the client marks itself as
   not dumpable (section 16). The request has a deadline of 15 minutes:
   the longest `timeout` of the broker (10 minutes, section 14), and 5
   minutes for the rest, such as the fetch of the values. That is usually
   enough: one fetch takes a few seconds. But a fetch can take up to 130
   seconds when a store is slow (with `bw`, up to 4 runs of 30 seconds,
   section 16), and the broker fetches the secrets one after the other.
   After a late tap, 3 or more such fetches can pass the deadline. Then
   the client exits with 69 after the approval, and the command does not
   run: it fails closed. There is no other time limit on the wait for the
   person. The client sends the request once, on a connection of its own,
   and never again.
3. The broker takes the client name only from the pinned TLS key (section
   10). It refuses a body that is not a valid request (400). Then it checks
   that there are 1 to 32 variables, that each variable name matches
   `[A-Za-z_][A-Za-z0-9_]{0,63}`, is not on the deny list below and is there
   only once, that each secret name exists in the broker config, and that
   this client may use it. If any check fails, the answer is **deny**
   (403), and the audit log gets the request with only the names that
   passed. No message is sent for a name the client may not use, or for a
   variable on the deny list, and no grant or rule covers it. (The client
   checks the variable names too, but only to give a quick error. The
   broker does not trust the client's checks.)
4. The broker makes the claimed text safe (section 7), and checks the rules
   and grants. If a grant or a "never ask" rule covers every name, it skips
   to step 6.
5. Otherwise the broker sends one Telegram message for the whole request and
   waits. See [section 7](#7-approval-messages). First it tells the client
   the short code (`102 Processing`, section 10). The client prints
   `sealtap: waiting for approval (request 7qd2)` to stderr, so a person at
   the terminal can match it with the message on the phone. It takes the
   code only from that answer, and prints it once, only when it has the
   form of a short code. It prints no other header, except the broker's
   version in one warning, when the two versions differ (section 10).
6. On approval, the broker first writes the `request` entry and the
   `decision` (or `grant_used`) entry to the audit log; each one is synced
   to disk. Only then do the grants of an "Approve N min" tap start, and
   only then does the broker get the values: each secret once, from its
   store, by running the store's program (section 16). If one value cannot
   be fetched, the whole request is denied, and no value is sent. So is a
   request with a value longer than 64 KiB, or with values longer than
   1 MiB together: the environment of a command could not hold them.
   Then the broker writes the `secret_sent` entry, and only then sends the
   values back over the same TLS connection. If that entry cannot be
   written, no value is sent. The broker writes the answer by hand into one
   buffer of its own, not with Go's JSON encoder, which would keep a copy
   of the values in a buffer that it uses again. It clears that buffer and
   the values in its memory after the answer, and on every other way out.
7. Only a final `200` whose body passes the strict decoding of section 10
   counts: at most 2 MiB, every field there, and no other field. The
   client checks that the answer has exactly one value for each variable,
   in the order of the request and with the same names, each 1 byte to
   64 KiB and without a NUL byte. Otherwise the command does not run, and
   the client exits with 69. Then the client adds `GH_TOKEN=<value>` to
   its own environment, in place of a variable of the same name (for a
   `--secret-file`, the path of the file with the value; see "Secrets as
   files" below), and runs
   the command: the path of step 1, with the arguments as the agent gave
   them. The command's exit code is the exit code of `sealtap run`. How it
   runs the command depends on the options and on the output:
   - By default, the client masks the output (below), unless its stdout
     and stderr are both a terminal. An agent reads the output of a
     command through a pipe or a file, so its output is masked. On a
     terminal, a person reads the output, and an editor, `ssh`, a prompt
     or colors need the command to own the terminal; so there the client
     replaces itself, as with `--no-mask`. The client checks each with
     the `TCGETS` ioctl, as `isatty` does; `/dev/null` is not a terminal.
   - With `--no-mask`, the client replaces itself with the command
     (`execve`), as before masking was the default. So no sealtap process
     stays in memory with the values. The client never ignores
     `SIGPIPE`: an ignored signal stays ignored after `execve`, so the
     command would run with it ignored.
   - With `--mask`, the client masks the output, also on a terminal.

   Masking changes the bytes of normal output where a value appears. A
   short value, such as `1` or `true`, can break JSON or other output
   that a program reads; use `--no-mask` for such a value.

   To mask, the client does not replace itself. It starts the
   command as its child, with the same environment and stdin, and the
   command's stdout and stderr are pipes to the client. The client writes
   all of the output to its own stdout and stderr, and replaces each
   fetched value in it with `***`, also when a value comes in more than
   one read. It holds back only the end of the output that may still be
   the start of a value, and writes it when the next read shows that it is
   not a value, or when the command ends. Where two values match at one
   place, the longest wins. It masks only whole values, exactly as they
   are: not in base64, not split between stdout and stderr, and not in
   another encoding. A start of a value at the very end of the output, and
   the rest of a value that overlaps a value before it, are shown as they
   are. It waits until the command has ended and the pipes are closed (a
   process that the command left behind may keep them open), then exits
   with the command's exit code. When stdout or stderr of the client is
   closed, the client closes the pipe from the command, so the command
   gets `SIGPIPE` on its next write; a command that still exits with 0
   gives 1. When the command dies of `SIGINT`, `SIGTERM`, `SIGHUP` or
   `SIGKILL`, the client ends itself with the same signal. For another
   signal, it exits with 128 and the number of the signal, such as 139
   for `SIGSEGV`. While the command runs, the client stays not dumpable
   and holds the values. It passes `SIGTERM` and `SIGHUP` on to the
   command, and catches `SIGINT` and `SIGQUIT` without passing them on,
   because a terminal sends them to the command too. Once the command has
   ended, these signals end the client again. The command sees pipes, not
   a terminal, so some programs print without colors or buffer their
   output.

   **What the command gets** (#191). In both forms it gets the same
   argument list, the same environment with the fetched values, and the
   same working directory.
   - **`execve` (`--no-mask`, or stdout and stderr both a terminal):**
     the command replaces sealtap in the same process. Its process ID is
     the one that `sealtap run` had, and its parent is the caller of
     `sealtap run`. It gets every file descriptor of sealtap that is not
     close-on-exec: stdin, stdout, stderr, each descriptor that
     sealtap inherited, and the file of each `--secret-file` ("Secrets as
     files" below). Every signal goes to the command; its exit code
     or its signal is the end of the run.
   - **Masked (the default when stdout or stderr is not a terminal, or
     `--mask`):** the command is a child of sealtap. Its parent is a
     process named `sealtap` (the name in `/proc/PID/stat`), whose parent
     is the caller. sealtap is not dumpable, so another process of the
     same user without `CAP_SYS_PTRACE` cannot read its `/proc/PID/exe`
     or its environment (root can). The command gets
     sealtap's stdin; its stdout and stderr are two pipes to sealtap. It is
     in the same process group and session as sealtap. sealtap makes no
     other file descriptor for it, except the file of each
     `--secret-file`, but it does not close inherited ones:
     Go closes only close-on-exec descriptors, so a descriptor that the
     caller passed to `sealtap run` (such as fd 3) reaches the command
     too. sealtap passes `SIGTERM` and `SIGHUP` on; it catches `SIGINT`
     and `SIGQUIT` and does not pass them on (a terminal sends them to
     the whole process group). It passes no other signal on. The Go
     runtime catches most of them and does nothing, so `SIGUSR1`,
     `SIGUSR2` or `SIGALRM` reach neither sealtap nor the command.
     `SIGSTOP`, `SIGTSTP`, `SIGTTIN` and `SIGTTOU` stop only sealtap, and
     `SIGKILL` ends it. When sealtap dies of `SIGKILL`, the command goes
     on running: its next write to stdout or stderr gets `SIGPIPE` (or
     `EPIPE`), and a command that writes nothing runs on. The exit code is as
     above: the command's code, the same signal for `SIGINT`,
     `SIGTERM`, `SIGHUP` and `SIGKILL`, else 128 and the number.
   - So a program that reads the output of `sealtap run` through a pipe
     (a password command) gets `***` in place of the value, and a script
     that checks that its parent is its caller sees `sealtap` in a masked
     run. docs/setup.md, section 11, shows how to keep the mask on in
     both cases. `--no-mask` is the last resort: with it, even a plain
     `printenv` or a debug line shows the value (the mask stops only a
     value printed as it is).
8. On deny, timeout or error, the client prints one line to stderr, without
   any value, and exits: with 77 when the broker denies the request, and
   with 69 when it cannot reach the broker or gets another answer
   (section 15). After a wait for the person, the line says whether an
   approver denied the request or it was not approved in time (header
   `Nodkey-Denied`, section 10). Right before that line, it may print one
   warning about the version of the broker (section 10). It never prints
   an answer body. If the person stops `sealtap run` with Ctrl-C (`SIGINT`) or with
   `SIGTERM` while it waits, the client closes the connection, so the
   broker cancels the request. Then it prints its last line and ends
   itself with the same signal (section 15).

There is no command that prints a secret. This is on purpose: the agent
should never see the value in its own output.

The broker fetches a value only after approval, and fetches it again on
every request. Version 1 keeps no cache of values. For `bw`, it first
runs `bw sync --force`, which downloads the whole vault, so it never hands
out a value from an old copy of the vault. A sync without `--force` would
depend on the broker's clock (section 16).

### Variable names that the broker refuses

The variable name decides what the command does with the value. With some
names, common programs print the value, write it into a file or a file
name, send it to a server, or run it: as a command, as code or as options.
The person sees the name in the message (`as:`), but may not know what it
means. So the broker refuses these names in step 3: before any message,
grant or rule, as for any other check. The audit log gets the `request`
entry and a `denied` entry with cause `not_allowed`. The broker's log says
why, with a fixed text and the entry of the list, such as `PATH` or
`LD_*`, never with the name that the client sent. The client refuses
these names too, before it asks anyone: it prints a usage error of one
line (section 15) and exits with 64.

The broker refuses each name in the first column below. `LD_*` means
every name that starts with `LD_`. The match ignores case, because some
programs read a name in lower case too, such as npm, which reads
`npm_config_*`. It also fails closed. So `LD_*` refuses `LD_PRELOAD` and
`ld_preload`. Apart from case the match is exact: `LD_*` does not refuse
`LDAP_PASSWORD`. Lower case is allowed in names because some tools need
it, such as Terraform (`TF_VAR_db_password`, `TF_TOKEN_app_example_com`).
Each entry was checked on 2026-10-15 on Ubuntu 24.04, with a made-up value,
unless the table says otherwise. A test checks that this table and the
list in the code (`api.DeniedVar`) are the same.

With `--secret-file`, the value of the variable is a path, and the secret
is the content of the file. So the broker refuses some more names, only for
`--secret-file`: their program runs the file, or prints parts of it when it
cannot read it. The table says "Only for `--secret-file`" for them. They
were checked on 2026-12-26 with a made-up file, on Ubuntu 24.04 or in a
Debian container. **Check each new name with a file too**, not only with a
value: a program that does nothing with a value can run or print a file.

| name | what programs do with the value |
|---|---|
| `LD_*` | The dynamic loader prints a library in `LD_PRELOAD` or `LD_AUDIT` that it cannot load, and an `LD_DEBUG` option that it does not know. It writes a file named after `LD_DEBUG_OUTPUT`, and loads code from `LD_PRELOAD` and `LD_LIBRARY_PATH`. |
| `DYLD_*` | The same for the dynamic loader of macOS. It prints a library in `DYLD_INSERT_LIBRARIES` that it cannot load, and writes a file named after `DYLD_PRINT_TO_FILE`. Checked on macOS 26 on 2026-12-27; no use on Linux. |
| `GCONV_*` | glibc loads character set modules, which are code, from the directories in `GCONV_PATH`. Not checked. |
| `GLIBC_TUNABLES` | The dynamic loader prints a value that it does not know. |
| `RESOLV_*` | glibc prints a `RESOLV_MULTI` or `RESOLV_REORDER` that is not `on` or `off`, when a program looks up a host name. |
| `LANG`, `LANGUAGE`, `LC_*` | bash prints an `LC_ALL` that is not a locale. perl prints all of them when the locale is not valid. ssh sends `LANG` and the `LC_` names to the server: Debian and Ubuntu set `SendEnv LANG LC_*`. |
| `TZ` | `date` prints the leading letters of the value as the name of the time zone, when the rest reads as an offset from UTC. |
| `TERM` | `tput` and `clear` print a terminal that they do not know. |
| `PATH` | It decides which programs run. GNU `which` prints it when it does not find a program. (Not checked: Ubuntu has another `which`.) |
| `HOME` | Programs make their files under it: npm makes `<value>/.npm` in the working directory. git and bash print paths under it in errors. |
| `TMPDIR`, `TMP`, `TEMP` | Node.js programs print them when they cannot make a temporary file there. Node.js reads `TMP` and `TEMP` when `TMPDIR` is not set. `mktemp` prints `TMPDIR` too. |
| `SHELL` | ssh runs a `ProxyCommand` with it, and `script` runs it. Both print a shell that they cannot run. |
| `EDITOR`, `VISUAL` | `git commit` and `crontab -e` run the editor, and print an editor that they cannot run. |
| `PAGER` | git and man run it when they write to a terminal. |
| `MANPAGER` | man runs it, before `PAGER`, when it writes to a terminal. |
| `BROWSER` | `gh browse` and `sensible-browser` run it. |
| `EMAIL` | `git commit` writes it into the commit as the email address when `user.email` is not set. |
| `SSLKEYLOGFILE` | curl and Python write the keys of each TLS connection to a file named after the value. |
| `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` | curl and Python requests print the path of a CA file that they cannot load. |
| `WGETRC` | wget prints a config file that it cannot read. |
| `BASH_ENV`, `ENV` | bash for a script, and an interactive sh, expand the value, which can run commands, and run the file it names. |
| `SHELLOPTS`, `BASH_XTRACEFD`, `BASH_COMPAT` | bash prints a value that is not valid, every time it starts. |
| `PS0`, `PS1`, `PS2`, `PS3`, `PS4` | The shell prints them as prompts, most of them after an expansion that can run commands: `PS4` before each command that `set -x` traces, `PS3` for `select`, the others in an interactive shell. |
| `PROMPT`, `PROMPT2`, `PROMPT3`, `PROMPT4` | zsh's other names for `PS1` to `PS4`. `PROMPT4` was checked with `zsh -x` (2026-11-03); the others were not checked. |
| `PROMPT_COMMAND` | An interactive bash runs it before each prompt. |
| `TIMEFORMAT` | bash prints it after `time`. |
| `HISTFILE` | An interactive bash writes its history to a file named after the value. |
| `GIT_*` | git runs `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_PAGER`, `GIT_ASKPASS`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_PROXY_COMMAND` and `GIT_EXTERNAL_DIFF`. It prints a `GIT_TRACE` or `GIT_TRACE2` name whose value is not a number, `true`, `false` or an absolute path. It stops and prints the value of `GIT_DIR`, `GIT_CONFIG_NOSYSTEM`, `GIT_AUTHOR_DATE` and many more names when the value is not valid. It writes `GIT_AUTHOR_NAME` and the other author and committer names into each commit, and makes files named after `GIT_INDEX_FILE`, `GIT_WORK_TREE` and others. In a test of everyday commands (`status`, `add`, `commit`, `log`, `fetch`, `push` and more), about 60 names of git 2.43 showed the value. New versions of git add names. |
| `SSH_ASKPASS` | ssh-add and git run it to ask for a passphrase or a password. |
| `SUDO_ASKPASS` | sudo runs it to ask for the password: with `-A`, and also without `-A` when there is no terminal and `DISPLAY` is set. It prints `unable to run` and the value when it cannot run it. The name also invites a mistake: the sudo password as the value. |
| `SSH_SK_HELPER`, `SSH_SK_PROVIDER` | ssh-keygen and ssh run the helper, or load the library, for a security key, and print a name that they cannot use. |
| `GNUPGHOME` | gpg prints paths under it. |
| `RSYNC_RSH`, `RSYNC_CONNECT_PROG` | rsync runs them, and prints a command that it cannot run. |
| `TIME_STYLE`, `QUOTING_STYLE` | ls prints a value that is not valid. |
| `GZIP`, `BZIP2`, `BZIP`, `ZSTD_CLEVEL` | gzip, bzip2 and zstd read them as options, also when tar runs them, and print a value that they cannot use. |
| `MAKEFLAGS`, `GNUMAKEFLAGS` | make reads each letter of the value as an option. With a `p` in it, make prints its database, with every variable of the environment and its value, so also the other secrets of the command. |
| `CC`, `CXX`, `CFLAGS`, `CXXFLAGS`, `CPPFLAGS`, `LDFLAGS`, `LDLIBS`, `TARGET_ARCH` | The built-in rules of make print them in each command that they run, and run `CC` and `CXX` as the compiler. |
| `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`, `OBJC_INCLUDE_PATH`, `OBJCPLUS_INCLUDE_PATH`, `LIBRARY_PATH` | gcc and clang with `-v` print a directory in the first five that is not there. The linker of macOS prints one in `LIBRARY_PATH`, such as when `swiftc` runs it. Checked on macOS on 2026-12-27. |
| `SOURCE_DATE_EPOCH` | clang prints a value that is not a number. Checked on macOS on 2026-12-27. |
| `DEVELOPER_DIR`, `SDKROOT` | On macOS, `git`, `make`, `clang`, `swift` and `python3` in `/usr/bin` only start the real tool of Xcode. They print a value that is not the directory of Xcode, or not an SDK. `xcode-select -p` prints `DEVELOPER_DIR`. Checked on macOS 26 on 2026-12-27. |
| `MACOSX_DEPLOYMENT_TARGET`, `IPHONEOS_DEPLOYMENT_TARGET`, `TVOS_DEPLOYMENT_TARGET`, `WATCHOS_DEPLOYMENT_TARGET`, `XROS_DEPLOYMENT_TARGET`, `DRIVERKIT_DEPLOYMENT_TARGET` | clang on macOS prints a value that is not a version. Checked with Xcode 16.4 on 2026-12-27. |
| `CCC_OVERRIDE_OPTIONS` | clang changes its own options with it, and prints it. Checked with Xcode 16.4 on 2026-12-27. |
| `HOMEBREW_*` | `brew config` prints most settings of Homebrew, such as `HOMEBREW_CACHE`, and brew runs others, such as `HOMEBREW_EDITOR`. It hides the value of a name with `AUTH`, `COOKIE`, `KEY`, `PASSPHRASE`, `PASSWORD` or `TOKEN` in it. So these pass, such as `HOMEBREW_GITHUB_API_TOKEN`. Checked on macOS 15 on 2026-12-27. |
| `GH_BROWSER`, `GH_EDITOR`, `GH_PAGER` | gh runs them. (`GH_EDITOR` and `GH_PAGER` not checked.) |
| `GH_REPO` | gh prints a value that is not `OWNER/REPO`. |
| `GH_HOST` | gh connects to the host that it names, and prints the name when it cannot. |
| `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_API_VERSION` | docker prints a value that it cannot use. It connects to the host in `DOCKER_HOST`. |
| `COMPOSE_FILE`, `COMPOSE_ENV_FILES` | docker compose prints a file that it cannot open. |
| `TF_CLI_ARGS` | terraform reads it as options, and prints a value that it cannot use. |
| `TF_CLI_ARGS_*` | The same, for one command, such as `TF_CLI_ARGS_plan`. Not checked. |
| `TF_CLI_CONFIG_FILE`, `TF_PLUGIN_CACHE_DIR` | terraform prints them. |
| `TF_WORKSPACE` | `terraform init` and `terraform plan` make a directory `terraform.tfstate.d/<value>`. |
| `TF_LOG`, `TF_LOG_CORE` | terraform prints a log level that it does not know, in upper case: `Invalid log level: "<VALUE>"`. Checked with terraform 1.9.8 on 2026-11-03. |
| `TF_LOG_PATH` | terraform writes its log to a file named after the value. |
| `NODKEY_*` | The old name of sealtap. sealtap still reads `NODKEY_CONFIG` and `NODKEY_REASON` (section 14, "The old names"), and a nodkey up to 0.15.x inside the command does too, in the same way as the next row says. |
| `SEALTAP_*` | sealtap itself. A `sealtap` call inside the command reads `SEALTAP_CONFIG` as the path of its client config and `SEALTAP_REASON` as its reason. It prints the path in an error, and the reason goes into the approval message. |
| `NPM_CONFIG_*` | npm reads its settings from them, also in upper case. `npm run` runs `NPM_CONFIG_SCRIPT_SHELL`. `NPM_CONFIG_CACHE` and `NPM_CONFIG_LOGS_DIR` make a directory named after the value. npm prints others, such as `NPM_CONFIG_PROXY`: `npm warn invalid config proxy="<value>"`. |
| `GOMEMLIMIT` | Every Go program, such as gh or docker, prints a value that is not valid, and stops. |
| `GOFLAGS`, `GOTOOLCHAIN`, `GOPATH`, `GOROOT`, `GOEXPERIMENT`, `GO111MODULE`, `GOOS`, `GOARCH`, `GOTMPDIR` | The go command prints a value that it cannot use, and stops. |
| `GOCACHEPROG` | The go command runs it. |
| `CGO_CFLAGS`, `CGO_CPPFLAGS`, `CGO_LDFLAGS` | `go build` with cgo passes them to the C compiler, which prints them. |
| `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS` | java prints "Picked up" and the value every time it starts, and reads the value as options. |
| `JDK_ALTERNATE_VM` | java does not start, and prints the value. |
| `JAVA_HOME` | gradlew prints a value that is not a Java directory. |
| `JAVA_OPTS`, `GRADLE_OPTS`, `MAVEN_OPTS` | gradlew and mvn pass them to java as options, and java prints a value that is not an option. (`MAVEN_OPTS` not checked: mvn was not installed.) |
| `NODE_OPTIONS` | Node.js reads it as options, such as `--require`, which runs code. It prints a value that starts with `-` and is not an option that it allows. |
| `NODE_EXTRA_CA_CERTS` | Node.js prints the value when it cannot load the file, at its first TLS connection. |
| `NODE_V8_COVERAGE`, `NODE_COMPILE_CACHE`, `NODE_REDIRECT_WARNINGS` | Node.js makes a directory or a file named after the value. |
| `NODE_REPL_EXTERNAL_MODULE` | An interactive Node.js runs the module it names, and prints a module that is not there. |
| `PYTHONHOME`, `PYTHONPLATLIBDIR` | Python cannot start, and prints its path settings with the value. |
| `PYTHONEXECUTABLE`, `PYTHONIOENCODING`, `PYTHONWARNINGS` | Python prints the value: as the name of the program, or as a value that is not valid. |
| `PYTHONSTARTUP` | An interactive Python runs the file it names, and prints a name that it cannot open. |
| `PYTHONPYCACHEPREFIX` | Python makes a directory named after the value. |
| `PERL5OPT` | perl reads it as options, such as `-M`, which loads a module, and prints a module that it cannot find. |
| `PERL5LIB`, `PERLLIB` | perl prints them as part of its search path when a module is missing. |
| `PERLIO`, `PERL_SIGNALS`, `PERL_PERTURB_KEYS` | perl prints a value that it does not know (`PERLIO` only with `-w`). |
| `RUBYOPT` | ruby reads it as options, such as `-r`, which loads a library, and prints a library that it cannot find. Not checked: ruby was not installed. |
| `RUSTC_WRAPPER` | cargo runs it. Not checked: Rust was not installed. |
| `RUSTFLAGS` | cargo passes them to rustc, which prints a flag that it does not know. Not checked. |
| `RUSTUP_TOOLCHAIN` | rustup prints a toolchain that is not installed. Not checked. |
| `CARGO_TARGET_DIR` | cargo makes a directory named after the value. Not checked. |
| `INPUTRC` | Only for `--secret-file`: an interactive bash, Python and other programs with readline read it as key bindings, and print a line that is not valid. |
| `LESSKEYIN`, `LESSKEYIN_SYSTEM` | Only for `--secret-file`: less reads it as key bindings, and prints an action that it does not know. |
| `MAKEFILES` | Only for `--secret-file`: make runs it as a makefile, with `$(shell ...)`, and prints a target in it that it cannot make. |
| `CONFIG_SITE` | Only for `--secret-file`: a `configure` script of autoconf runs it as a shell script, and the shell prints a command that it cannot find. |
| `CMAKE_TOOLCHAIN_FILE` | Only for `--secret-file`: cmake runs it, and prints a word that is not valid there. |
| `GOWORK` | Only for `--secret-file`: the go command prints the first word of a line that it does not know. |
| `BUNDLE_GEMFILE`, `IRBRC` | Only for `--secret-file`: bundler and irb run it as Ruby code, and print the lines that fail. |
| `PSQLRC` | Only for `--secret-file`: psql runs it, also shell commands (`\!`), and prints a line that fails. |
| `MAGIC` | Only for `--secret-file`: file prints each line that is not a rule. |
| `RIPGREP_CONFIG_PATH` | Only for `--secret-file`: rg reads each line as an option or an argument, and prints one that it cannot use. |

Not on the list, on purpose:

- `NODE_PATH`, `PYTHONPATH` and `RUBYLIB`: the runtime skips a directory
  that is not there, quietly, and does not print it. (`RUBYLIB` was not
  checked: ruby was not installed.)
- `IFS`: bash, dash, zsh and busybox `sh` ignore it in the environment.
- `LESSOPEN`: less runs it only when it holds `%s` exactly once.
  Otherwise less says so, without the value.
- `GOPROXY`, `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`, also in lower
  case: their URL can hold a password on purpose, and curl does not print
  the password of a URL. But curl and wget print the host, and look it
  up: a value that is not a proxy URL, such as a bare token, is printed
  and sent in a DNS query. Use these names only for a proxy URL.
- Names that hold a secret on purpose, such as `GH_TOKEN`,
  `NODE_AUTH_TOKEN`, `NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`,
  `LDAP_PASSWORD`, `DOCKER_PASSWORD`, `CARGO_REGISTRY_TOKEN`, and
  Terraform's `TF_TOKEN_` and `TF_VAR_` names. So there is no `DOCKER_*`
  or `TF_*` prefix.
- Names of files that hold a secret on purpose, such as `KUBECONFIG`,
  `NETRC`, `GOOGLE_APPLICATION_CREDENTIALS`, `PIP_CONFIG_FILE` and
  `OPENSSL_CONF` (it can hold a PIN). They pass with `--secret-file` too.
  But pip prints a line of its config file that is not valid, and
  `openssl req` and Node.js print a part of such a line of `OPENSSL_CONF`.
  Use these names only for a file that is valid for the program.

The prefixes also refuse some names that hold a secret on purpose:
`GIT_CONFIG_VALUE_0` (for example an `http.extraHeader` for git),
`GIT_CREDENTIALS` of semantic-release, `LD_ACCESS_TOKEN` and `LD_SDK_KEY`
of LaunchDarkly, and `NPM_CONFIG__AUTH` of npm. Give such a secret to the
program in another way, such as a git credential helper that reads
`GH_TOKEN`, or `NPM_TOKEN` in `.npmrc` for npm.

The list has limits:

- It covers the dynamic loader and the C library, the shells, git, ssh,
  sudo, make, gh, docker, terraform, npm, the runtimes and build tools of
  Go, Java, Node.js, Python, Perl, Ruby and Rust, and names that many
  programs use; for a file, also less, autoconf, cmake, psql, file and rg.
  It cannot hold every name of every program. Many other
  programs print a setting that is not valid, such as `UNZIP` for unzip
  or `COLUMNS` for `ls -C`, and some run a command from a name of their
  own. The person should deny a secret in a name that is not made for a
  secret.
- The agent sets the rest of the environment of the command, and the
  message does not show it. It can set `LD_PRELOAD` there itself. So the
  list stops mistakes, and simple tricks with the name that the person
  sees. It does not stop a hostile agent (THREAT-MODEL.md section 5,
  item 1).

### Secrets as files

Issue #32. Some tools want a file and not a variable, for example a
kubeconfig:

```sh
sealtap run --secret-file KUBECONFIG=kubeconfig -- kubectl get pods
```

`--secret-file VAR=NAME` is a `--secret` with one difference: the command
gets the value in a private file in memory, and `VAR` has the path of the
file. The value is not in the environment.

- **The file** is a `memfd` (`memfd_create`, Linux 3.17), and the path is
  `/proc/self/fd/N`. The file has no name in any directory, so there is
  nothing to remove later. It holds exactly the bytes of the value, with
  the mode `0400`. The rules of a value hold here too: at most 64 KiB, and
  no NUL byte, so a binary file does not work. sealtap seals it before the command starts
  (`F_SEAL_WRITE` and the others), so nobody can change it. On Linux 6.3
  and newer it can never be made executable.
- **Who gets it:** the command, and every program that it starts, until a
  program closes its inherited file descriptors. The open file goes on
  where a variable stops, with an empty environment (`env -i`), and also
  to a program that runs as another user (`setpriv --reuid`).
- **Who else can open it:** another process of the same user, through
  `/proc/PID/fd` of the command, as it can read `/proc/PID/environ`. It
  cannot open it through sealtap, which is not dumpable (section 16).
  Another user cannot open the path (mode `0400`), but this protects only
  the path: a program of another user that got the open file can read it.
  So the file is a bit less private than a variable (THREAT-MODEL.md T65).
- **When it is gone:** the kernel frees it when the last process that holds
  it ends. That is the end of the command and of the programs that it
  started and left behind. A crash or `kill -9` of the command or of sealtap
  changes nothing here: no file is left on any path. When `kill -9` ends a
  sealtap that masks, the command goes on (step 7), and so does its file.
  As all memory, the file can go to swap; use encrypted swap or none.
- **`N` is 100 or higher.** Shell scripts use low numbers for their own
  files.
- **A program that closes its inherited file descriptors** cannot open the
  path, or cannot pass it on: it gets "No such file or directory". `ssh`
  does that at its start (for SSH keys, use `sealtap ssh-agent`), and `sudo`,
  and Python's `subprocess` for its children, unless it gets
  `close_fds=False`, and Java's `ProcessBuilder`. A program that a daemon
  starts, such as a container, does not have the file descriptor either.
- **No way back to the disk.** sealtap makes the files, still empty, before
  it sends the request, and checks that the path works. It makes them only
  after it marked itself as not dumpable, so no other process of the user
  can open one before it is filled. When it cannot (no
  `memfd_create`, no `/proc`, no free file descriptor, a file size limit
  (`ulimit -f`) under 64 KiB, or another system
  than Linux on amd64 or arm64), it stops with exit 69, and nobody is
  asked. When it cannot write the value after the approval, such as with
  no free memory, the command does not run (69 too).
- **The mask** replaces the whole content of the file, also without its
  line breaks at the end. A tool that prints a part of the file, such as the
  token in a kubeconfig, shows that part. For such a tool, make the part
  a secret of its own too.
- **The request** has `"kind": "file"` (`api.KindFile`) for the variable.
  The rules, the grants, the checks of the name of the variable and the
  audit entries are those of a `--secret`; only the deny list has more
  names for a file. The message shows
  `as: KUBECONFIG (file)`, in the claimed part: it is what the client says
  that it does. An older broker refuses the field (400), and sealtap then
  says that the broker may need an update. A `--totp` is never a file.

### TOTP codes

Issue #212 (owner, 2026-11-19). Some CLI tools need a 2FA code for a
write, for example `npm publish` of a new package and `npm trust`: they
fail with `EOTP` without one. sealtap hands such a tool one TOTP code, as
a `run` secret:

```sh
sealtap run --totp NPM_OTP=npm-otp \
  -- sh -c 'npm publish pkg.tgz --otp "$NPM_OTP"'
```

- **The config allows it** (closed by default). A `[secret.*]` section
  with `totp = true` is the TOTP code of a Bitwarden login item, not its
  password:

  ```toml
  [secret.npm-otp]
  store = "vault"                     # a store of type bw
  id = "11111111-1111-1111-1111-111111111111"   # the login item
  totp = true
  clients = ["laptop"]
  ask = "always"
  preapprove = true                   # optional; a batch with one tap
  ```

  `totp` is allowed only with a store of type `bw`. A secret with
  `totp = true` needs `ask = "always"` and no `standing = true`: one tap
  gives one code, and a window grant or a standing grant would hand out
  codes without one. `preapprove = true` is allowed (see below). An item
  in a `[logins.*]` collection is not a CLI code for that: only a
  `[secret.*]` section with `totp = true` makes one. A change of `totp`
  in a reload ends the grants of the secret, and `config-diff` marks it
  as a change that widens.
- **The client asks for a code with `--totp VAR=NAME`.** NAME is a
  `[secret.*]` section, never `PROJECT/KEY`. The request carries the
  variable with `"kind": "totp"` (`api.KindTOTP`); a `--secret` has no
  `kind` field, as before. At most one `--totp` in a request; it counts
  as one of the 32 secrets. An older broker refuses the field: its
  decoding is strict, so it fails closed.
- **The broker checks the kind against the config** in step 3, as for
  any other check: a secret with `totp = true` only with `--totp`, and
  `--totp` only for such a secret, at most once. A request that fails
  gets 403 with no message, and the entries `request` and `denied` with
  cause `not_allowed`.
- **The message is the message of a run secret** (section 7): it names
  the secret, as in `✅ secrets: npm-otp`, and shows the variable, the
  command line, the directory and the reason as claimed text. Give the
  section a name that says what the code is for, such as `npm-otp`.
- **After the tap, the broker makes the code.** It runs
  `bw sync --force` and `bw get item ID`, as for a password (section
  21.9), and checks that the item is the item of `id`, a login item, not
  in the trash and not archived. It reads `login.totp` and clears the
  password at once; a login with no password is fine. It reads the seed
  with `internal/totp` (section 21.5), makes the code of the broker's
  clock of now, and clears the seed and the key. **The seed never leaves
  the broker**; the client gets only the code, as the value of VAR. An
  item with no seed, a seed in a form that sealtap does not read, or a
  store failure denies the request with `error` code `store_failed`
  (status 503). The journal says what is wrong and how to fix it, with
  no seed and no code.
- **The code is fresh at each use.** The broker fetches the item and
  makes the code for each approved request; it keeps no code and no
  seed. Two uses in the same time step (30 s for most sites) get the
  same code. Some sites take a code only once; then wait for the next
  step between two uses.
- **A batch with one tap** is a scheduled grant: `sealtap preapprove
  --secret npm-otp --until TIME --uses N` (section 8). As for any
  scheduled grant, it must name every secret of the command, for example
  `--secret npm-token` too. Each `sealtap run
  --totp` in its time span takes one use and gets its own code of that
  moment, with a silent notice, up to N uses. The grant ends at its last
  use; the next request asks for a tap again.
- **Audit**: one `secret_sent` entry per code, as for any run secret
  (section 9). It names the secret, never the code or the seed.
- **The risks** are in THREAT-MODEL.md, T54: a code works for any write
  of that account in its time step (about 30 s), not only for the
  command in the message, and the command line is claimed by the client.

## 6. Flow: an SSH login

```
export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/sealtap/agent.sock
SEALTAP_REASON="apply the nginx fix" ansible-playbook site.yml
```

1. `ssh` connects to `web-1` and finishes the key exchange.
2. OpenSSH 8.9 and newer then sends the agent a `session-bind@openssh.com`
   message. It holds the server's host key, the session identifier, the
   server's signature over the session identifier, and an `is_forwarding`
   flag. The client keeps these for that agent connection, and answers
   each with success, as OpenSSH's own agent does. It keeps at most 2,
   each at most 8 KiB: the most that the broker reads. It refuses more.
   Then that agent connection gets no signature, because the client could
   not send all of its session-binds; it asks the broker nothing for it.
3. `ssh` asks the agent for its keys. The client asks the broker
   (`POST /v1/keys`, section 10). The broker returns the public keys this
   client may use. The client gives `ssh` each key with its name as the
   comment, as `ssh-add -l` shows it. It asks the broker each time.
4. The server accepts one key. `ssh` asks the agent to sign the
   authentication request.
5. The client sends the broker (`POST /v1/sign`): the key, the data to
   sign and the flags, with exactly the bytes that `ssh` sent, the
   session-bind messages of this connection (at most 2), and some claimed
   context: the command lines of the `ssh` process and of at most 3 of its
   parent processes (from `/proc`), and `SEALTAP_REASON`, or its old name
   `NODKEY_REASON`, from the environment of the `ssh` process, if set.
   Section 10 limits their size. Apart from these limits, the client checks nothing in the
   request: the broker does all the checks.
   - The `ssh` process is the process that connected to the agent's
     socket. The kernel says which one (`SO_PEERCRED`). The client reads
     `/proc/PID/cmdline` of it, and the parents from `/proc/PID/stat`. The
     chain stops at a parent that cannot be read, has no command line
     (such as a kernel thread), or is there twice. The client opens the
     directory `/proc/PID` of a process once, and reads its files through
     it, so that they all come from that one process. macOS has no
     `/proc`: section 22.2 says what the client reads there.
   - A process ID can be used again by a new process. On Linux 6.5 and
     newer the client gets a pidfd of `ssh` too (`SO_PEERPIDFD`). After it
     opens `/proc/PID`, it checks with the pidfd that `ssh` still runs. If
     `ssh` has ended, or the kernel has pidfds but gives none, the request
     goes without the command lines and the reason, and a line says so.
     A parent counts only
     if, after the client opened the parent's directory, its child still
     names it as its parent. On an older kernel there is no pidfd check.
   - A read of `/proc` can block, such as on a stuck FUSE or NFS file
     system. The client waits for it at most 2 seconds, and runs at most
     4 such reads at the same time. Otherwise the request goes without
     the command lines and the reason, and a line says why.
   - The reason is the first `SEALTAP_REASON` in `/proc/PID/environ` of the
     `ssh` process, as `getenv` finds it. When there is none, or it is
     empty, it is the first `NODKEY_REASON`. The client keeps no other
     variable of that environment, and does not use its own environment.
   - All of this is claimed: the agent machine can change the command
     line and the environment of its own processes, and a process ID can
     be used again by a new process. A field that is too long becomes
     `[hidden: too long]`, as for `sealtap run`.
   - The request has a deadline of 115 seconds: the longest `ssh_timeout`
     of the broker (110 seconds, section 14), and 5 seconds for the rest.
     So a late tap still counts. It is below `sshd`'s `LoginGraceTime`
     (120 seconds by default): after that, a signature cannot log in. As
     for `sealtap run` (section 5), the client sends the request once, on
     a connection of its own, and never again.
   - When `ssh` closes its agent connection while the request waits, such
     as after Ctrl-C, the client closes its connection to the broker, so
     the broker cancels the request (section 7). It sees this also when
     `ssh` sent more bytes before: it asks the kernel whether the other
     side hung up (`poll` with `POLLRDHUP`, or `POLLHUP` on macOS), and
     does not read those bytes. After a hang-up, the client gives `ssh` no
     signature, also when an answer of the broker comes at that moment, and
     its line says that `ssh` closed its connection. So it asks the kernel
     once more right before it writes the signature. When the kernel gives
     no answer, that counts as a hang-up, with a line of its own. With
     `--grant-token`, a hang-up does not cancel a request that was sent,
     because the client must save the new token (section 8). There the
     client asks two times: before it sends the request, so that an `ssh`
     which ended while another login used the token spends no use of the
     grant, and right before the signature.
6. The broker checks, and denies on any failure. It makes these checks
   before any message or place in a queue (section 8). A request that fails
   them gets no message, and the audit log gets it with the key name, if
   the key was found, and no host. The broker's log gets the fixed text of
   the check that failed.
   - The key is one that this client may use: the broker compares the
     exact bytes of the public key with each of those keys.
   - The data is an SSH authentication request (RFC 4252 section 7): the
     message `SSH_MSG_USERAUTH_REQUEST`, the service `ssh-connection`, the
     method `publickey` or `publickey-hostbound-v00@openssh.com`, and the
     flag that says the request has a signature. Nothing may come after
     the last field. The public key in the data is the key asked for, and
     it is the broker's plain key, not a certificate.
   - The sign flags fit the key. For RSA, the flags ask for SHA-256 or
     SHA-512, and the algorithm in the data is the same one. An RSA
     signature with SHA-1 (no flag) is refused, and so are unknown flags.
     Ed25519 and ECDSA keys take no flags.
   - The remote user name in the data matches
     `[A-Za-z0-9._][A-Za-z0-9._-]{0,31}`.
   - There is exactly one session-bind, and its `is_forwarding` flag is
     0. Version 1 does not support agent forwarding.
   - The session identifier is 32, 48 or 64 bytes long: the output of
     SHA-256, SHA-384 or SHA-512. So a key exchange with SHA-1 is refused.
     OpenSSH 8.9 and newer do not use one by default.
   - The session identifier in the data is the one in the session-bind. For
     `publickey-hostbound-v00@openssh.com`, the host key in the data is the
     one in the session-bind too.
   - The host key is a plain Ed25519, ECDSA or RSA key, in the form that
     OpenSSH writes. A host certificate is refused. If a host offers one,
     ssh may use it; then set `HostKeyAlgorithms` in the ssh config on the
     agent machine to plain key types only.
   - The host key is in the broker's own `known_hosts` file. That gives the
     host name in the message.
   - If the key's section has a `hosts` list, the host is in that list.
     Without a list, the key may log in to any host in `known_hosts`.
   - The host key's signature over the session identifier is valid, and
     its algorithm matches the host key's type. For RSA, it must use
     SHA-256 or SHA-512.
   - A session-bind and the data to sign are each at most 8 KiB. Valid
     ones have less than 5 KiB, even with RSA keys of 16384 bits.
7. The broker checks the rules and grants for (client, key, host key,
   remote user), and asks the approver if needed. The message and the audit
   log name the host from the broker's own `known_hosts`, and the remote
   user after the check above.
8. On approval, the broker writes and syncs the decision, then signs. It
   signs exactly the data that it checked, with the checked algorithm (for
   RSA, the hash that the flags ask for), and checks the new signature.
   Then it writes the `signed` entry, and only then returns the signature.
   If the client has hung up before the broker signs, it does not sign.
9. Only a final `200` whose body passes the strict decoding of section 10
   counts. The client takes the short code only from the
   `102 Processing` answer, and prints it as in section 5. Before it gives
   the signature to `ssh`, it checks it: the format must be the one that
   the key and the flags ask for (for RSA, `rsa-sha2-256` or
   `rsa-sha2-512`, as the flags say; for Ed25519 and ECDSA, the key type,
   with no flags), and the signature must be valid for the data with that
   key. Every other answer, and every error, gives `ssh` a failure
   (`SSH_AGENT_FAILURE`), which says nothing about why. The client prints
   one line that says why (section 15).

The checks and the signing are in `internal/sshauth`. Signing takes the
result of the checks, not raw bytes, so the broker cannot sign data that
it did not check.

Why this matters: the signature covers the session identifier. The session
identifier only exists in that one session with that one host. So an
approved signature for `web-1` cannot log in to `db-1`, and it cannot be
used again in a later session. The agent cannot lie about the target host,
because the broker checks the host key against its own list, not a list on
the agent machine. The remote user name is inside the signed data, so the
signature works only for that user.

Two limits, said plainly:

- **One login can last long.** An approved session can stay open, and
  OpenSSH can share it with later commands (`ControlMaster` and
  `ControlPersist`). Ansible keeps each connection open for 60 seconds after
  its last use. A hostile agent can keep a connection open much longer and
  use it without new taps. The approval is for a session, not for one
  command.
- **The forwarding flag comes from the agent machine.** Refusing forwarded
  binds stops honest mistakes. It does not stop a hostile agent, which can
  send any flag it wants.

**Time limit.** `sshd` drops a login that does not finish within
`LoginGraceTime` (120 seconds by default). So SSH requests expire after
90 seconds by default.

**Ansible** opens one SSH connection per host, with up to 5 hosts at the
same time by default (`forks`). One run makes at least one signature per
host. See [decision 4](#13-decision-4-ssh-approval-scope).

## 7. Approval messages

### What a message shows

```
🔐 SSH login · request k3f9
✅ machine: laptop
✅ key: deploy
✅ host: web-1 (host key SHA256:pX2c…)
✅ remote user: deploy
— claimed by the agent —
command: ssh deploy@web-1 ← ansible-playbook site.yml
reason: apply the nginx fix
expires 14:03:10 (90 s)
[ Approve once ] [ Approve 15 min ] [ Deny ]
```

```
🔑 Secrets · request 7qd2
✅ machine: laptop
✅ secrets: github-token
— claimed by the agent —
as: GH_TOKEN
command: /usr/bin/gh release create v1.2.0
in: /home/dev/src/app
reason: publish the release the user asked for
expires 14:05:40 (120 s)
[ Approve once ] [ Approve 15 min ] [ Deny ]
```

An SSH grant (`sealtap ssh-grant`, section 13) shows every host and the
time when its grants end. It has only "Approve" (until that time) and
"Deny":

```
🔐 SSH grant · request m4k2
✅ machine: laptop
✅ key: deploy
✅ hosts: web-1, web-2
✅ remote user: deploy
✅ grants end: 14:20:00 (15 min)
— claimed by the agent —
reason: apply the nginx fix
expires 14:07:00 (120 s)
[ Approve ] [ Deny ]
```

A scheduled grant (`sealtap preapprove`, section 8) shows the secrets, or
the key, hosts and remote user, the number of uses and the start and the
end with the date and the zone. It has only "Approve" and "Deny"; the
message is in section 8. After "Approve", the message keeps one **Revoke**
button until the grant ends. Its data is `r:` and the request ID, as for
the other buttons. It passes the checks of "Telegram details" below:
the approver's user ID, the private chat, not an inline message, data of
the strict form, and in the core the grant of the request ID on that
message. It skips the check of a changed message, because a Revoke only
takes a right away. It never raises the alert about a changed message,
except on a message whose request may still wait: there it is refused
as a changed message, with the alert. The alert still comes from the
other taps.

The warning before the end of a standing grant (section 8) has one
**Renew** button. Its data is `n:` and the ID of the request that made
the grant. A Renew gives a right, so it passes every check of an Approve,
also the check of a changed message. So it does not count on a warning
older than about 48 hours ("Too old" below). For that reason a second
warning, with a new button, comes 2 days before the end. Only the newest
warning counts: the one before it loses its button and says "the broker
sent a newer warning", and a Renew on it is refused. A Renew on a
warning that is already the message of the new grant is refused as a late
tap.

The answer to `/grants` (section 8) has one **Revoke all** button
(Telegram only; ntfy has no `/grants`, so there the person runs `sealtap
revoke --all`). Its data is `a:` and a random value of 16 bytes that the
approver keeps only for the newest answer to `/grants`. A tap counts when
it comes from the first approver of `user_ids`, in the private chat, not
from a bot, not on an inline or a forwarded message, on that answer, with that value, compared in constant
time. It counts once: a second tap, or a tap on an older answer, is
refused and reported as a late tap. Like a Revoke, it only takes rights
away, so it counts on an answer that someone else changed (an edit date,
or another label) too. But the result then replaces what they wrote (below),
so the tap is also written as a `foreign_tap` entry with cause
`edited_message`, and an alert goes out. With more than one approver, only
the first of `user_ids` gets the button: it ends the grants of every
block, and another approver may Revoke only those of their own blocks.
The others get the list without the button.

The answer to `/resume` (section 8, "The pause") has one **▶️ Resume**
button. Its data is `u:` and a random value of 16 bytes. It has the same
checks as Revoke all: from the first approver, in the private chat, on
the newest answer to `/resume`, with that value, once. A `/pause` ends the
button of an earlier answer, so an old button never ends a new pause. A
tap on an answer that someone else changed (an edit date, or another
label) does not resume, uses up the button, and gives an alert. The
broker leaves that message as it is.

Only someone else can put a button with other data on the newest answer to
one of these two commands: with another random value, or the data of any
other button. A tap on it does nothing, and gives an alert. On the answer to
`/resume` it also uses up the button. On the answer to `/grants` it does not:
the broker's own **Revoke all** button still counts, so nobody can switch it
off with such a tap. Only someone else can put a
**Resume** or **Revoke all** button on the message of a request that waits
or of an open grant. A tap on it there, by an approver who may tap that
message, is refused as a changed message, with the alert, and the request
goes on waiting.

When a tap on **Revoke all** or **▶️ Resume** counts, the broker acts,
answers the tap, and only then edits the message: the text of that
answer, such as `Resumed. The broker takes requests again.`, replaces the
whole text, and the button goes. The tap used up the button, so this
holds too when the action did not work: the text then says what to do,
such as to send `/resume` or `/grants` again for a new button. An answer
whose button ended in another way loses only the button, and keeps its
text: when a newer answer or a `/pause` ended it, and when the first
approver taps a dead button, such as one from before a restart, on a
message that nobody else changed. That is never the message of a request that this process
knows; after a restart, it knows only the messages of the grants that
opened again. No other refused tap of these buttons edits a message.

The broker never edits the message whose button still counts, so its own
edit never looks like a change by someone else. These edits run in the
background, with 10 seconds for each and at most 8 at one time, so no tap
waits for them. An error is only a line in the log: a button that stays
does not count.

A notice of a "never ask" use (section 12) has no buttons and no expiry.
A notice of a use of a scheduled grant is the same, with the second line
`allowed by a scheduled grant, without a tap`. It goes to the notice chat
without a sound:

```
🔔 Secrets · request 7qd2
allowed by a "never ask" rule, without a tap
✅ machine: ci
✅ secrets: backup-token
— claimed by the agent —
command: restic backup /srv
```

A notice that a scheduled grant ended with uses left (section 8) is the
same, with the second line `not used: grant ID ended with 1 of 1 uses
left`. It goes to the notice chat without a sound:

```
🔔 Pre-approval · request m4k2
not used: grant 5Zq0v9xS3JkT1wYb7nQe2A ended with 1 of 1 uses left
✅ machine: laptop
✅ secrets: backup-token
✅ uses: 1
✅ from: 2026-10-28 03:00:00 UTC
✅ until: 2026-10-28 04:00:00 UTC
— claimed by the agent —
reason: job nightly-backup
```

A notice about the version of a client (section 10) has no buttons
either. It goes to the notice chat without a sound, once for each client
in each start of the broker, rarely more than once (see "Telegram
details" below), in one of these forms:

```
ℹ️ sealtap: The client laptop says that it runs sealtap 0.16.0, which is older than sealtap 0.17.0 on the broker. To update it, run as root there: sealtap update
ℹ️ sealtap: The client laptop says that it runs sealtap 0.17.1, which is newer than sealtap 0.17.0 on the broker. To update the broker, run as root on the broker host: sealtap update
ℹ️ sealtap: The client laptop says that it runs nodkey 0.15.0, which is older than sealtap 0.17.0 on the broker. nodkey is the old name of sealtap, and "nodkey update" cannot install sealtap: install it there as root with the new install.sh, as docs/setup.md section 13, "From nodkey to sealtap", says.
ℹ️ sealtap: The client laptop sent no valid version, so it may run nodkey 0.1, a very old sealtap. The broker runs sealtap 0.17.0. To update laptop, follow docs/setup.md section 13, "From nodkey to sealtap".
```

The name is the name of the `[client.*]` section, and the versions are
release versions: digits and dots only. "says that it runs" marks the
client's version as a claim. A side with a version up to 0.15.x is a
nodkey, the old name of sealtap (section 10, "Versions"): it has no
`sealtap update`, so the notice points to
[From nodkey to sealtap](docs/setup.md#from-nodkey-to-sealtap) in
docs/setup.md. A client that sends no version runs nodkey 0.1, so that
notice points there too.

A notice about a newer release of sealtap (section 15) has no buttons
either. It goes to the notice chat without a sound, once for each newer
release in each start of the broker, rarely more than once (see
"Telegram details" below). The first check comes 10 minutes after the
start, so a broker that ends sooner sends none. The notice of a
security release is different and follows below. The notice:

```
ℹ️ sealtap: A newer release is out: sealtap 0.17.0. The broker runs sealtap 0.16.0. To update the broker, run as root on the broker host: sealtap update. Then restart it: systemctl restart sealtap. The restart ends the grants of an Approve tap; standing and scheduled grants come back. Update the agent machines too: run sealtap update as root. A machine that still runs nodkey, the old name of sealtap, has no sealtap update: install sealtap there as docs/setup.md section 13, "From nodkey to sealtap", says. What is new: sealtap update --notes. Release notes: https://github.com/code6x/sealtap/releases/tag/v0.17.0
```

Both versions are release versions: digits and dots. The broker makes
the link from the version, and ends the text with it, so no dot follows
it. It takes no text and no link from the answer of GitHub.

A notice about a security release (section 15) has no buttons either,
but it makes a sound. It goes to the notice chat at each daily check,
until the broker runs that release or a newer one. It shares the limit of
3 notices a minute with the other notices. It starts with `SECURITY
UPDATE`, names the security releases that are newer than the broker,
lists at most 3 advisory IDs in the strict GHSA form, says that the flag
comes from GitHub's answer and is not checked, and points to the checked
notes. The link is made from the newest version and ends the text. A
try that times out after Telegram took the message is tried again 1 hour
later, so the phone rarely rings more than once in one daily check:

```
⚠️ SECURITY UPDATE: <security releases>. The broker runs sealtap 0.16.0. Advisories: GHSA-xxxx-xxxx-xxxx. This flag comes from GitHub's answer and is not checked: read the checked notes with sealtap update --notes. To update the broker, run as root on the broker host: sealtap update. Then restart it: systemctl restart sealtap. The restart ends the grants of an Approve tap; standing and scheduled grants come back. Update the agent machines too: run sealtap update as root. A machine that still runs nodkey, the old name of sealtap, has no sealtap update: install sealtap there as docs/setup.md section 13, "From nodkey to sealtap", says. This notice comes again each day until the broker runs sealtap 0.16.1 or newer. Release notes: https://github.com/code6x/sealtap/releases/tag/v0.16.1
```

When a client claims a release older than a security release that the
broker knows (section 10), the broker also sends a notice that names the
client. This notice is silent, so a false answer of GitHub still rings
the phone at most once a day. It comes at most once for each client in
each round. A round starts with each daily check, which comes at least 23
hours after the last one, or at once for a newer security release. A
client whose version is unknown (`dev`, or none) gets no such notice,
because its version cannot be compared. The name is the name of the
`[client.*]` section:

```
ℹ️ sealtap: SECURITY UPDATE: the client laptop says that it runs sealtap 0.16.0, which is older than sealtap 0.16.1, a security release. This flag comes from GitHub's answer and is not checked: read the checked notes with sealtap update --notes. To update laptop, run there as root: sealtap update. This notice comes again after the next daily check while laptop runs an older sealtap.
```

- The host key shows only `SHA256:` and its first 4 characters. The
  broker has checked the key against its own `known_hosts`, and the host
  name is what the person reads.
- Times are in the broker's local time zone. "(120 s)" is the time that
  was left when the message was made.
- A claimed field that is empty has no line. Without any claimed field,
  the "claimed by the agent" line is left out too.
- The `message` of the `request` audit entry (section 9) is the text that
  the person sees, as above, with the buttons as its last line.

The verified part holds only text from the broker's own config and from
checked data: client and secret names from the config, the host name from
the broker's `known_hosts`, and the remote user name after the strict check
in section 6.

Rules for the claimed part, because the agent writes it:

- One line per field. Newlines and other control characters become spaces.
  So do the other space characters, and symbols that draw nothing, such as
  U+2800 BRAILLE PATTERN BLANK. Runs of spaces become one space. So long
  runs of blank symbols are not possible. A long line still wraps on the
  phone, and the agent can choose its text so that a fake line starts a
  new row. The `<code>` font and the place under the "claimed by the
  agent" line still mark that text as claimed.
- Unicode direction marks (for example U+202E) and other invisible
  formatting characters are removed.
- At most 4 combining marks (such as accents) are kept in a row. Real text
  needs few: Vietnamese uses 2, Thai 3. Many stacked marks can draw over
  the lines above and below. A field never starts with a combining mark,
  because the mark would draw on the text before the field.
- Values that look like secrets are masked before they are shown or
  logged. Each becomes `***`. The broker does the masking, because it does
  not trust the client. The next section lists what is masked.
- A field longer than 64 KiB is not shown at all: the message shows
  `[hidden: too long]`. For a command line, all the arguments count
  together. The broker never cuts a field before it masks it, because a
  secret that was cut may no longer look like a secret.
- A command line shows the program and at most 8 arguments. For
  `sealtap run`, the program is the absolute path of the file that the
  client will run, as `PATH` found it (section 5), such as `/usr/bin/gh`.
  The client sends it, so it is claimed too. Each field is
  cut to a fixed length, with `…` at the end. The broker keeps at most 2000
  characters of the command line, and at most 1000 of the working
  directory, of the reason, and of the variable names together (`as`). For
  an SSH login, it keeps at most 500 characters of each command line, and
  joins them with ` ← `, `ssh` first. So every audit entry fits in its line
  (section 9), also with the longest names and the characters that take
  the most bytes.
- A Telegram message holds at most 4096 characters. So the Telegram code
  cuts each claimed field again, to 200 UTF-16 code units for `as`, 1000
  for `command`, 300 for `in` and 500 for `reason`. This keeps room for
  the result line that replaces the expiry when the request ends. If the
  message is still too long, it halves these lengths, down to 62 for
  `command`. It never cuts a verified line: the person must see every
  name they approve. If the verified lines alone do not fit, the message
  is not sent, and the request is denied.
- All text is HTML-escaped and put inside `<code>`. Link previews are turned
  off, so a URL from the agent does not become a preview card. The
  Telegram code does two steps again, as a cheap extra check: it masks
  each claimed field (`claim.Mask`, section "What is masked"), and makes
  it one clean line (`claim.Line`: the rules above for control and
  invisible characters, spaces and combining marks). It does not apply
  the other rules, such as the 8 arguments of a command line: those stay
  the caller's job. It escapes all text it puts into a message, also the
  verified text.
- The claimed part always comes after the verified part, under the
  "claimed by the agent" line. So the agent cannot make text that looks
  like a verified line.
- The approval core checks that each claimed field is one clean line, as
  the rules above make it, and denies the request if a field is not. So
  text that missed the cleaning cannot reach a message or the audit log.
  The core cannot check the masking.

### What is masked

Masking is best effort. It finds the common forms below, and nothing
else. A secret in another form is shown as it is. Masking is there to
catch accidents. A hostile agent can always get a secret past it, for
example by encoding the secret. So the claimed part stays a claim: read
it, and deny a request that looks strange (THREAT-MODEL.md T2 and T15).

These rules apply to the command line and to the other claimed fields:

- **Options with a secret name.** The value of an option whose name
  contains `pass`, `pwd`, `token`, `secret`, `auth`, `credential`, `cookie`
  or `key`, for example `--password`, `--api-key` or `-token`. The value
  is hidden as the next word and attached (`--password=VALUE`). If the
  hidden word is itself such an option, the word after it is hidden too.
  A few of these options take no value, for example `--password-stdin` and
  `--ask-become-pass`; the word after them stays.
- **`-p`.** The attached value (`-pVALUE`, as `mysql` uses). The word after
  a bare `-p`, unless that word starts with `-`. So the port in
  `ssh -p 2222` is hidden too. The word after `-pw` is hidden too, as
  PuTTY tools use it for the password. An option in quotes counts too, as
  in `"-p" VALUE` in a script.
- **User and password.** The part after `:` in the word after `-u`, `-U`,
  `--user` and `--proxy-user`, as in `curl -u deploy:VALUE`.
- **Options of some programs**, whose names do not say "secret":
  - `curl`: `-u`, `-U`, `-E` and `--cert` (the part after `:`), and `-b`.
    Grouped letters count too, as in `curl -su deploy:VALUE` or
    `curl -sudeploy:VALUE`.
  - `gh secret set`: `--body` and `-b`.
  - `kubectl`: `--from-literal` (the part after `=`).
  - `vault kv put`, `vault kv patch` and `vault write`: each `KEY=VALUE`
    argument (the part after `=`).
  - `openssl`: `-k` and `-K`, and the arguments of `openssl passwd`.
  - `ssh-keygen`: `-N` and `-P`, also grouped, as in `ssh-keygen -pP VALUE`.
  - `redis-cli`: `-a`.
  - `ldapsearch` and the other OpenLDAP tools: `-w`. `ldappasswd` also
    `-a` and `-s`. Grouped letters count too, as in `ldapsearch -xw VALUE`.
  - `sqlcmd` and `bcp`: `-P`.
  - `mysqladmin`: the word after `password` and `old-password`.
  - `putty`, `plink`, `pscp` and `psftp`: `-pw`.

  The program may come after another word, as in `sudo redis-cli -a VALUE`
  or `ssh web-1 redis-cli -a VALUE`. The rules of all these programs count
  together. So a word that only looks like a program, such as the host in
  `redis-cli -h vault -a VALUE`, does not end the rules of `redis-cli`.
  When it is not clear whether a separator ends the command, the rules
  stay. That may hide more, but never less:
  - In a command line, nothing ends the rules. The shell has already split
    the words, so a `;` in an argument is text, as in
    `curl -H "Cookie: a=1;" -E client.pem:VALUE`.
  - In a script or other free text, a shell separator ends the rules: `;`,
    `&&`, `||`, `|`, `&` or `|&` as a word of its own, or `;` at the end of
    a word. It counts only outside quotes and when it is not escaped. So
    in `sqlcmd -Q "SELECT 1; SELECT 2" -P VALUE` or after `\;` (as in
    `find -exec`), the rules stay. If a quote in the text is never closed,
    no separator counts, because the quotes may be apostrophes, as in
    "don't". After a command substitution (`$(` or a backtick) or a
    process substitution (`<(` or `>(`), no separator counts either. The
    `;` in `curl -d $(date; hostname) -E client.pem:VALUE` ends a command
    inside the substitution, not `curl`.
  - A separator glued to the next word, as in `cd /tmp&&redis-cli -a VALUE`,
    does not end the rules before it, but the program after it counts too.
    A `&` inside a word may be part of a URL, as in
    `curl "https://example.com/?a=1&b=2" -E client.pem:VALUE`.
- **Keys and values.** The value after a key whose name contains
  `password`, `passwd`, `pwd`, `pass`, `token`, `secret`, `apikey`,
  `api_key`, `api-key`, `access_key`, `auth`, `credential`, `private_key`
  or `cookie`, in any case and inside longer names such as `GITHUB_TOKEN`
  or `db.password`. Key and value may be joined by `=`, `:=`, `?=`, `+=`,
  `=>` or `: `, or by a quoted key and `:` as in JSON. The quotes may be
  escaped, as in `{\"password\":\"VALUE\"}`.
  - The name may hold brackets, as in `user[password]=VALUE`,
    `params[:password] = "VALUE"` or `$config['password'] = 'VALUE'`.
  - `name:VALUE` without a space counts only when a part of the name is a
    secret word or ends in one, as in `X-Api-Key:VALUE`,
    `Cookie:sid=VALUE` or `accessToken:VALUE`, and the value does not
    start with `/`. So `auth-1:/srv/app` and
    `https://auth.example.com:8443` stay readable.
  - The value is a whole shell word. So `password=''VALUE` and
    `password='it'\''s VALUE'` hide all of the value.
  - A key inside quotes takes the value up to the closing quote, as in
    `"PASSWORD=two words"`.
  - An object or a list is hidden whole, as in
    `{"auth": {"user": "dev", "pass": "VALUE"}}`.
  - An authentication scheme takes the next word too, as in
    `HTTP_AUTHORIZATION=Bearer VALUE`. After `Authorization:` and
    `Proxy-Authorization:`, any scheme counts.
  - A Cookie value goes on over `; `, as in `Cookie: a=1; b=2`.
- **Whole values of arguments.** In a command line, an argument that is a
  header with a secret name, as in `curl -H "Cookie: a=1; b=2"` or
  `curl -H X-Api-Key:VALUE`, or that is `KEY=VALUE` with a secret name, as
  in `env "DB_PASSWORD=two words"`: all of its value is hidden.
- **Bearer and Basic.** The word after `Bearer` and `Basic`.
- **Passwords in URLs.** The password in `USER:PASSWORD@HOST`, with or
  without a scheme such as `https://`. It goes on to the last `@` of the
  word, so it may hold `@`, `:`, `/`, `?` and `#`. Not hidden: a port with
  an `@` later in the path, as in `https://example.com:8443/?to=dev@example.com`,
  and an image digest, as in `app:1.2@sha256:...`.
- **PEM blocks**, between the `BEGIN` and `END` lines.
- **Known token shapes:** `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
  `github_pat_`, `glpat-`, `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `sk-`, AWS
  key IDs (`AKIA`, `ASIA`) and JWTs.
- **Long random-looking words**: 20 or more letters, digits, `_`, `+`,
  `-` and `/`, where letters and digits are mixed and the characters vary
  enough. This finds most generated keys in hex, base62, base64 and
  base64url. A path such as `/srv/k8s/manifests/app` stays readable. A
  random part of a path or URL is hidden on its own, as the key in
  `https://hooks.example.com/services/T0ABCDEFG/B0HIJKLMN/VALUE`. We
  measured random keys on 2026-10-14. Of keys with 32 characters, about 1
  in 100 in base64 stays visible, fewer in base62, and almost none in hex.
  Of keys with 20 characters, up to 7 in 100 stay visible. For hex, base62
  and base64url keys, this is the same alone and inside a URL path.
  Standard base64 inside a long URL path is the exception: the `/` of the
  key splits it into shorter parts, and up to 14 in 100 keys of 32
  characters stay visible. Such keys are rare in URLs, because `/` ends a
  part of the path.

Masking also hides some text that is not secret, for example the port in
`ssh -p 2222`, a full git commit ID (40 hex characters), and a value that
only looks like a key. That is the safe side.

Not masked, for example:

- A secret as a plain word, without a key or an option before it:
  `htpasswd -b users.txt dev VALUE`, a `.netrc` line `password VALUE`, or
  a value sent in with `echo VALUE |`.
- An option of a program that is not in the list above, when its name does
  not say "secret", for example `az keyvault secret set --value VALUE`.
- A key whose name holds none of the words above, for example
  `ENCRYPTION_KEY=VALUE` or `SESSION=VALUE`, unless the value looks
  random.
- A key inside `${…}`, as in `${PASSWORD}=VALUE`. The shell expands
  `${PASSWORD}`, and `=VALUE` is plain text after it.
- A secret with fewer than 20 characters that is not in one of the forms
  above, even if it looks random.

### How an answer is bound to one request

- Each request gets a new random ID: 16 bytes from `crypto/rand`, written
  as base64url. The short code in the message ("k3f9") is only for people.
  It is 4 random characters from `23456789abcdefghjkmnpqrstuvwxyz` (no 0,
  1, i, l or o, which people mix up). No two requests in progress share an
  ID or a short code.
- The button data is `o:<id>` (once), `w:<id>` (window) or `d:<id>` (deny).
  That fits Telegram's 64-byte limit. The Telegram code reads it strictly:
  exactly one of these three prefixes and an ID of 22 base64url
  characters in its one canonical form. Anything else does not count.
- The broker names a message by its chat ID and its message number
  (`CHAT:MESSAGE`). So the same message number in another chat is another
  message.
- The broker accepts a button press only when **all** of these are true:
  - it comes from a configured Telegram user ID (`user_id`, or one of
    `user_ids`);
  - it is not from a bot, and not on a forwarded message;
  - it comes from the private chat with that user, on a message there
    (a button of an inline message has no chat, so it never counts).
    For a part whose block has `request_chat_id`, it comes instead from
    that supergroup, on the one message that the broker sent there (see
    "A group chat for a block" below);
  - it is on the message the broker sent for that request to that user,
    or to the group of the part (same chat and message ID). A tap on
    another approver's message never counts;
  - for an Approve, that message is as the broker sent it: nobody edited
    it, and it has the same buttons. A Deny counts on a changed message
    too (see below);
  - the ID belongs to a request that is still waiting;
  - the request has not expired;
  - the action is allowed for that request.
- The first valid answer wins. Taking a request out of the waiting list and
  deciding it is one step under one lock, so two taps cannot both count.
- With more than one approver, the Telegram code also names the message
  that was tapped, and the core checks that it is the message that went
  to the user who tapped, for a request, a Renew and a Revoke.
- The Telegram code checks the user, the chat, and that the message is
  as the broker sent it. For a Deny on a changed message, it checks that
  the broker sent this Deny button on that message. Then the approval
  core checks the user, the message, the request, the time and the
  button again. A tap that fails a check changes nothing: the request
  still waits, or it had already ended.
- The broker never edits a message while its request waits, except once:
  after the first tap on a request for a strong key it changes the
  buttons (section 8, "Strong keys"). With the bot
  token, someone else can: for example, they can make the message show a
  harmless secret name and keep the buttons, or swap the labels of the
  buttons. So an Approve never counts when Telegram says that its message
  was edited (`edit_date`), or when the message's buttons differ from the
  ones the broker sent, in their labels or their data. If the request of
  that message may still wait, the broker writes a `foreign_tap` entry
  with cause `edited_message`, logs an alert, and sends an alert message:
  the bot token may be stolen. It sends at most one such alert in 10
  minutes. No Approve on that message counts any more, so the request
  expires, unless the person taps Deny (below). When it ends, the broker
  writes the whole message again, with the result. Otherwise the broker
  itself edited the message after its request ended, or the message is
  from before a restart. Then the tap is only a late tap (below), and no
  alert goes out. This check needs the buttons that Telegram sends with
  each tap (`reply_markup` of the message). Without them, no Approve
  would count, and the broker would alert: that fails closed. The manual
  test of issue #17
  ([docs/manual-telegram-test.md](docs/manual-telegram-test.md)) showed
  on 2026-10-15 that Telegram sends them.
- Too old: for a message older than about 48 hours, or a deleted one,
  Telegram sends only the chat, the message ID and the date 0 with a tap
  (`InaccessibleMessage`), without buttons and without an edit date. So
  the broker cannot see whether someone else changed the message. That is
  no sign of a change, so it gives no alert. A tap that gives a right
  (Approve, "Yes, I expect this", Renew, Resume) does not count then: the
  phone says that the message is too old and what to do, and the
  `foreign_tap` entry has the cause `no_message`, or `unknown_request` for
  a late tap. A tap that takes a right away (Deny, Revoke, **Revoke all**)
  counts as on any message. These taps still give the alert, because the
  data of the button shows that someone else put it there:
  - on the message of a request that waits, or on a Renew warning: an
    Approve, Deny, "Yes, I expect this" or Renew that the broker never put
    on that message, such as one with another ID, or a Revoke, **Resume**
    or **Revoke all**
  - on the message of an open grant: an Approve, Deny or "Yes, I expect
    this" with another ID, or a **Resume** or **Revoke all**
  - on the newest answer to `/resume` or `/grants`: any other data

  Someone with the bot token can change a message and wait for two days, or
  delete it while a tap is on its way. Then a tap with the right data gives
  no alert, whether it counts (Deny, **Revoke all**) or not (Approve, "Yes,
  I expect this", Renew, Resume). That hides only the alert; it never gives
  a right.
- A Deny is safe whatever the message shows. So when someone else changed
  a message while its request may still wait, a tap on the Deny button
  that the broker sent on it still goes to the approval core, as on any
  message. If it counts, it is a normal Deny: a `decision` entry, the
  pause, and the end of the client's grants (section 8). The phone shows
  "Denied. Someone else changed this message.", and the alert goes out as
  above. Like every tap on that message, the Deny is also written as a
  `foreign_tap` entry with cause `edited_message`, also when it counts.
  So the audit log shows the edit: that entry sits next to the
  `decision` entry of the Deny, and its `data` names the request. If the
  core refuses the Deny, such as after the request expired, only the
  `foreign_tap` entry is written. A Deny with the ID of another request
  does not count on that message. Only the button data says what a tap
  is, never the label. So if someone gives a button with the label
  "Deny" the data of an Approve, a tap on it does not count, and the
  request only expires. A tap on an "Approve" label with the data of a
  Deny denies.
- A request is answered once. The broker then forgets its ID. A second tap,
  a late tap, or a tap on a message from before a restart finds no waiting
  request. The broker refuses it and updates that message:
  - If this broker sent the message, it keeps its result. The second tap
    of a double tap must not change "approved" to "expired". If the
    result is not on the message yet, the update that ends the request
    puts it there. If it is, the broker sends it again, in case that
    update failed.
  - Otherwise, such as for a message from before a restart, the broker
    only removes the buttons (`editMessageReplyMarkup` with an empty
    keyboard). The text stays: it may show a result from before the
    restart, such as "approved", and the tap may be one that Telegram
    sends again after the restart, because the old broker could not
    confirm it. Replacing that text would hide that a secret may already
    be out.
- A tap can also come too early: while the broker still waits for Telegram
  to confirm that it sent the message. The broker refuses that tap too,
  but it leaves the message as it is, so the person can tap again. It
  changes a message only when no request with that ID is in progress.
  The phone shows "Not ready yet. Tap again in a moment."
- The broker answers every button press (`answerCallbackQuery`), so the
  phone never shows a spinning button. The phone shows a short text, such
  as "Approved." or "This request has ended.", except for a tap from
  another user, which gets no text.
- When a request ends, the broker edits the message: it removes the buttons
  (by sending an empty keyboard, not by leaving it out), and the result
  replaces the expiry line: "👍 approved once by you at 14:02:41",
  "👍 approved for 15 min by you at 14:02:41", "👍 approved by you at
  14:05:12, until 14:20:00" (an SSH grant), "👍 approved by you at
  14:05:12, for 1 use(s) until 2026-10-28 04:00:00 UTC" (a scheduled
  grant), "👍 approved by you at 14:05:12; sealtap broker pair on the broker
  host says if the client was added" (a pairing), "⛔ denied by you at
  14:02:41", "⌛ expired — denied", "⛔ cancelled by the client" or
  "⛔ denied: the broker stopped taking answers". The message of a
  scheduled grant is edited twice more (section 8): when the grant
  starts, to add the Revoke button, and when the grant ends, to remove
  it and add a line that says how and when it ended, such as
  "⛔ revoked by you at 2026-10-28 03:10:00 UTC, with 1 use(s) left". A tap on
  the Approve or Deny button of that request on such a message is a late
  tap. A button of another request on it is refused as a changed message,
  with the alert. An edit without a
  keyboard (`reply_markup`) removes the buttons too: the manual test of
  issue #17 showed this on 2026-10-15
  ([docs/manual-telegram-test.md](docs/manual-telegram-test.md), check
  7). The broker still sends the empty keyboard, so that it does not
  depend on this behaviour of Telegram.
- Typed replies never count. Only buttons do. Every tap that does not
  count is written to the audit log as a `foreign_tap` entry, with a
  fixed `cause`: `other_user`, `other_chat`, `inline_message`,
  `no_message` (also a message that is too old), `bad_data`, `bot`,
  `forwarded_message`,
  `edited_message`, `not_approver`, `unknown_request` (a late
  or second tap, or one from before a restart), `expired`,
  `wrong_message` (such as a copy of the message), `not_allowed` (a
  button that the request does not offer) or `refused`. So a forged
  button can be told from a person's second tap. The Telegram code logs
  each one, and passes it to the broker, which writes the entry. The
  broker only queues the entry there, and writes it in a goroutine of its
  own, so a slow disk never holds up the polling; when 64 entries wait, it
  drops more and logs how many. A tap
  that came too early is not written: it is the person's own tap, and
  they can tap again. But on a message that someone else changed, it is
  written, as `edited_message`. Two taps that count are written too: a
  Deny on a message that someone else changed (above), and a **Revoke all**
  on such an answer to `/grants`.
- The Telegram code logs and reports at most 20 such taps in a minute
  from other users. The approver's own taps have a budget of their own,
  also 20 in a minute. Every tap on a message that someone else changed
  is the approver's. So forged buttons cannot crowd out the
  `edited_message` entry, or any other entry of the person's taps. The
  Telegram code counts the taps over a budget, and logs how many it
  dropped and from which budget, also when no later tap comes. So someone
  with the bot token cannot fill the journal or the disk with forged
  buttons. One person taps only a few times a minute. So the approver's
  budget is enough for the person, and someone who uses the approver's
  account (THREAT-MODEL.md T7) cannot fill the journal or the disk
  either. Every tap still gets its answer.
- If the client hangs up while waiting (for example `ssh` was killed), the
  request is cancelled. (Section 10 has one exception, which the client
  never uses: HTTP pipelining.)

### Telegram details

- Long polling with `getUpdates` (timeout 50 s, at most 10 updates in one
  answer). There is no webhook, so the broker needs no open port to the
  internet. The next call confirms the updates of the call before, so
  Telegram forgets them. After a crash, Telegram sends the updates that
  were not confirmed again; their taps find no waiting request.
  Telegram can restart update IDs after a quiet week. After six days
  without a new update the broker clears the offset. If all valid IDs
  in a reply are below the last ID, it starts again with those IDs.
  A non-empty reply that leaves the offset unchanged gets the same
  growing wait as a network error.
- The broker asks only for `callback_query` and `message` updates. A
  `message` is read only for four commands. Each is the text alone, such as
  `/grants`, or `/grants@` and a name, with no space inside, in the
  private chat with the person who sent it, and the answer goes to that
  chat. `/pause` and `/resume` (section 8, "The pause") count only from
  an approver. A person who needs `/pause` is in a hurry, so it counts in
  any case and with any text after it, and no limit drops it; only its
  answers, with those to `/resume`, are at most 10 in any 60 seconds. `/grants` (section 8) counts only from an approver, with at most
  3 answers to each approver in any 60 seconds. `/id` counts from any
  person, not from a bot: the answer is that person's own Telegram user
  ID and nothing about the bot. All people together get at most 3 answers
  in any 60 seconds, one at a time, each in one try of at most 3 seconds.
  The answer goes out in the background, so no tap waits for it. So a new
  approver can tell the owner their ID while the broker runs (issue
  #300). Every other text sent to the bot is ignored, without an answer.
- If `getUpdates` fails with a conflict (another program polls with the same
  token, or a webhook was set), the broker logs an alert and sends a
  message: the bot token may be stolen. Then the Telegram code stops
  taking answers, so the polling stops for good (below), and the broker
  writes an `error` entry with code `poll_conflict` to the audit log. A
  conflict says that someone else may read the answers, so the broker
  does not go on: `sealtap broker` stops, and exits with code 76 (section
  15). The example systemd unit does not start it again after that code,
  so a stolen token does not bring a new alert at each restart.
- When the broker stops, it stops the polling first. It cancels the
  `getUpdates` call that waits, and closes its connection at once, with a
  TCP reset (`SO_LINGER` 0): the kernel drops a request that it has not
  sent yet. After that the broker sends no `getUpdates`. So after a
  restart, the new broker is the only one that polls. One case remains:
  a `getUpdates` request that was already on its way when the broker
  stopped. If it reaches Telegram after the new broker started to poll,
  Telegram ends the new poll with a conflict. Then the new broker sends
  the alert and stops, although no one else uses the token. This needs a
  stop at the moment when the old broker sends `getUpdates`, and a delay
  on the network that is longer than the time until the new broker
  polls. After a crash or an error, the example unit waits 5 seconds
  before it starts the broker again (`RestartSec=`). But `systemctl
  restart`, and a package upgrade that restarts the broker, start the
  new broker as soon as the old one has ended: then only the end of the
  stop and the start lie between them. A proxy (below) can also pass on
  a request after the broker closed its connection to the proxy. If this
  alert comes right after a restart, and no other program uses the
  token, start the broker again.
- If Telegram refuses `getUpdates` in another way, with a code from 400
  to 499 other than 409 and 429, such as 401 for a token that was
  revoked, the polling stops for good too. After 401 or 404, Telegram
  does not accept the bot token, and only a new token helps: `sealtap
  broker` exits with code 77, and the example unit does not start it
  again. After another code, it exits with 1 (section 15).
- The bot token is in the request URL, and Go's HTTP errors include the
  URL. So no error and no log line of the Telegram code holds Go's error
  text: an error names the Bot API method and a fixed reason, and at most
  a number such as Telegram's error code. Telegram's own description of
  an error is never shown either, because it can quote the message text.
- The Telegram code speaks only HTTP/1.1, because Go's HTTP/2 debug
  output (`GODEBUG=http2debug`) prints the path of each request, with the
  token. It follows no redirect. Each try of a call takes at most 15
  seconds (65 seconds for `getUpdates`), and an answer is at most 4 MiB.
- It uses a proxy from the environment, as Go reads it: `HTTPS_PROXY` or
  `https_proxy`, except for the hosts in `NO_PROXY` or `no_proxy`. A
  normal proxy sees only the host name, because the URL with the token is
  inside TLS. A proxy that inspects TLS, with its own certificate
  authority in the system's store, sees the token, and it can fake the
  answers of Telegram, so also taps. Do not use such a proxy for the
  broker. At start, the broker logs one line when it uses a proxy: the
  proxy's host, never a user name or a password from the setting. Go
  also takes the certificate authorities from other places when
  `SSL_CERT_FILE` or `SSL_CERT_DIR` is set; a certificate authority there
  sees the token too, as such a proxy does. So the broker logs the name
  and the path of each one that is set. Only root can set these
  variables for the broker. Every user can read the `Environment=` lines
  of a unit (`systemctl show`), so a proxy setting with a password goes
  into an `EnvironmentFile=` that only root can read.
- The token file must hold one bot token: the bot's ID in digits, `:`,
  and 30 to 64 letters, digits, `_` or `-`. Space around it, such as a
  newline at the end, is fine.
- If Telegram cannot be reached, a message cannot be sent or answered. The
  Telegram code may try to send a message again until its request
  expires. If it cannot send it, the request is denied. A request whose
  message was sent waits until it expires, then it is denied.
  - A call is tried at most 5 times. Before the next try, it waits 0.5
    seconds, then twice as long each time, at most 8 seconds, but never
    less than Telegram asks for with code 429 (`retry_after`). It takes
    that wait as 1 second to 10 minutes; a 429 without the JSON of the
    Bot API, such as the page of a proxy, counts as 1 second. It never
    waits past the end of the request. An alert waits at most 30
    seconds in all, also when the broker gives it no time limit.
  - A network error can come after Telegram sent the message. Then the
    message can come twice. Only the message that Telegram confirmed
    counts; a tap on the other one is refused.
  - The polling does not stop for such errors. It waits 1 second, then
    twice as long each time, at most 30 seconds, but never less than
    Telegram asks for. So it never calls again at once.
- If the polling stops for good, no answer can come any more. Then every
  request that waits for the person is denied at once, and so is every new
  request that needs a message. A message or a notice that is still being
  sent stops too, and no new notice goes out, so a "never ask" use that
  needs a notice is denied as well. A notice about the version of a
  client (below) is different: no new try of it starts, but a try that is
  still being sent goes on until the service stops (section 15). The
  check for a newer release (section 15) goes on too, until the stop
  ends it first. The approval core would still let grants and "never
  ask" rules with `notify = false` allow requests, but the broker denies
  every request from then on (503), and `sealtap broker` stops (section
  15). On a
  polling conflict, the broker first writes the `error` entry with code
  `poll_conflict`.
- Messages about "never ask" uses can go to a second chat
  (`notice_chat_id`), so the approval chat stays for approvals only.
  They are silent (`disable_notification`). At most 20 notices go out in
  any 60 seconds, for all clients together, because Telegram allows
  about 20 messages per minute in a group. A notice that could not be
  sent counts too. A use that would need one more notice is denied as
  for the limit per client in section 8: with cause `limit`, and it does
  not count for `max_per_day`, because no notice went out. So a burst of
  notices of other clients cannot use up the one use of a night. Any
  other failure to send a notice denies the use with cause `error` (code
  `approver_failed`), and the use still counts, because the core cannot
  tell if the notice went out. That holds for Telegram's own code 429
  after the last try too: an earlier try may have sent the notice.
- A notice about the version of a client (section 10) goes to the same
  chat, also silent and with link previews off. It does not count toward
  the 20 notices above, nor toward the 6 of a client in section 8, so a
  "never ask" use right after it still gets its notice. It has its own
  limit: at most 3 in any 60 seconds, for all clients together, so it
  takes little of what Telegram allows in the chat. Telegram counts all
  the messages of the chat, though. With up to 3 notices about versions
  in a minute, such as right after a start, about 18 notices of "never
  ask" uses already pass the about 20 that Telegram allows. Then
  Telegram can refuse a notice of a "never ask" use with its code 429.
  If the tries of that notice do not get through in time, the use is
  denied, as for any other failure of its notice. This needs about 18
  such uses in one minute, so it is rare.
- A notice about a newer release (above) goes to the same chat, also
  silent and with link previews off. It shares the limit of 3 in any 60
  seconds with the notices about versions, so it takes nothing from the
  notices of "never ask" uses either. The check for a newer release
  sends it on its own, so it never delays or denies a request. Each try
  is one call. A try that fails, also one that the limit stops, is
  logged, and the next check, 1 hour later, tries again (section 15). A
  try can fail after Telegram took the message, such as on a time-out;
  then the next try sends it again. Once a notice went out, that release
  gets no more. A try that is still being sent when the broker stops is
  cancelled (section 15, step 1 of the stop).
- The broker sends a notice about a version in the background, so it
  never delays or denies a request. A client has at most one try at a
  time, and each try is one call. A try that fails, also one that its
  limit of 3 stops, is logged. Then the next request of that client that
  comes at least 60 seconds after the failure makes a new try; there is
  no timer. Once a notice went out, that client gets no more tries in
  this start. A try can fail after Telegram took the message, such as on
  a time-out; then the next try sends it again. Such a repeated notice
  is rare and does no harm. A try that is still being sent when the
  service stops is cancelled (section 15, step 3 of the stop), and a try
  that fails while the broker stops says that no new try comes. So each
  client gets one such notice in each start, rarely more than one, and
  at most one try a minute.

### More than one approver

A broker that a small team shares can have more than one approver:
`[telegram] user_ids = [A, B]`, at most 10 (section 14). `user_id = A`
is the short form of one approver, and one approver works as before:
the same messages, the same checks, the same audit entries.

- A request goes to the **private chat of each approver**: one message
  each, with the same text and buttons. The messages go out at the same
  time. The core knows one message for the request: the first one in the
  order of `user_ids` that went out. The Telegram code maps the message
  of each approver to it. A tap counts only from a listed user, in that
  user's own private chat, on the message that went to that user: the
  checks of "How an answer is bound to one request", done for each user.
- A message that cannot be sent to one approver (for example 403: the
  person did not send `/start` to the bot, or blocked it) does not stop
  the request, if the message went out to at least one approver. The
  broker logs it, and the audit log gets an `error` entry with code
  `approver_failed` and the `user_id` of that approver (section 9). If no
  message went out, the request is denied, as with one approver. Each
  send has its own limit of 20 seconds, so one slow chat does not hold
  up the others: until all sends end, a tap is too early ("Not ready
  yet"). A send that ran out of time may still have gone out; a tap on
  that message never counts, because the broker does not know it. The
  warning before the end of a standing grant goes out in the same way;
  a warning that does not reach one approver is only logged, as it asks
  for no decision.
- **The first valid tap decides.** The core takes the request out of the
  waiting list under one lock, so a second tap, on any message, cannot
  count. Before the broker edits any message, it notes the final text of
  every message of the request. So a late tap on another approver's
  message is a normal late tap: it does not count, it raises no alert,
  and the message gets the result again. Then the broker edits all the
  messages, at the same time, and removes their buttons.
- The result line says who decided: "by you" on the message of the
  approver who tapped, and "by NAME" on the others, such as "👍 approved
  for 15 min by Bea at 12:00:00". NAME comes from `[telegram] names` in
  the config, or is the user ID. It is never Telegram's own display name:
  the user chooses that, and can make it look like anything. With one
  approver, the line says "by you", as before.
- A started scheduled grant shows Revoke on the message of every
  approver, and any approver can revoke it on their own message. The
  warning before the end of a standing grant goes to every approver, and
  any approver can tap Renew on their own message. The end of a grant
  shows who approved it and who revoked it.
- Notices go to `notice_chat_id`, which is required with two or more
  approvers (section 14), so a notice is one message that the team
  reads. Alerts, such as a polling conflict or a changed message, go to
  the private chat of every approver; an alert fails only when it reached
  nobody.
- The budget of refused taps that are reported (section 7, "Telegram
  details") is kept for each approver, apart from the budget of other
  users. So one approver's taps cannot crowd out the reports of
  another's.
- The limits of section 8 count requests, not messages: a request to
  three approvers is one message waiting, and one new message. (A
  request in parts counts each part; see "Approvers of a block" below.)
- Without `approvers` on the `[access.*]` blocks, all approvers are
  equal: any listed approver can approve any request of the broker. So
  the weakest Telegram account among them decides how safe the broker
  is (THREAT-MODEL.md, T5). With `approvers`, see below.
- A change of the list needs a restart, as every `[telegram]` change but
  the two wait times (section 14, "Reload"). `sealtap broker config-diff`
  marks an added approver with ⚠, because it widens who can approve, and
  names the blocks in use that this person cannot approve. A removed
  approver, another first one, and notices that still go to a person who
  left get ⚠ too.
- After a start with `user_ids`, the broker asks Telegram once whether
  the bot can write to each approver (`sendChatAction`, which sends no
  message). When Telegram says no (400 or 403: the person never sent
  `/start`, or blocked the bot), the others get an alert that names the
  person and the fix. When nobody can be reached, the notice chat gets
  it, without a name or a user ID: a person who is no approver now may
  still read there. This delays nothing, and the broker runs in both cases
  (issue #300). A person who approves only in a request group can still
  do that.
- Why private chats by default, and not a group chat: a group can get
  new members, and every member reads every request. Each approver's
  chat stays private, and the private-chat check stays as it is. A
  block can choose a group chat for its requests (`request_chat_id`,
  "A group chat for a block" below).

### Approvers of a block

An `[access.NAME]` block (section 8, "Access blocks") may name its
approvers: `approvers = ["Ana", "Bea"]`, names from `[telegram] names`
or user IDs from `user_ids` (section 14). Then the requests of its rows
go only to these people, each in a private chat, and only their taps
count. A block without `approvers`, a block that lists every approver,
and a section in the old form have every approver, as before.

- **The gate.** The core checks the user ID of each tap against the
  approvers of the part it is on, after all the checks of "How an
  answer is bound to one request". A tap by another approver of the
  broker changes nothing, and the Telegram code writes a `foreign_tap`
  entry with cause `not_approver`, the client, the blocks and the part
  (section 9). A forwarded or copied message, another chat, an edited
  message and a bot are refused as before: the tap must be on the
  message that went to that user, in that user's private chat.
- **A request in parts.** When the secrets of one request have
  different approvers, the core splits the request in parts: one part
  for each set of approvers, in the order of the first secret of each.
  Each part has its own message to each of its approvers. A request
  whose secrets all have the same approvers has one part: one message,
  as before. An SSH login, an SSH grant and a website login have one
  key or one login, so one part. Requests for scheduled and standing
  grants (`sealtap preapprove`) are split in the same way.
  - The request passes only when **every** part is approved. **Any
    Deny**, on any message of the request, also on the message of a part
    that is approved, denies the whole request, and starts the pause of
    section 8 for every secret of the request.
  - **One deadline** for the whole request. A part that is not answered
    in time denies the whole request (cause `expired`).
  - **All parts go out together**, and only when the limits of section 8
    allow all of them. A part whose message reached none of its approvers
    denies the request (cause `error`, code `approver_failed`), and the
    messages of the other parts get the result.
  - **No message is edited while the request waits** (an edit is the sign
    of a stolen bot token, above). So each message shows, when it is
    sent, the whole request: its own secrets, then a line for each other
    part with its secrets and its approvers, such as
    `✅ part 2: ana-token (access server-ana): Ana`, and the line
    `✅ part: 1 of 2; the request passes only when every part is
    approved`. A tap that approves a part gets its answer in the popup:
    "Approved. The request waits for its other parts." When the request
    ends, every message gets the result, loses its buttons, and gets a
    line for each part that says who approved it, or "not approved".
    If the edit would exceed 4096 UTF-16 units, these lines leave out
    the repeated secret names. The broker then shortens claimed fields
    as needed. If the body still cannot fit, it shows only the title
    with the request code, the result and the decisions.
  - **"Approve N min" is per part:** it shows only when every secret of
    the part has `window`, and N is the shortest window in the part.
  - **No grant before the last part.** Grants start only after the last
    part is approved, and only once the `decision` entries are on disk.
    The grants of each part end at that part's tap time plus its N, as
    today: a later part does not make them longer.
  - **A part that is approved does not change.** A further Approve on it,
    by anyone, with any button, is a late tap for that part: it changes
    nothing, and its popup says who approved it ("This part is approved
    already, by Ana."). So a later tap can never make a window that the
    deciding approver did not choose.
  - **A Deny of another request** for a secret of a part that is
    approved, after that part's tap, denies the request when its last
    part is approved (cause `limit`): a grant or a value never comes from
    a tap that is older than a Deny of the same secret.
  - A person who is an approver of two parts gets two messages, and taps
    each.
  - A notice of a "never ask" use, or of a scheduled grant, is one notice
    with every secret, as before: notices are never split.
  - A later step may make a part need more than one tap (N of M); one
    tap is enough now.
- **Grants.** A scheduled or standing grant keeps the approvers of each
  part of its request. Any of them may tap Revoke; the message of the
  first part keeps the Revoke button. Renew counts only from a person
  who is an approver of every part, as a new request would need; when
  nobody is, every Renew is refused (`foreign_tap`, cause
  `not_approver`), and the client must ask for a new standing grant. The
  warning before the end of a standing grant goes to the approvers of
  its rows. `/grants` shows each person only the grants they may act on.
  When a grant has approvers, the weekly summary goes to the private
  chat of each approver, with only that person's grants; without, it
  goes to `notice_chat_id` as before.
- **Alerts and notices.** Alerts about the whole broker, such as a
  stolen bot token, a polling conflict or a torn line in the audit log,
  go to every approver privately, as before. No alert is about one
  client now; one that is will go to the approvers of all rows of that
  client. Notices do not change: they go to `notice_chat_id`.
- **Reload.** `approvers` is part of the row (section 8). A reload that
  changes a row's approvers ends the grants of that row, and denies its
  requests that wait in the queue or for a tap (cause `config_changed`).
  So a person who was just removed cannot approve a request that was
  already waiting. For a logins row, such a reload is refused: it needs
  a restart, as any change of a logins row.
- `approvers` with `[ntfy]` is an error: ntfy has one topic for
  everyone.

### A group chat for a block

A shared machine: several people use it, and any of them may approve
its requests. One message in a group chat of these people is easier to
follow than one private message each. An `[access.NAME]` block may name
a Telegram supergroup: `request_chat_id = -1001234567890`. Then the
part of a request for this block goes as **one message to that group**,
not to private chats.

- **A part** is made by (approvers, `request_chat_id`). Two blocks with
  the same approvers but another chat, or one with a chat and one
  without, are two parts, each with its own message and its own tap.
- **Who sees it.** Every member of the group sees the request: its
  machine, its secrets and the claimed lines. Members who join later see
  the new messages, and the older ones too unless the group hides its
  history from new members. So a request group holds only the block's
  people and bots, and nobody else. The lines that name approvers show
  the names of `[telegram] names`, or else the user IDs: set `names`, so
  that the group does not read the approvers' user IDs.
- **The gate: only the block's approvers' taps count**, checked by user
  ID: the block's `approvers`, or every approver of the broker when the
  block has none. This changes one check of "How an answer is bound to
  one request": for such a part, the tap must come in that supergroup,
  on the message that the broker sent there, not in a private chat. The
  other checks stay. A tap that does not count changes nothing and is
  written as a `foreign_tap` entry with its `user_id` and `chat_id`:
  - a group member who is no approver of the broker: cause
    `other_user`, and no popup;
  - another approver of the broker, who is not an approver of the block:
    cause `not_approver`;
  - the same message number in another chat, or a chat that is not a
    supergroup: `other_chat`; a tap in a private chat on the number of
    the group message: `wrong_message`;
  - a forwarded copy: `forwarded_message`; a bot: `bot`, and no popup;
  - an edited message, or other buttons: `edited_message`, with the
    alert of a changed message, as in a private chat. A Deny still
    counts there.
- **The first valid tap decides**, under the one lock of the core. When
  the request ends, the message says who decided, by name, such as
  "👍 approved once by Cem at 12:00:00", never "by you": everyone in the
  group reads it. It loses its buttons. A late tap is a normal late
  tap; the second tap of the person who decided gets the popup "Your tap
  already counted." The message is never edited while the request waits,
  except for the second tap of a strong key (section 8, "Strong keys").
- **The message names whose taps count:** the line `✅ approvers: Bea or
  Cem; only their taps count` (or "any approver"). In a request in parts,
  the line of a part in a group says so: `✅ part 2: github-token (access
  team): Bea or Cem, in a group chat`.
- **Grants.** Revoke on the message of a scheduled grant in the group
  counts only from an approver of the grant's rows, as in "Approvers of
  a block": the block's approvers, and in a request in parts also the
  approvers of the other parts, whose private messages have no Revoke
  button. A Revoke only takes a right away. A tap of any other member
  does not count. The `grant_ended` entry of a Revoke in the group names
  the chat. The warning before the end of a standing grant, with its Renew
  button, goes privately to the approvers of its rows, as before.
  `/grants` stays in private chats only: the bot does not answer it in a
  group.
- **Notices and alerts do not change.** Notices go to `notice_chat_id`.
  Alerts go privately to every approver.
- **The check of the chat.** At start and at reload, the broker asks
  Telegram for each `request_chat_id` (`getChat`). The call must succeed
  and return a supergroup with the same ID. If not, the broker refuses
  the config, and the error names the block and the key, such as
  `[access.team] request_chat_id: Telegram cannot open the chat
  -1001234567890 (...); add the bot to the group, check the ID, and try
  again`. `sealtap doctor broker` checks the form of the ID with the
  config (it never calls Telegram, section 15); a broker that does not
  start because of the chat shows the error in its `service` check.
- **The bot in the group.** The bot needs only the right to post in the
  group. Telegram sends button taps to the bot also with privacy mode on.
  So keep privacy mode on, and do not make the bot an admin: with
  privacy mode off, every message of the group comes to the bot, and a
  busy or hostile member could slow down the taps. A member can still
  tap the buttons many times; each such tap costs the bot one short
  answer, and its report counts in the budget of other users. With privacy mode on,
  the bot still gets commands such as `/grants@bot`; it ignores them in
  a group.
- **Audit.** The `decision` entry of an answer in a group has `chat_id`,
  the group, next to `user_id` (section 9). A `foreign_tap` entry always
  has both.
- **Reload.** `request_chat_id` is part of the row (section 8), as
  `approvers` is. A reload that changes a row's `request_chat_id` (new,
  changed or removed) ends the grants of that row, and denies its
  requests that wait in the queue or for a tap (cause `config_changed`).
  For a logins row, such a reload is refused: it needs a restart.
  `sealtap broker config-diff` marks a new or changed request chat with
  ⚠, because more people see the requests.
- **Errors.** `request_chat_id` must be the ID of a supergroup: it starts
  with `-100`, such as `-1001234567890`. Any other number is an error
  that names the block and the key. `request_chat_id` with `[ntfy]` is an
  error: ntfy cannot tell who tapped.

### N of M approvals

One tap approves a request. So one approver's Telegram account, if it
is stolen or misused, is enough to get any secret that this approver
may approve. For a strong secret, such as a production deploy key, an
`[access.NAME]` block may ask for taps by more than one person:
`required_approvals = 2`. Then the block's part of a request (see
"Approvers of a block") passes only after taps by **2 different
approvers** of the block.

- **A part** is made by (approvers, `request_chat_id`,
  `required_approvals`). Two blocks with the same approvers but another
  N are two parts. Without the key, N is 1, and nothing changes.
- **Limits.** N is at least 1, and at most the number of the block's
  approvers: its `approvers`, or every approver of the broker when it
  has none. A larger N, or 0, is a config error that names the block
  and the key. `required_approvals` with `[ntfy]` is an error: ntfy
  cannot tell who tapped.
- **Different people.** Taps count by user ID. The same person tapping
  twice counts once: the first approval stays, and the second one
  changes nothing, also with another button. It gets the popup "Your
  tap already counted." and a `foreign_tap` entry with cause
  `not_allowed`. Once the part has its N approvals, a further Approve is
  a late tap for that part, as in "Approvers of a block".
- **One Deny denies**, from any approver of the part, at any time
  before the request ends, also from an approver who approved before.
  A Deny says that something looks wrong, and a deny is always safe. It
  denies the whole request, with the 60-second pause.
- **Not enough people reached.** A part whose message reached fewer than
  N of its approvers (a private message that could not be sent, or ran
  out of time) can never pass. The request is denied at once, as a part
  that reached nobody is: cause `error`, code `approver_failed`, with an
  `error` entry for each approver that the message did not reach. A
  message in a group chat reaches every approver of the part.
- **One deadline.** All N taps must come before the deadline of the
  request. With fewer taps, the request expires and is denied.
- **The grant ends at the earliest end of the N taps:** each tap's time
  plus the N minutes that it chose ("Approve 15 min"). When one of them
  taps "Approve once", there is no window. So a later tap never makes a
  grant longer than an earlier one chose. A Deny of the same secret by
  another request after the first tap stops the grant, as for a request
  in parts.
- **The messages.** A tap that counts does not edit the message while its
  request waits (section 7). So the buttons stay on every message of the part until
  the request ends, and the message says from the start what is needed:
  `✅ needs: 2 approvals, each by another of Ana, Bea, Cem; one Deny
  denies`. A tap that counts gets the popup "Approved 1 of 2. Waits for
  1 more." When the request ends, every message shows who approved,
  such as `👍 approved once by Ana and you at 12:00:05`, and for a
  window when it ends, `..., until 12:15:00`. A request that did not
  pass shows the approvals that it had: `approvals: Ana, 1 of 2`.
- **Private chats and group chats.** Both work. In a group chat (see "A
  group chat for a block"), the N approvers tap on the one message in
  the group.
- **Scheduled and standing grants** need N taps too, on their request.
  The grant keeps N: its **Renew** needs taps by N different approvers
  who may renew it (an approver of every one of its rows). Each Renew
  tap that counts gets its popup ("Renew counted 1 of 2. Waits for 1
  more.") and its `approval` entry before it counts. The renewal's
  length counts from the first Renew tap that counted, not the last. The
  messages of the grant keep naming every approver who approved it. The
  Renew taps wait on the warning until the grant ends; a reload that changes N ends the
  grant. A grant whose rows have different approvers needs N people who
  are approvers of every row; when fewer people are, it cannot be
  renewed, and a new grant is made instead. **Any one approver can
  Revoke:** ending a grant is always safe.
- **A time that starts at the tap**, such as the one minute of a login
  pre-approval (section 21.7), starts at the first approval of the part,
  so a later tap never makes it longer.
- **A "never" block** asks the person outside its `hours` and over its
  `max_per_day` (section 12). Those asks need N taps too.
- **Audit.** Each approval that counts has an `approval` entry: who
  tapped, the button, its number and N (section 9). The `decision` entry
  of the part, or of the request, names in `approved_by` the user ID of
  every approver who approved, and `required_approvals`; its `user_id`
  is the last of them, and its answer and window are what all of them
  give.
- **Reload.** `required_approvals` is part of the row (section 8), as
  `approvers` and `request_chat_id` are. A reload that changes N, up or
  down, ends the grants of that row, and denies its requests that wait
  in the queue or for a tap (cause `config_changed`). For a logins row,
  such a reload is refused: it needs a restart. A reload whose
  `[telegram] user_ids` or `approvers` leave fewer approvers than N is
  refused, as any config error is. `sealtap broker config-diff` marks a
  lower N with ⚠: one account can then do more.

### Merged SSH logins

*(Built: `internal/approval/merge.go`, `internal/telegram/merged.go`.)*
A program that logs in to five hosts at once sends five messages. With
`merge_ssh_logins = true` in `[telegram]`, such logins share one message.
The default is `false`: then nothing waits, and each request has its own
message.

```
🔐 2 SSH logins · request k3f9
✅ machine: laptop
✅ key: deploy

1. request m2x2
✅ host: web-1 (host key SHA256:abcd…)
✅ remote user: deploy
— claimed by the agent —
command: ssh deploy@web-1 uptime
⚠️ not shown: 2 command lines of parent programs

2. request m2x3
✅ host: web-2 (host key SHA256:efgh…)
✅ remote user: deploy
— claimed by the agent —
command: ssh deploy@web-2 uptime
⚠️ not shown: 2 command lines of parent programs

expires 12:01:30 (89 s)
[ Approve all 2 once ] [ Approve all 2 for 15 min ] [ Deny all 2 ]
```

- **What may share a message:** SSH logins of one client with one key
  that need a tap, and that arrive within 1 second of the first of them.
  At most 5; the list is closed as soon as it has 5. Never a login with a
  strong key (section 8, "Strong keys"), and never a request of another
  kind.
- **The list is closed before the message goes out.** From then on nothing
  joins it, also while it waits in the queue. A later login makes a new
  message. The broker never edits the list. A login whose client hung up
  before the message is made is not in it.
- **What it shows of the claimed command** (#354). Only the command line of
  `ssh` itself. The client also sends the command lines of up to three
  parents of `ssh`, and the shell of an AI agent has a very long one. A
  shared message leaves those out, and says below each login how many. The
  number comes from the client too, so it stands below "claimed by the
  agent". The `request` entry in the audit log has these lines, masked and
  shortened as in a message of its own ("What a message shows"). A login
  that is alone in its message shows its parents, as without the key.
- **Nothing is cut without a word.** A login whose claimed command line of
  `ssh` or whose reason is longer than 150 UTF-16 units has a message of its
  own. So the longest list fits in one Telegram message with all its lines.
- **One tap is for the lines on the phone, no more.** The message has an ID
  of its own in its buttons (section 7, "How an answer is bound to one
  request"), and the buttons say how many logins they are for. Each login
  is still a request of its own: its host key, user and data were checked
  before it joined, it gets its own signature, and "Approve all N for 15
  min" makes one grant for each host key and user in the list, as N
  messages would. Deny denies all of them, and has the effects of a Deny
  of one (section 8).
- **A login that has ended gets nothing.** When a client hangs up while the
  message waits, a later approval does not count for its login, and the
  message then says `not approved, it had ended before: request m2x3`.
  When every client hung up, the message says that it was cancelled.
- **Limits.** The message counts as one in the limits of section 8. So a
  client can ask for up to 5 times as many logins in a minute as without
  the key, each of them on the phone.
- **A pause** (section 8, "The pause") denies every login of the list, also
  while the list is still open.
- **Audit.** Each login has its own `request` entry, with the text of the
  whole message, and its own `decision` and `signed` entries. The buttons
  carry an ID of the message, which is not in these entries; the
  `message_id` of the `decision` entries links the logins of one message.
- A login alone in its list has a message as without the key, 1 second
  later.
- **Telegram only.** A message of ntfy has less room, so a full list does
  not fit there. `[ntfy]` has no such key.

### ntfy details

[ntfy](https://ntfy.sh) is an open-source push service that can be
self-hosted. A broker with `[ntfy]` in its config (section 14) uses it
in place of Telegram. The message shows the same lines as on Telegram,
as plain text: the first line is the title. The rules of the core stay:
the first valid answer wins, and a late or second answer changes
nothing. What differs:

- **Two topics.** The broker publishes each message to the request
  topic. The person's phone subscribes to it. The buttons answer on the
  answer topic. Only the broker reads it. The two must differ. One access
  token (`token_file`) publishes and reads.
- **The buttons.** A request gets the buttons that it allows, as on
  Telegram: Approve once, Approve N min, Deny. Each is an ntfy `http`
  action: the phone sends a POST to the answer topic of the same server,
  with the body `{"request":"<id>","action":"once","value":"<value>"}`
  (the action is `once`, `window`, `deny` or `revoke`). The phone then
  clears the notification. The broker reads the answer topic with a
  long-lived subscription, so it needs no open port, and the phone never
  connects to the broker.
- **The value.** Each button gets its own value: 16 random bytes from
  `crypto/rand`, as base64url. It is only in the message and in the
  broker's memory, never in the audit log or the journal. It is not the
  request ID. ntfy does not say who pressed a button, so the value is the
  only proof. An answer counts only when all of these are true:
  - its body has exactly the form above, as Go's `json.Marshal` writes
    it, with no other field and no attachment;
  - its request waits for an answer, and its message has a button of
    that action;
  - its value is the value of that button, compared in constant time.
    The value of the Deny button never approves, and the value of
    another request never counts;
  - the approval core takes it (section 7 above: the request, the time,
    the action).

  After an answer that counted, or that came too late, the broker forgets
  the values of that request. So the same answer sent again does nothing.
  The broker keeps the values of at most 4,096 requests; then a new
  request is denied.
- **Who answered.** ntfy cannot say. So the core takes an ntfy answer
  without a user ID, and the `decision` entry has `user_id` 0 and
  `channel`, `ntfy:` and the answer topic (section 9). Anyone who can read
  the request topic can answer: whoever runs the server, and whoever may
  read the topic (THREAT-MODEL.md).
- **Refused answers.** Anyone who may write to the answer topic can send
  an answer, so an answer that does not count is only logged, never
  written to the audit log (ntfy has no `foreign_tap` entry). At most 20
  such log lines go out in a minute, for refused answers, lines that are
  not valid JSON and lines over 16 KiB together. The broker counts the
  others, and logs how many it dropped.
- **A press too early.** A press can come before the server confirmed the
  message. Then the broker logs it and does nothing, and the value stays.
  But the phone has cleared the notification, so the request only
  expires, unless the same answer comes again.
- **When a request ends,** the broker replaces its message: the same
  sequence ID, the same lines, the result in place of the expiry (the same
  results as on Telegram), and no buttons. A scheduled grant that started
  keeps one Revoke button, with a new value. When the grant ends, the
  message is replaced again, without buttons.
- **Priorities.** A request: 4 (high). A notice of a "never ask" use, the
  message after its request ended, the notice about the version of a
  client, and the notice about a newer release: 2 (low). An alert, and
  the notice about a newer release that fixes a security problem: 5
  (urgent).
- **Size.** ntfy sends a message over 4,096 bytes as an attachment. The
  broker never does: it shortens the claimed lines, as for Telegram, so
  the text stays under 4,096 bytes and the whole JSON body under 7,168
  bytes (ntfy refuses a body over 8,192 bytes). If the message still does
  not fit, the request is denied.
- **The subscription.** The broker reads `<server>/<answer topic>/json`
  with the token. The first connection asks only for new messages. When
  the connection ends, the broker connects again and asks for the
  messages since the last one it read (or since its start), so no answer
  is lost. It waits 1 second before that, then twice as long each time,
  at most 30 seconds. The wait goes back to 1 second only after a message
  or a keepalive came, so a server that closes each connection at once
  does not get a new connection each second. ntfy sends a keepalive every
  45 seconds; after 2 minutes without a line, the broker connects again.
- **A refused token.** If the server answers the subscription with 401
  or 403, only a new token or new access rules help. Then no answer can
  come any more, as when Telegram's polling stops for good (above), and
  `sealtap broker` exits with code 77 (section 15).
- **Sending.** A message, an end, an alert or a notice about a release
  goes out with at most 3 tries: after a network error, code 429 or a
  server error, it waits 0.5 seconds, then twice as long, at most 4
  seconds, and never past the end of the request. A notice of a use gets
  one try. Each try takes at most 15 seconds. A message can come twice
  after a network error; only the message that the server confirmed has
  the values that the broker keeps. At most 20 notices of uses go out in
  any 60 seconds, as on Telegram.
- **The server.** It must use `https`. The client needs TLS 1.2 or newer,
  follows no redirect, and uses the proxy from the environment, as the
  Telegram code does. The token goes only in the `Authorization` header,
  never in a URL. No error and no log line holds the token, a value, Go's
  error text or the server's text.
- **No standing grants on ntfy.** The command `/grants`, the warning
  before a standing grant ends, the weekly summary and the alarm of a
  standing grant (section 8) are Telegram only. So a config with
  `[ntfy]` and `[standing]` does not load: without the alarm, nobody
  would see a misused grant.
- **No pause on ntfy.** ntfy has no `/pause` and no `/resume` (section 8,
  "The pause"): use `sealtap revoke --all`, or stop the broker. A broker
  that was paused with Telegram stays paused when its config changes to
  ntfy. To end the pause, put `[telegram]` back.

## 8. Rules and grants

Each secret and each key has a rule:

| `ask` | meaning | buttons |
|---|---|---|
| `always` | Ask for every request. | Approve once · Deny |
| `window` | Ask; the approver may also allow the next N minutes. | Approve once · Approve N min · Deny |
| `never` | Do not ask. See [decision 3](#12-decision-3-unattended-runs). | none |

A rule may also have `preapprove = true`, for scheduled grants (below). It
is off by default, and the config check refuses it with `ask = "never"`.
A rule may have `standing = true` too, for standing grants (below).

Any other `ask` value, also an empty one, denies the request. So does a
`never` rule for a key without `hosts`, and a `never` rule that does not
name exactly one client. The config check refuses all of these (section
14); the approval core denies them again.

### Access blocks

*(built: `internal/config/access.go`, issue #264)*

A rule lives in an `[access.NAME]` block: a set of clients and one rule
(the keys `ask`, `window`, `hours`, `max_per_day`, `notify`,
`preapprove`, `standing`). Each `[secret.*]`, `[key.*]`, `[project.*]`
and `[logins.*]` section, and each logins item, lists the blocks it
allows with `access = [...]`. So one person with two machines can have
one secret that the desktop gets with no tap at night and the laptop
asks for each time, under one name:

```toml
[access.laptop]
clients = ["laptop"]
ask = "always"

[access.desktop-nightly]
clients = ["desktop"]          # "never": exactly one client
ask = "never"
hours = "03:00-03:20"
max_per_day = 1

[secret.crm-read]
store = "vault"
id = "11111111-1111-1111-1111-111111111111"
access = ["laptop", "desktop-nightly"]
```

- **One table.** Each (client, section) pair, and each (client, logins
  item) pair of an item with its own `access`, is one row: the client,
  the section, the block and its rule. The broker builds the rows at the
  start and at each reload, from the config that passed the check. The
  approval core finds the row of the client for the section of each
  request, decides with its rule, and checks the rule again (a valid
  `ask`, a `window` in range, a `never` rule with exactly one client,
  the row's own). A section with both forms, a client in two of its
  blocks, or a block without a name gives no row: the request is denied.
- **One block per client per section.** A client may be in only one of
  the blocks that a section (or a logins item) lists. Nothing is merged
  between blocks.
- **What wins stays.** A logins item's `access` replaces the section's
  for that item (21.2). A `[secret.*]` entry with the ID of a project
  secret replaces the project's rows for that ID (section 14,
  "Projects").
- **One edit of a block can change many secrets.** Every section that
  lists the block gets the change. `sealtap broker config-diff` compares
  the rows, so it lists each row that changes (section 15).
- `hours` and `max_per_day` count per (client, section): two secrets
  that share a block do not share their uses. Grants stay per (client,
  secret), as above. A reload keeps a grant only while the new config
  has its row with the same block and the same rule (section 14,
  "Reload").
- `hosts` stays on the `[key.*]` section.
- The message and the audit entry name the block of each row from a
  block: a secret as `crm-read (access laptop)`, a project secret as
  `ci/GITHUB_TOKEN (project ci, access laptop, ID …1a2b3c4d)` or
  `ci/GITHUB_TOKEN (rule of secret NAME, access laptop, ID …1a2b3c4d)`,
  and a key or a login on a verified line `access: NAME`. The audit
  subject gets `access`: a list of `{"name", "access"}`, one for each
  secret, key or logins section whose row came from a block. A row of
  the old form is shown and logged exactly as before.
- **The old form is deprecated.** `clients` and the rule keys directly
  on a section still work, as one block without a name. The broker logs a
  warning for each such section at the start and at each reload, and
  `sealtap doctor broker` shows it, with the section's name. A section has
  either the old form or `access`, never both. `sealtap broker
  config-migrate` prints the config with blocks (section 15). A later
  release removes the old form (issue #267).
- A block may name its approvers (#263, section 7, "Approvers of a
  block"); `approvers` is part of the row. Later steps add a group chat
  (#265) and N of M approvals (#266). The row carries its block, so they
  reach the approval core with it.

- A grant covers (client, secret) for secrets, and (client, key, host key,
  remote user) for SSH keys, until it ends. The host is matched by its host
  key, not by its name. A host can have several host keys, one of each key
  type, and a grant from a login covers only the host key of that login. A
  grant for `deploy@web-1` does not allow `root@web-1`. Using a grant does
  not make it longer. A second "Approve N min" for the same scope keeps the
  end that is later.
- A request with several secrets needs one approval for all of them. The
  "Approve N min" button shows only if every secret in the request has the
  `window` rule. N is then the shortest window among them, in whole
  minutes, rounded down, so a grant is never longer than a window. The tap
  makes one grant for each secret.
- A grant ends N minutes after the tap. A message shows the time of the
  tap to the second, and cuts the part of a second, so the end is cut to
  the start of its second too, on both clocks: a tap at 14:02:41.7 gives
  a grant until 14:17:41.0. It starts only once the `decision` entry of the
  tap is on disk (section 9). If that entry cannot be written, the grant
  never starts.
- A Deny ends the grants of that client for each secret or key of the
  denied request, at once. For a key, that is every grant of the client
  for the key: at every host key and for every remote user, as wide as the
  pause below. A Deny says that something looks wrong, so it ends more
  than the one host. It also stops a grant from an earlier tap that has
  not started yet. Grants of other clients stay.
- A window is 1 minute to 8 hours. A shorter one would give grants of 0
  whole minutes, so the rule would quietly act like `always`.
- Grants live in memory. A broker restart removes the grants of an "Approve
  N min" tap and the one-use login pre-approvals. Standing and scheduled
  grants are rebuilt from the audit log (below, "Grants after a restart").
  A reload of the config keeps the grants that the new config still allows
  (section 14, "Reload").
- A secret or key that is not in the broker config does not exist for the
  client. The client sends names, never store IDs. So the agent cannot ask
  for any other item in the store.

**Limits per client**, so a broken or hostile agent cannot flood the phone:

- At most 5 messages waiting for an answer, and at most 6 new messages in
  any 60 seconds. A message counts as waiting from just before it is sent
  until its request ends. A message that could not be sent still counts
  toward the 6. A message for more than one SSH login (section 7, "Merged
  SSH logins") counts as one.
- Other requests wait in a queue of up to 10, without a message, until
  both limits allow a new message. The oldest request leaves first. A
  request leaves the queue only if at least 30 seconds of its time are
  left. As soon as less is left, it is denied, so the person never gets a
  message they cannot answer in time. If the queue is full, the request is
  denied at once. So is a request that would have to wait, but has less
  than 30 seconds left.
- After the person taps Deny, new requests from the same client for any
  secret or key of the denied request are denied without a message, for 60
  seconds from the tap. Requests for them that already wait in the queue
  are denied too, because their messages would come during the pause.
  Messages that are already shown stay. A request that expired starts no
  pause. The text of the client then says to tell the approver before the
  next request (section 15); a client that asks again at once still meets
  the limits above.
- With more than one approver (section 7), these limits count requests,
  not messages: one request is one message, whatever the number of
  approvers. A request in parts (section 7, "Approvers of a block")
  counts each part: a request in 3 parts is 3 messages waiting, and 3
  new ones. All its parts go out together, only when both limits allow
  all of them. A request with more than 5 parts could never go out: it
  is denied at once (cause `limit`).
- Requests covered by a grant or a "never ask" rule do not count, and no
  limit or pause applies to them. A request that is covered only in part
  needs a message, so it counts.
- One limit applies to them: at most 6 notices of "never ask" uses and of
  scheduled uses (below) in any 60 seconds, for all secrets and keys of
  the client together. A use that
  would need one more notice is denied, without a notice, and does not
  count for `max_per_day`. Without this limit, one client could fill the
  phone with notices and use up Telegram's limits for the chat, so that
  messages for other clients could not be sent. A "never ask" rule with
  `notify = false` sends no notice and has no such limit. A use of a
  scheduled grant always sends a notice, and is denied in the same way.
  The Telegram
  code also sends at most 20 notices in any 60 seconds for all clients
  together (section 7). A use that this limit stops is denied in the same
  way: cause `limit`, and it does not count for `max_per_day`. A notice
  that the Telegram code refused, or could not send, still counts toward
  the 6 of its client, so a client cannot try again and again within the
  minute. A notice about the version of a client (section 7) counts
  toward neither of these limits.

### Strong keys

Some keys can do more harm than others: a token that can change access for
a whole account, or a key that opens every host. The request for such a
key looks like any other one, so a person in a hurry may approve it by
habit. The key `strong` marks it, with a text that says what the key can
do:

```toml
[secret.cloud-admin]
store = "main"
id = "00000000-0000-0000-0000-000000000000"
clients = ["laptop"]
ask = "always"
strong = "Can change access for the whole account"
```

- **Where.** `strong` goes where `ask` goes: `[secret.*]`, `[key.*]`,
  `[project.*]`, `[logins.*]`, `[[logins.*.items]]` and `[access.*]`. It
  may also stand in a section with `access = [...]`: the text of the
  section then replaces the text of its blocks. When only one block of a
  section has `strong`, the other blocks of that section get its text too:
  the key is as strong for each client. The text has 1 to 100
  characters, on one line.
- **The warning.** The message starts with the text, before its title:
  `🔴 STRONG KEY: Can change access for the whole account`. The text comes
  only from the broker's config. A client cannot set, change or hide it:
  its words are below, after "claimed by the agent", each on a line that
  starts with a name such as `reason:`, with no line breaks and cut to
  their limits. An agent can write the same emoji and words there, but
  never above or before the warning.
- **Two taps.** The first tap on **Approve once** releases nothing. It
  changes the buttons to **Yes, I expect this** and **Deny**, and the
  phone says "This tap approves nothing yet." Only a tap on **Yes, I expect
  this**, by the same person, approves. It counts only when it reaches the
  broker 1 second or more after the answer to the first tap, and after the
  new buttons. So a fast double
  tap is one decision, also when the new buttons come late. The timeout of the
  request covers both taps: with no second tap, the request is denied.
- **Nothing ahead of time.** `strong` needs `ask = "always"`, and refuses
  `preapprove` and `standing`: the config does not load with both. So a
  strong key has no window, no scheduled grant and no standing grant, and
  the broker refuses `sealtap ssh-grant` for it.
- **Several secrets in one request.** One strong secret makes the whole
  request strong: all of it needs two taps, no part of it gets a window,
  and the warning names the strong ones:
  `🔴 STRONG KEY (cloud-admin): ...`. Two texts give two lines. A secret of
  a project has the same text there as in the line `secrets:`, with the end
  of its ID. A request with so many long texts that they do not fit in one
  message is denied: ask for fewer secrets at once.
- **More than one approver.** Each approver who must approve taps twice,
  in each part of the request (section 7, "Approvers of a block", "N of M
  approvals"). Each has their own first tap. In a private chat the buttons
  change only for the person who tapped. In a group chat they change for
  all: a tap on **Yes, I expect this** by another approver is then that
  person's first tap, and the phone says so.
- **The same secret by another name.** A second `[secret.*]` section with
  the same item, also with another `field` of it, gets the warning too.
  So does the rule of that item in a `[logins.*]` section. When such a rule
  does not go with `strong`, the config does not load, and the error names
  both. The broker does not ask the store at start which secrets are in a
  project or a collection, so it learns two cases only at the request:
  - A login that a `[logins.*]` section finds in its collection, and that
    is a strong `[secret.*]` too, is asked as a strong key: `ask =
    "always"`, two taps, no grant.
  - So is `SECTION/KEY` of a strong project, when that secret has a
    `[secret.*]` section of its own with a looser rule. A grant of that
    `[secret.*]` section gives nothing to a request through the project.

  **One case remains:** such a `[secret.*]` section, asked for by its own
  name, does not get the warning of the `[project.*]` or `[logins.*]`
  section that contains its item, and its rule and grants stay as they
  are. Set `strong` on both. An item that the config lists in
  `[[logins.*.items]]` is known at the start, so it does get it.
- **The edit.** To change the buttons, the broker edits the message once
  (`editMessageReplyMarkup`). It keeps what Telegram answers: the text
  with its formatting (a spoiler can hide a warning), the buttons and the
  `edit_date`. A later Approve counts only when the message in the tap has
  the same text and formatting, the same buttons and the same
  `edit_date`. Anything else is a change by someone else (section 7, "How
  an answer is bound to one request"). When the edit fails, the message
  keeps its buttons, and the next tap on Approve tries again.
- **ntfy** has no second tap: a config with `[ntfy]` and `strong` does
  not load.
- **Audit.** Each entry about the request names the strong keys in
  `strong`. The first tap of each person has a `first_tap` entry (section
  9), also when the request is then denied or expires. The second tap is
  the `decision` or the `approval` entry.
- **Reload.** `strong` is part of the rule. A reload that adds, changes
  or removes it denies the requests that wait (cause `config_changed`),
  and ends the grants of a secret or key whose rule it changes. For a
  logins row, such a reload is refused: it needs a restart. So does a
  change of `strong` on a `[secret.*]` of a `bw` store, when the config has
  `[logins.*]` sections: these can hold the same item. `sealtap broker
  config-diff` shows the old and the new text, and marks a changed or
  removed one with `⚠`, also for a login that was strong only through such
  a `[secret.*]` section.

### The grant core

All grants share one record and one end path. A grant has a **kind**:

| kind | what it is | audit kind |
|---|---|---|
| window | "Approve N min" (above): from a tap on a request, for minutes | none |
| scheduled | a pre-approval, one time span, N uses (below) | `preapprove` |
| standing | a pre-approval with daily or weekly windows, for weeks (below) | `standing` |

A later fourth kind is planned in issue 103, step 9: a one-use
pre-approval of a login. It would use the same record.

The record has the client, the scope, the end, the uses left, and, for a
standing grant, a list of windows and the uses in the current window. A
grant is **live** before its end and, if it has windows, inside one of
them. Every end goes through one path, with one cause, one `grant_ended`
entry and one edit of the message.

### Scheduled grants

A job that runs later, such as a timer at night, cannot tap a button. A
scheduled grant lets the person approve it ahead, while awake: **this
client may use these secrets, or this key, in this time, N times.** It is
not a "never ask" rule: it needs a tap, it starts and ends at fixed times,
and its uses are counted. It hands out nothing by itself.

**The request.** `sealtap preapprove` (section 15) sends `POST
/v1/preapprove` (section 10), with the kind `preapprove` in the audit
log. It names secrets (`--secret`, up to 32), or a key with a remote user
and hosts (`--key`, `--user`, `--host`, checked as for `sealtap
ssh-grant`, section 13), the first moment (`--from`, optional: without
it, the client sends the current time), the end (`--until`), the number
of uses (`--uses`) and a claimed reason. A time is RFC 3339
with a UTC offset (`2026-10-28T03:00:00+02:00`), or without an offset
(`2026-10-28T03:00`), which the broker reads as its local time. The
seconds may be left out; a part of a second is refused. A local time that
the clock skips or shows twice on a day of a change to summer time is
refused too: give an offset. Times are absolute, so summer time does not
move a grant.

**What the broker checks, before any message.** It denies the request
(cause `not_allowed`, or `limit` for the last item) unless all of this is
true:

- Each secret, or the key, is in the config, allowed for the client, and
  its rule has `preapprove = true`. The rule is `always` or `window`; a
  `never` rule cannot have it. For a key, the user is valid and each host
  is in `known_hosts` and in the key's `hosts`, if it has them.
- The `window` of the rule does not cap a scheduled grant. Only the
  limits below do.
- `--from` is before `--until`, the end is in the future, and the start is
  at most `max_ahead` from now (a start in the past is fine).
- The grant is open at most `max_open`, from its start to its end.
- The uses are 1 to `max_uses`.
- The client has fewer than `max_grants` scheduled grants: those that are
  approved and not ended, plus the requests that wait for a tap.

These limits are in `[preapprove]` (section 14). They have safe defaults:
`max_ahead` 7 days, `max_open` 8 hours, `max_uses` 10 and `max_grants` 5.
A config made without them allows no scheduled grant.

**The message** has the buttons **Approve** and **Deny** (section 7). It
shows the secrets, or the key, hosts and remote user, the uses, and the
start and the end in the broker's local time, with the date and the zone.
The reason is claimed:

```
🗓 Pre-approval · request m4k2
✅ machine: laptop
✅ secrets: backup-token
✅ uses: 1
✅ from: 2026-10-28 03:00:00 UTC
✅ until: 2026-10-28 04:00:00 UTC
— claimed by the agent —
reason: job nightly-backup
expires 14:07:00 (120 s)
[ Approve ] [ Deny ]
```

The request waits like any other, but never past the end of the grant.
The decision is `approve_once` or `deny` in the audit log. A tap at any
time before the end is good.

**What the broker keeps.** After **Approve**, one record in memory: an ID
(16 random bytes, as a request ID), the client, the scope, the start, the
end, the uses left, and the request it came from. The scope is a set of
secrets, or one key with the host keys of the listed hosts and one remote
user. The grant starts only after its `decision` entry is on disk, and not
if the client hung up, as for `sealtap ssh-grant`. The client gets the ID,
and the start and the end. A client has no way to read the grants.

**A grant that nobody can hold.** The broker looks once more at the
client after the grant started. If the client has hung up, or the answer
cannot be written or flushed, the broker cancels the grant at once and
writes `grant_ended` with cause `cancelled`. In the audit log this looks
the same as a `--cancel` of the client. If the approver stopped after the
tap and before the grant started, no grant starts, and the request ends
with an `error` entry (code `approver_failed`) and a `denied` entry with
cause `error`, answer 503. One window remains, as for `sealtap
ssh-grant` (section 13): the broker has started the grant and written the
answer, but the client does not read it, because a signal came, the
connection broke after the flush, or the wait ran out. Then the client has
no ID. After the short code was printed, it says for any such failure
(not for a final answer other than 200, such as a Deny; but also for a
200 whose answer cannot be read or is not valid) that a grant may have
started, and names the short code. The ID is in the audit log, in
the `grant_id` of the entries of the request whose message shows that
code. The person cancels the grant with
`sealtap preapprove --cancel ID`. If the whole answer was read before the
signal, and its ID is valid, the client cancels the grant itself. The flush of the answer is
done with `http.ResponseController`; a server that cannot flush is taken
as having written it.

**Use.** A request of the same client, inside `[start, end)`, takes one
use without a tap when one grant covers it fully:

- For secrets, every secret of the request is in the scope. A run with
  some of the secrets takes one use. One tap makes one grant for all the
  listed secrets, with one counter. A run that asks for any secret
  outside that grant is not covered by it at all: the whole request gets
  the normal approval. A scheduled grant is never mixed with a grant of
  "Approve N min" or a "never ask" rule in one request.
- For a key, each SSH login (each signature) takes one use, for a listed
  host (any of its host keys) and the remote user. `ssh` opens one
  connection for each login, unless it shares one (`ControlPersist`), so a
  tool with many connections needs more uses.
- Each use writes `grant_used` with `via` = `scheduled` and sends the
  silent notice, as a "never ask" use does (section 12). These notices
  count toward the limits of 6 for a client and 20 in all, in any 60
  seconds. If the notice cannot be sent, the use is denied. A use that a
  limit stops is not taken, as for a "never ask" rule. Any other failure
  of the notice keeps the use counted.
- The start is read on the wall clock. The end has come when either clock
  reaches it, as for other grants (section 8, above): a wall clock that
  is set back cannot make a grant last longer, and a host that slept
  cannot either. A grant is never used at or after its end.
- The uses already made still count when the wall clock is set back. The
  count is a plain counter; nothing resets it.

**End.** A grant ends when its uses reach 0, when its end time comes, when
the client cancels it, when a later Deny covers it, or when the broker
stops. Each end writes one `grant_ended` entry with the cause (`used_up`,
`ended`, `cancelled`, `denied`, `revoked` or `stopped`) and the uses left. A timer
ends a grant at its end time; a request never finds a grant that is past
its end.

- **Cancel by the client.** `sealtap preapprove --cancel ID` ends a grant
  at once, without a tap, because a cancel only takes a right away. Only
  the client that holds the grant may cancel it. An unknown ID, an ended
  grant and the ID of another client all get the same answer (403), so a
  client cannot test for the grants of others.
- **A later Deny.** A Deny for the same client and any secret or key of a
  grant ends it, also before its start (as the Deny of a grant of "Approve
  N min" does, above). A Deny that comes after the tap but before the
  grant starts stops it from starting; the message then keeps the
  approval line, as for every grant that did not start. The message of a
  grant that started says "ended by a later Deny", and the Revoke button
  goes.
- **Revoke on the phone.** After the grant started, its message has one
  **Revoke** button (section 7). A tap on it ends the grant at once, with
  cause `revoked`, through the same end path as the other causes, and the
  phone shows "Revoked." The tap counts only if the checks of section 7
  pass (a changed message does not matter for a Revoke), and then only if
  the grant is still open and the tap is on its own message. Any other Revoke changes nothing: the phone shows "This
  request has ended." (the grant is gone: ended, used up, cancelled or
  denied), "This button does not count." (the message is not the
  grant's); each
  is a `foreign_tap` entry with its cause (section 9), as for the other
  buttons. After a restart of the broker, the button works as before on
  Telegram: the log names the message (`message_id`), and it must be in
  the private chat of an approver of now, or in the group chat where such
  a request goes now. With more than one approver in private chats, the
  log names only the message of the first one, so only that button works
  after a restart; **Revoke all** and `sealtap revoke --all` always work.
  When the broker stopped before the message got its button, a tap on an
  old button there puts the **Revoke** button on it, and the phone shows
  "This request was approved. To end its grant, tap Revoke."
  When the grant ends, that message then shows its end without the reason
  that the client gave, because a rebuilt grant holds no claimed text, and
  with the new short code. An ntfy button holds a random value that is
  only in memory, so it does not work after a restart.
  A Revoke only takes a right away, so a forged or replayed one
  can only end a grant; the data is still bound to the request ID and to
  the message, so it cannot name another grant. The grant can be revoked
  before its start too.
- **The message at the end.** At every end (`used_up`, `ended`,
  `cancelled`, `denied`, `revoked`, `stopped`) the broker edits the
  message of the grant: no button, and a line that says how and when it
  ended, with the uses left. The edits of one grant run one after the
  other, in the order of the events, in a goroutine of the core, so a
  slow Telegram never delays a request. A failed edit is logged; the
  audit log has the end anyway. The edit that adds the Revoke button is
  tried again after 10 and 20 seconds, while the grant lives (3 tries in
  all). A Revoke tap on a message whose request still waits is refused as a
  changed message, with the alert: such a message has no Revoke button.
- **Not used.** A grant that reaches its end time with uses left (cause
  `ended`, `uses_left` above 0) sends one silent notice to the notice chat
  (section 7). It does not count toward the limit of 6 per client, because
  no request caused it, but it obeys the limit of 20 in all in any 60
  seconds of the Telegram code (the limit of the notices of uses). A
  grant that was used up, cancelled, revoked, denied or dropped by a stop
  sends none. If the notice is over the limit or cannot be sent, the
  broker logs it. Nothing else changes: the `grant_ended` entry is
  written before.
- **A restart** drops the grants of an "Approve N min" tap and the login
  pre-approvals. Scheduled grants stay open (below, "Grants after a
  restart"). At a stop, the broker writes `grant_ended` with cause
  `stopped` for each grant that it drops, edits their messages, and sends
  one **stop notice** (section 15, step 2 of the stop). It lists each
  dropped grant: its ID, the client, the secrets or the key, and the uses
  left, in at most 20 lines.
  It is one `Inform` call to the notice chat, without a sound, with its
  own count (3 in any 60 seconds). It has a time limit of 5 seconds, so a
  stop never waits for a Telegram that does not answer. With no scheduled
  grant, nothing is sent.

**Answers to the open questions of issue 108.**

1. A broker restart keeps the scheduled grants (issue 111, below). One
   notice after the start lists the grants that are open again and the
   ones that were dropped.
2. Several secrets in one run: one tap makes one grant for all of them,
   as above. A run that asks for a secret outside it is not covered.
3. Cancel by the client: yes, as above.
4. The clock set back: the uses already made still count.
5. A later Deny cancels a scheduled grant, and the message of the grant
   says so (above).
6. The `window` of a rule does not cap a scheduled grant. Only the
   limits of `[preapprove]` do.

**The honest limit.** With the client as the only identity, anything on
that client can use the grant inside its time. This is decision 3 B
(section 12) again, but smaller: it needs a tap and not a config edit, it
ends by itself, and its uses are counted. If something else uses it up,
the real job fails, and that is a visible sign. The reason is claimed:
the person cannot check that "job nightly-backup" exists. A tap means
"this client may use this secret in this time", nothing more.

### Standing grants

A scheduled grant covers one time span. A job that runs every night for
weeks would need a tap each day. A standing grant lets the person approve
it once: **this client may use these secrets, or this SSH key, in these
daily or weekly windows, N times in each window, until this date.** It
needs a tap, and it is bound to a token that changes at each use. For a
key, see "An SSH key" below.

**The request.** The same command and the same endpoint as a scheduled
grant, with the audit kind `standing`. `sealtap preapprove` takes one of
`--daily 03:00-05:00` or `--weekly mon,thu 03:00-05:00` (section 15), for
at most 7 windows. With one of them, `--until` is a must, `--uses` means
the uses in each window (default 1), and `--from` is optional (default:
now). A window does not pass midnight and is not longer than `max_window`.
Windows are in broker local time, with the summer-time rules of `hours`
(section 12): a window that opens twice on the day the clocks go back
still has one count, and a window in the skipped hour does not open. To
avoid this, run the broker in UTC.

**The rule.** A rule may have `standing = true`, off by default, only for
`always` and `window` rules. It is a flag apart from `preapprove`, because
a standing grant is a much wider right: one flag for both would widen every
config that has `preapprove = true`. The same checks as for a scheduled
grant run before any message (known secrets, allowed for the client, count
of grants), with the limits of `[standing]` (section 14):

| key | default | ceiling |
|---|---|---|
| `max_days` (from now to the end) | 90 | 366 |
| `max_window` (one window) | 8 h | 8 h |
| `max_uses` (per window) | 1 | 10 |
| `max_grants` (per client) | 3 | 20 |
| `warn_days` (first warning before the end) | 7 | none |
| `summary` (weekly list, local time) | `"mon 09:00"` | none |

A config without `[standing]` allows no standing grant. The message is
that of a scheduled grant, with the windows, the uses per window and the
end date, and the buttons **Approve** and **Deny**. It says that a Deny of
other requests does not end the grant. The reason is the claimed job name.
For `sealtap preapprove --secret backup-token --daily 03:00-05:00 --until 2026-12-31 --reason "job nightly-backup"` it
is:

```
🗓 Standing grant · request m4k2
✅ machine: laptop
✅ secrets: backup-token
✅ window: daily 03:00-05:00
✅ uses in each window: 1
✅ from: 2026-10-28 03:00:00 UTC
✅ until: 2026-12-31 00:00:00 UTC
A Deny of other requests does not end this grant. Use Revoke to end it.
— claimed by the agent —
reason: job nightly-backup
expires 14:07:00 (120 s)
[ Approve ] [ Deny ]
```

The broker denies the request before any message when `[standing]` is
missing, when a secret has no `standing = true`, when the end is not set
or is more than `max_days` away, when a window is longer than
`max_window`, when the uses in a window are more than `max_uses`, when the
client already has `max_grants` live standing grants, or when a window is
not valid. Windows must not overlap. After **Approve** the broker makes the token and keeps its
hash only (`grant_id`, the windows and the uses in each window go with
it). The audit entry of the decision has the kind `standing`, with
`not_before`, `not_after`, `windows` and `uses`.

**The token.** After the tap, the broker makes a token: `nkg_`, 32 random
bytes in base62, and a CRC32 checksum, as GitHub does. The broker keeps
only its SHA-256 hash. The token is in the answer to `sealtap preapprove`
once, and nowhere else. The client writes it to the file of `--grant-token
FILE` and never prints it. It works only with the TLS key of its client.
The client refuses a token file that is not its own, or that other users
can read or write (mode 0600 at most). It also refuses one when another
user can change a directory on the way to it, as that user could remove or
replace the file: each directory, also each one that holds a symbolic link
on the way, must belong to root or to the user, and group and others must
not be able to write to it. On Linux, there is one exception, only for this
file: a directory with the sticky bit, such as `/tmp`, passes when root or
the user owns it, as nobody else can remove or rename the user's files
there. A symbolic link in it must belong to root or to the user too. Each
command makes these checks before it asks the broker, and again when it
writes the file.

**Use and rotation.** `sealtap run --grant-token FILE` sends the token in
the header `Nodkey-Grant-Token`. The broker, in this order:

1. Checks the hash and the client, that the grant covers the whole
   request, that now is inside a window, and that a use is left in it.
2. Makes a new token and writes `grant_used` (`via` = `standing`, with the
   hash of the new token) to disk.
3. Sends the silent notice, which counts toward the limits of 6 per client
   and 20 in all (as in a scheduled grant).
4. Answers with the secrets and the new token.

The client writes the new token to a temp file, syncs it, and renames it
over the old file. Only then does it use the secrets. If the write
fails, it does not run the command. It never retries a request that had a
token by itself. For each use, the broker keeps one 32-byte hash until the
grant ends, to know the old tokens.

**An SSH key.** A standing grant may name one key, with a remote user
and hosts, as a scheduled grant does: `sealtap preapprove --key deploy
--user deploy --host web-1 --daily 03:00-05:00 --until 2026-12-31
--grant-token FILE`. The checks are those of a key in a scheduled grant
(the key, the user, the hosts in `known_hosts` and in the key's `hosts`),
and the key's rule needs `standing = true`. The message shows the key,
the remote user and the hosts instead of the secrets.

- **The use.** `sealtap ssh-agent --grant-token FILE` sends the token with
  each signature request. One signature is one use: it is one SSH login,
  to a listed host (any of its host keys) as the remote user. `ssh` opens
  one login for each connection, unless connections share one
  (`ControlMaster`, `ControlPersist`). So `--uses` (at most `max_uses`,
  10) is the number of SSH connections in one window: a job that runs
  `git fetch` and `git push` needs 2, or 1 with a shared connection.
- **The rotation.** Each signature rotates the token, as a run does. The
  broker sends the signature and the new token in one answer. The agent
  sends one signature request with the token at a time, and the others
  wait. It reads the token file before each request, and writes the new
  token to it (temp file, sync, rename) before it gives the signature to
  `ssh`. If the write fails, `ssh` gets no signature. The agent never
  retries a request with a token.
- **Only the grant.** An agent with `--grant-token` never asks for a tap.
  A login that the grant does not cover (another key, user or host) is
  denied, without an alarm, as for a run. Use another agent, without
  `--grant-token`, for logins with a tap.
- **The alarms** are those of secrets: an old token, more logins in a
  window than allowed, a token outside the windows, and a missed window.
  The alarm names the key instead of the secrets.

**Alarms.** An alarm is a Telegram message with sound, and a `grant_alarm`
entry with a cause. It counts toward the limit of 20 notices in all. One
grant sends at most one alarm in a window. For a valid token outside the
windows (also before the start of the grant), the limit is one alarm in a
calendar day. The day counts only when the alarm was sent: after a failed
send, the next request tries again.

| case | request | grant | cause |
|---|---|---|---|
| an old token | denied | **ends** (`alarm`) | `old_token` |
| more uses in a window than allowed | denied | **ends** (`alarm`) | `over_uses` |
| a valid token outside the windows | denied | stays | `outside_window` |
| a token of another client's grant, current or old | denied | **ends that grant** (`alarm`) | `old_token`, with the ID of that grant; the message names the machine of that grant |
| an unknown token | denied | none | `unknown_token` (rate limited) |
| a window ended with no use | none | stays | `missed_window` |

An old token is taken as stolen. A retry after a lost answer looks the
same, and the broker cannot tell them apart. There is no pause and no
Resume: a new grant is one tap. A request without a token goes the
normal way, with a tap.

**On the phone.** The message of the grant has a **Revoke** button, as in
a scheduled grant. A warning with a **Renew** button is sent `warn_days`
before the end (default 7), to the private chat with the approver, with
sound. Its button works for up to two days, because a Renew does not count
on a message that Telegram no longer shows to the broker (section 7, "Too
old"). So, when the grant is not renewed by then, a last warning with a new
button comes 2 days before the end, and its button works until about the
end. Each message says which of the two it is. Only the newest button
counts: the last warning takes the place of the first one, which loses its
button. With `warn_days` of 1 or 2, only one warning comes. After a restart
of the broker, a warning that was due comes again, as the old button no
longer works. A grant that is not longer than `warn_days` gets no warning.
A warning that cannot be sent is logged and not sent again; the one before
it then keeps its button. With more than one approver, this holds when it
reached none of them: when it reached one, the first warning ends for all.
The approvals of a renewal count only for that renewal: when it is revoked
before the handover, the old grant gets no other warning. (A restart does
not remember this: the old grant can then get a warning again, and its
Renew needs every tap again.) A pause or any other end of the grant takes the
button away. A tap on Renew, after the
full checks of section 7 (as for an Approve: the approver, the private
chat, the button data, the warning message as the broker sent it, and in
the core the grant of the request ID with this very warning), makes a new
grant: a new ID, a new request ID, a new end (the same length as the old
grant, counted from now, and not more than `max_days`), and the same
scope. The new grant takes the place of the old one: the two count as one
for `max_grants`, and a grant can be renewed once. Its `decision` entry,
with answer `renew` and `renew_of` (the old grant's ID), is on disk
before the new grant exists; if it cannot be written, the Renew does not
count. The warning message then becomes the message of the new grant, with
its Revoke button. It shows the machine, the secrets or SSH key, each with
its `[access.*]` block or project rule if it has one, the windows, the uses
per window and the new dates. The new grant has no token. The next use of the old token gets the token of the
new grant, and the old grant ends with cause
`renewed`. If the old grant reaches its end first, it ends with cause
`renewed` then, and its token passes to the new grant. If this happens
while the broker is stopped, the next start records the handover. The old
tokens pass too, so an old token is still an alarm. If the old grant ends
in another way before that (Revoke, an alarm, a cancel, a stop), the new
grant ends with it, with the same cause: it has no token of its own. Until
the handover, the list and `/grants` show the old grant only. Once a week (`summary`, broker local
time) a message lists each standing grant: the client, the secrets, the
windows, the last use and the end date. The bot command `/grants` from the
approver shows the same list. The list never shows a token or a hash.
With no standing grant, the weekly message says so, and `/grants` does too.
For `/grants` the bot also asks Telegram for `message` updates. Only the
text `/grants` (or `/grants@` and a name) from the approver in the
private chat with the approver gets this answer, at most 3 in a minute. From anyone or anywhere
else it is ignored without an answer. (The only other command is `/id`:
section 7.)

**Missed window.** When a window of a live grant ends with no use in it,
the broker sends the alarm `missed_window`. The grant stays. A window that
ended before the grant started does not count. A window in the hour that a
clock change skips does not open, so it also gives this alarm. Each grant
sends at most one alarm in a window. If the wall clock jumps ahead over
many windows, the grant sends one alarm for all of them.

**End.** A standing grant ends when its end date comes, on Revoke, on an
alarm that ends it, on a renewal, on a cancel by its own client (`sealtap
preapprove --cancel`, or the broker, when the answer with the token cannot
be written; cause `cancelled`), or on a command that ends all grants (below). A **Deny** of
another request of the same client and secret does **not** end it: an
"Approve once" Deny at noon must not break the night job. The Deny message
says "standing grants stay; use Revoke to end them". A stop
does not end them: they are open again after the start (below).

**Grants after a restart** (issue 111). A restart is not the end of the
long grants.

- **Which grants survive.** Standing grants and scheduled grants. A grant
  from an "Approve N min" tap and the one-use pre-approval of a login do
  not: they are short and the owner is near. A stop writes `grant_ended`
  with cause `stopped` for these only.
- **Rebuild.** At start, the broker reads the whole audit log and rebuilds
  the grants that are still open. No second file holds grant state. The
  rules:
  - The whole chain must verify. The head file (section 9) must match:
    its entry is in the log with the same hash, and the log ID is the
    same. A grant-making entry after the head entry makes no grant: its
    `Append` never returned, so a `decision` added while the broker was
    stopped brings nothing back, and a standing grant with a `grant_used`
    after the head is dropped. Other entries after the head, such as a
    use or an end, still count, so they can only take a grant away.
  - A `grants_reset` entry (section 9) is a barrier. Only the entries
    after the last one count. An entry before it that does not decode
    raises no alarm, but the chain must verify there too.
  - A use of a scheduled grant counts with its `grant_used` entry, as in
    the running broker, also when nothing was sent for it, such as after
    a failed store. A request that was denied because its notice failed
    has a `grant_used` entry too, when it took the use.
  - A use of a standing grant counts, and moves its token, only when its
    `grant_used` is followed by a `secret_sent` or `signed` entry with the
    same `request_id`: without it, the client never got the new token.
  - The token of a standing grant is the same. The log holds the hash of
    the first token (`token_hash` on the `decision`) and each
    `new_token_hash` of a use. The broker never holds a token.
  - A request in parts (section 7, "Approvers of a block") makes a grant
    only with the `decision` of every part. The grant covers the secrets
    of all the parts.
  - A grant needs its `grant_started` entry, at or before the head entry.
    The broker writes it after the grant started, just before the answer
    to the client. Without it, the broker stopped between the tap and the
    answer, so the client does not know the grant, or a Deny or the
    emergency stop came first: the grant is dropped. A renewal has none;
    the entry of its old grant counts for it. A log of version 0.14.0 or
    older has no such entry, so the first start after an update from it
    drops the grants from before, once.
  - The approvals must be enough for the config of now: each secret or
    key needs taps by as many approvers of its row as the row asks for
    now. The taps are those of `user_id` or `approved_by`; a person who is
    no approver of the row any more does not count. A grant that was
    approved on ntfy opens only with the same answer topic, and one from
    Telegram only on Telegram.
  - Its names must mean the same as at the approval. The log holds only
    names, so each `decision` that makes a grant, also a `renew`, has
    `scope_sha256`: the SHA-256 of what the grant covers. That is the
    client's name and TLS pin; for each secret, the type, vault and server
    of its store and its item (the ID, field, `totp`, project,
    environment, path and name, or the project and secret ID of a project
    secret); for a key, the fingerprint of its public key; and the host
    keys. A missing or different digest drops the grant. So a restart ends
    a grant when an item, the key in a key file, a host key or a TLS pin
    changed. The digest does not say where the credential of the store,
    the program or the key file is: the owner may move them. It holds no
    secret value. For a `sops` store, the item is the `file` and the `key`.
    For a `command` store, the digest also has the name of the store and
    its `program`, `args`, `token_file` and `token_env`, because its `id`
    alone does not say which secret it is. `${CREDENTIALS_DIRECTORY}` in
    `token_file` stands for the folder of the unit, which has the name of
    the unit in it. So for an approval from before the host was moved from
    nodkey (section 15, "The move from nodkey"), the digest with
    `/run/credentials/nodkey.service/NAME` counts too when the token file is
    now `/run/credentials/sealtap.service/NAME`: it is the same credential.
    No other path counts as the same.
  - A reload has its own checks. It is stricter: any change of the row,
    and another path of the key file, ends the grant. In two cases it is
    not: a new host key that is added to a host of the grant, and a host
    key of the grant that now has another name that the key section
    allows. The running grant covers only the host keys that were
    approved, so a reload keeps it. The log does not say which host keys
    these were, so the next restart drops the grant.
  - The rebuild reads only the fields it needs, with a strict decoder.
    Claimed text in an entry never changes what is rebuilt.
- **Drop checks.** A grant is dropped, with a reason, when: its end passed
  while the broker was stopped; it has no `grant_started` entry
  (above); a name of it means something else now (above); its secret, key or login item is gone from
  the config, or its rule no longer allows that kind of grant; its
  approvals are not enough for the approvers of now; its client is gone; it is a renewal whose old grant ended without a
  handover, and the log has no end for it (cause `stopped`); the log does
  not verify or does not match the head file; the
  wall clock is earlier than the time of the last entry, or of the last one
  before the `log_recovered` and `broker_started` entries at the end of the
  log; an entry after the last
  `grants_reset` does not decode (a format change); or a write to the log
  failed in the run before (section 9, "The head file"), so the end of a
  grant may be missing. The last five drop every grant, the
  broker sends an alarm, and it writes `grants_reset` so the next start
  does not trust the bad log again.
- **Windows missed while stopped** raise the missed-window alarm for a
  standing grant and the "not used" notice for a scheduled grant, so a gap
  is seen. The stop time is the time of the last entry that is not
  `log_recovered`: the start after a crash writes that one, with its own
  time, before the rebuild. A rebuilt standing
  grant is scanned for missed windows from then, with the uses of the log,
  so a window used before the stop raises nothing. A scheduled grant whose
  end passed while the broker was stopped, with uses left, gets the "not
  used" notice; it holds no claimed text. The log has no short code, so a
  rebuilt grant gets a new one for its alarms and notices.
- **One notice after start** lists the grants that are open again and the
  grants that were dropped, each with the reason. Dropped grants get a
  `grant_ended` entry after `broker_started`.
- **Emergency stop.** A restart is no longer the way to end all grants.
  `sealtap revoke --all` signals the running broker, as `sealtap broker
  reload` does (section 15): it reads `reload-status.json`, sends
  `SIGUSR1` only to the process in that file, and runs as root or as the
  broker's user. The broker writes `revoke_all: true` in that file; a
  file without it is of an older broker, which `SIGUSR1` would stop, so
  the command sends nothing and says to update. The broker counts the
  ends in `revokes` and `grants_revoked`, with `revoke_error` when it
  could not end them or could not record it, and the command waits for the count. It also drops
  the logins that login pre-approvals keep, and sends one alert. The
  **Revoke all** button on the answer to `/grants` (Telegram) does the
  same from the phone, with the checks of section 7. Both end every
  grant, of every kind, each with a `grant_ended` entry of cause
  `revoked`. Then a `grants_reset` entry with cause `revoked` keeps every
  grant from before it closed at the next start, also one whose end is not
  written yet. An approval from before the command starts no grant after
  it, also when only one of several approvals is from before. The command
  and the button say that it worked only when these entries are on disk.
  When they cannot be written, the grants still end in the running
  broker, but the command exits 1, and the command, the button and the alert
  say that a restart may open grants again, and what to do: check the
  disk, restart the broker, run the command again. (On a full disk the
  broker may not be able to write its answer for the command either. Then
  the command exits 1 at its `--timeout`, and says to read the journal and
  what to do.) A grant that starts while these entries are being written
  goes on until the next restart, which does not open it and does not list
  it. See T59 in
  THREAT-MODEL.md.

**The honest limit.** The token finds a theft; it does not stop it. The
same user on the client can read and rewrite the token file, so a thief
can use the grant first. The real job then finds an old token and fails,
and the alarm comes. Run the job as its own system user (see
`docs/setup.md`). See T36 in THREAT-MODEL.md.

### The pause

*(Built: `internal/broker/pause.go`, `internal/pause`.)* The pause is the
kill switch on the phone (Telegram only). An approver who sees something
wrong sends **`/pause`** to the bot, and gets the broker host to hand out
nothing more:

- **At once.** `/pause` needs no second step. Every approver of
  `user_ids` may send it, in their private chat with the bot: it only
  takes rights away. It ends every grant, also those of other approvers'
  blocks.
- **Everything stops.** The broker denies each request that waits for a
  tap or for a place (cause `paused`), ends every grant as `sealtap revoke
  --all` does, and refuses every new request before it reads it, with
  `423`. That holds for "never ask" rules, for tokens of standing grants
  and for the list of keys too. An approval message that is being sent is
  stopped, no new one goes out, and no request waits. An open pairing of a
  new client ends, and no new one opens (section 10, "Pairing a new
  client").
  A request from before the pause gets nothing when the pause comes before
  its answer starts, also when the pause has ended by then: a value that
  the broker fetched is dropped, and no grant starts. A login from before the pause gives no TOTP code after
  it.
- **It stays.** The pause is a small file next to the audit log, with
  `.paused` after its name (`audit.jsonl.paused`): the time and the user
  ID. While it is there, the broker is paused, also after a restart, a
  crash or an update. A file that the broker cannot read is a pause too.
  When the broker cannot tell at its start whether the file is there, it is
  paused, and the next `/pause` writes the file. A config where a file of
  the broker, such as a key, has the name of the pause file or that name
  with `.new` does not load.
  At a start while paused the broker opens no grant from the log, and
  sends an alert that it is still paused.
- **Only the first approver ends it**, in two steps: `/resume`, then a tap
  on the **▶️ Resume** button of the answer (section 7). The message then
  shows the result, without the button. No request and no
  grant from before comes back. "Never ask" rules work again.
- **Everyone is told.** Each approver gets an alert at the pause and at
  its end, with the time, and the name of who did it when there is more
  than one approver. The alert says how many requests and grants ended. `/grants`, `sealtap doctor
  broker`, `reload-status.json` (`paused`, `paused_since`) and `sealtap
  doctor` on a client show the pause. A client says `denied: an approver
  paused the broker, which ended this request`, with how the pause ends,
  and exits with 77.
- **The log.** `requests_paused` and then `grants_reset` with cause
  `revoked`; at the end `requests_resumed`. The entry comes before the
  first request is taken. A refused request for a secret, a login or a
  grant gets a `denied` entry with cause `paused`, at most 20 of them in a
  minute for each client, as a request over a limit (section 9). A
  `denied` entry with this cause can follow a `secret_sent`, `signed` or
  `grant_started` entry of the same request: the pause came while that entry was written,
  and nothing was sent.
- **When something fails, it is paused.** The first step is in memory, so
  a full disk does not stop a pause. The file comes next, before the
  entries, so a crash between them does not lose the pause: then the log
  has no `requests_paused` entry, and the file still says who paused.
  While the audit log cannot be written, the answer to a request is `503`
  and not `423`. When the file cannot be written, the
  alert says that a restart would end the pause, and what to do; `sealtap
  doctor broker` reads only the file, so it does not show such a pause. When the
  entry of the end or the removal of the file fails, the broker stays
  paused. The phone and the message say so, and to send `/resume` again.

What it does not do: a value that a client already has stays there, and
an SSH login that is open stays open. It needs Telegram: without a
connection, `/pause` arrives late, so stop the broker on its host. The
file belongs to the audit log: a config with another `audit_log` starts
without the pause. A sealtap from before the pause does not know the file,
so do not go back to an older version while paused. After a pause that has
ended, an older version cannot read its entries: it opens no grant from
before, and gives an alarm. See T60 in
THREAT-MODEL.md.

## 9. Audit log

- One file, JSON Lines: one entry per line. The broker opens it once, at
  start, with `O_WRONLY`, `O_APPEND`, `O_CREAT`, `O_NOFOLLOW` and
  `O_CLOEXEC`, and mode `0600` for a new file. (It also uses `O_NONBLOCK`
  for the open, so a FIFO put there cannot make it wait.) It never changes
  or removes a line. Each entry is written with one `write` call and then
  synced to disk. When the file is new, the broker syncs its directory
  too.
- The broker checks the open file again: a regular file, owned by the
  broker user, with only read and write for the owner. The directories on
  the way must pass the checks of section 14.
- The broker takes an exclusive lock (`flock`) on the open file, without
  waiting. If another process holds it, such as a second broker, the
  broker does not start. So only one broker writes to one log.
- Every entry has `seq`, `time` (UTC), `event` and `prev`, in this order,
  and then the fields of its event (below). `seq` is 1 in the first entry
  and counts up by one. `prev` is the SHA-256 of the previous line, as
  written and without its newline, in hex. The first entry has 64 zeros.
- A line is at most 64 KiB. The broker refuses a longer entry, so the
  request is denied.
- Events: `broker_started`, `config_reloaded`, `request`, `first_tap`, `approval`, `decision`, `grant_used`,
  `grant_started`, `grant_ended`, `grant_alarm`, `secret_sent`, `signed`, `denied`, `foreign_tap`, `error`,
  `log_recovered`, `grants_reset`, `requests_paused`, `requests_resumed`,
  `broker_stopped`. Each event about a request holds the
  request ID, the client, the names, the verified host if any, and the
  claimed command and reason (masked as in section 7).
- The `request` entry holds the exact message text the approver saw. The
  `decision` entry holds the Telegram user ID that answered. With ntfy,
  `user_id` is 0 and `channel` says where the answer came from (section
  7).
- No entry ever holds a secret value, a signature, or the data that was
  signed. `cause` and `code` hold fixed codes, never an error message,
  because an error message can hold text from a store program or from the
  client.
- If an entry cannot be written, the request is denied. Nothing is approved
  without a record. The `decision` entry is on disk before the broker
  fetches a value or signs. But a `decision` entry does not show that
  anything was handed out: the request is still denied if a later step
  fails, even the sync or the journal write of that entry itself. Only a
  `secret_sent` or `signed` entry shows that the broker handed something
  out.
- After a failed write or sync, every later entry fails too, so every
  request is denied until the broker starts again. The broker denies them
  at once, before any message (503), and sends one alert message. The file
  may now end in a torn line, and the broker records it at the next start
  (below).
- After an entry is on disk, the broker writes `audit anchor SEQ:HASH LOGID`
  to stderr: the entry's number, the hash of its line, and the log ID.
  The log ID is the SHA-256 of line 1 of the log, as 64 hex digits. It
  names the log, so anchors of two logs can be told apart. It never writes
  the content of an entry there. If this write fails, it counts as a
  failed write too.
- When the broker opens the log, it writes `audit open SEQ:HASH LOGID`: the
  number and hash of the last entry it found, and the log ID. A log with
  no line 1 yet has the head `0:` and 64 zeros, and the log ID is 64
  zeros. This is a new log.
- `sealtap audit verify FILE` checks every line and prints the first
  problem. With anchors (`--anchor SEQ:HASH`, or `--anchors FILE` for a
  copy of the journal), it also checks that each entry `SEQ` has that
  hash, and that each open line matches the log (below). The rules are below. The output and the exit codes are in section
  15.

**The log is an input at start.** Since issue 111 the broker reads the log
at start to rebuild standing and scheduled grants (section 8, "Grants
after a restart"). It reads it with a strict decoder: an unknown field or
a bad value in an entry after the last `grants_reset` is an error, and
that error drops every grant.

**The head file.** `audit.jsonl.head` is next to the log, mode `0600`. It
holds the log ID, the `seq` and the hash of the last grant-making entry:
an approving or renewing `decision` of kind `preapprove` or `standing`,
a scheduled or standing `grant_used`, a `grant_started` or `grant_ended` of such a grant, a
`denied` of such a request (its grant did not start), a `secret_sent` or
`signed` with a `grant_id` (a use of such a grant that went out),
or a `grants_reset` (so the next start matches the barrier). A use and an
end move it too, so an old copy of the log from before a revoke or a use
does not match it. The broker writes it after the log sync: write a
temporary file, fsync, rename, then sync the directory. At start the head
entry must be in the log with the same hash. A log with another log ID, or
one that is shorter than the head, rebuilds nothing. A log with a
grant entry but no head file (from a version before the head file, or
with the file gone) rebuilds nothing too, and gets one `grants_reset`
entry without an alarm, so that a later head never opens a grant from
before it. When a write to the log fails, the broker renames the head file
to `audit.jsonl.broken` (a rename needs no free space): the end of a grant
may be missing in the log, so (unless the entry was `log_recovered`,
`broker_started` or `broker_stopped`, which no end can follow) the next
start rebuilds nothing, sends the
alarm, writes `grants_reset` with cause `broken`, and removes that file. If
the disk refuses the rename too, the broker's log says so, and that a grant
that ended then may be open again after a restart. Root can rewrite both
files (THREAT-MODEL.md section 5); `audit verify --anchors` still finds
that against the journal.

The fields of each event, after `seq`, `time`, `event` and `prev`:

| event | fields |
|---|---|
| `broker_started` | `version` |
| `broker_stopped` | none |
| `grants_reset` | `cause`: why the broker refused to rebuild grants (`chain`, `head`, `clock`, `format`, or `broken`: a write to the log failed in the run before), or `revoked`: the person ended every grant (section 8, "Emergency stop"). Entries before it never make a grant again |
| `requests_paused`, `requests_resumed` | `user_id`: the approver who paused the broker, or ended the pause (section 8, "The pause") |
| `config_reloaded` | `config_sha256`: the SHA-256 of the new config file, in hex; `grants_ended`: how many grants the reload ended, of every kind (section 14, "Reload") |
| `request` | the request fields; `message`: the exact text the approver saw, if a message was sent |
| `decision` | the request fields; `user_id`: the Telegram user that answered, or 0 with ntfy; `message_id`: the message of the request (for a request in parts, only in the entry of part 1). A rebuilt grant uses it for its Revoke button (section 8, "Revoke on the phone"). It is text, as the approver names the message (for Telegram the chat and the message number, `CHAT:NUMBER`), not the number of `foreign_tap`; `channel`: only with ntfy, `ntfy:` and the answer topic, such as `ntfy:sealtap-answers`; `answer`: `approve_once`, `approve_window`, `deny` or `renew`; `window_minutes` for `approve_window`; `chat_id`: only for an answer in a group chat of a block (section 7, "A group chat for a block"), the ID of that supergroup; `token_hash`: for an approved standing request (`approve_once`), the hash of its first token (in the entry of each part, for a request in parts); a `renew` has none, because the new grant keeps the token of the grant in `renew_of`; `scope_sha256`: on the `approve_once` of a `preapprove` or `standing` request and on a `renew`, the digest of what the names of the grant mean (section 8, "Grants after a restart"); not for a login pre-approval; for `renew`, the fields of the new standing grant (a new `request_id` and `grant_id`, `not_before` the time of the tap) and `renew_of`, the ID of the grant it renews. For a request in parts (section 7, "Approvers of a block"): one entry for each part that was approved, and one for the Deny that decided it, each with `part` (from 1) and `parts` (the number of parts), and the secrets and `access` of its part only; the approvals of the parts are written also when the request then expired or ended in another way. For an approval of a request or a part that needs more than one approval (section 7, "N of M approvals"): `required_approvals`, the N, and `approved_by`, the user ID of every approver who approved, in order; `user_id` is the last of them, and `answer` and `window_minutes` are what all of them give |
| `first_tap` | Telegram only. The first of the two taps of one approver on a request for a strong key (section 8, "Strong keys"). It approves nothing: the second tap is the `decision` or the `approval` entry. The request fields, with `strong`: the names of the strong secrets, the key or the logins section (every entry about the whole request has it; a `decision` or `approval` entry of one part has only the strong names of that part, or none), `user_id`, `chat_id` for a group chat, `tapped_at`: when the tap came (UTC), and `part` and `parts` for a request in parts. The entries come after the `request` entry, once the request has ended, also when it was denied or expired |
| `approval` | Telegram only. One approval that counted on a request, or a part of one, that needs taps by more than one approver (section 7, "N of M approvals"), or one Renew tap of a standing grant that needs them: the request fields (for a Renew, those of the grant), `user_id`, `chat_id` for a group chat, `answer` (`approve_once`, `approve_window` or `renew`), `window_minutes`, `renew_of` for a Renew, `approval`: the number of this approval, from 1, `required_approvals`: N, and `part` and `parts` for a request in parts. The entries of a request come after its `request` entry and before its `decision`, also when it then expired or was denied. A Renew tap counts only once its entry is on disk |
| `grant_used` | the request fields; `via`: `grant`, `never_rule`, `scheduled` or `standing` (then `grant_id` is in the request fields); for `standing` also `new_token_hash` |
| `grant_started` | the request fields of the `preapprove` or `standing` request, with its `grant_id`: its grant started. Not for a login pre-approval |
| `grant_ended` | the request fields of the `preapprove` request that made the grant, with its `grant_id`; `cause`: `used_up`, `ended`, `cancelled`, `denied`, `revoked`, `stopped`, `alarm`, `renewed` or `config_changed`; `uses_left`; for `revoked` on Telegram, `user_id`: the approver who tapped Revoke, and `chat_id` when the tap was in a group chat of a block (section 7, "A group chat for a block") |
| `grant_alarm` | the request fields; `grant_id` (none for an unknown token); `cause`: `old_token`, `over_uses`, `outside_window`, `unknown_token` or `missed_window` |
| `secret_sent`, `signed` | the request fields; `grant_id` for a use of a scheduled or standing grant of `sealtap preapprove` |
| `denied` | the request fields; `cause`: `approver`, `expired`, `cancelled`, `not_allowed`, `limit`, `error`, `no_tap` (a website login with the no-tap header that nothing covered, section 21.10), or `config_changed` (a reload changed the approvers of a row of the request while it waited, section 14 "Reload"), or `paused` (section 8, "The pause") |
| `foreign_tap` | Telegram only. `user_id`, `chat_id`, `message_id`, `data`: the button data, at most 64 bytes, and `cause`: why it did not count (section 7). Causes `bot` and `forwarded_message`: a tap from a bot, or on a forwarded message (section 7, "A group chat for a block"). For a tap that the core refused on one part of a request (cause `not_approver`: an approver of the broker but not of the part's rows; or `not_allowed`: a second Approve on a part that is approved): `client`, `access` (the blocks of the part, joined with `,`) and `part` (from 1, or none for a request in one part). An entry with cause `edited_message` can belong to a Deny that counted: its `data` is `d:` and the request ID, and that request has a `decision` entry with `deny`. It can also belong to a **Revoke all** that counted: its `data` starts with `a:`, and a `grants_reset` entry with cause `revoked` comes before it. With `merge_ssh_logins`, that ID belongs to the message, not to one login: find the logins by `message_id` |
| `error` | the request fields, if the failure is about one request; `code`: `store_failed`, `sign_failed`, `approver_failed` or `poll_conflict`; `user_id` with `approver_failed` when the message of the request did not reach one approver of `user_ids`, while it reached another (section 7, "More than one approver") |
| `log_recovered` | `torn_length` and `torn_sha256`: the length and the SHA-256 of the torn line |

The request fields are `request_id`, `client`, `kind` (`secrets`,
`ssh_login`, `ssh_grant`, `preapprove`, `standing`, `web_login` or `pair`), `client_pin` (only for `pair`), `secrets`, `key`, `hosts`,
`host_key` (a SHA256 fingerprint), `remote_user`, and the claimed
`command` and `reason`. A secret of a project is `SECTION/KEY` in
`secrets`, and `project_secrets` lists its `name` and `id` (section 14,
"Projects"). A website login (section 21.8) has `logins` (the
`[logins.NAME]` section), `item` (the item ID) and the claimed `origin`,
never a username. `login_list` and `login_totp` are its other entries. A `preapprove` request that was approved also has
`grant_id`, `uses`, `not_before` and `not_after` (UTC, RFC 3339). A
`standing` request that was approved also has `windows` (such as
`daily 03:00-05:00`), and its `uses` are the uses in each window; the
entries of a use and of an end have `grant_id`.

The broker writes `broker_started` when it has passed every check of its
start, just before it starts to poll Telegram and to take requests
(section 15). So it comes before every entry of that run, except a
`log_recovered` entry. It writes `broker_stopped` as the last entry of a
stop in order. A crash, a kill or a power cut leaves no
`broker_stopped`. A start that fails writes neither.

For each request, the broker writes its entries in this order. First
`request`. Then the `first_tap` entries of a request for a strong key,
and the `approval` entries of a request that needs more
than one approval, if any. Then one of these: `decision` (and `denied` with cause
`approver` after a Deny); `grant_used`; or `denied` (with an `error` entry
before it when the cause is `error`). After an approval, `secret_sent` or
`signed` follows: the broker writes it just before the answer with the
values or the signature, and sends nothing if it cannot write it. If a
later step fails after the approval, such as a store or the signature, an
`error` entry and a `denied` entry with cause `error` follow instead. If
the client hangs up after the approval, before anything was handed out, a
`denied` entry with cause `cancelled` follows. An approved SSH grant hands
out nothing, so it ends with its `decision`, unless its client hung up
before the grants started: then a `denied` entry with cause `cancelled`
follows, and no grant starts (section 13). When a Deny or the end of every
grant came after the tap, or the end of the grants has passed, no grant
starts either: then a `denied` entry with cause `limit` follows, and the
client gets 429. When grants and a "never ask"
rule allow one request together, it gets two `grant_used` entries, one for
each, and each lists the secrets it covered. A scheduled grant (section 8)
never joins them. An approved `preapprove` or `standing` request hands out nothing. It ends
with `grant_started`, which the broker writes after the grant started and
before its answer; if it cannot be written, no grant is left (a login
pre-approval has no such entry, and ends with its `decision`). When the
broker cancels the grant it started, because the client hung up or the
answer failed, `grant_ended` with cause `cancelled` follows; for a client
that hung up before `grant_started`, that entry is left out. It can also end with `denied` and cause `cancelled`
(the client hung up before the grant started) or `limit` (the end came,
a Deny came, or the client has too many grants), or, if the approver
stopped, with `error` and `denied` with cause `error`. The `grant_ended` entry of a
grant comes when the grant ends. For the last use, it comes after the
entries of that request that the approval writes (`request`,
`grant_used`), and before `secret_sent` or `signed`, which the broker
writes later. For a Deny and a Revoke, the broker writes it at the tap,
before the phone gets its answer; the entries of the denied request come
later, after its messages are updated. So a crash right after the tap does
not bring the grant back. It names
the request that made the grant, not the request that ended it. A Revoke
tap that counts writes only this entry, with cause `revoked`, and no
`decision` entry: the cause says who ended the grant, because only the
approver's tap can do it, and the tap passed the same checks as every
answer. A Revoke that does not count writes a `foreign_tap` entry, as for
the other buttons.

A request that the broker denies before the approval core sees it gets a
request ID from the broker, in the same form, and the entries `request`
and `denied`: with cause `not_allowed` for a body that is not a valid
request or a check of section 5 or 6 that failed; with cause `limit` when
the client has too many requests in progress, or waited too long for a
place to read its body (section 10); and with cause `error`, after an
`error` entry with code `approver_failed`, when the approver has stopped
(section 7). So does a request that panics before the core has given it
an ID: with cause `not_allowed` when the panic came before the core, and
with cause `error`, after an `error` entry with code `approver_failed`,
when it came inside the core, such as in the approver. A list of keys
(`/v1/keys`) is not a request for a secret or a signature, so it has no
entry.

A client can send requests that a limit or a pause denies, or that come
after the approver stopped, as fast as it wants: they cost it nothing. So the broker
writes the entries of at most 20 such requests of one client in a minute,
and only counts the others; the count goes to its log. Every other
request has its entries.

The broker writes the `request` entry only when the request has ended,
together with the entries after it, because it holds the exact text of
the message. So a request that was still waiting when the broker stopped,
such as in a crash or a power cut, leaves no entry. Nothing was handed out
for it.

These fields hold text that the client, or someone else, chose:

- `command` and `reason`: from the client, cleaned and masked as in
  section 7.
- `message`: the broker builds it, but its claimed part comes from the
  client, cleaned and masked as in section 7.
- `remote_user`: the client chooses it, and the broker checks it against
  the pattern of section 6.
- `data` of `foreign_tap`: from whoever made the button. With the bot
  token, anyone can (THREAT-MODEL.md T6).

The other fields hold only checked names. A name that failed the broker's
checks is left out, so a denied request may have no names.

**What the chain can and cannot show.** The chain finds accidental damage
and simple edits. It does not stop a careful attacker who can write the
file: they can change a line and compute all the later hashes again.
Removing entries from the end of the file also leaves a chain that passes.
To catch both, a copy of the hashes must live somewhere the attacker cannot
reach. So the broker also writes each entry's number and hash to its
normal log (stderr, which systemd puts in the journal), as described above.
The broker's user cannot change the journal, so this already helps on one
machine, if the journal is kept on disk (`Storage=persistent`) long enough.
Better, send the journal to another machine; then not even root on the
broker host can change the copies later.

An anchor proves that the entries up to it have not changed since the
broker wrote that anchor. It proves nothing about a change made before
that: after a restart, the broker builds on the log as it finds it, so its
new anchors cover a change that was made while it was stopped. So the
newest anchor alone is not enough. Check with every anchor since the log
began:

```
journalctl -u nodkey -u sealtap -o cat | sealtap audit verify /var/lib/sealtap/audit.jsonl --anchors -
```

The unit had the name `nodkey.service` up to 0.15.x. On a host that was
moved from it, the older anchors are in the journal of that unit, and
`journalctl` puts the lines of both units in the order of their times. On
any other host, `-u nodkey` adds nothing. Without the older lines, the
check fails, as with any lost part of the journal: the first open line
has no anchor before it, or an anchor of an entry before it is missing.
The error then names both units. It is never a warning.

Then a changed entry shows as an anchor that does not match. A cut log
shows as an anchor whose entry is not there, or, if the broker wrote more
entries after the cut, as two anchors for one entry that differ. Entries
after the newest anchor are not proven.

**The open line.** The last anchor before a stop is the head of the log at
the stop. At the next start, the open line is the head that the broker
finds. So `audit verify` checks each open line of this log against the
last anchor of this log before it. If someone added, removed or changed
an entry while the broker was stopped, the two differ, and the check
fails. The check does not stop at the first open line that fails. It
checks every open line and reports each failing one. After an open line,
matching or not, the next open line is checked against it, if no anchor
of the log comes between them. Only anchors and open lines with the log ID
of the checked log are used. Anchor lines from earlier versions have no
log ID. Such a line takes the log ID of the first open line with a
non-zero log ID after it in the journal. Only an old anchor with no such
open line after it counts as an anchor of the checked log. So old anchors
of earlier logs do not fail the check of a newer log. (Old anchors of two
different logs before the same open line both go to that log; then two
anchors for one entry can differ. Check that log with `--since`.) An open
line of a new log (zero log ID) is not checked, and is counted as a "new
log start".

**Accepted gaps.** Some gaps are harmless, such as the one after a power
cut. When the person has found out why an open line does not match, they
give `--accept-open SEQ:HASH` with the head of that `audit open` line. It
may repeat. The check then accepts that one open line, on the person's
word. Entry SEQ must still have the hash HASH, but the accepted head does
not count as a proven anchor: it is not in `anchors: N checked` or in the
newest anchor. An `--accept-open` that matches no failing open line of
the log is an error: there is no gap to accept. An open line with no
anchor of the log before it can be accepted only when it is the first
`audit` line in the journal copy (a journal that lost its oldest lines). With any
line before it, the log was replaced, or old anchors of this log went to
another log ID; then check with the lines since the log began
(`--since`). Accepted gaps are not proven. The person vouches for them,
and the result shows them as `accepted gaps`.

**Other logs.** The journal can hold lines of other logs, such as after a
person moved the log away and the broker started a new one. `audit verify`
does not check them. It prints each one: `other log in the journal: ID …,
up to entry N; if no person moved it away, it was deleted or replaced`.
A deleted log and a log moved away on purpose look the same in the
journal, so the person decides. They can check the old log with the same
journal. This line has no exit code of its own: a log that moved
(rotation) is normal, and a non-zero code would fail a good check. A
script can look for the line `other log in the journal`.

What the anchors do not find:

- An entry that someone appends while the broker is stopped, with the
  right `seq` and `prev`. At the next start, the broker takes it as the
  last entry, and every later anchor covers it. The open line shows it:
  its head is not the last anchor. Without the open lines (a journal
  from an earlier version), only the missing `audit anchor` line for
  that entry shows it.
- A crash after the entry is synced but before its anchor reaches the
  journal (journald can lose its last lines in a power cut). The next
  open line then does not match the last anchor. `audit verify` fails.
  This fails closed: the person checks the log and the time of the
  crash, and then knows it was not an attack. It cannot tell the two
  apart by itself. When the person knows the gap is harmless, they
  accept that open line with `--accept-open` (above).
- On Linux, `chattr +a` on the file stops anyone except root from changing
  old lines. It does not stop the broker user from appending. For example,
  it can append a `log_recovered` entry that names the last real entry as
  a torn line. When that entry is the last one, the next start takes it
  as a torn line that a start before recorded, and sends one alert (see
  "A torn last line" below). But when more entries are appended after it,
  nothing alerts at the start. The anchor of that last real entry then
  does not match, so check with every anchor.
- If a person moves the log away, the broker starts a new log at entry 1.
  The journal then has lines of both logs. They have different log IDs, so
  `audit verify` checks the new log and shows the old one as "other log
  in the journal", not as a failure. But a deleted log looks the same,
  so the person must know whether they moved it. Keep the old file.

THREAT-MODEL.md T17 lists the risk that remains.

**A torn last line.** A power cut can leave a half-written last line: bytes
after the last newline. At start, the broker reads only the end of the
file, not the whole file. If it finds a torn line, it appends, with one
`write` call, a newline and a `log_recovered` entry. That entry has the
`seq` and `prev` that the torn line would have had: its `prev` is the hash
of the last complete line. So the torn line is not part of the chain. But
the entry records the length and SHA-256 of the torn bytes, so a change to
the torn line, or its removal, is still found. The broker also sends an
alert message. So the broker still starts on its own after a power cut.
The alert goes out only once the start has written `broker_started`
(section 15). If that start stops before, such as when its listen address
is not there yet, the log ends in the `log_recovered` entry. The next
start finds it as the last entry, and sends the alert then. When Telegram
cannot be reached yet, the broker tries the alert again until it is out,
or until the broker stops.

The broker does not start, and a person must look, when the end of the
file has more than 64 KiB without a newline, or when the last complete line
is not a valid entry or is longer than 64 KiB. Something other than a
power cut changed the file then. A second power cut during the recovery
write itself can also leave the file like this. Then run
`sealtap audit verify` to see where. Keep the file, move it away, and let
the broker start a new log. `audit verify` checks the new log with the
whole journal; the old log shows as another log (above). This needs a
journal with log IDs or with old anchors that an open line of the new
log follows. If old anchors of two logs come before the same open line,
the check of that log fails: "two anchors for entry N have different
hashes", an anchor that does not match its entry, or an anchor whose
entry is not in the log. Then check the log only with the lines since it began, such as
`journalctl -u nodkey -u sealtap -o cat --since TIME`.

**What `sealtap audit verify` checks.** It reads the file line by line, so
the file can be large.

- Each line is at most 64 KiB, and the last line ends in a newline.
- Objects and arrays nest at most 16 levels deep in a line. An entry uses
  two: the object, and an array of names in it. Verify counts the levels
  itself, before it reads the JSON, so the result is the same on every Go
  version. (Go's JSON reader has its own limit, and it changed between
  versions.)
- Each line is one JSON object with `seq`, `time`, `event` and `prev`. A
  field name must match exactly, and none of these fields may be there
  twice, so every reader sees the same values. A name that differs only in
  case, such as `SEQ` or `ſeq` (with a long s), is refused too, because
  Go's JSON reader would take it for the same field.
- `seq` counts up by one from 1. `prev` is the hash of the entry before it.
  `time` is an RFC 3339 time in UTC.
- A torn line is allowed only right before a `log_recovered` entry whose
  `torn_length` and `torn_sha256` match it. A `log_recovered` entry must
  come right after its torn line.
- A file with no entry fails: an emptied log looks the same.
- It does not check that `time` goes forward. The clock can go back, for
  example after an NTP correction, or after a power cut on a machine
  without a clock battery. `seq` and `prev` prove the order, and an
  attacker who can compute the chain again can fix the times too.
- It checks the fields above and the fields of `log_recovered`, not the
  fields of the other events. So a log from a newer sealtap, with new
  events or fields, still passes.
- A problem names the line number and what is wrong, never the text of the
  line, because a line can hold a secret that the masking missed.

## 10. Decision 1: how client and broker connect

**Decided 2026-10-12: A.**

**A. Mutual TLS with pinned keys.**
The broker listens on one TCP port on the private network. Each side has
its own key pair, made with `sealtap keygen`. Each side pins the other side's
public key (SHA-256 of the SubjectPublicKeyInfo). There is no certificate
authority. TLS 1.3 only.
- Good: one binary, no other service to set up. Each client has its own
  name, so the message shows which machine asks. Easy to test in CI. Go's
  TLS code is well reviewed.
- Bad: one more listening port. It must be reachable only from the private
  network (for example a VPN), and a firewall should limit it.
- Details: the broker asks every client for a certificate and checks the
  pin in `VerifyConnection`, which runs on every connection. Session
  tickets are off, so no connection skips the check. The client name comes
  only from the pinned key, never from the request.

**B. A Unix socket on the broker host, reached over SSH.**
The client runs `ssh broker-host` with its own SSH key. On the broker host,
`authorized_keys` forces a command (`command="sealtap relay --client
laptop",restrict`). That relay passes the request to the broker's local
socket.
- Good: no new port; it uses OpenSSH, which most people already trust.
- Bad: it opens SSH logins to the most trusted host from untrusted machines.
  One mistake in the forced command or the `sshd` settings gives the agent
  a shell on the broker host. It also needs a user account, `sshd` settings
  and a relay process, and each request starts an SSH connection.

**Why A:** fewer parts to set up, no login from untrusted machines to the
broker host, and easier to test. B can come later if someone needs it.

With either option, the client's key is on the agent machine, so the agent
can copy it. That is fine: the key only lets it *ask*. Every answer still
needs the approver.

### How A works

**The key file.** `sealtap keygen --out FILE` makes a new Ed25519 key and a
self-signed certificate for it. It writes both to FILE as two PEM blocks:
`PRIVATE KEY` (PKCS #8) and `CERTIFICATE`. The broker's `tls_key` and the
client's `tls_key` are such files.

- keygen never overwrites a file. It makes FILE with `O_CREAT`, `O_EXCL`
  and `O_NOFOLLOW`, so it refuses a file or a symbolic link at that path.
  The new file has mode `0600`, whatever the umask.
- Before it writes the key, keygen checks the directories on the way to
  FILE, and the new empty file, as the broker checks a key file (section
  14). If a check fails, keygen removes the new file. So it does not leave
  a key where others can read it, for example on NFS.
- keygen prints the pin on stdout, and nothing else: `sha256:` and the
  SHA-256 of the key's SubjectPublicKeyInfo in base64, without padding.
  Put it into the config of the other side. If the pin cannot be printed,
  keygen removes the new file.
- The certificate only carries the key. Neither side checks its names or
  its dates, and it never ends (`9999-12-31`). To retire a key, remove its
  pin from the other side's config.
- The broker and the client read a key file only through the checked
  reader of section 14. They accept only the form above: one Ed25519
  private key and one certificate for that key, and nothing else. No other
  block, no PEM headers (so no encrypted key), no other text.

**Each connection.**

- TLS 1.3 only. Each side checks the other side's pin in
  `VerifyConnection`. Go runs it on every connection, also on a resumed
  session.
- No session is resumed. The broker sends no session tickets, and the
  client keeps no sessions (no session cache, session tickets off).
  `VerifyConnection` also refuses a resumed session. So each connection
  makes a full handshake, with the certificate and the pin check.
- Each side must send exactly one certificate. There is no certificate
  authority, so there is no chain.
- A copy of a certificate is not enough: TLS checks that the other side
  holds the private key of its certificate.
- The client turns off Go's usual check of the broker's certificate
  (`InsecureSkipVerify`), because there is no certificate authority to
  check it against. The pin check in `VerifyConnection` replaces it.
- The broker refuses to start when a client's pin is the pin of the
  broker's own key, or when two clients have the same pin.

**The client name.** The broker finds the client name in the handshake: it
is the name of the `[client.*]` section that pins the client's key. The
TLS layer stores the name for that connection, and a handler reads it only
from there. The request cannot change it. Neither can the names in the
client's certificate, or the server name (SNI) that the client asks for.
The broker refuses a request without a stored name (403) before any
handler sees it.

**HTTP.** HTTP/1.1 inside the TLS connection. No HTTP/2.

- Request headers must arrive within 10 seconds, and the whole request
  within 30 seconds. The headers, with the request line, are at most
  12 KiB (net/http allows 4 KiB more than its limit of 8 KiB). The
  10 seconds also limit the TLS handshake.
- After the body is read, a request may wait for the approver as long as
  its timeout. It ends early when the client hangs up, with one
  exception: if the client has already sent its next request on the same
  connection (HTTP pipelining), net/http does not see the hang-up, and the
  request runs until its timeout. The client never does that.
- A client must take each answer within 30 seconds. An idle connection
  closes after 60 seconds.
- An error answer gives only the HTTP status, such as
  `{"error":"Bad Request"}`. It never says which key or value was wrong.
  The client shows it as `the broker answered 503 Service Unavailable`. For
  `503` it adds a fixed hint: `; the broker could not finish the request;
  its journal says why (journalctl -u sealtap)`. This text is fixed in the
  client: it holds nothing that the broker sent.
- If a handler panics, the broker logs where (function, file and line),
  but not the panic value, and drops the connection. The value could hold
  anything from the request.
- The client connects only to the `broker` address in its config, never
  through a proxy (it ignores `HTTPS_PROXY`). It follows no redirects.
- The client sends each request once, on a connection of its own, with
  `Connection: close`. No other request goes on that connection, so there
  is no pipelining, and a request is never sent again. Each request has a
  deadline, and no other time limit on the wait for the person
  (section 5). The client takes at most 4 informational answers for one
  request, and only a final `200` with a valid answer counts.

**The request body.** It is JSON with the content type `application/json`,
at most 2 MiB (2,097,152 bytes). Every valid request fits:

- A claimed text field, such as the reason, is at most 64 KiB (65,536
  bytes). A command line has at most 4096 arguments, and at most 64 KiB
  in all. The client replaces a longer field, or a command line with more
  arguments, with the text `[hidden: too long]` before it sends the
  request (a command line becomes one argument with that text). The broker
  shows it like any claimed text. (A field over 64 KiB that reaches the
  broker anyway is not shown either; section 7.)
- An SSH request sends the command lines of `ssh` and of at most 3 of its
  parent processes (section 6): at most 4 command lines.
- In JSON, one byte of text takes at most 6 bytes (a control character
  becomes `\u0001`), and each argument adds 3 bytes (two quotes and a
  comma). So a text field takes at most 2 + 6 × 65,536 = 393,218 bytes,
  and a command line at most 1 + 3 × 4096 + 6 × 65,536 = 405,505 bytes.
- The largest request is an SSH request: 4 command lines and the reason
  take at most 2,015,238 bytes. A request for secrets has one command line
  and 2 text fields (the working directory and the reason): at most
  1,191,941 bytes. All other fields of a request, such as names, keys and
  the data to sign, must fit in 64 KiB. So every valid request is at most
  2,080,774 bytes.

The broker checks the body in one pass over its bytes before it decodes
it:

- It must be one JSON object and nothing after it, in valid UTF-8.
- At most 16 levels of objects and arrays, at most 256 keys in one
  object, and at most 65,536 values in all. The largest valid request has
  about 16,400 values. Go's JSON decoder makes an error value for each
  value of the wrong type, so this limit keeps the cost of a hostile body
  small (T28).
- Each key may appear once in an object. Each key must be a lower-case
  name (`[a-z][a-z0-9_]*`, at most 64 characters), also after JSON
  unescaping. Go matches JSON keys to fields without regard to case, so
  this rule makes sure that a key matches only its exact field. Unknown
  keys are refused. So a request never uses data, such as a variable
  name, as a key; it uses a list of objects instead.

**The API.** Every request is a `POST` with a JSON object as its body, on
one of these paths. The broker compares the method and the request target
exactly, so another method gets 405, and another path, another spelling of
a path, a query, `OPTIONS *` or `PRI *` gets 404. The types are in
`internal/api`.

| path | client | request fields | answer fields |
|---|---|---|---|
| `/v1/keys` | `ssh-agent` | none: `{}` | `keys`: each with `name` and `public_key` (SSH wire form), sorted by name |
| `/v1/secrets` | `run` | `secrets` (each with `var` and `name`), `command`, `dir`, `reason` | `secrets`: each with `var` and `value`, in the order of the request |
| `/v1/sign` | `ssh-agent` | `public_key`, `data`, `flags`, `binds`, `commands`, `reason` | `format` and `blob` of the signature |
| `/v1/ssh-grant` | `ssh-grant` | `key`, `user`, `hosts`, `seconds` (`--for`), `reason` | `minutes`: how long the grants last |
| `/v1/preapprove` | `preapprove` | `secrets`, `key`, `user`, `hosts`, `from`, `until` (texts, read by the broker), `uses`, `reason`; for a standing grant also `windows` (list of day names and `HH:MM-HH:MM`) | `id` of the grant, `from` and `until` in RFC 3339, in the broker's local time; for a standing grant also `grant_token` |
| `/v1/preapprove/cancel` | `preapprove --cancel` | `id` | `id`; 403 for an ID that the client does not have |

- Each field must be there, none may be `null`, and no other field may be
  there, on both sides. Bytes, such as a key or a value, are in base64. A
  list is never `null`: an empty list is `[]`.
- When a request starts to wait for the person, in the queue or with a
  message, the broker first sends an informational answer:
  `102 Processing`, with the short code in the header `Nodkey-Short-Code`.
  It writes it with a deadline of 5 seconds, so a client that does not
  read cannot hold the request. The client prints the code (section 5).
  The final answer comes after the wait.
- The final answer is `200` with the answer fields, or an error status with
  only `{"error":"<status text>"}`:
  - `400`: the body is not a valid request, or it is over a cap. (`413` and
    `415` come from the checks of the body above.)
  - `403`: denied by the person, by a check or by a rule, or because
    it was not approved in time, or the client hung up. The header
    `Nodkey-Denied` (below) says it for two of these causes.
  - `429`: denied by a limit: the limits per client of section 8, the
    limits of notices of "never ask" uses (sections 7 and 8), more than
    32 requests of this client in progress, or a wait of more than
    10 seconds for a place to read the body.
  - `423`: an approver paused the broker (section 8, "The pause"). The
    answer comes at once, before the broker reads the request.
  - `503`: the broker could not finish: the approver, a store, the
    signature or the audit log failed, or the broker is starting or
    stopping. A request that is still in progress when the broker stops
    gets `503` too, also when the audit log says `cancelled`: the client
    did not get a deny.
- **`Nodkey-Denied`** (#402). A `403` has this header only when the request
  waited for a person: the client got the short code. It has one of two
  values:
  - `approver`: an approver tapped Deny.
  - `expired`: the request was not approved in time. With N of M approvals
    (section 7) some approvals may have come; the header does not say so.
    In rare cases, the time is over just before the message goes out, such
    as when the host slept. This is `expired` too.

  Every other answer has no such header: a check or a rule (also for a name
  that does not exist or that the client may not use), a limit, also a
  request that is still in the queue with less than 30 seconds left (`429`,
  section 8), a hang-up, a reload that changed the approvers, a pause, a
  failure, a stop, the no-tap header, a use of a standing grant, a cancel,
  a list, a TOTP code and a pairing. The broker sets it only after every audit entry of
  the request is on disk.
- The client takes `Nodkey-Denied` only from a final `403` that came after a
  valid short code, and only when it is one header with one of these two
  values, letter by letter. Anything else counts as none, and is never
  printed. Then its text is the plain `denied` (section 15). So a client
  with an older broker says `denied` as before, and an older client ignores
  the header. The values are names of this protocol, not the causes of the
  audit log.
- More caps, besides those above: at most 32 variables in a request; each
  name (of a variable, a key, a host or a remote user) at most 64
  bytes; a secret name at most 129 bytes, for `SECTION/KEY` of a project
  (section 14, "Projects"); a public key at most 4 KiB; the data to sign and each
  session-bind at most 8 KiB; at most 2 session-binds; at most 20 hosts in
  an SSH grant (a host listed twice counts twice here). The answer is at
  most 2 MiB: each value is at most 64 KiB, and the values of one request
  at most 1 MiB together (section 5).
- The broker works on at most 32 requests of one client at a time. More get
  `429` at once (THREAT-MODEL.md T28).
- The broker reads and decodes at most 4 bodies of one client, and at most
  16 in all, at the same time: the largest valid body takes about 20 MiB
  for a moment. Another request waits for a place, at most 10 seconds,
  and then gets `429`.

**Versions.** The JSON is strict on both sides, so a client and a broker
of different versions can fail with only "the answer of the broker is not
valid", or a `400`. So each side tells the other its version, and says
when they differ.

- `/v1/secrets` may have the header `Nodkey-Grant-Token` with the token of a
  standing grant (section 8). The answer then also has `grant_token`, the
  new token. Without the header, the request goes the normal way.
- Each request has the header `Nodkey-Version` with the client's version,
  as `sealtap version` prints it, such as `0.16.0` or `dev`. Each answer of
  the broker has it with the broker's version: with every status, also
  errors, `404`, `405` and the `102`. It is a header, not a JSON field,
  so versions with other fields still read it. Two kinds of answers come
  before the broker's code, and have no such header: the answers that
  net/http writes itself to a request that is not valid HTTP, such as
  headers over the limit, and the `403` for a request without a stored
  client name (above). The client never causes them.
- A side takes the other side's value only when it is one header that
  matches `^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`, the rule of the `version`
  of the `broker_started` entry (section 9). Any other value counts as no
  version, and is never printed or logged. A side whose own version does
  not match sends none.
- Only release versions are compared, as numbers: `X.Y.Z`, with numbers
  from 0 to 999999 and no leading zeros. Any other version, such as
  `dev`, a commit or `1.2.0-rc.1`, is a build from the source: when either
  side is one, neither side says anything.
- The name of the program follows from the release: up to 0.15.x it is
  `nodkey`, and from 0.16.0 on it is `sealtap` (`version.Name`). A text
  about the other side uses the name of its version. A nodkey has no
  `sealtap update`, and its own `nodkey update` cannot install a release
  with the new name. So a text about such a side names neither as the
  way. It says to install sealtap there as root with the new
  `install.sh`, as
  [docs/setup.md](docs/setup.md#from-nodkey-to-sealtap) says. A side that
  sends no valid version may run nodkey 0.1, so its text points there too.
- Each answer to a client that claims a release older than the newest
  security release that the broker knows has the header
  `Nodkey-Security-Update` with that release version. Other answers do
  not have it. The header comes from GitHub's answer and is not checked.
  The client takes it only when it is one header with a value that is a
  release version and newer than its own version. Anything else is
  ignored and never printed. Then the client prints one fixed line on
  stderr, once in each process. A client with an unknown version (`dev`)
  sends no claim to compare, so it gets no header:

  ```
  SECURITY UPDATE: sealtap 0.16.1 fixes a security problem. This is sealtap 0.16.0. Ask the owner of the broker host to update this host: run sealtap update as root (docs/setup.md section 2).
  ```

- The client's version is a claim: anyone with the client's key can send
  any value (THREAT-MODEL.md T33). It changes no answer, no check and no
  audit entry, and the request never waits for what the broker does with
  it.
- The client compares after each final answer, whatever its status. When
  the two releases differ, or the client is a release and the broker
  sends no valid version, it prints one warning on stderr, before its
  last line or before the command starts. The line says which side is
  older, and what to do there, for example:

  ```
  sealtap: warning: the broker runs sealtap 0.16.0, which is older than sealtap 0.17.0 on this machine; to update the broker, run "sealtap update" as root on the broker host
  sealtap: warning: this machine runs sealtap 0.16.0, which is older than sealtap 0.17.0 on the broker; to update this machine, run "sealtap update" as root (docs/setup.md section 2)
  sealtap: warning: the broker runs nodkey 0.15.0, which is older than sealtap 0.17.0 on this machine; nodkey is the old name of sealtap, and "nodkey update" cannot install sealtap: install it there as root with the new install.sh, as docs/setup.md section 13, "From nodkey to sealtap", says
  sealtap: warning: the broker sent no valid version, so it may run nodkey 0.1, a very old sealtap, and this machine runs sealtap 0.17.0; to update the broker, follow docs/setup.md section 13, "From nodkey to sealtap"
  ```

  The line holds only fixed text and release versions. It goes only to
  stderr, never into the environment or the output of the command.
  `sealtap run` and `sealtap ssh-grant` send one request, so they print it
  at most once. `sealtap ssh-agent` prints it once for each version that
  the broker sends, so an update of the broker gives one more line, and
  it stops after 16 lines.
- The broker compares when the TLS key has given the client's name. When
  the client's release is not the broker's, or the client sends no valid
  version while the broker is a release, the broker writes one line in
  the journal, once for each client in each start of the broker, however
  many versions the client claims. The line names the client, the
  client's release when it sent one, and the broker's version. It also
  sends one notice (section 7). A try of the notice that fails is tried
  again with a later request of the client, at least 60 seconds later,
  until one goes out. The request waits for neither.

**The broker's log.** Any peer can open a connection, and the log goes to
the journal next to the audit anchors (section 9). So a log line about a
connection never holds text that the peer chose, such as its ALPN names,
a field of its certificate, or a line break:

- A refused TLS handshake gives one short line: the remote address and a
  fixed reason, such as "the client sent no certificate". The reason
  depends only on the start of Go's error text, which the peer cannot
  choose. The rest of that text is never logged.
- A client key that no `[client.*]` section pins is logged with its pin.
  That helps to add a new client.
- Any other line from Go's HTTP server is cut to 1 KiB of printable
  ASCII.
- The broker logs at most 60 lines per minute in each of three parts:
  lines that any peer can cause, such as a refused handshake; lines with
  the pin of a key that no client has, which any peer can cause too, with
  a new key each time; and lines about the requests of the clients: a
  refused request and a handler that panicked. So other peers cannot crowd
  out the lines about the clients. When it drops lines, it says how many:
  in its next line, or at the end of the minute when no line comes.
- The broker's own lines come from slog's text handler: each line starts
  with `time=`, and a value with a line break is quoted and escaped. The
  broker never logs claimed text, except the version that a client claims
  when it is a release version, which is only digits and dots (see
  "Versions" above), and cuts each value to 1 KiB. So no line
  can start with `audit anchor ` or `audit open ` (section 9), and none comes near the
  48 KiB at which journald splits a line. It logs at most 20 requests in
  a minute that a check refused, SSH logins (section 6) and variables on
  the deny list (section 5), and counts the others.

### Pairing a new client

Issue #30 *(built: `internal/pair`, `internal/transport/pairing.go`,
`internal/broker/pair.go`, `sealtap broker pair` and `sealtap pair`)*. Pairing gives each side the pin of the
other, so that nobody copies a pin by hand. It changes nothing for the
clients that the config has already.

**What the person does.**

1. On the broker host, as root: `sealtap broker pair laptop`. It prints a
   code of 20 characters in four groups, such as
   `7KQ2M-X4RTD-0HW9C-PB3VN`, and waits for at most 5 minutes.
2. On the agent machine: `sealtap pair --broker 192.0.2.10:7743`. It asks for
   the code on the terminal, without showing it, or reads it from stdin. It
   never takes it as an argument. It makes the key of the client if there is none, and prints the
   pin of that key.
3. The phone shows "Pair a new client?", the name `laptop`, and the pin of
   its key. The person compares the pin with the one on the agent machine,
   and taps Approve.
4. The broker host has a new `[client.laptop]` section with the pin, and the
   agent machine has a new `client.toml` with the pin of the broker.

A new client may ask for nothing: it is in no `clients` list and no access
block, and the config check refuses a list that names a client before it
exists. The owner adds it there, as before. A machine whose name is in the
config already is refused: the owner changes its pin by hand (docs/setup.md
section 13). A broker with no client at all starts, refuses every key, and can
pair the first one.

**The code** is 100 random bits from `crypto/rand`, in Crockford's base32
(no I, L, O and U). The key of the HMAC is these 20 characters in capital
letters, without the `-`; for a person who types it, O is 0, and I and L are
1. It is longer than a code of 6 digits on purpose. A code
that a computer can guess needs a password-authenticated key exchange, and
neither the standard library nor `golang.org/x/crypto` has one. Nobody can
guess 100 bits, also not offline, so an HMAC is enough. People paste it.

**Opening the pairing.** `sealtap broker pair` runs as root on the broker
host. It talks to the broker over a Unix socket, `pair.sock` in the private
directory of the audit log (mode 0700). The broker takes only a peer whose
user is root or its own user (`SO_PEERCRED`), as for a reload. So nothing on
the network can open a pairing. The command sends the name and the code, and
shows the code only after the broker says that the pairing is open. The
connection stays open until the pairing ends.

- The broker holds one pairing at a time, in memory only. A second one is
  refused.
- The broker refuses a name that the config has already, or that is not a
  valid client name.
- While the broker is paused (section 8, "The pause"), it opens no pairing.
  The command shows no code, and says how to end the pause. The broker
  decides this, not the command. So a pause file that it could not read at
  its start is a pause here too.
- The pairing ends after 5 minutes, when the command ends (Ctrl-C), at a
  pause, at a reload, and at a stop. So nobody can use a code after that.
- When the broker cannot make the socket, it logs a warning and runs on
  without pairing.

**While a pairing is open, and only then,** the TLS layer lets a client with
an unknown key finish the handshake. It gives the connection no client name.
`ClientName` and the check of each request (`verifiedClient`) are as before
and refuse such a peer. It goes to a handler of its own, before that check.
That handler makes the same checks (a finished full handshake, one
certificate, the same pin), and takes one `POST /v1/pair` on the connection,
with a body of at most 1 KiB. Every other request gets 403. At most 4 such
peers have a place, and each has 5 seconds for the handshake and the request
together. After the right proof, no other peer gets a place. When the pairing
ends, the broker closes their connections.

**The exchange.** `C` is the pin of the client's key and `B` is the pin of
the broker's key, 32 bytes each. `N` is the name, and `K` the 100 bits of
the code. Each side takes the pin of the other side from its own TLS
connection, never from a message.

1. The client connects once, and accepts any one certificate, for this one
   connection only. It sends no secret on it. It sends, on that same
   connection,
   `HMAC-SHA256(K, "nodkey pair v1 client" || 0 || C || B)`, with `B` as the
   client saw it.
2. The broker calculates the same with `C` as the broker saw it and its own
   `B`, and compares in constant time. When it is wrong, the answer is 403,
   and the pairing stays open. When it is right, the code is used up: the
   broker takes no other proof, whatever happens next. The check and the use
   of the code are one step under one lock. A proof in the last 30 seconds
   does not count: the person would have no time to answer.
3. The broker asks the approver with a request of its own kind, `pair`. It is
   the one kind whose client is not in the config: the name and the pin must
   both be new. It has no item, so no grant, window, "never ask" rule or
   pre-approval can allow it, and it leaves none. Any one approver of the
   broker may answer, with Approve or Deny. It ends with the pairing. The
   audit log gets the request, with the name and the pin (`client_pin`), and
   the decision. When an entry cannot be written, the answer is no.
4. After an Approve, the broker checks that the pairing is still open, that
   the config is still the same, and last that no pause came. Then it
   answers the client with `N` and
   `HMAC-SHA256(K, "nodkey pair v1 broker" || 0 || C || B || N)`. When that
   answer is out, it gives `C` to `sealtap broker pair`. After a Deny, an
   expiry or any error, both get a refusal, and nothing is written.
5. The client checks this HMAC in constant time. Before that, it shows
   nothing that the other side sent. Only then it writes `client.toml` with
   `B`. It never replaces a `client.toml`; one with the same broker, key and
   pin, such as from a pairing that failed in step 6, is fine.
6. `sealtap broker pair` adds the section to `broker.toml` and reloads the
   broker. It refuses at its start when the broker does not use the config
   that is in the file, so the reload loads nothing else that waits there.
   It writes a new file with the owner and the mode of the old one, checks
   that this one client is the only change, that the old file is still the
   same, and renames it. When the broker refuses the reload, the old file
   comes back, and the broker loads it again. It writes nothing with `--print`, when the config is a
   symbolic link, or when `/etc/pullgate-recipes/sealtap-broker` is there (the
   pullgate recipe writes the config from git): it prints the section for the
   owner to add. Use `--print` when another tool writes the config.

**A pause during a pairing.** The last check of step 4 is the one point where
a pairing is done. It comes when the entry of the decision is on disk, just
before the answer to the client.

- **A pause before it ends the pairing for both sides.** No side has a pin
  yet, and no side gets one. This also holds after the tap on Approve, and when
  `/resume` comes at once: the broker compares the number of pauses with the
  one at the start of the pairing. A request that waits for the tap is
  denied, and its `denied` entry has the cause `paused`. `/resume` brings no
  pairing back: run `sealtap broker pair` again for a new code.
- **A pause after it stops neither side.** The client gets the answer, and
  `sealtap broker pair` adds the section and reloads the broker, also while it
  is paused. The broker still refuses every request of the new client until
  the pause ends, and after that the client is in no access block. If you do
  not want it, remove its section.

So a pause never leaves a pin on one side only. That can still happen
without a pause: when the connection breaks while the answer is on its way,
when `sealtap broker pair` or the broker is stopped at that moment, or when
step 6 fails.
Then one of the two commands shows an error, and the other says that it is
paired.

What the owner sees after a pause: `sealtap broker pair` says that the machine
is paired, or that no machine was paired because of the pause, and how to
end the pause. Go by that command: the message on the phone knows only the
tap. So after an Approve it says "approved", also when a pause came just
after it, and that `sealtap broker pair` says if the client was added.
`sealtap pair` says only that the broker refused the pairing, or that no
broker waits for one, as after any other end. Its machine is not a client,
so it does not learn of the pause.

The message on the phone:

```text
🔗 Pair a new client · request k3f9
✅ machine: laptop
✅ pin of its key: sha256:Yf3c...
Approve only if the agent machine shows exactly this pin. If sealtap pair failed there, tap Deny.
```

**What stops each attack.**

| attack | what stops it |
|---|---|
| A wrong code | The HMAC is wrong: 403, no message on the phone, nothing written. The pairing goes on, so a typing mistake, or a stranger who sends wrong proofs, does not end it. |
| A guessed code | 100 bits. With a million tries in a second for 5 minutes, the chance is below 1 in 10^21. An HMAC that someone recorded can be tried offline, but 2^100 tries are not possible, and the code is worth nothing after 5 minutes. |
| A replay | The first right proof uses up the code. A proof holds `C`, so it is of use only on a connection with the private key of `C`. The code of the next pairing is a new one. |
| A person in the middle | They must show their own key to each side, so the client's proof holds their pin in place of `B`, and the broker refuses it. They cannot make a proof or the answer of the broker without the code, so the client writes no pin. Someone who only passes the bytes on sees and changes nothing. |
| A false broker | It cannot make the HMAC of step 4. It learns the client's public key and an HMAC, no more. |
| Someone who saw the code | They can use it first, with their own key. The phone then shows the pin of their key, not the one on the agent machine, and the real client is refused and says to tap Deny. When they are on the network path too, they can also answer the real client, which then writes their pin; `sealtap pair` says to delete that config when the other command does not say that it is done. |
| Many connections | A stranger can take the 4 places again and again, so the pairing fails. The clients of the config are not affected. |
| A tap by habit | See THREAT-MODEL.md T67. |

## 11. Decision 2: loading keys after a restart

The broker must start on its own after a power cut. Nobody types a
passphrase on a host.

**Decided 2026-10-12: A now, B later.**

**A. Everything as systemd encrypted credentials.**
The broker runs as its own system user, from a systemd unit. The SSH
private keys, the broker's TLS key, the bot token, the `bws` token and the
`bw` master password are all systemd credentials
(`LoadCredentialEncrypted=`). They are encrypted with
`systemd-creds encrypt --with-key=host+tpm2`, so they can be opened only on
that machine, with its TPM2 chip. A copy of the disk or a backup alone does
not give them. The broker reads them from `$CREDENTIALS_DIRECTORY` at start:
the config names each one as `${CREDENTIALS_DIRECTORY}/NAME` (section 14),
and the example unit (section 16) has a line for each.
An SSH key stored this way needs no passphrase; the broker refuses a key
with a passphrase.
- Without a TPM2 chip, encrypt with `--with-key=host` instead. Then anyone
  with a full copy of the disk can open them. The setup guide says this
  plainly ([docs/setup.md](docs/setup.md#encrypted-credentials)).
- Plain files (mode `0600`, owned by the broker user) also work, for tests
  and for machines without systemd. The broker refuses to start if a key or
  secret file can be read by group or others.
- Root on the running broker host can still get everything. That is the
  trust we place in the broker host.
- The keys and tokens are in the broker's memory, and secret values are
  there for a moment. Swap and hibernation write memory to disk, where a
  copy of the disk can give them. So use encrypted swap or none, and no
  hibernation, on the broker host. The example unit lets the broker use
  no swap (`MemorySwapMax=0`, `MemoryZSwapMax=0`).

**The `bw` master password.** The Bitwarden Password Manager CLI must be
unlocked with the account's master password. An API key alone is not
enough. To restart on its own, the broker must keep that password, so
anyone who breaks into the broker host gets the whole vault. So sealtap
supports `bw` only with a separate Bitwarden account that holds nothing but
the items sealtap may hand out. Bitwarden Secrets Manager (`bws`) does not
have these problems: its machine-account token can see only the projects
you give it. A 1Password service account is like it: its token reads only
the vault you give it (T39). An Infisical machine identity is too: it
reads only the project you give it (T41). For `bws` and `bw`, some Bitwarden accounts can read the same
secrets in Bitwarden's own apps, without sealtap: for `bw` the separate
account, and for `bws` at least the owners and admins of the
organization. These accounts must never be logged in on an agent machine
(THREAT-MODEL.md T32).

How the broker uses `bw`:

- A person logs in once on the broker host, as the broker user, with the
  store's `program` and with the store's home directory (section 16) as
  `HOME` and as the working directory, for example:
  `sudo -u sealtap env -i -C /var/lib/sealtap/stores/vault HOME=/var/lib/sealtap/stores/vault PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/bw login --apikey`.
  For Bitwarden's EU cloud or your own server, run `bw config server URL`
  in the same way first. [docs/setup.md](docs/setup.md#bw-a-separate-bitwarden-account)
  has the steps.
- At start, the broker unlocks with
  `bw unlock --passwordfile FILE --raw --nointeraction`. bw reads the
  password file itself, so the password never passes through the broker,
  and it is never in an argument or a variable. Right before each unlock,
  the broker checks the file again as at start (section 14).
- bw prints a session key. The broker keeps it only in memory, and gives
  it to each later run of bw in the variable `BW_SESSION`.
- If bw is logged out, every request for that store is denied until a
  person logs in again. Each request tries to unlock again, so no restart
  is needed after the new login.
- If the session key stops working, for example because someone ran
  `bw lock` or `bw unlock` in the store's home directory, the request is
  denied. The broker forgets the key, and the next request unlocks again.
- Only one bw program runs at a time for one store. bw keeps the state of
  the account in one file, and each unlock ends the session key before it.
  A second request waits for its turn, or until it ends.

**B. Keys inside hardware, through an upstream SSH agent.**
The broker sends signing to a local agent socket on the broker host, for
example a TPM-based agent or a YubiKey. Then nobody can copy the key, not
even root. Root on the broker host can still *use* the key while it has
access. This is a good next step, but not version 1.

**Not chosen:** typing the passphrase into Telegram. It would pass through
Telegram's servers and stay in the chat history.

## 12. Decision 3: unattended runs

A cron or timer job on the agent machine cannot tap a button.

**The honest limit:** if a job on the agent machine can get a secret
without a tap, the agent can too. The agent may be root there, and it can
read anything the job can read. There is no way around this on the same
machine.

**Decided 2026-10-12: A where possible, else B.**

**A. Run the job somewhere without an agent.**
Give that machine its own client identity. A "never ask" rule for that
client opens no hole on the agent machine.

**B. A "never ask" rule for one client and one secret or key.**
The hole: anything on that client can get that one secret (or log in to the
listed hosts with that key) without a tap. To keep it small:
- The rule names exactly one client. In an `[access.*]` block (section
  8, "Access blocks"), a `"never"` block has exactly one client, so it
  still opens only one client. Each section that lists it is one row,
  and one store item may have one `"never"` row in all sections. A
  project, a logins section and a logins item cannot list a `"never"`
  block. A `totp = true` secret takes only blocks with `ask = "always"`
  and no `standing`. Each check runs on every row, at the start and at
  each reload, and the approval core checks the row's rule again.
- For SSH keys, it must list the hosts (`hosts = [...]`), also when the
  `"never"` rule comes from a block.
- It can be limited to a time of day (`hours = "03:00-03:20"`, broker
  local time: the time zone of the broker process). The end is not part of
  the hours: `03:20:00` is outside. Outside those hours, the broker asks as
  usual, with "Approve once" and "Deny".
- Hours are read on the local clock, so summer time changes them. On the
  day the clocks go back, the hour before the change comes twice, and
  hours in it, such as `03:00-03:20` in most of Europe, open twice. On the
  day the clocks go forward, an hour is skipped, and hours in it do not
  open at all. If your time zone has summer time, choose hours outside the
  change (often 01:00 to 04:00), or run the broker in UTC.
- An optional `max_per_day` limit. Over the limit, the broker asks again. If
  the agent used up the uses, the real job fails, and that is a visible sign.
  A day is a calendar day in broker local time. But when the hours go past
  midnight, such as `23:30-00:30`, the uses after midnight count for the
  day the hours began, so `max_per_day = 1` gives one use a night. On the
  day the clocks go back, hours that open twice still share one count. If
  the clock is set back to an earlier day, the uses of the later day still
  count, so a clock change cannot give more uses.
- Every use sends a silent Telegram message (`notify = true` by default) to
  the notice chat, so a strange use is seen. If that message cannot be
  sent, the request is denied. At most 6 notices go out in any 60 seconds
  for one client (section 8), and at most 20 for all clients together
  (section 7). A use over that is denied with cause `limit`, and it does
  not count for `max_per_day`, because no message went out. A use whose
  message failed for another reason still counts, because the broker
  cannot tell if the message went out.
- Use a narrow secret: a secret that can do little, or a deploy key that
  can reach only one repository. For `bws`, the job's secret can live in its
  own project, read through its own store entry with its own machine
  account (see the two `bws` stores in section 14).

A standing grant (section 8) is the better form of this decision: it needs a
tap, it ends by itself, and its token finds a use by something else.

**Not chosen:** matching the command name ("only for `backup.sh`"). The
command is claimed. The agent can send any command line it wants.

## 13. Decision 4: SSH approval scope

One Ansible run makes at least one signature per host.

**Decided 2026-10-12: B, plus D.**

| option | taps for one Ansible run on 6 hosts | what a tap allows |
|---|---|---|
| A. Ask for every signature | 6, every run | one login |
| B. Once per N minutes per (client, key, host, user) | 6 on the first run, 0 on the next runs within N minutes | logins as that user to that one host, for N minutes |
| C. Once per N minutes per (client, key) | 1 | logins to **any** host, for N minutes |
| D. B, plus a pre-approval command | 1 | logins as that user to the hosts listed in the message, for N minutes |

**D, the pre-approval command:**

```
sealtap ssh-grant --key deploy --user deploy --host web-1 --host web-2 \
                  --for 15m --reason "apply the nginx fix"
ansible-playbook site.yml
```

`ssh-grant` sends one request. The message lists the key, the remote user,
every host by its name in the broker's `known_hosts`, and the time the
grant ends. That time is fixed when the request comes: its time plus
`--for`, in whole minutes, rounded down. The message shows it to the
second, so it is cut to the start of that second, on both clocks
(section 8): a request at 14:05:12.7 for 15 minutes gives grants until
14:20:12.0. A late tap does not move it. The message has only "Approve"
(until that time) and "Deny". It waits for an answer as long as a request
for secrets (`timeout`), because it is not an SSH login, but never past
the time the grants end: after that, an approval would grant nothing. One
tap makes a grant for each host key of each listed host (a host can have
one host key of each key type), exactly as in B.
Then the playbook runs without more taps. A host that is not in the list
still asks. A host that is listed twice counts once (but the list may have
at most 20 names, section 10). The client sends `--for` in seconds; the
broker rounds down to whole minutes. The broker refuses an `ssh-grant`
before any message when:
- the key is not in the broker config, or this client may not use it;
- the remote user name does not match the pattern in section 6;
- the key's rule is not `window`;
- `--for` is longer than the key's window, or shorter than one minute;
- a host is not in the broker's `known_hosts`, or not in the key's `hosts`
  list when it has one;
- it lists no host, or more than 20 hosts.

The answer is `403`, as for a Deny. When `--for` is longer than the
key's window, and the key may be used by this client and has the rule
`window`, the `403` has the header `Nodkey-Window` with the key's window
in whole seconds, such as `1800`. No other answer has it, so a client
learns nothing about a key that it may not use. The client already knows
whether the request waited for the person: the short code comes just
before the request waits, in the queue or with a message (section 10). So `sealtap ssh-grant` prints `denied by a rule:
--for 1h is longer than the key's window (30m); no prompt was sent` when
it got the window, and `denied by a rule of the broker; no prompt was
sent` for a `403` without a short code before it. After a short code,
the request waited for the person (in the queue, or with a message on
the phone), so a `403` is a Deny, a timeout, a cancel or a reload. For a
Deny and a timeout, the header `Nodkey-Denied` says which (section 10), and
it prints the text of section 15 for it. Without that header it prints
`denied`. The client takes the window only when it is one header with a
plain number of seconds from 60 to 28800 (8 hours); any other value
counts as none. The exit code is 77 in each case.

Each login under these grants still passes every check of section 6, and
gets its own audit entries (`request`, `grant_used`, `signed`). A Deny for
the key ends the grants at once (section 8).

The grants are all that an approval of `ssh-grant` gives. So when the
client hangs up after the tap, such as after `SIGINT`, the broker starts
no grant. It looks once more, after the `decision` entry is on disk and
just before it starts the grants. Then a `denied` entry with cause
`cancelled` follows, and the client says `cancelled`. One tiny window
remains: when the client stops so late that the broker does not see the
hang-up at that look, the grants start, but the client still says
`cancelled`. The audit log shows which case it was: a `decision` entry
without a `denied` entry after it means that the grants may have
started (a Deny for the key in between also leaves no `denied` entry,
and then no grant starts). The
message on the phone shows the approval in both cases. A Deny for the key
ends such grants.

The client checks its arguments first, to give a clear error, and exits
with 64 without a request: the key name and each host name follow the
name rule of section 14, the remote user name matches the pattern of
section 6, there are 1 to 20 hosts, each given once with its own
`--host`, and `--for` is a time in whole minutes, such as `15m` or `1h`,
from 1 minute to 8 hours, the longest window. The client cannot see the
key's rule, its window or the broker's `known_hosts`. The broker does not
rely on the client's checks: it makes its own checks, listed above. Two
checks of the client are no refusals on the broker: there, a host that is
listed twice counts once, and a time that is not whole minutes is rounded
down. The reason comes from `--reason`, or else from `SEALTAP_REASON` or
its old name `NODKEY_REASON`, as for `sealtap run`. The message shows it as claimed text. The client sends
no command line.

The client takes the answer as `sealtap run` does (sections 5 and 10). It
sends the request once, with a deadline of 15 minutes, and prints the
short code of the `102 Processing` answer. Only a final `200` that passes
the strict decoding counts. Its `minutes` is how long the grants last,
from the time of the request. The client takes it only from 1 to the
minutes of `--for`. Any other number is an error (69), and the client
does not print it. After an approval, the last line names the remote
user, the number of hosts, and the end of the grants on the clock of the
agent machine. It shows the end, not the minutes: after a late tap, less
time is left. For example:

```
sealtap: waiting for approval (request m4k2)
sealtap: SSH logins as deploy to 2 hosts allowed until 14:20 (exit 0)
```

That end is the time when the client sent the request, plus the minutes,
without the seconds. So, when the two clocks agree, it is not later than
the end that the message shows. Only the broker's clocks decide when the
grants end (section 16). The line also does not see a later Deny that
ends the grants.

**Why B and D:** the host is the most useful thing a person checks, and both
keep it in every grant. C is too wide: approving `web-1` would silently allow
`db-1`. D turns the six taps of B into one, without making the scope wider.
It also avoids the queue: the playbook does not start 5 requests at the
same time. D is small to build because it reuses the same message and grant
code.

**Not chosen for now:** merging requests that arrive at the same time into
one message. D gives the same result with less risk: the list in the
message cannot change while the person reads it.

## 14. Configuration

[docs/setup.md](docs/setup.md#7-the-config-file) explains this config
part by part, and how to make the files that it names.

Broker, `/etc/sealtap/broker.toml`:

```toml
listen = "192.0.2.10:7743"          # an address on your private network only
tls_key = "${CREDENTIALS_DIRECTORY}/broker-tls-key"
audit_log = "/var/lib/sealtap/audit.jsonl"
known_hosts = "/etc/sealtap/known_hosts"

[telegram]
token_file = "${CREDENTIALS_DIRECTORY}/telegram-token"
user_id = 123456789                 # the approver
# Or more than one approver (section 7, "More than one approver"):
# user_ids = [123456789, 223456789] # at most 10; never with user_id
# names = ["Ana", "Bea"]            # optional; in the order of user_ids
notice_chat_id = 123456789          # optional; default: the approver's chat; required with user_ids of two or more
timeout = "120s"                    # secrets
ssh_timeout = "90s"                 # SSH signatures
# merge_ssh_logins = true           # optional; default false: logins with one key that arrive together
                                    # share one message (section 7, "Merged SSH logins")

# Or, in place of [telegram] (never both):
# [ntfy]
# server = "https://ntfy.example.com"
# request_topic = "sealtap-requests"  # the phone subscribes here
# answer_topic = "sealtap-answers"    # the buttons answer here; only the broker reads it
# token_file = "${CREDENTIALS_DIRECTORY}/ntfy-token"
# timeout = "120s"
# ssh_timeout = "90s"

[updates]
check = true                        # optional; false: never ask GitHub for a newer release

[preapprove]                        # optional; the limits of scheduled grants (section 8)
max_ahead = "168h"                  # how far ahead a grant may start; default 7 days
max_open = "8h"                     # the longest time from start to end
max_uses = 10                       # the most uses of one grant
max_grants = 5                      # the most per client: approved, not ended, plus waiting

[standing]                          # optional; the limits of standing grants (section 8)
max_days = 90                       # from now to the end date; ceiling 366
max_window = "8h"                   # one window; ceiling 8h
max_uses = 1                        # per window; ceiling 10
max_grants = 3                      # per client; ceiling 20
warn_days = 7                       # first warning before the end; the last one comes 2 days before it
summary = "mon 09:00"               # weekly list, broker local time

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
server = "https://app.infisical.com" # https; the EU cloud or your own server
client_id = "00000000-0000-0000-0000-000000000000" # of the machine identity
client_secret_file = "${CREDENTIALS_DIRECTORY}/infisical-secret"

[access.laptop]                     # a block: clients and one rule (section 8, "Access blocks")
clients = ["laptop"]
ask = "always"
approvers = ["Ana"]                 # optional, [telegram] only: names from names, or user IDs from user_ids;
                                    # only they get the block's requests and their taps count (section 7,
                                    # "Approvers of a block"); default: every approver
request_chat_id = -1001234567890    # optional, [telegram] only: a supergroup; the block's requests go there as
                                    # one message, in place of private chats (section 7, "A group chat for a
                                    # block"); default: private chats
required_approvals = 1              # optional, [telegram] only: taps by this many different approvers of the
                                    # block (section 7, "N of M approvals"); default 1

[access.laptop-window]
clients = ["laptop"]
ask = "window"
window = "15m"
preapprove = true                   # optional; default false: `sealtap preapprove` may ask for it
standing = true                     # optional; default false: standing grants (only `always`, `window`)

[access.laptop-admin]
clients = ["laptop"]
ask = "always"                      # needed with strong
strong = "Can change access for the whole account" # optional, [telegram] only: the first line of each request;
                                    # each approver taps twice (section 8, "Strong keys")

[access.laptop-otp]
clients = ["laptop"]
ask = "always"                      # needed with totp = true
preapprove = true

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
environment = "prod"                # the slug of the environment
path = "/"                          # the folder; required, no default
name = "CI_TOKEN"                   # the name of the secret
access = ["laptop"]

[secret.npm-otp]                    # the TOTP code of a bw login item (section 5, "TOTP codes")
store = "vault"
id = "11111111-1111-1111-1111-111111111111"
totp = true                         # optional; default false; only for a store of type bw
access = ["laptop-otp"]             # only blocks with ask = "always" and no standing

[key.deploy]
file = "${CREDENTIALS_DIRECTORY}/ssh-deploy"
access = ["laptop-window"]          # standing grants as for [secret.*], for SSH logins (section 8)
hosts = ["web-1", "web-2"]          # optional; empty means any known host; stays on the key
```

The broker's `known_hosts` uses the OpenSSH format with stricter rules: one
plain host name per line, no wildcards, no hashed names, no `@` markers, and
each host key only once. A name may be on several lines, with at most one
key of each key type, because a host often has several host keys (for
example ed25519 and ECDSA). The broker refuses to start if any rule is
broken.
Cloned machines often share a host key. Then the broker cannot tell them
apart, so it refuses that file until each host has its own key.

Client, `~/.config/sealtap/client.toml`:

```toml
broker = "192.0.2.10:7743"
broker_pin = "sha256:Q2b9...base64..."
tls_key = "~/.config/sealtap/client.key"
```

**The choice of the client config.** One machine can be a client of two
brokers, each with its own client config and its own `tls_key`. The
client commands `run`, `ssh-grant`, `ssh-agent`, `preapprove` and
`doctor` take `--config FILE`; without it, they read the file in the
environment variable `SEALTAP_CONFIG`; without it (or when it is empty),
`~/.config/sealtap/client.toml`. The flag wins over the variable. The old
names of the variable and the folder work too ("The old names" below). A
file from the flag or the variable must be an absolute path: a relative path
would depend on the working directory, which the agent chooses. An error
says the reason first and names the path, for example `the client config
must be an absolute path, not "team.toml" (from SEALTAP_CONFIG); ...`. The
file gets the same checks as the default file (owner and modes, strict
keys). An error of a file from the flag or the variable says the reason
first, and names the path and what chose it, for example `the client
config does not exist: "/home/agent/team.toml" (from --config); ...` or
`the client config "/home/agent/team.toml" (from SEALTAP_CONFIG) cannot
be used: ...`.

- `sealtap agent-browser-plugin` takes `--config FILE` in the `args` of
  its plugin entry, and never reads `SEALTAP_CONFIG` or `NODKEY_CONFIG`: agent-browser may run
  it with the environment of its daemon, not of the agent's shell.
  `sealtap preapprove --login` must use the same config, because a tap on
  one broker allows nothing on the other.
- The broker commands never read `SEALTAP_CONFIG` or `NODKEY_CONFIG`: `sealtap broker`,
  `broker check`, `broker reload`, `doctor broker` (its `--config` is the
  broker config) and `sealtap try` and `sealtap try run` (they use the
  config of the trial, and `sealtap try run` refuses `--config`).
- When `--config` or a variable chose the config, `sealtap run` sets
  `NODKEY_CONFIG` to its path in the environment of the command, and
  removes `SEALTAP_CONFIG`, so a `sealtap` or an old `nodkey` call inside
  the command asks the same broker ("The old names" below says why only the
  old name). With the default file, it sets neither.
- `SEALTAP_*` and `NODKEY_*` are refused as a `--secret` and `--totp` VAR
  (section 5), so a secret value never goes into one of these variables.
- `sealtap doctor` says what chose the config, in the detail of its
  `config` check: `(chosen by --config)`, `(chosen by SEALTAP_CONFIG)` or
  `(chosen by NODKEY_CONFIG)`. For the default file, the detail is only
  the path. It also names a config that sealtap does not use: the one of
  `NODKEY_CONFIG` when `SEALTAP_CONFIG` has another path, or the one in the
  old folder when the default file is in the new one. A nodkey that still
  runs on this machine uses that old one, and the text says so. It gives
  the advice to remove it only when the config in the new folder loads.
- The agent can choose either broker for each command. It gains nothing:
  it could already choose with another `HOME`, and each broker trusts
  only the pins of its own config (THREAT-MODEL.md T55).

**The old names.** Up to 0.15.x, sealtap had the name nodkey. The client
still knows the old names, so that scripts, units and config files keep
working. [docs/updating.md](docs/updating.md) says for how long. The new
name wins each time:

- **The variables.** `NODKEY_CONFIG` counts when `SEALTAP_CONFIG` is not
  set or empty, and `NODKEY_REASON` when `SEALTAP_REASON` is not set or
  empty. When `SEALTAP_CONFIG` and `NODKEY_CONFIG` name two files, the
  command uses the one of `SEALTAP_CONFIG`, and says so in one warning line
  on stderr with both paths: the caller may have meant the other broker. The
  line also says that `sealtap run` sets `NODKEY_CONFIG` for its command:
  there, a call with its own `SEALTAP_CONFIG` gets the line too, and may be
  right. With `--config`, or when both name the same file, there is no line. Two
  reasons that differ give no line either: a reason is only a claim, and
  the person reads the one that is used. A file that cannot be used is an
  error: the next one in the order never takes its place.
- **The command of `sealtap run`** gets the chosen config and the reason only
  under the old names, and never under the new ones, whatever the caller
  set. A sealtap and an old nodkey in the command both read the old names.
  A script in the command may set a config or a reason for a call of its
  own, such as `NODKEY_CONFIG=/etc/b.toml nodkey run ...`. With a new name
  from outside, that value would lose without a word: the request would go
  to the broker of the outer call, and the phone would show the outer
  reason. So the value nearest to the call wins, under either name. The same
  holds for the reason that `sealtap ssh-agent` reads from the environment
  of an `ssh` in the command. When the old names go away, the command gets
  the new ones in their place.
- **The folder.** The default config is `client.toml` in the first folder
  of this list: `~/.config/sealtap`, then `~/.config/nodkey`, if it has a
  `client.toml`; the same two, if it has a `client.key`; the same two, if
  the folder is there; and else `~/.config/sealtap`. `sealtap pair` uses
  the same rule for the files that it writes, so the files of one client
  stay in one folder: with only the old folder, it writes there.
  `sealtap keygen` writes only the file of `--out`. sealtap never moves or
  copies a file from one folder to the other: `tls_key` holds a full path,
  and root must not write into the home of the agent.
- The rule only looks at names. A file that is there gets every check of
  this section, in both folders the same: the owner, the modes, and the
  folders on the way. A new `client.toml` that does not pass, or a new
  folder that cannot be read, is an error that names it. So is a
  `~/.config/sealtap` that is a link to a folder which is not there. The old
  file never takes its place. The error says to correct a link only when the
  target of a link on the way is not there. With healthy links, such as a home
  folder behind a link, and no config yet, it says to make the config.
- sealtap does not read `XDG_CONFIG_HOME`, as nodkey did not: both folders
  are always in `~/.config`.
- **The socket of `sealtap ssh-agent`**: section 15. **The request types of
  the agent-browser plugin**: section 21.10.

Config files are strict: an unknown key is an error, so a typo cannot turn
a rule off. Keys must be written exactly as above, in lower case: `ASK`
is an unknown key. The error ends with `; this is sealtap VERSION, the key
may be from a newer release`. Each key must be below the header of its own section,
such as `ask` below `[secret.github-token]`. A dotted key such as
`secret.github-token.ask = "never"` and an inline table (`{ ... }`) are
errors, because a reader of the section would not see that key.

An error may show a file path, and a section name or key name that looks
normal, such as `[secret.github-token] window`. It never shows a secret
value. A key name is shown only if each part is 1 to 16 lower case
letters, digits and `_`, and starts with a letter. A section name is shown
only if it follows the name rule below. Otherwise the error does not show
the name, because it may be a secret that was pasted by mistake. An error
can show a path, so do not paste a secret into a path setting. A TOML
syntax error gives only the line and the column, because the text there
can be a secret that was pasted by mistake.

More rules:

- `listen` is one IP address and a port from 1 to 65535, such as
  `192.0.2.10:7743` or `[2001:db8::10]:7743`. A host name, a missing
  address, and `0.0.0.0` or `::` are errors: they would make the broker
  listen on every network, not only on your private network. A multicast
  address (such as `224.0.0.1` or `ff02::1`) and the broadcast address
  `255.255.255.255` are errors too: they are not the address of one
  machine. An IPv6 zone (the part after `%`, such as `%eth0`) is an error,
  and so is an IPv6 link-local address (`fe80::/10`), which works only
  with a zone. A zone is the name of a network interface, and sealtap does
  not check those names. An IPv4 link-local address (`169.254.0.0/16`) is
  allowed.
- Names of clients, stores, secrets, keys and known hosts are 1 to 64
  letters, digits, `.`, `_` or `-`, and start with a letter or digit.
- Paths must be absolute. Only `${CREDENTIALS_DIRECTORY}/` and `~/` at the
  start of a path are expanded. Any other `$` is an error. The part after
  `${CREDENTIALS_DIRECTORY}/` must name a file in that directory: a
  relative path that stays inside it when cleaned (`filepath.IsLocal`),
  and is not the directory itself (`.`).
  Startup, reload and `sealtap broker check` apply the same rule. A store's
  `program`, `token_file` and `password_file` must also be clean: no `//`,
  and no `.` or `..` parts.
- A secret's `id` is the item's UUID in the store, so `bw` never searches
  items by name. For `bws`, sealtap hands out the secret's value. For `bw`,
  the item must be a login item, and sealtap hands out its password. An
  item in the trash or in the archive is refused, because `bw` still
  returns such an item by its ID.
- A `1password` store has `type`, `vault` and `token_file`, and no
  `program` (that is an error). `vault` is required, only for this type,
  and is 26 small letters and digits: the ID of the vault, never its name.
  For a secret in such a store, `id` is the ID of the item, also 26 small
  letters and digits, never a name or a UUID. `field` is optional: the ID
  or the title of a field, 1 to 128 bytes, with no control character.
  Without it, the field is `"password"`. `field` is an error for a secret
  in a `bws` or `bw` store. The broker hands out the value of that one
  field.
- An `infisical` store has `type`, `server`, `client_id` and
  `client_secret_file`, and no `program`, `password_file` or `vault`.
  `server` is an https URL with no user, query or fragment, up to 256
  bytes. `client_id` is a UUID. A secret in such a store has `project` (the
  ID of the project, a UUID or 24 hex digits, never a name),
  `environment` (the slug, 1 to 64 letters, digits, `-` and `_`), `path`
  (`/`, or `/` and folder names, no `/` at the end) and `name` (1 to 256
  letters, digits, `_`, `-` and `.`). All four are required: `path` has no
  default, because a default `/` could quietly pick a secret of the same
  name in another folder. `id` is an error there, and `project`,
  `environment`, `path` and `name` are errors in any other store.
- A `sops` store has `type`, `program`, `file` and `age_key_file`, all
  required. A secret in it has `key`, and no `id`: 1 to 16 names with `/`
  between them, each 1 to 64 letters, digits, `_`, `.`, `@`, `:`, `+` and
  `-`, and at most 256 characters in all. `db/password` is the value of `password` in `db`. `key` is an error
  in any other store.
- `file` must not be a credential: a path in `${CREDENTIALS_DIRECTORY}` or
  in `/run/credentials`, in any spelling or through a link, is refused
  (section 16, "The sops and command stores"). `age_key_file` is one.
- Each path of a `sops` or a `command` store has at most 500 characters as
  `config-diff` shows it, with the two quotes, so that one line can show a
  new store in full.
- A `command` store has `type` and `program`, and three optional keys.
  `args` has 1 to 16 arguments, each 1 to 256 printable ASCII characters
  with no two spaces in a row, and at most 600 characters in all with the
  quotes, so that one line of `config-diff` can show the old and the new
  list. Exactly one of them is `{id}`; `--item={id}` is an error. Never put a
  secret into `args`: every user of the host can read the arguments of a
  process, and `config-diff` shows them. `token_file` and `token_env` go
  together: the program gets the token in that variable. `token_env` is
  capital letters, digits and `_`, and not `HOME`, `PATH`, `ENV`,
  `BASH_ENV`, `SHELLOPTS` or `LD_*`. A secret in it has `id`: 1 to 256
  letters, digits and `/ _ . @ : + = , -`, and the first is a letter, a
  digit, `/`, `_` or `.`. So it is never an option of the program, and never
  starts with `@`, which tells a program such as `curl` to read a file. It
  must not end with `/`, and no part between two `/` may be empty, `.` or
  `..`, so one path has one spelling. A `/` at the start is allowed.
- The config has exactly one approval channel: `[telegram]` or `[ntfy]`.
  Both at once is an error.
- `[telegram]` has `user_id` or `user_ids`, never both. `user_ids` has 1
  to 10 user IDs, each more than 0, none twice. With two or more,
  `notice_chat_id` is required. `names` is optional, only with
  `user_ids`: one name for each user ID, in the same order; a name is 1
  to 16 letters, digits, spaces, `.`, `_` or `-`, has at least one
  letter, starts and ends with a letter or digit, is not "you", and no
  two are the same (case does not count). So the result line still fits
  the room that a message keeps for it.
- In `[ntfy]`, `server`, `request_topic`, `answer_topic` and `token_file`
  are required. `server` starts with `https://` and has a host and an
  optional path, but no user name, query or fragment. A topic is 1 to 64
  letters, digits, `_` or `-`, and the two topics differ. The token file
  holds one access token: 8 to 256 printable ASCII characters without
  space; space around it is fine. The token must be allowed to publish
  to the request topic and to read the answer topic. `timeout` and
  `ssh_timeout` are as in `[telegram]`. There is no `notice_chat_id`:
  notices go to the request topic.
- `clients` and `hosts` list each name once. `notice_chat_id` is not 0.
  A `window` is 1 minute to 8 hours.
  `timeout` is 15 s to 10 min. `ssh_timeout` is 15 s to 110 s, below
  `sshd`'s `LoginGraceTime`.
- `preapprove` is `true` or `false`, and is not allowed with `ask =
  "never"`. In `[preapprove]`, `max_ahead` is 1 minute to 31 days,
  `max_open` is 1 minute to 24 hours, `max_uses` is 1 to 1000 and
  `max_grants` is 1 to 100. Each has the default of section 8.
- `standing` is `true` or `false`, and is not allowed with `ask =
  "never"`. In `[standing]`, `max_days` is 1 to 366, `max_window` is 1
  minute to 8 hours, `max_uses` is 1 to 10, `max_grants` is 1 to 20,
  `warn_days` is 1 or more, and `summary` is a day name and `HH:MM`.
  Each has the default of section 8.
- `max_per_day`, if present, is 1 or more. For no limit, leave it out.
  So `0` cannot mean "no uses" to a person and "no limit" to the broker.
- `check` in `[updates]` is `true` or `false`. Without it, and without
  `[updates]`, it is `true`: a release of the broker asks GitHub for a
  newer release (section 15). With `false`, the broker never asks.
- Two secrets with `ask = "never"` must not have the same `id`, also not
  through two `[store.*]` sections. For a `sops` store, the `file` and the
  `key` count together, and for a `command` store the `program` and the
  `id`, without a `/` at its start. Otherwise two clients could get one
  item without a tap.
- In `known_hosts`, the key type must match the key, and certificates are
  not allowed.
- An SSH key of a `[key.*]` section must be Ed25519, ECDSA on P-256, P-384
  or P-521, or RSA with at least 2048 bits. At start, the broker signs a
  fixed text with each key and checks the signature, so a broken key
  stops the start and not a login after the tap. These signatures never
  leave the broker.

At start, the broker checks the files it reads, and refuses to start on
any problem:

- Key, token and password files must be regular files, not symbolic links,
  and at most 1 MiB. They must be owned by the broker user or root, and
  group and others must have no access. systemd gives a credential to the
  service as a file owned by root, with an ACL entry that lets the service
  user read it. That ACL entry is accepted. An ACL entry for any other user
  or group is not, and neither is an ACL that cannot be read.
- Key, token and password files must be on a local file system that
  sealtap knows: ext2, ext3, ext4, xfs, btrfs, zfs, tmpfs, ramfs, f2fs,
  bcachefs, overlayfs or ecryptfs. overlayfs and ecryptfs are layers over
  another file system, and the kernel still checks the mode bits and the
  ACL of the file you name. Every other file system is refused, such as
  NFS, SMB/CIFS, 9p, Ceph or FUSE, because there the mode bits may not show
  who can read a file. The error names the file system, such as `nfs`, or
  gives its number if sealtap has no name for it. The credentials directory
  of a systemd service is on ramfs or tmpfs.
- On overlayfs, sealtap sees only the top copy of a file. A lower copy can
  have other mode bits: a key can be `0644` in the lower layer and `0600`
  in the overlay after a `chmod`. Other users who can reach the lower layer
  can read it there, for example below a read-only root such as
  `/media/root-ro`, or in an overlay made by hand. With `metacopy=on`, the
  data stays in the lower file. So keep keys and tokens out of lower layers
  and image layers. Docker keeps its layers where only root can read them,
  so on the host, only root can read a lower copy.
- The config file and `known_hosts` must be owned by the broker user or
  root, and group and others must not be able to write to them. They may
  be symbolic links.
- A store's `program` gets a token from the broker, so it must be owned by
  the broker user or root, and group and others must not be able to write
  to it. It may be a symbolic link. The broker checks it, and the
  directories on the way, again before each run.
- The `bws` token file is read once, at start; the broker keeps the token
  in memory. So are the token file of a `1password` store, the client
  secret file of an `infisical` store and the token file of a `command`
  store. The age key file and the encrypted file of a `sops` store are
  checked at start and again before each run; sops reads them itself. The `bw` password file is checked at start and again before
  each unlock, also that it holds 1 byte to 1 MiB; bw reads it itself
  (section 11).
- For a `bw` store, each directory in bw's `PATH` (section 16) must pass
  the same checks as the directories on the way to a key file, so that
  nobody else can put a program, such as `node`, there. A directory that
  is not there passes if the way to it passes. A `node` in one of those
  directories must pass the same checks as a store's `program`, also
  after its links, and so must every directory on the way to it: a bw
  script starts it, and it reads the master password and gets the session
  key. A `node` link whose target is missing is refused too. The broker
  checks all this again before each run of `bw`. There must be
  no `bw-data` next to the store's `program`, next to the file that it
  links to, or next to `node` in one of those directories, also not after
  its links: bw would keep its state there, not in its home directory.
- Each store's program gets its own home directory, `NAME` in the store
  directory (section 16). The store directory is `stores` in the
  directory of `audit_log`, such as `/var/lib/sealtap/stores`. The broker
  makes the store directory and each home directory with mode `0700` if
  it is missing. If it is there, it must be a directory, not a symbolic
  link, owned by the broker user, with mode `0700`. The directories on
  the way must pass the same checks as those on the way to a key file.
- The audit log may be missing; then the broker makes it. If it is there,
  it must be a regular file, not a symbolic link, owned by the broker user.
  Its mode may give only read and write to the owner, such as `0600`: an
  execute bit, or any bit for group or others, is refused. It must not be
  another file that the broker reads or runs: a key, token or password
  file, a store's `program`, the config file or `known_hosts`, also not
  through a hard link or a linked directory. The broker adds a line to the
  log for each request, and people read and copy the log. This is a check
  at start. The broker still opens the file with `O_NOFOLLOW` and checks
  the open file, so a link that is put there later is refused too.
- Every directory on the way to any of these files must be owned by the
  broker user or root, and group and others must not be able to write to
  it. Otherwise someone else could swap the file. This includes each
  directory that holds a symbolic link on the way.
- sealtap opens each file once, checks the open file, and reads from that
  same open file. So the file cannot be swapped between the check and the
  read.
- Two `[key.*]` sections must not name the same file, also not through two
  paths (a hard link or a linked directory). A copy of a key in a second
  file passes this check. So when the broker loads the keys, it also
  refuses two `[key.*]` sections with the same public key.

The client checks its `tls_key` file in the same way as the broker checks
a key file. It reads its config file as the broker reads its config file:
a regular file owned by the user or root, that group and others cannot
write to, below directories that pass the same checks. It may be a
symbolic link. `broker_pin` is the client's only trust in the broker, so
other users must not be able to change it.

### Projects

*(issues 177 and 225; built: `internal/config/project.go`,
`internal/broker/projects.go`, `internal/store/bwsproject.go`)*

A `[project.NAME]` section allows every secret of one Bitwarden Secrets
Manager project, with one rule. Putting a secret into the project is then
the "allow" step, with no config edit and no reload.

```toml
[project.ci]
store = "main"                                  # a store of type "bws"
project = "00000000-0000-0000-0000-000000000000"
access = ["laptop-window"]                      # blocks with "always" or "window"
```

- `store` must name a store of type `bws`. `project` is the project's
  UUID; the broker keeps it in lower case.
- `ask = "never"` is an error, also in a block that the project lists. It
  would make every secret of the project tap-free, also secrets added later, and the "one `never` per `id`" check
  cannot run for secrets the broker has not seen.
- One project may be in one `[project.*]` section only, in one store or
  in two. Project UUIDs are compared in lower case. A second section is an
  error at the start and at a reload: one secret would get two rules.

**Names.** A client asks for a project secret as `SECTION/KEY`, where
`KEY` is the secret's `key` in Bitwarden, for example
`sealtap run --secret GH_TOKEN=ci/GITHUB_TOKEN -- ...`. A name without `/`
is always a `[secret.*]` section, so the two kinds cannot clash. A name
with two or more `/` is refused. Each part follows the name rule, so it
has at most 64 bytes, and `SECTION/KEY` at most 129 (`api.MaxSecretName`).
The key is matched exactly, also in upper and lower case. Only a key that
follows the name rule can be asked for as `SECTION/KEY`; the broker never
keeps or shows a key that breaks it.

**By ID.** A client may also ask for a project secret as `SECTION/ID`,
where `ID` is the secret's ID in Bitwarden (a UUID, as the web app shows
it), for example
`sealtap run --secret TOKEN=ci/0a1b2c3d-0000-4000-8000-00000000a002 -- ...`.
This is the only way to a secret whose key breaks the name rule,
such as a key with spaces or of more than 64 bytes. A UUID follows the
name rule, so the name check is the same.

- When `KEY` is a UUID, the broker matches it only with the IDs of the
  project's list, in lower case (so an ID in upper case works too), and
  never with the keys. A secret whose key looks like another secret's ID
  so cannot take that secret's place, and a key that is a UUID cannot be
  asked for by its key.
- When `KEY` is not a UUID, it is matched only with the keys. A UUID
  that is not whole (a character short, no dashes) is a key, and is
  refused like any key that is not in the project.
- An ID that is not in the project's list is refused as an unknown key
  is: the same answer, and the audit entry does not name it. Two secrets
  with one ID in the list (a wrong answer of the store) are refused, as
  for a key that two secrets have.
- The project's `clients` and rule apply, or a `[secret.*]` entry with
  the ID wins, as for `SECTION/KEY` (below). The grants are per ID in
  both forms, so a window that was granted for `SECTION/KEY` covers
  `SECTION/ID` too.

For a key that breaks the name rule, the broker keeps only a SHA-256 of
it from the list, never the key. After the tap, the key in the answer of
`bws secret get` must break the rule too and have the same SHA-256.

**Lookup.** The broker first checks the name, that the section exists,
and that the client is in its `clients` or in the `clients` of a
`[secret.*]` entry of a `bws` store. Then, before the core decides, it
runs `bws secret list PROJECT` once for each project of the request
(section 16) and finds the secret by its key:

- no secret has the key: denied (`not_allowed`); the audit entry does not
  name the key, which the client chose;
- two or more secrets have the key: denied (`not_allowed`). Bitwarden does
  not keep keys unique, even in one project, and the broker cannot tell
  which one is meant. The denied entry names `SECTION/KEY`, and a line in
  the journal says why; never a value;
- one secret: the broker has its ID.

The request keeps its place for a request body (section 8) while the
lists run. A `SECTION/KEY` goes into the audit subject only once it is
found, so a key that the client made up is never in the audit log. Two
names of one request that are the same secret, such as an entry's name
and `SECTION/KEY` with its ID, deny the request.

After the tap, the broker gets the secret by its ID with `bws secret
get`, from the store of the project, and checks that the `key` (or the
SHA-256 of a key that breaks the name rule) and the `projectId` of that
answer are those of the list. If not, such as for a
rename between the two runs, the request is denied.

**Which rule wins.** With the ID, the broker looks for a `[secret.*]`
entry with that ID in any store of type `bws`. Two stores can use the
same machine account, so the store is not part of the match.

- One entry: **the entry wins, completely.** Its rows (its blocks, or its
  `clients` and rule in the old form) apply, and the project's rows are
  not used for that ID. Nothing is merged. A client with a row in the
  project but not in the entry is refused. The entry may be looser than the project
  (`window` when the project says `always`): the owner wrote it for that
  one secret. The entry's own grants are used, as for its own name.
- Two or more entries: denied. There is no clear winner.
- No entry: the project's rule applies.

The broker applies this on each request, after it has found the secret.
The approval core checks it again with the config that it decides with
(`config.Broker.RuleFor`).

**Grants are for one secret ID, not for a name.** A grant, a pre-approval
and a standing grant of a project secret are kept per (client, project
section, secret ID). The key becomes an ID when the grant is made, and
each use is checked against that ID. So when someone gives the key of a
granted secret to another secret, a request for `SECTION/KEY` finds the
other ID, and the grant does not cover it: the broker asks again. A
grant covers its secret under a new key too. A secret that leaves the
project is not found by `SECTION/KEY` any more; a `[secret.*]` entry for
it still works while the machine account can read it.

**Message.** The verified part shows the secret as
`ci/GITHUB_TOKEN (project rule, ID …1a2b3c4d)`: the name, that the
project's rule applies, and the last 8 characters of the ID. When an entry
wins, it shows `ci/GITHUB_TOKEN (rule of secret NAME, ID …1a2b3c4d)`. The
key in it was read from Bitwarden; the client sent the same key, and only
a key that follows the name rule gets here. For `SECTION/ID`, the message
shows `SECTION/KEY` with the key from Bitwarden when the key follows the
name rule and is not a UUID, else the name as asked, `SECTION/ID`. The
audit entries always name the secret as the client asked. A list of standing grants
shows a project grant as `ci (project rule, ID …1a2b3c4d)`.

**Audit.** The entries name the secret as `SECTION/KEY` in `secrets`,
and `project_secrets` holds its ID: `[{"name": "ci/GITHUB_TOKEN", "id":
"…"}]`.

### Reload

A change of the config needs no restart (issue 29). `SIGHUP` asks the
broker to load its config again; `sealtap broker reload` sends it and waits
for the result (section 15). A restart ends the short grants (section 8); a reload ends only
the grants that the new config takes away.

1. The broker loads the config file, `known_hosts` and the SSH keys with
   the same code and the same checks as a start (`config.LoadBroker`, then
   the keys). A config that fails any check is refused. It also checks
   each `request_chat_id` with Telegram (`getChat`), as a start does
   (section 7, "A group chat for a block").
2. A reload may change only `[client.*]`, `[access.*]`, `[secret.*]`,
   `[key.*]`, `[project.*]`, the `known_hosts` path and its hosts, and
   `timeout` and `ssh_timeout` of `[telegram]` or `[ntfy]`. It runs
   the checks of `[project.*]` again: `ask = "never"` and one project in
   two sections refuse the reload. A change of `[access.*]` that changes a
   row of a `[logins.*]` section or item is a change of `[logins.*]`: it
   needs a restart. Every other part must be equal, also
   a part that a later version adds, until it is decided otherwise. A change of `listen`, `tls_key`,
   `audit_log`, any other key of `[telegram]` or `[ntfy]`, `[updates]`,
   `[preapprove]`, `[standing]` or any `[store.*]` is refused with "needs
   a restart". These parts hold open sockets, tokens, running stores and
   timers; a restart is the one safe way to change them.
   The two wait times are neither: they say how long a request waits for
   an answer, never who may approve it or where it goes, and the core
   reads them when a request comes (issue #295). A request that waits
   already, also in the queue, keeps the end it started with.
3. A refused reload changes nothing: the broker goes on with the config it
   has, logs why, and writes no audit entry.
4. A good reload makes the new config the config of the server (the client
   pins) first, then of the approval core (which ends grants, rule 5), and
   last of the service. A new connection is checked
   against the new pins. An open connection of a client that is gone, or
   that has a new pin, gets `403` at its next request and is closed.
5. Each grant stays only when the new config allows it in the same way:
   - its client is still there, with the same pin;
   - each of its secrets is still there, still has a row for the client
     with the same block, the same rule, the same `approvers`, the
     same `request_chat_id` and the same `required_approvals`, and
     has the same store and item (other clients of the section or of the
     block may change). A
     row that moves to another block, also from the old form to a block
     with the same rule, ends the grant;
   - a grant of a project secret: the section is still there, with the
     same store and project, and the same row (block and rule) applies to
     the secret ID for the client. A project grant for a secret that now
     has its own `[secret.*]` entry ends;
   - its key is still there, still has a row for the client with the same
     block and rule, has the same file and the same public key in it, and
     each host of the grant is still in `known_hosts` and still allowed by
     `hosts`.

   A grant that stays keeps its uses left and its end. Every other grant
   ends at once. A scheduled or standing grant that ends gets a
   `grant_ended` entry with cause `config_changed`, and its message loses
   the Revoke button.
6. A request that the broker checked with the old config and that waits
   for a tap is still decided. But its approval starts no grant (an
   `sealtap ssh-grant` gets a deny), and before the broker fetches each value
   or signs, and again before it sends the answer, it checks the request
   again. So a reload during the fetch of the first value stops the store
   program of the second. The pin of the client's key must be the pin of
   the client in the config of now. The client, each secret, or the key,
   its public key and the host must be the same (rule 5) from the config of the start of the
   request, and from the config that the core decided with, to the config
   of now. If not, the request is denied (cause `not_allowed`, `403`),
   after its `decision` entry, and a fetched value is cleared. But a
   request for which the new config has other approvers (section 7,
   "Approvers of a block"), another `request_chat_id` (section 7, "A
   group chat for a block") or another `required_approvals` (section 7,
   "N of M approvals") is denied at once by the reload, in the queue
   or while it waits for a tap (cause `config_changed`, `403`): a person
   who was just removed must not decide it.
7. Then the broker writes `config_reloaded`, with the SHA-256 of the new
   config file and the number of grants that ended (section 9).
8. The broker writes the result to `reload-status.json`, in the directory
   of `audit_log`: its process ID and start time, a count of reloads, the
   result (`started`, `loaded` or `refused`), the reason of a refusal, and
   the SHA-256 of the config file that it uses. It writes the file at the
   start too, just before it logs `sealtap broker: listening; the broker
   is ready`. So after this line, `sealtap broker reload` finds the file
   of this start. When the broker cannot write the file, it logs an error
   and goes on. The file is written to a new name and then renamed, mode
   0600.

A reload never changes the limits of grants that exist: `[preapprove]`
and `[standing]` need a restart.

## 15. Commands and exit codes

```
sealtap broker [--config FILE]
sealtap broker reload [--config FILE] [--timeout DURATION]
sealtap broker pair [--config FILE] [--print] NAME
sealtap pair --broker HOST:PORT [--config FILE] [--key FILE]
sealtap broker check [--config FILE] [--files DIR] [--credentials DIR]
sealtap broker config-diff [--short] [--max-chars N] OLD NEW
sealtap broker config-diff --reload OLD NEW
sealtap revoke --all [--config FILE] [--timeout DURATION]
sealtap broker config-migrate [--config FILE]
sealtap broker age-keygen --with-key KEY [--identity FILE]
sealtap broker age-recipient [--identity FILE]
sealtap broker age-check FILE...
sealtap broker age-to-cred --name NAME --with-key KEY [--identity FILE] FILE OUT
sealtap run [--secret VAR=NAME]... [--secret-file VAR=NAME]... [--totp VAR=NAME] [--grant-token FILE] [--reason TEXT] [--mask | --no-mask] [--config FILE] -- COMMAND [ARGS...]
sealtap ssh-agent [--socket PATH] [--grant-token FILE] [--config FILE]
sealtap ssh-grant --key NAME --user USER --host NAME... --for DURATION [--reason TEXT] [--config FILE]
sealtap preapprove (--secret NAME... | --key NAME --user USER --host NAME...) --until TIME --uses N [--from TIME] [--reason TEXT]
sealtap preapprove (--secret NAME... | --key NAME --user USER --host NAME...) (--daily HH:MM-HH:MM | --weekly DAYS HH:MM-HH:MM) --until TIME [--from TIME] [--uses N] --grant-token FILE [--reason TEXT]
sealtap preapprove --cancel ID
sealtap preapprove --login ITEM --url URL [--reason TEXT]
sealtap agent-browser-plugin [--config FILE]
sealtap try
sealtap try run [--secret VAR=NAME]... [--reason TEXT] -- COMMAND [ARGS...]
sealtap keygen --out FILE
sealtap audit verify FILE [--anchor SEQ:HASH]... [--anchors FILE|-]
sealtap update [--version X.Y.Z] [--gh PATH] [--reinstall]
sealtap doctor [--config FILE] [--offline] [--json]
sealtap doctor broker [--config FILE] [--json]
sealtap setup broker [--replace-unit]
sealtap setup broker --check
sealtap setup key NAME
sealtap setup move [--check | --back] [--accept-open SEQ:HASH]...
sealtap version [--offline]
sealtap --version [--offline]
sealtap help [COMMAND]
```

Each form of `sealtap preapprove` also takes `--config FILE`. On the
client commands, `--config FILE` and `SEALTAP_CONFIG` (or its old name
`NODKEY_CONFIG`) choose the client config (section 14, "The choice of the
client config").

`sealtap --version` and `sealtap -version` do the same as `sealtap version`.
`sealtap help` prints the list of commands on stdout. `sealtap help
COMMAND` prints on stdout the same help as `sealtap COMMAND --help`. Both
exit with 0, with 64 on an unknown command or more than one argument,
and with 1 when they cannot write to stdout.

A usage error (exit 64) is one line on stderr, with no usage text:
`sealtap CMD: REASON; see "sealtap CMD --help" (exit 64)`. For sealtap itself
the line is `sealtap: REASON; see "sealtap --help" (exit 64)`. The reason is
fixed text, and it shows an argument of the user at most 64 characters long,
quoted. `-h` or `--help` (also `-help` and `--h`) prints the usage and exits
with 0. The text of
the flag package is never passed on: an unknown or bad option is shown as
our own text, with the name or the value quoted and cut to at most 64
characters. The whole reason is cut to 256 bytes, and control characters
and format characters (such as U+202E) become spaces. So the line is
short, also for the broker.

`sealtap broker` runs the broker. The default config is
`/etc/sealtap/broker.toml`. Run it as its own user, from a systemd unit;
[contrib/systemd/sealtap.service](contrib/systemd/sealtap.service) is an
example (section 16), and [docs/setup.md](docs/setup.md) sets it up step
by step. It writes its log to stderr, which systemd keeps in
the journal, with the anchors of the audit log (section 9). All its
lines, also an error at start, come from the logger
of section 10, so no line can look like an anchor. The one exception is
the usage error of a wrong argument (section 15): one plain line of at
most 256 bytes of reason, which cannot be an anchor line and is far under
the size at which journald splits a line.

It starts in this order. If a step fails, it stops there, and ends what
it started before.

1. It reads the config and checks the files that the config names
   (section 14).
2. It sets its soft and hard `RLIMIT_CORE` to 1 and marks itself not
   dumpable (section 16). If it cannot, it does not start.
3. It loads its TLS key, and each SSH key with the `hosts` of its
   section. It signs a fixed text with each SSH key and checks the
   signature. It refuses two `[key.*]` sections with the same public key.
4. It opens the audit log. Before this step it writes no entry. An alert
   about a torn last line (section 9) waits until step 9. So does the
   alert of an earlier start that recorded a torn line and stopped before
   step 8: the log then ends in its `log_recovered` entry.
5. It makes the store directory (section 14) and each store, then starts
   all stores at once, for at most 70 seconds. A store that does not
   start, such as a `bw` that cannot unlock, does not stop the broker:
   the broker denies the requests for its secrets until the store works
   (each request tries again), and the approver gets one alert for all
   such stores, at step 9.
6. It makes the broker's service, the approver of `[telegram]` or `[ntfy]`
   (it reads the bot token or the access token) and the approval core. It checks the client pins.
7. It opens the `listen` address. Nothing reads from it yet: a client
   that connects waits. So an address that is not there yet, such as at
   boot before the private network is up, stops the start here: before
   any entry, any call to Telegram and any alert. systemd starts the
   broker again later, and no alert goes out each time. Then it checks
   each `request_chat_id` of the `[access.*]` blocks with Telegram
   (`getChat`, at most 30 seconds; section 7, "A group chat for a
   block"). A chat that is not a supergroup that the bot can open stops
   the start, and the error names the block and the key.
8. It writes the `broker_started` entry. No later step of the start can
   fail.
9. It starts to poll Telegram, or the subscription to the ntfy answer
   topic, and sends the alerts that waited. It sends
   them at the same time, each on its own, so a slow try of one alert
   does not delay the others. They can reach the phone in any order.
   After a power cut, the host can be up before Telegram can be reached.
   So when an alert does not go out, the broker tries again: after 5
   seconds, then twice as long each time, at most 5 minutes, until the
   alert is out or the broker stops. Each alert has its own tries. Each
   failed try gets one log line, with the number of the alert, such as
   `alert=2` for the second one that waited.
   With `user_ids`, it also asks Telegram whether the bot can write to
   each approver, and tells the others when it cannot (section 7, "More
   than one approver"). This runs on its own too.
10. It starts the check for a newer release, unless `[updates]` says
    `check = false` (section 14) or the broker is a build from the
    source. The log says whether it runs. The check runs on its own: it
    never delays the start or the stop, and never changes a request.
    - It waits 10 minutes, then asks GitHub, with the lookup of
      `sealtap version` (below), and then every 24 hours. After a failed
      lookup, or a notice that did not go out, it asks again after 1 hour
      instead. A broker that ends within 10 minutes of its start, such as
      one that systemd starts again and again after a failure, never
      asks GitHub, and sends no notice in each start.
    - When the newest release is newer than the broker's own version, it
      writes one line in the log, and sends one notice (section 7). A
      notice counts as sent only when Telegram took it. So in each
      start, each newer release gets one notice, rarely more than one. A
      release that is not newer than the broker, or than a release that
      got its notice, gets none: the notice never suggests a downgrade.
    - Each failed lookup and each failed try of the notice gets one line
      in the log, with a fixed reason, such as a rate limit of GitHub, a
      network error or an answer that is not valid. A lookup that fails
      sends no notice.
11. Only then does it read the connections on the `listen` address and
    take requests. Then it writes `reload-status.json`, and last it logs
    that it is ready (section 14, "Reload").

SIGHUP never stops it, also not during the start: once it is ready, a
SIGHUP reloads the config (section 14, "Reload").

`sealtap broker pair` and `sealtap pair` add a new client with a one-time code
(section 10, "Pairing a new client"). Both exit 0 when the client is paired,
1 when it is not, and 64 on wrong usage.

`sealtap broker reload` asks a running broker to reload, and waits for the
result. It runs as root or as the broker's user. It reads the config
file only for the path of `audit_log` and the SHA-256 of the file; it
checks nothing else, because the broker checks the config itself. It
reads `reload-status.json` next to the audit log: a regular file, not a
symbolic link, not owned by root. It sends SIGHUP only to the process in
the file, and only when that process runs as the owner of the file and
has the start time in the file (`/proc/PID/stat`), so a stale file never
signals another process. Then it reads the file until the count of
reloads goes up, at most `--timeout` (default 60s). It exits 0 only when
the broker loaded the config and the SHA-256 of the config in use is the
SHA-256 of the file when the command began. It exits 1 with the reason
when the broker refused the config, when the file changed during the
reload, when the broker restarted or did not answer in time, or when the
command cannot parse the config (then it sends no signal); 64 on wrong
usage. A tool that applies config changes, such as from git, runs it
after each change and undoes the change when it fails.

`sealtap revoke --all` is the emergency stop (section 8, "Emergency
stop"). It finds and checks the broker as `sealtap broker reload` does,
and sends SIGUSR1. SIGUSR1 never stops the broker: it ends every grant.
The command reads the status file until the count of `revokes` goes up,
at most `--timeout` (default 60s), and prints how many grants ended. It
exits 1 when the broker could not end them, could not record it in the
audit log (then a restart may open them again, and the message says what
to do), restarted, did not answer in
time, or is older than the command (then it sends no signal); 64 on
wrong usage, also without `--all`.

`sealtap broker check` checks a config without a start, such as a new
config before it is applied (issue #173). It starts nothing, opens no
port, uses no network and needs no root. It parses the config with the
code of the start and of a reload (`config.ReadBrokerFiles`, the parser
of `LoadBroker`), with `known_hosts`, and then checks the files that the
config names with `CheckFilesAs`, for the user that runs it. `sealtap
doctor broker` uses the same two parts. It reads no credential:

- A file in `${CREDENTIALS_DIRECTORY}/` is skipped, and the output says
  so. With `--credentials DIR`, `${CREDENTIALS_DIRECTORY}` stands for
  DIR, and the check only finds a regular file `NAME` or `NAME.cred`
  there. It opens none of them.
- With `--files DIR`, `known_hosts` is read from DIR, by the base name of
  its path in the config, and not from that path. So a new config is
  checked with its own new `known_hosts`, also in CI. The files of the
  broker host (`tls_key`, the token and key files, the store programs, the
  encrypted file of a `sops` store and the audit log) are then not checked; the output says so. Without
  `--config`, the config is `DIR/broker.toml`.

So it does not find what only the content of a credential shows, such as
a TLS or SSH key that does not parse, or two `[key.*]` sections with the
same key in two files. The start and a reload still check these. A
`known_hosts` in `${CREDENTIALS_DIRECTORY}/` is not secret, and is the
one file there that the check reads: from the `--credentials` directory,
or from `--files`. A credential path with `..` in it is refused. Each line
of the output is cleaned with `claim.Line`, so text from the config
cannot add a line or change the terminal. It exits 0 when the config
passed, 1 with the reason when it did not, and 64 on wrong usage.

`sealtap broker config-diff OLD NEW` lists the changes from one config to
another by what they mean (issue #174), such as for the owner's
confirmation of a config change from git (#102). OLD and NEW are each a
config file, or a directory with `broker.toml` and `known_hosts` (as
`--files`). For a file, `known_hosts` is read from the directory of the
file, by its base name, never from the path in the config: two configs
that name one path would both read the live file, and a new host key
would not show. Both are read with the parser of the start
(`config.ReadBrokerFiles`); no other file is read, also no credential,
and no root or network is needed. `config.Diff` compares the two parsed
configs, so comments, order and spaces are no change, and a list of
clients or hosts is a set. Each change is one line, sorted by group
(the top keys and sections, clients, stores, secrets, SSH keys,
`known_hosts`) and name. A line that starts with `⚠` widens access or
weakens a control: a new client, secret, key, store or host; a new
client of a secret or a key; `ask` towards `never`; a longer `window`;
wider `hours`; a higher or no `max_per_day`; `notify` off (these three
are compared only between two `never` rules; a move to `never` shows
them on its line); more hosts,
or every host, for a key; `preapprove` or `standing` turned on; a new
`[standing]` or a higher limit in it or in `[preapprove]`; fewer
`warn_days`; an added or a removed approver, or another first one; a
first name or no name any more for an approver, a name that a message
does not show as it is written, and the name of an approver who left on
another person; notices that still go to an approver who left; any change of the notice chat, the channel,
the store's program, server or files, the item of a secret, the file of
a key, `listen`, `tls_key`, `audit_log`, the `known_hosts` path, the
`[standing]` summary time, or `[updates] check` turned off; a longer
timeout; a new host key. Any other change is a plain line only when the
code knows it narrows access. A field of the config that the code does
not compare by name is still compared (`unknown` in
`internal/config/diff.go`), and its change is marked as "a change that
config-diff does not know". A test fails when a field is in neither
list. Text from a config is quoted and each line cleaned with
`claim.Line`. A line about the approvers of a row names each as
`"NAME" (USER ID)`, because a name can go to another ID.

The lines of a new section say what decides about the access: the pin of
a client, the file of an SSH key, the host key of a host (and the name
that this key had before), the limits of `[standing]` with
its `warn_days` and `summary`, the clients of an
item rule of `[logins.*]`, the whole `"never"` rule, and the `approvers`
and `required_approvals` of a new row, when its block has them. A
removed `[secret.*]` of a `bws` store, or one that gets another item, is
marked with `⚠` when the new config has a `[project.*]`: the entry's rule
was in place of the project's, and the config does not say which items a
project holds. The same holds for an item rule of `[logins.*]` that comes
or goes, also with the same rows, and for a removed `[logins.*]` while
another one stays: an item in two sections is denied, so the other
section can open it afterwards. The line for another `collection` says
this too, and that an item of the new collection that another section has
is denied. The line for a removed item rule says that the rule of another
section applies when only that one has the item. The line for only
another `store` says that an item that another section has is denied: the
check of 21.3 looks at the collections, not at the store.

`--reload` prints no list. It answers whether a reload can take the
broker from OLD to NEW, with `config.Broker.ReloadFixed`, the check that
the broker runs on a reload (section 14, "Reload"): it exits 0 when it
can, and 1 with the part that needs a restart when it cannot. The list
cannot answer this: a new order of a list in `[logins.*]` means the same,
so it has no line, but a reload refuses it. The answer is about
the configs only, for a broker that runs OLD with this version of sealtap.
The broker can still refuse the reload for its other checks, such as the
modes of the files. And a new credential, such as the file of a new SSH key, also
needs a restart, because systemd loads the credentials only at the start.

**Rows.** When a section lists `[access.*]` blocks in OLD or in NEW
(section 8, "Access blocks"), config-diff compares the rows of the
section, not its text: one line for each (client, section) row that is
added, removed or changed, and for each (client, logins item) row. One
change of a block can change many rows; each gets its line. A new row,
a looser `ask`, a longer `window`, `preapprove` or `standing` turned on,
wider `hours`, a higher or no `max_per_day`, `notify` turned off, other
`approvers`, a new or other request chat, a lower
`required_approvals`, and a `strong` that changed or went are marked with `⚠`. A row that goes to `never` gets its own line, such as
`⚠ secret "crm-read": client "desktop" gets it with NO tap (access
"desktop-nightly")`, followed for a new row by `notify`, `max_per_day`
and `hours`; a row that changes to `never` also gets the line of the
rule change, and a row that leaves `never` gets a line too. A row that
moves to another block with the same rule is a plain line (`now through
access ...`). A block that no section lists gives no row.

`sealtap broker config-migrate [--config FILE]` prints the broker config
with `[access.*]` blocks (issue #264): each section in the old form gets
`access = [...]` in place of its `clients` and rule keys, and one block
is made for each (clients, rule) pair that is the same in several
sections, named from the clients and the ask, such as `laptop-always`.
It reads the config with the parser of the start first, so a config that
does not pass is refused (exit 1) and nothing is printed. It changes no
file, keeps no comment, reads no credential and needs no root. Its
output gives the same (client, section, rule) rows as its input, so
`config-diff` of the two shows no line with `⚠`. It does not merge two
sections for one item: that changes a name that a client asks for.

Each line about a new, changed or moved store reference names it (issue
#196): a new `[secret.*]` names its item (and the field for 1password,
when it is not `password`; for infisical, the project, environment,
path and name), a new `[project.*]` its project, and a new `[logins.*]`
its collection. A changed ID is its own line, such as `secret "x": item
changed from …1111aaaa to …2222bbbb`, and a move to another store names
the reference too. IDs are shown by their last 8 characters (`idText`).
IDs are not secret; the short form keeps the line easy to read, and is
enough for the owner to match the item they made. When the short forms
of the old and the new ID are the same (also in another case), or two
item rules of one `[logins.*]` have the same short form, the IDs are
shown in full, so a change always shows. A change of the field,
environment, path or name of a secret names the item too. An ID with a
character that IDs do not have is quoted in full. The field of a
1password secret can hold almost any character, and `claim.Line` makes
one space of many. So a space after a space is shown as `\x20`, and a
field with a character that shows and is not ASCII is followed by its
form with only ASCII, such as `"é" ("\u00e9")`: two different fields never give
the same text (`fieldText`, issue #311). Each path in a line, such as the
`program` or a file of a store, is shown in the same way. All these lines
are marked, so `--short` puts them first.

`--short` fits one Telegram message: at most `--max-chars` characters,
counted in UTF-16 code units as Telegram counts them (default 3500, from 200 to 100000). It puts the lines that widen first,
then the others, and cuts with "and N more". When the lines that widen
do not all fit, it gives one line instead: how many there are, and that
the full list must be read. It exits 0 when the configs mean the same, 1
when they differ, 2 when a config cannot be read or is not valid, and 64
on wrong usage.

The broker stops on SIGTERM or SIGINT, also during the start, when the polling
stops for good (section 7), when its server fails, and when a write to
stderr fails (a log line or an audit anchor), such as after the reader
of stderr went away. The broker catches SIGPIPE with `signal.Notify`, so
such a write fails with an error and does not kill the broker. It does
not ignore SIGPIPE: an ignored signal stays ignored in a program that
the broker starts, such as a store program, and a caught one does not.
It stops in this order:

1. The check of the approvers, with its alert, and the check for a newer
   release: a wait, a call or a notice that is still running is
   cancelled, also the dial of a lookup. After this step, they send no
   request and no notice.
2. The polling: the `getUpdates` call that waits is cancelled and its
   connection closed (section 7), and so is an answer to `/id`. With ntfy, the subscription is
   cancelled. From now on no answer counts: every
   request that waits for the person is denied. The scheduled grants are
   dropped, with their `grant_ended` entries and the edits of their
   messages (together at most 5 seconds). Then the broker sends the stop
   notice about them, if there are any (section 8), with a limit of 5
   seconds. The notice is sent after the polling stopped and before the
   service stops, so it never delays more than 10 seconds.
3. The service: new requests get `503`, and the requests in progress end
   and get `503` too (section 10). The broker waits for them, and writes
   the `foreign_tap` entries that still wait. A notice about the version
   of a client that is still being sent is cancelled (section 7).
4. The server: it closes the `listen` address and every connection.
5. The alerts of the start: each one gets its first try, also when the
   stop began right after the start, but no try again. The tries run at
   the same time, and a try takes at most 30 seconds. So they end at
   most 30 seconds after the stop began, however many alerts wait. An
   alert that did not go out is lost; the journal says so.
6. The stores: they clear their tokens and session keys.
7. The `broker_stopped` entry. Then the audit log is closed.

The stop takes at most 80 seconds. A request may need up to 30 seconds
to take its answer, and the alert about an audit log that cannot be
written up to 30 seconds more. The updates of the messages of scheduled
grants (5 seconds) and the stop notice (5 seconds) add up to 10 seconds
after the polling stopped. The tries of the alerts of the start run
at the same time as these steps, and end within 30 seconds. After 80
seconds the broker ends without the rest of the stop, and exits with 1.
The example unit gives it 90 seconds (`TimeoutStopSec=`); then systemd
kills it.

`sealtap broker` exits with:

| code | meaning |
|---|---|
| 0 | stopped by SIGTERM or SIGINT, and the stop was clean |
| 1 | any other end: the start failed, the polling stopped for another reason (such as another refusal of `getUpdates` than 401, 404 or 409), the server failed, a write to stderr failed, or the stop was not clean, such as when the `broker_stopped` entry could not be written |
| 64 | wrong usage |
| 76 | Telegram reported a polling conflict (section 7): the bot token may be stolen. Make a new bot token, then start the broker. |
| 77 | The approval channel does not accept the token: Telegram's `getUpdates` got 401 or 404, such as for a revoked token or a bot that is gone, or the ntfy server answered the subscription with 401 or 403. Put a new token into the token file, or fix the access rules of the server, then start the broker. |

The example unit lists 64, 76 and 77 in `RestartPreventExitStatus=`:
only a person can fix these, and a new start with the same setup would
only fail again, or call Telegram with the same token, and write
`broker_started` and `broker_stopped`, every few seconds. After code 1,
or a crash, it starts the broker again after 5 seconds. If the cause
stays, such as a wrong config, this repeats until a person fixes it; the
journal says why. A start that fails before step 8 writes no entry and
calls no Telegram.

`sealtap run` exits with the command's own code, or:

| code | meaning |
|---|---|
| 64 | wrong usage |
| 69 | the broker cannot be reached |
| 77 | denied, expired or not allowed |
| 126 | the command was found but cannot be run |
| 127 | the command was not found |

`sealtap run` exits with 77 when the broker answers `403`, `423` or `429`. It
exits with 69 when it cannot reach the broker, and for every other answer
that is not `200`, such as `503` or a redirect (section 10). It never
tries again. More cases:

- 69: the client config or the TLS key cannot be read or is not valid
  (a client config that is missing points to `docs/setup.md`, section 11),
  as then the broker cannot be reached; sealtap cannot mark itself as not
  dumpable (section 16); sealtap cannot make or write the file in memory of
  a `--secret-file` (section 5, "Secrets as files"); the broker sends no
  answer within the deadline of 15 minutes (section 5); a `200` whose body is not a valid answer, or
  whose answer does not fit the request, such as a missing value, an
  empty one, or one with a NUL byte (section 5, step 7): the person
  approved, and the broker is at fault; more than 4 informational
  answers.
- 127: the command is not in `PATH`, or its path does not exist.
- 126: the command cannot be run: a directory, a file without execute
  permission, a file that `PATH` finds only through a relative directory
  such as `.` (also when `GODEBUG=execerrdot=0` turns off Go's own check),
  or a file that `execve` refuses after the approval, such as a file that
  is not a program.

`sealtap run` looks for the command before it asks anyone. So 126 and
127 come without a request, unless `execve` itself fails, or the command
cannot be started as a child (masked).

`SIGINT` (Ctrl-C) or `SIGTERM` while sealtap waits: it closes the
connection, so the broker cancels the request, and prints the last line
`sealtap: cancelled by SIGINT (exit 130)`, or `SIGTERM` and 143. Then it
ends itself with the same signal, as a program that does not catch it.
A shell then shows 130 or 143. A shell stops a loop or a script only when
a command dies of `SIGINT`; with a plain exit code, one Ctrl-C would end
only one `sealtap run`, and the next one would send its request to the
phone. Once the command starts, the signals are the command's. When the
output is masked, sealtap stays and passes some of them on (section 5,
step 7).

Masking (section 5, step 7): by default, unless stdout and stderr are
both a terminal, the command runs as a child of sealtap, and each fetched
value in its stdout and stderr becomes `***`. `--mask` masks also on a
terminal. `--no-mask` never masks: the command replaces sealtap
(`execve`). Each takes no value and may be given once; both together are
wrong usage (64). When masked, 126 also covers a command that
cannot be started as a child. A command that dies of `SIGINT`, `SIGTERM`,
`SIGHUP` or `SIGKILL` ends sealtap with the same signal; another signal
gives 128 and its number.

`sealtap run -h` or `sealtap run --help` prints the usage and exits with 0,
but only as the only argument. With other arguments, `-h` and `--help`
are wrong usage (64), with the one line above: an exit with 0 that runs nothing would look like a
command that ran.

The command itself may also exit with one of these codes. To tell them
apart, look at the last line on stderr. Only when sealtap itself exits, its
last line is `sealtap: <reason> (exit <code>)`, for example
`sealtap: denied (exit 77)`. When the command runs, sealtap prints nothing
after it. Before its last line, or before the command starts, sealtap may
print one warning about the version of the broker (section 10).

**The reason of a `403`** (#402) is one of three texts. The exit code is 77
for each:

| reason | when |
|---|---|
| `denied by an approver` | the header `Nodkey-Denied` says `approver` (section 10): a person tapped Deny |
| `denied: not approved in time; tell the approver before you ask again` | the header says `expired`: the time was over |
| `denied` | any other `403`, such as a name that this client may not use, a reload that changed the request while it waited, or a broker that does not send the header |

The second text does not say that nobody answered: with N of M approvals,
some approvals may have come. It says what to do, because the same request
again only asks the same person again. `sealtap ssh-grant`, `sealtap
preapprove`, `sealtap ssh-agent` and `sealtap agent-browser-plugin` use the
same texts. One exception: for a `403` with no short code before it,
`sealtap ssh-grant` prints `denied by a rule ...; no prompt was sent`
(section 13).

`sealtap ssh-grant` exits with:

| code | meaning |
|---|---|
| 0 | the person approved: the grants are made |
| 64 | wrong usage |
| 69 | the broker cannot be reached |
| 77 | denied, expired or not allowed |

It reads the broker's answers as `sealtap run` does: 77 for `403`, `423`
and `429` (a `403` with no prompt before it says `denied by a rule`, section
13), and 69 for every other answer that is not `200`, and when the
config, the TLS key or the deadline fails. It also exits with 69 for a
`200` that is not a valid answer, or whose `minutes` is not 1 to the
minutes of `--for` (section 13): the person approved, and the broker is
at fault. It never tries again. `SIGINT` and `SIGTERM` while it waits
cancel the request, as for `sealtap run`: the last line is `sealtap:
cancelled by SIGINT (exit 130)`, or `SIGTERM` and 143, and then sealtap
ends itself with the same signal. Also after the tap, the broker then
starts no grant, except in a tiny window: when the signal comes just as
the broker starts the grants, they start anyway (section 13). The audit
log shows it. A signal that comes after the answer was read changes
nothing: the grants are made, and the last line says so. `-h` and
`--help` work as for `sealtap run`. It prints nothing
on stdout. Its last line on stderr is always
`sealtap: <result> (exit <code>)`, also after an approval, for example
`sealtap: SSH logins as deploy to 2 hosts allowed until 14:20 (exit 0)`.
Before it, it may print one warning about the version of the broker
(section 10).

`sealtap preapprove` with `--daily` or `--weekly` asks for a standing grant
(section 8). `--weekly` takes day names (`mon,thu`) and one window.
`--grant-token FILE` is a must; the client writes the token there after the
tap (mode 0600, new file or its own file) and prints no token. `sealtap run
--grant-token FILE` uses it and rotates it, as section 8 says; if the
file cannot be saved, the command does not run (exit 77). With `--key`,
`--user` and `--host`, the grant is for SSH logins, and `sealtap
ssh-agent --grant-token FILE` uses it (section 8, "An SSH key"). After an
approval, its last line on stderr names the window, the uses in each
window and the span: `sealtap: standing grant ID: 1 use in each window,
daily 03:00-05:00 (broker time), from 2026-10-30T15:54:02+02:00 until
2026-12-31T00:00:00+02:00 (exit 0)`. A weekly window shows as `weekly
mon,thu 03:00-05:00`. The window is in the broker's local time, as
section 8 says.

`sealtap preapprove` asks for a scheduled grant (section 8) and waits for
the tap, as `sealtap ssh-grant` does. The times are read as section 8
says; the client only checks their form. Without `--from`, the client
sends the current time, as for a standing grant. After an approval it
prints the ID of the grant alone on stdout, so a script can keep it for
`--cancel`, and its last line on stderr is `sealtap: grant ID: 2 uses from
2026-10-28T03:00:00+02:00 until 2026-10-28T04:00:00+02:00 (exit 0)`, with
the times in the broker's local time. `--cancel ID` ends a grant of this
machine without a tap; its last line is `sealtap: grant ID cancelled (exit
0)`. Its exit codes and its handling of answers, `SIGINT` and `SIGTERM`
are those of `sealtap ssh-grant`: 0, 64, 69 and 77. In one case it does
more: when a signal comes as the answer with the ID is read, it sends a
cancel for that grant (for at most 30 seconds), then says `cancelled`;
if the cancel fails, it first prints `sealtap: grant ID may be active;
cancel it with: sealtap preapprove --cancel ID`. When a request fails
after the short code was printed, without a final answer other than 200
(a signal, a broken connection, a timeout, or a 200 whose answer cannot be
read or is not valid), it prints `sealtap: a grant
may have started; its ID is in the audit log, in the grant_id of the
entries of the request whose message shows CODE; cancel it with: sealtap
preapprove --cancel ID`. These lines come before the last line, and the
exit code is the one of the failure (that of the signal, or 69). A cancel of a grant
that this machine does not have is 77. A job should ask when it is
planned, not when it runs.

`sealtap try` is a trial on one machine, as a normal user: no root, no
systemd, no config file and no store account. It makes one directory,
mode 0700: `sealtap-try` in `$XDG_RUNTIME_DIR`, else `sealtap-try` in the
cache directory of the user, else `.sealtap-try` in the home directory. It
takes the first of these places that exists, that the user can write to,
and that passes the check of the directories of a key file (section 14),
so group and others cannot write there. Of the cache and the home
directory, one that already holds the directory of a trial comes first,
so `sealtap try run` still finds the trial when another program makes the
cache directory after the start. Both terminals need the same
`XDG_RUNTIME_DIR`. If no place passes, it exits with 1, and says why for each one.
sealtap try writes nothing outside of its directory, and never makes or
changes the directory that holds it. The
directory holds a lock file, the broker's and the client's TLS keys, the
client config, the audit log and the broker's log. The broker config is
made in memory, not read from a file. Then sealtap try runs the real
parts of the broker: the service, the approval core, the audit log and
the server with mutual TLS and pins, on `127.0.0.1` with a random port.
As `sealtap broker`, it turns off core dumps first. It skips only what
needs root or systemd: its own user, the sandbox and encrypted
credentials. Its one client is `try-client`.
Its one store holds three secrets, `demo-token`, `demo-password` and
`demo-api-key`, with random values that start with `TRY-`, made at the
start. Their rule is `ask = "window"` with a 5 minute window. It has no
SSH keys, no Telegram and no check for a newer release.

sealtap try shows each request in its own terminal, with the lines of the
message and the choices: `1` Approve once, `2` Approve 5 min, `3` Deny.
With more than one request waiting, the person types the short code
first, such as `k3f9 1`. A request with no answer expires after 120
seconds and is denied. Each message that `sealtap try` shows has `TRY MODE`
on its first line. The trial allows no scheduled and no standing grant. When its input ends,
no answer can come, so it stops with exit code 1. A second sealtap try
while one runs exits with 1. A directory of a trial that was killed,
whose lock no one holds, is removed at the next start. SIGINT, SIGTERM, SIGHUP or
SIGQUIT stops the trial with exit code 0: it ends the parts in the order of
`sealtap broker`, removes the directory, and prints what a real setup
adds, with a pointer to docs/setup.md.

`sealtap try run` is `sealtap run` with the client config of the trial,
`client.toml` in that directory. It never reads
`~/.config/sealtap/client.toml`. In `sealtap try run`, each line that sealtap
prints starts with `TRY MODE `. Without a trial it exits with 69. Its other exit codes are
those of `sealtap run`.

`sealtap keygen` prints the pin on stdout, and nothing else. It exits with
0, with 64 on wrong usage (the one line of a usage error above), and with
1 on any other error. Then its last line on stderr is
`sealtap: <reason> (exit 1)`.

`sealtap version [--offline]` prints `sealtap <version>` on stdout, such as
`sealtap 0.2.0`, and nothing else there: scripts and the installer read
this line. Then, only when stdout is a terminal, the version is a
release (section 10) and `--offline` is not given, it asks GitHub for the
newest release, for at most 10 seconds, and prints one line on stderr:

```
sealtap: a newer release is out: sealtap 0.3.0; to update, run sealtap update as root (docs/setup.md section 2); what is new: sealtap update --notes; release notes: https://github.com/code6x/sealtap/releases/tag/v0.3.0
sealtap: this is the newest release
sealtap: cannot check for a newer release: cannot reach GitHub: the lookup timed out
```

When a security release is newer than this sealtap, also one that is
older than the newest release, it prints this red line instead (no
colour when `NO_COLOR` is set and not empty):

```
SECURITY UPDATE: <security releases>. This is sealtap 0.3.0. Update now: run sealtap update as root (docs/setup.md section 2). Checked notes: sealtap update --notes.
```

A newest release that is older than this sealtap gives "this is the
newest release" too: sealtap never suggests a downgrade. Only stdout
decides whether it asks: when stdout is not a terminal, such as a pipe,
a file or `$(...)` in the installer, it prints no such line and makes no
call to GitHub. A build from the source never asks either. It exits with
0, also when the check fails, with 64 on wrong usage, and with 1 when it
cannot write to stdout.

The lookup, of `sealtap version` and of the broker (step 10 of the start):

- `GET https://api.github.com/repos/code6x/sealtap/releases?per_page=20`:
  one call for the list of the last 20 releases, without a login, with
  the headers `Accept: application/vnd.github+json`,
  `X-GitHub-Api-Version: 2022-11-28` and `User-Agent: sealtap/<version>`.
  So GitHub learns the address and the version (THREAT-MODEL.md T34).
- It uses the proxy from the environment, as the Telegram code does
  (section 7): `HTTPS_PROXY` or `https_proxy`, except for the hosts in
  `NO_PROXY` or `no_proxy`. TLS 1.2 or newer, with the system's CA
  certificates, or those of `SSL_CERT_FILE` and `SSL_CERT_DIR`. HTTP/1.1
  only. It follows no redirect: a redirect is an error. It keeps no
  connection open.
- The TCP connection, the TLS handshake and the headers of the answer
  each have 10 seconds, and the whole lookup 30 seconds. An answer, or
  the end of its body, that comes after the end of the lookup (its time
  is up, or it was cancelled) does not count: the error says that the lookup timed out
  or was cancelled. The answer is at most 1 MiB; a larger one is an
  error.
- The answer must be a JSON list of at most 20 objects. Of each one it
  reads only `tag_name`, `draft`, `prerelease` and `body`, with exactly
  these names, and ignores the other keys. A missing key (other than `body`), or
  a key of a wrong type in any release, is an error. `body` may be a
  string, `null` or missing. Drafts, prereleases and tags that are not
  `v` and a release version, such as `v0.3.0`, do not count. The newest
  release is the highest version that counts; a list without one is an
  error.
- A release that counts is a security release when its notes have the
  line `### Security` (trailing spaces and `\r` do not matter). Only the
  first 64 KiB of the notes are read: the Security section comes first.
  Under that line, up to the next line that starts with `#`, it takes at
  most 3 advisory IDs in the strict form `GHSA-xxxx-xxxx-xxxx`, where
  each `x` is one of `23456789cfghjmpqrvwx`, as words of their own. It
  finds every security release newer than this sealtap among the last 20
  releases, so a skipped one is not lost. Nothing else of the notes is ever used.
- 403 and 429 mean that GitHub limits the calls without a login from
  this address for now. Any other status but 200 is an error with only
  the status.
- An error has a fixed text, with at most the HTTP status. No text,
  header or link of the answer is ever shown or logged. The link to the
  page of the release is made from the version.

`sealtap ssh-agent [--socket PATH]` serves the SSH agent protocol on a
Unix socket until `SIGINT` or `SIGTERM` (section 6). It holds no SSH key.

- With `--grant-token FILE`, each signature uses the standing grant of
  that token file, and rotates it (section 8, "An SSH key"). The agent
  checks the file at start, as `sealtap run` does (its own file, mode 0600
  at most), and does not start if it fails (exit 64). It never asks for a
  tap. If the new token cannot be saved, `ssh` gets `SSH_AGENT_FAILURE`.

- The default socket is `$XDG_RUNTIME_DIR/sealtap/agent.sock`. Without
  `XDG_RUNTIME_DIR`, give `--socket`. The path must be absolute and
  clean, and at most 107 bytes: the limit of a Unix socket. Point ssh to
  it: `export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/sealtap/agent.sock`.
  On macOS, the default is `~/.sealtap/agent.sock`, and a path has at most
  103 bytes. Section 22 has the other differences there.
- On Linux, without `--socket`, the agent also listens on
  `$XDG_RUNTIME_DIR/nodkey/agent.sock`, the default socket of nodkey, for
  an ssh that still has that path (section 14, "The old names"). It has
  every rule of this list: the directory, the lock, a socket that is
  there, the modes and the users. The limit of the connections counts
  both sockets together. So a nodkey ssh-agent that still runs keeps its
  socket: the agent never removes it. When the agent cannot listen
  there, one line on stderr says why and what to do, and the agent serves
  its own socket. It tries again only at its next start. With `--socket`,
  also with the path of a default socket, the agent makes only that one.
- The socket's directory must be a directory, not a symbolic link, owned
  by the user, with mode `0700`. Any such directory passes, also
  `$XDG_RUNTIME_DIR` itself. sealtap makes the directory with mode `0700`
  if it is missing, such as `$XDG_RUNTIME_DIR/sealtap`, and never changes
  a directory that is there. Every directory on the way must pass the
  checks of the directories on the way to a key file (section 14), so
  that no other user can swap the socket's directory. The socket has
  mode `0600`, whatever the umask.
- While it runs, the agent holds a lock (`flock`) on the file
  `PATH.lock` next to the socket. sealtap makes that file with mode
  `0600`; it must be a regular file of the user, and it stays after the
  agent ends. A second agent on the same path stops at once (exit 1), so
  two agents never remove each other's socket.
- A socket that is already at the path is removed only when it is a
  socket of the user that no program serves: an agent ended without
  removing it. Such a socket must refuse 3 connections within 0.1 seconds
  on Linux (on macOS, see section 22), as a program that just made its
  socket may not listen on it yet. After that, it must still be the same
  file, with the same inode number and the same time of its last change.
  Another sealtap never loses its socket so, as it holds the lock; another
  program that needs longer before it listens can.
  If a program serves it, or anything else is at the path, it stays, and
  the agent does not start.
- It refuses connections of other users, also of root: the kernel says
  who connected (`SO_PEERCRED`; `LOCAL_PEERCRED` on macOS). Root can read
  the client's TLS key anyway.
- It serves at most 128 connections at the same time, and closes more at
  once. A message is at most 256 KiB, as for OpenSSH's own agent; its
  buffer grows as its bytes come, so a length alone takes little memory.
- It refuses `ssh-add` (adding, removing, locking and unlocking keys),
  every extension but `session-bind@openssh.com`, and every request that
  it does not know, with `SSH_AGENT_FAILURE`. It does not parse the
  private key that `ssh-add` sends, and clears that message from its
  memory, as best effort.
- It serves the agent protocol itself. The agent server of
  `golang.org/x/crypto` writes the text of each error to Go's global
  logger, without escaping and without a limit, so sealtap does not use
  it, and sends Go's global logger nowhere.
- On stderr, it prints where it listens, the short code of each request
  that waits for the person (`sealtap: waiting for approval (request
  k3f9)`), and one line about each request that it refused or that
  failed, such as `sealtap: no signature (request k3f9): denied`, with the
  same texts as `sealtap run`: `denied by an approver`, `denied: not
  approved in time; tell the approver before you ask again` or `denied`
  for `403`, `denied by a limit of the broker` for `429`, and that an
  approver paused the broker for `423`. It also prints a warning about the version of
  the broker, once for each version that the broker sends (section 10).
  A line holds only fixed text, numbers, release versions, the short
  code, the broker's address, the socket's path and errors of the
  operating system, never text that a process on the agent machine sent.
- Any process of the user can cause both kinds of lines: the broker
  sends a short code for every request that starts to wait, also in its
  queue. So each kind has its own budget: at most 60 lines in a minute.
  Honest use has at most 15 requests that wait at the same time (section
  8). The lines over a budget are counted. The next line of the same kind
  in a later minute says how many were left out, and so does the agent
  when it stops.
- On `SIGINT` or `SIGTERM`, it closes the open connections, so the broker
  cancels the requests that still wait, and it waits for the connections
  at most 5 seconds. It removes its sockets, each only if it is still the
  one that the agent made, prints `sealtap: stopped by SIGTERM (exit 143)`, and ends
  itself with the same signal, as `sealtap run` does. So a shell sees 130
  or 143, and systemd sees a clean stop. A signal while the agent starts
  ends it the same way. After the first signal, sealtap no longer catches
  them: a second one ends it at once, and the socket stays until the next
  start removes it.
- It exits with 64 on wrong usage, with 69 when the client config or the
  TLS key cannot be read (as `sealtap run`), and with 1 when it cannot make
  its socket.

`sealtap doctor [--config FILE] [--offline] [--json]` checks the setup of a client, as the
user of the agent. It is read only: it changes nothing, and it reads no
secret value. It runs these checks, in this order:

1. `version`: the version of this sealtap, and a newer release. With
   `--offline` it does not ask GitHub.
2. `config`: the client config and the TLS key load. The detail is the
   path, and what chose it: `(chosen by --config)`, `(chosen by
   SEALTAP_CONFIG)` or `(chosen by NODKEY_CONFIG)`. For the default file,
   it is only the path. A config that is set or there, but that sealtap
   does not use, follows after `;` (section 14, "The choice of the client
   config").
3. `broker`: the call to the broker, which is the key list of `sealtap
   ssh-agent`. It needs no tap on the phone. While the broker is paused
   (section 8, "The pause") it fails and says so.
4. `broker version`: the version of the broker, from that call.
5. `ssh`: `ssh -V` runs, and the version is OpenSSH 8.9 or newer.
6. `ssh agent`: `SSH_AUTH_SOCK` is set and names a socket. For the old
   default socket, the detail names the new path.

`sealtap doctor broker [--config FILE] [--json]` checks the broker host, as
root. The default config is `/etc/sealtap/broker.toml`. It is read only
too. It starts nothing, decrypts no credential, and never calls Telegram.
Its checks, in this order:

1. `config`: the broker config loads, as `sealtap broker` loads it. The
   config file and `known_hosts` are checked for root, who runs the
   check, not for the user of the unit. The warnings of the config (each
   section in the old form, each block that no section lists; section 8,
   "Access blocks") follow the path on the line, after `warning:`. They do
   not fail the check.
2. `unit`: `systemctl cat` shows the unit `sealtap.service`, with its user
   and its encrypted credentials. Only the files of the credentials must
   exist; nothing is decrypted.
3. `files`: the files that the broker reads pass the broker's own checks
   (section 14) for the user of the unit, which must not have the user ID
   0. The files in `${CREDENTIALS_DIRECTORY}` are skipped: they are there
   only while the service runs. The checks of owner and mode accept a file
   of root, so they do not show that the user cannot read a file; the
   broker then fails at its start, and `service` shows why.
4. `systemd`: the version of systemd.
5. `cgroup v2`: the machine uses cgroup v2.
6. `swap`: swap only on zram, on a dm-crypt device, or on a device-mapper
   device that lies only on dm-crypt, such as LVM on dm-crypt. Swap on
   another device, such as a plain LVM volume or a file, fails.
7. `core_pattern`: `kernel.core_pattern` does not pass core dumps to a socket.
8. `service`: whether the service runs. If not, it shows the last error
   lines of the service in the journal since the boot: at most 5 lines of
   at most 300 bytes, with each byte that is not printable shown as `?`.
9. `pause`: no approver paused the broker (section 8, "The pause"). While
   it is paused, the check fails, with the time and how to end the pause.

It runs `systemctl` and `journalctl` from `/usr/bin:/bin:/usr/sbin:/sbin`,
never from the `PATH` of root's shell. In the text form, each control or
format character of a detail or of what is wrong is shown as `?`.

On a host with a broker of nodkey that was not moved, or in the middle of
a move ("The move from nodkey", below), there is one check only,
`nodkey`. It fails, says what is there or at which step the move stopped,
and names `sealtap setup move`. Every other check looks at the new names,
so it would name a wrong fix, such as a new config.

A check is skipped when a check that it needs failed: on a client, `broker`
needs `config`, and `broker version` needs `broker`; on the broker host,
`unit` and `pause` need `config`, and `files` needs `unit`. The other checks need
nothing.

Each line of the text form is `ok   NAME: detail`, `skip NAME: needs
OTHER`, or, for a failed check, `FAIL NAME: what is wrong` and three
lines that start with `     why:`, `     fix:` and `     see:`. With
`--json` the output is one object and one line break:

```
{"ok": BOOL, "checks": [{"name": "...", "status": "ok"|"FAIL"|"skip", "detail": "...", "what": "...", "why": "...", "fix": "...", "docs": "..."}]}
```

`detail`, `what`, `why`, `fix` and `docs` are left out when they are empty.
`ok` is true when every status is `ok`. The names are, in order: for the
client `version`, `config`, `broker`, `broker version`, `ssh`, `ssh agent`;
for the broker `config`, `unit`, `files`, `systemd`, `cgroup v2`, `swap`,
`core_pattern`, `service`. A later release may add fields and checks. It
keeps the names and the meaning of the existing ones, so a script can rely
on them.

`sealtap doctor` exits with 0 when every check is `ok`, with 1 when any
check is `FAIL` or `skip`, or when it cannot write to stdout, and with 64
on wrong usage.

`sealtap setup broker` sets up the broker host, as root. On a host with a
broker of nodkey that was not moved, or in the middle of a move, it makes
nothing, and names `sealtap setup move` ("The move from nodkey", below).
On any other host, it makes only what is missing, in this order, and stops
at the first step that it cannot do:

1. It checks `/usr/local/bin/sealtap`, as `--check` does.
2. It makes the user `sealtap` with `useradd`, and the folders
   `/etc/sealtap` and `/etc/sealtap/credentials`.
3. Without a TLS key, it makes one, as `sealtap keygen` does, but the plain
   key is never in a file: it goes to `systemd-creds encrypt` on stdin.
   It first refuses to go on when the machine has swap on a disk that is
   not encrypted. It uses `--with-key=host+tpm2` when `systemd-creds
   has-tpm2` says `yes`, else `host`, and says so. It opens the result
   again and compares it before the file gets its name. It prints the pin.
   It makes no key when the config or the unit names another place for
   it, or when it cannot tell: a second key would have a pin that no
   client knows.
4. On a terminal, it asks for the token of each `bws` store of the config
   whose credential is not there (without a config: of the store `main`
   with the credential `bws-token`, if the person wants one; when the
   config does not load, of none).
   - Without `/usr/local/bin/bws`, it offers to install one pinned
     release: the download must have the SHA-256 that is written in sealtap.
   - It makes the home directory of the store as the broker does, and on
     request sets the server of the store (`bws config server-base`).
   - The token is typed with hidden input. sealtap reads it from the
     terminal itself. While the setup runs, the terminal shows input only
     for a question that is not hidden. At the end and at a signal, it is
     as before, and input that is not read is dropped, so a token that is
     pasted twice does not reach the shell. Nothing is asked when stdin is not a
     terminal.
   - It tries the token before it stores it: `bws secret list`, as the
     broker runs `bws`: as the user `sealtap`, in the home directory of the
     store, with the token in `BWS_ACCESS_TOKEN`, in a session without the
     terminal, and killed when sealtap ends. It then shows the ID and
     the name of each secret, at most 100, never a value. A token that
     does not work is not stored, and after three the setup stops.
5. On a terminal, it asks for the token of the Telegram bot in the same
   way, when the config needs it or there is no config. It tries it with
   `getMe`, shows the name of the bot, and stores it only after a yes.
6. On a terminal, without a config, it writes the first one:
   - The user ID of the approver. The setup shows a random code of 8
     digits, and the approver sends it to the bot. The setup reads the
     newest 100 messages of the bot once (`getUpdates`) after each Enter.
     It takes only a message with exactly this code, from a private chat,
     shows the name and the ID, and asks for a yes. Two senders of the code
     stop it. So a stranger who writes to the bot is never taken. It never
     reads the messages while the service runs or starts: a broker would
     see a second reader and stop (section 7).
   - The address: one of this machine, with port 7743. A public address
     needs a yes.
   - The name and the pin of the first client, if there is one.
   - An empty `known_hosts`, when there is none.

   The file has the sections for these values, for the store `main` when
   its token is there, and comments for what the person adds: the secrets,
   and what was skipped. The setup loads it as the broker does, and says
   what is still to add. A config that is there is never changed.
   Before the config, it makes the state directory `/var/lib/sealtap`
   (owner `sealtap`, mode 0700) when there is none, as systemd does at the
   first start. So `sealtap broker check` passes before that start.
7. It writes the example unit of this version, with one
   `LoadCredentialEncrypted=` line for each credential in the folder that
   the config uses (without a config, whose name the example unit has) and
   that opens. It adds missing lines to a unit of this version, but not
   when a drop-in sets the credentials, as the Ansible role does, or when
   the config does not load. It never adds one that the unit gets in
   another way, such as `LoadCredential=` or `ImportCredential=`. A unit
   that systemd has in another folder, a unit with other settings, or one that loads
   a file that is not there, stops the setup before it makes a key. With
   `--replace-unit`, the old one is kept as `sealtap.service.old-N` (mode
   0600), and the unit of this version takes its place. It loads each
   credential that the old one loads, from the same place; the setup names
   each one that it leaves out because its file is not there. Then systemd
   reads the unit again.

8. On a terminal, and with a config that loads, it offers the firewall
   rules for the port of the broker (#338). It asks for the address of each
   agent machine: one IP address each, of the same kind (IPv4 or IPv6) as
   the address of the broker, and no range. It shows the whole rules, and
   does nothing without a yes. Then `nft -c` checks them from its stdin, the
   setup writes `/etc/sealtap/firewall.nft`, `nft` loads that file in one
   step, and the setup compares the loaded table with it. The rules are a
   table of their own, `inet sealtap`: they accept the port of the broker
   from these addresses and drop it from all others, and touch no other
   port. They have no destination address, so the port does not open when
   the machine gets another address. After the yes, the setup reads the
   config again and looks again, and stops when something changed meanwhile.
   For the load at boot, it installs `sealtap-firewall.service`, which
   is built into the binary. `/etc/nftables.conf` belongs to the person, so
   it is not changed. This file often starts with `flush ruleset`, so the
   unit starts after `nftables.service`, and loads the rules again when that
   service restarts or reloads. At boot, the network and `sealtap.service`
   wait for it, but they start also when it fails. A load that hangs fails
   after 30 seconds (`TimeoutStartSec=30s`); an `nftables.service` that
   hangs still holds them back, as on any host. The rules stay away when
   that service stops and flushes them, or starts while the unit is active
   already;
   docs/setup.md section 9 has the command for these cases. The setup offers
   nothing while the running broker can use another config than the saved
   one: the rules would be for the new port, and the old one stays open. It
   also offers nothing when `nft` does not work, when ufw is on (`ENABLED=` in
   `/etc/ufw/ufw.conf` is not `no`), when firewalld is active or systemd
   does not say, or when the file, the table or the unit is there with
   something else: `--check` says what. After a stop, the next run finds
   the file and offers to load it. A stop of the unit leaves the rules.
   On a host that was moved from nodkey, the table and the unit can have the
   old name (below, "The firewall in the move"). Then the setup uses the ones
   that are there, and makes no second table and no second unit.

What is there but different (a user, a folder, a credential that does not
open) is never changed: the setup stops and says how to fix it. One setup
runs at a time (a lock in `/run`). A second one waits for it for 5
seconds, and is then refused. The wait is for a setup that was killed: it
has the lock until its last write is on the disk. The `useradd` that it
started goes on, and has the lock until it and each program that it
started have ended. A setup that ends by itself frees the lock at once. A
new file is written under another name, synced, and gets its name at the
end, so after a stop at any moment it is there complete or not at all; the
next run removes what is left and goes on. A second run changes nothing.
The setup does not start the broker. At the end it prints the steps of
`--check` that are left, also the optional ones, and the commands of the start
and of a last test. It says that every step is done only when none is left.
The exit code is 0 when it did its part, also when steps are left for the
person, 1 on an error, and 64 on wrong usage.

`sealtap setup key NAME` makes a new SSH key of the broker, as root on the
broker host, beside a setup that `sealtap setup broker` made (#339). It
takes only a name that the config takes for `[key.NAME]`. In this order:

1. It checks the two folders and the unit. It stops, and makes nothing,
   when the unit is not there or has other settings, when the unit gives the
   broker a credential `ssh-NAME` in another way, or when a drop-in sets the
   credentials and does not load this one. That is the case when the
   Ansible role made keys or credentials: its data file has the key names
   (`sealtap_ssh_keys`), and the message says so. A role without any makes no
   drop-in, so the command cannot see it; docs/setup.md section 6 says not
   to use the command there.
2. Without the credential, it makes an Ed25519 key in memory and stores it
   as the TLS key above: only on the stdin of `systemd-creds encrypt`, not
   with swap in clear, opened again before the file gets its name. The file
   is `/etc/sealtap/credentials/ssh-NAME.cred`. It stops when the public key
   is there without the credential, or when the config has `[key.NAME]`
   with another file or another section with this credential. When the
   config does not load, it cannot tell, and says so at the end.
3. It writes `/etc/sealtap/ssh-NAME.pub`, made from the credential. A file
   with another public key stops it.
4. It adds the `LoadCredentialEncrypted=` line to the unit, and systemd reads
   the unit again.
5. It prints the public key, its fingerprint, the `[key.NAME]` section to
   add, and the commands that check the config and restart the broker. It
   does neither.

It never replaces a key. A second run changes nothing and prints the public
key again. The rules for a stop, for a second setup at the same time and for
the exit codes are those of `sealtap setup broker`; a name that the config
refuses is a usage error.

`sealtap setup broker --check` says for each step of the setup of the
broker host whether it is done, as root. It changes nothing. It needs no
config, so it also works on a host where the setup only began. It turns
off its core dumps first, as the broker does (section 16), and stops if
it cannot. Each step is one line, `STATE NAME: detail`:

- `done`: it is there, and it passed its check.
- `missing`: it is not there yet, or a step before it is not done.
- `different`: it is there, but it does not work, or it is not as
  docs/setup.md makes it.

Two lines, `fix:` and `see:`, follow a step that is not done. The steps:

1. `sealtap`: `/usr/local/bin/sealtap` is there, and only root can change it
   or the way to it.
2. `user sealtap`: the user and the group are there, the user is not root,
   and has the home directory `/var/lib/sealtap`.
3. `folder PATH`: `/etc/sealtap` and `/etc/sealtap/credentials` have their
   owner and mode.
4. `credential NAME`: each credential that the config uses (without a
   config, `broker-tls-key` and `telegram-token`), and each other one in
   the folder, opens on this machine: `systemd-creds decrypt` with its
   name works and gives a value. The step shows only the length of the
   value; for `broker-tls-key` it shows the pin, which is public.
5. `bws`: the program of each `bws` store of the config, or
   `/usr/local/bin/bws`, and its version. sealtap runs `bws --version`,
   with no token, only when nobody but root can change the program and the
   way to it, also each folder that holds a link. The step is left out when the config has no
   `bws` store, and optional when there is no config.
6. `config`: it loads, and holds no value of the example in docs/setup.md.
   As for the broker, `~/` in it is the home directory of the user `sealtap`.
7. `unit`: only root can change `/etc/systemd/system/sealtap.service`, and
   it has the settings of the example unit, which is built into the
   binary, so it always is the unit of this version. Comments, the
   settings that the example unit tells the owner to change (`MemoryMax=`,
   `Environment=`, `EnvironmentFile=`) and the lines of
   credentials do not count. The file of each credential that it loads is
   there. Only the names of the settings that differ are
   shown, never a value. Other settings of the owner belong in a drop-in.
8. `unit credentials`, `files`, `systemd`, `cgroup v2`, `swap` and `core
   dumps`: the checks of `sealtap doctor broker` with these names (`unit` is
   `unit credentials`, `core_pattern` is `core dumps`).
9. `firewall`, optional: `/etc/sealtap/firewall.nft` has the rules of the
   setup for the port of the broker, the loaded nftables table `inet
   sealtap` has the same rules with the same addresses, and they are loaded
   at boot: by the unit of the setup, enabled and active, or by the
   `include` line in the file that `nftables.service` loads. It says which
   addresses they let in. It takes only exactly
   these rules, so a table with one rule more is `different`. When the
   rules of the file are not loaded, such as when `nft -c` refuses the file
   or the unit failed, it says plainly that every address can reach the
   port, and how to repair it. It never shows a text of `nft` or of the
   file. It comes just before the step `service`, so that the port has its
   rules when the broker starts.

   The table `inet nodkey` and the unit `nodkey-firewall.service` count in the
   same way (below, "The firewall in the move"), and each text has the names of
   this host. The unit counts only while `/etc/nodkey` leads to `/etc/sealtap`,
   because it loads `/etc/nodkey/firewall.nft`; the same for an `include` line
   with this path. When both tables are loaded, when the loaded one has another
   name than the one in the file, or when both units are there, the step is
   `different`. For the tables, it names no command that loads or removes one:
   it only says where docs/setup.md has them.

   It is never `done` when no config loads, because nobody can compare its
   port with the rules then: the fix is another `--check` before the broker
   starts. It is also never `done` while `sealtap.service` runs with another
   config than the saved one, or when `reload-status.json` (section 14,
   "Reload") does not say which one it uses: only a restart changes `listen`,
   so the broker can still listen on another address or port. While the service
   runs, that file counts only when the process in it is the `MainPID` of
   `sealtap.service`. When it is another one, such as a second broker with the
   saved `audit_log`, the fix is to find out who started it. When the rules are
   right for the saved config, the fix is a reload after the steps above, and it
   names the part of docs/setup.md section 9 about a restart. A broker that runs
   refuses a config with a fault that `--check` cannot see, such as a chat that
   Telegram does not open, and goes on; a restart would end it. A reload stops
   at the first part that needs a restart, so that part of the guide has the
   order that also finds a fault behind it. When the rules are not right, the
   fix names the order of docs/setup.md section 9, which opens
   neither the old port nor the new one. Between two starts of a service that
   fails (`activating`), no broker runs, but the next one starts by itself.
   So the fix stops it before the steps above.

   A broker that runs in another way is found only by `reload-status.json`,
   next to the saved `audit_log`. When the service does not run and that file
   is not one of a broker, the step names it and says to move it away.

   The step is `done` too when the saved config has a loopback address, unless
   the loaded rules of the setup are for its port: they drop the connections
   from the broker host too, and the fix is to remove them. Another firewall is
   not checked; when ufw or firewalld is active, it says the command for that
   one.
10. `service`: the check of `sealtap doctor broker` with this name.
11. `journal`: `/var/log/journal` is there, and journald has no
    `Storage=volatile` or `Storage=none`, so the journal stays on the disk.

It runs its programs, except `bws`, from the same fixed `PATH` as `sealtap
doctor broker`, never calls Telegram or a store, and never shows what a
program wrote to stderr. The exit code is 0 when every step that is not
optional is `done`, 1 otherwise or on an error, and 64 on wrong usage.
The text form is for people; for a script, use `sealtap doctor broker
--json`. On a host that has to move from nodkey first, there is one step
only, `nodkey`, which is `different`.

`sealtap audit verify FILE [--anchor SEQ:HASH]... [--anchors FILE|-] [--accept-open SEQ:HASH]...`
takes `FILE` before or after the options.

- `--anchor SEQ:HASH` may repeat.
- `--anchors FILE` reads anchors from a file, or from stdin for `-`. It
  uses every line that is exactly `audit anchor SEQ:HASH LOGID` or
  `audit open SEQ:HASH LOGID`, and skips the other lines, so it takes the
  output of `journalctl -u nodkey -u sealtap -o cat`. A line
  `audit anchor SEQ:HASH` without a log ID (from an earlier version) takes
  the log ID of the first open line with a non-zero log ID after it; only
  if no such open line follows, it counts as an anchor of the checked log.
  Lines with another log ID are not checked, and are shown.
  Each open line of the checked log must equal the last anchor of that log
  before it. Verify checks every open line and reports each one that fails.
  If no line is an anchor, that is wrong usage (64, with the one line of a
  usage error): a check with no anchor must not pass by mistake.
- Two anchors for one entry must not differ.
- `--accept-open SEQ:HASH` may repeat, and needs `--anchors` (else 64). It
  accepts, on the person's word, the open line of the checked log whose
  head is `SEQ:HASH` and that does not match. Entry SEQ must have hash
  HASH, but the head is not counted as a proven anchor. An open line with
  no anchor of the log before it can be accepted only as the first `audit`
  line in the journal copy. An `--accept-open` that no failing open line can
  use is an error (65): `--accept-open for entry N: no open line of this
  log with that head can be accepted: none fails the check, or a line of
  another log comes before it (then check with the journal since the log
  began, with journalctl --since); remove it`.

Check with every anchor since the log began (section 9). When the log
passes, it prints to stdout:

```
ok: 1234 entries (torn lines: 0)
anchors: 1234 checked, all match; the newest is entry 1234
log ID: 5c2e0b8f4a1d7e3396b0c1f2a8d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6
open lines: 12 checked, all match the anchor before them; new log starts: 1
other log in the journal: ID 0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0, up to entry 57; if no person moved it away, it was deleted or replaced
last entry: 1234:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

When any gap was accepted, a line follows the `open lines` line:
`accepted gaps: 1 open lines that do not match, accepted with --accept-open`.
Accepted gaps are not proven.

The `log ID`, `open lines` and `other log` lines appear only with
`--anchors`. There is one `other log` line for each other log ID in the
journal, and none if there is no other log. Without anchors, the
`anchors` line is `anchors: none checked`. Entries after
the newest anchor are not proven. When the log fails, it prints the first
problem to stderr, with the line number, for example
`sealtap: audit log FILE: line 57: has seq 58, want 57`. When open lines
fail, it prints each on its own line, for example
`sealtap: audit log "FILE": journal line 90: ...`, and then one hint line:
`sealtap: audit verify: find out why each open line does not match
(docs/setup.md section 12); if you know that a gap is harmless, such as
after a power cut, give --accept-open SEQ:HASH with the head of that "audit
open" line`. It never prints the text of a line. It exits with:

| code | meaning |
|---|---|
| 0 | the log passed |
| 1 | the result cannot be printed |
| 64 | wrong usage, such as an anchor that is not `SEQ:HASH`, an anchors file without an anchor, or `--accept-open` without `--anchors` |
| 65 | the log failed: a broken link, a line that is not a valid entry, a torn line without its `log_recovered` entry, an anchor that does not match or whose entry is not in the log, two anchors for one entry that differ, an open line that does not match the last anchor before it, or an `--accept-open` that matches no failing open line |
| 66 | the log or the anchors file cannot be opened or read |

`sealtap update [--version X.Y.Z] [--gh PATH] [--reinstall | --notes]` installs a
release in place of the file that it runs from: the newest release, or
`X.Y.Z`, also an older one. It runs only as root. Otherwise it prints
`sealtap: sealtap update must run as root: run it as root, from a root shell that does not come from the agent's account (docs/setup.md section 2) (exit 1)`.
It runs the install script that is built into the binary (`install.sh`,
section 18) with `/bin/sh`. The script gets `--bin-dir` with the
directory of the file of sealtap, after links, and the flags that are
given: `--version`, `--gh` and `--reinstall`. No other value goes into
its arguments. Its stdin is `/dev/null`, and it writes to the stdout and
stderr of sealtap. So the code that checks a new release comes from the
build that is installed and was checked, not fresh from the network. A
file that is not named `sealtap` is refused: the script would replace
another file. `--version` must be `X.Y.Z`, such as `0.17.0`, and `--gh`
an absolute path; each may be given once. In the middle of a move from
nodkey, it refuses, but not `--notes`.

`--notes` installs nothing. The script makes all the same checks (steps 1
to 8 of section 18), then runs the new, checked binary from its temporary
directory: first `sealtap version`, which must say the release, then
`sealtap changes --since X.Y.Z` with the installed version. A failed check
runs nothing. `--notes` needs root, as the update does, and does not go
with `--reinstall`. A normal `sealtap update` to a newer version prints the
same changes after it installs. If that fails, it prints the link of the
release notes and still succeeds, because the new file is in place.

`sealtap changes --since X.Y.Z` prints the entries of the CHANGELOG.md
that is built into the binary (`go:embed`) for the releases newer than
`X.Y.Z`, with the security fixes of all of them first, under
`# SECURITY FIXES`, and then the other changes, under `# OTHER CHANGES`.
If none of them has a security fix, it prints one line,
`No security fixes after sealtap X.Y.Z, up to sealtap A.B.C.`, with
`A.B.C` the newest release in its changelog, and then the changes, under
`# CHANGES`. It names `A.B.C` because a later release may have a fix.
It exits with 0, with 64 on wrong usage, such as an `X.Y.Z` that is not
a release version, and with 1 on any other error. Control and direction characters in the
text print as `?`. The text comes from the attested release, not from
GitHub's API.

The script gets a fixed environment: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`,
`LC_ALL=C` and `HOME=/root`, and `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`
and `no_proxy` if sealtap has them. Nothing else comes from the environment
of sealtap. With `sudo -E`, or after `su` without `-`, the environment of
root can come from another user, and variables such as `TAR_OPTIONS`,
`LD_PRELOAD` or `TMPDIR` would change what the programs of the script do
as root. Without `TMPDIR`, the script uses `/tmp`. So when programs
cannot run in `/tmp`, the script says to use `--gh`, or to run
`install.sh` as root with `TMPDIR`: setting `TMPDIR` for `sealtap update`
does nothing. With `--notes`, the new sealtap runs in `/tmp` too, so
then only `install.sh` with `TMPDIR` helps. `ALL_PROXY` and `all_proxy` do not go on either: gh, which
checks the attestation, does not read them, so a proxy that only they
name would not work for the whole update. Use `HTTPS_PROXY`.

`install.sh` and `sealtap update` exit with:

| code | meaning |
|---|---|
| 0 | the release is installed, or there is nothing to do: that version is installed already, or the installed one is newer and `--version` does not ask for the older one |
| 1 | any failure; nothing was installed. The last line on stderr is `sealtap: <reason>; nothing was installed (exit 1)` |
| 64 | wrong usage |

### The move from nodkey

Up to 0.15.x, sealtap had the name nodkey. `sealtap setup move` moves an
installed nodkey host to the new name, once, as root. It has three forms:

- `sealtap setup move --check` changes nothing. It looks at everything
  that the move needs, says each thing that stands in the way (all of them,
  not only the first one), and each step that the move would do.
- `sealtap setup move` makes the move. After a stop at any point, the same
  command goes on.
- `sealtap setup move --back` undoes the move, also a move that stopped.

`--accept-open SEQ:HASH` may repeat, and has the meaning of `sealtap audit
verify`: a known gap of the audit log. The move keeps it for the later
checks. The exit code is 0 when the move is done (with `--check`: when it
could start now, or nothing is left to do), 1 on a refusal or an error,
and 64 on wrong usage.

`install.sh` only puts `sealtap` next to `nodkey` (section 18). It never
moves anything.

**Which host.** A machine with one of `/etc/systemd/system/nodkey.service`
(a file, not a mask), `/etc/nodkey` or `/var/lib/nodkey` (folders, not
links) is a broker host. Any other one is a client host. A broker host
with only a part of them is refused: a person has to look at it.

**The state.** The move has one folder, `/var/lib/sealtap-move` (root, mode
0700). `state.json` in it is the mark file. It has a list of every file,
link and folder of units that the move changes, each with what is there
before and after the change: kind, mode, group and SHA-256, or the target of
a link. The folder `kept` holds a copy of each such file: of the old one,
and of the new one. The mark file holds no line of a unit: a unit can hold a
proxy with a password. So the settings of the unit are in it as SHA-256 too.

Before each step, the move writes the changes so far to the disks: one
`syncfs(2)` for each file system that it uses, which reports a disk that did
not take a change (`sync(2)` does not). `usermod` and `systemctl` do not
sync each folder that they change, and `/var` can be another file system
than `/etc`. Then it writes the name of the step into the mark file, and
syncs it: a file with a new name, then a rename. `--back` does the same. So
the mark says where each change is: the steps before it are done, the steps
after it did not begin, and only its own step can be half done. A run that
goes on can begin with a step before the mark, only to start the broker again:
at `program` it starts sealtap once more, and at `keep` of `--back` it starts
nodkey. The mark stays where it is then. In the direction of a run it never
goes back, because no file goes back either.

| phase in `state.json` | what it means | `setup move` | `--back` |
|---|---|---|---|
| no folder | the move did not begin | begins | refused: nothing to undo |
| `move`, with a step | the move began, and stopped at that step | goes on | undoes it |
| `moved` | the move is done | says so | undoes it |
| `back`, with a step | a way back began, and stopped at that step | goes to sealtap again; refused at the last step `keep`, which only removes the folder | goes on |

**The steps on a broker host.** The old broker runs until step 2. From
there to the end of step 8, no broker runs, and every request is refused.

| step | what it does | what `--back` does |
|---|---|---|
| 1 `keep` | puts a copy of each old file and of each new file into `kept`, and reads each copy again | removes the folder `/var/lib/sealtap-move` |
| 2 `stop` | stops `nodkey.service`, waits until it is off, and disables it | enables and starts `nodkey.service`, if it was so |
| 3 `mask` | puts a link to `/dev/null` in place of `nodkey.service`, in one rename (as `systemctl mask`), takes its drop-ins away, puts a guard there (below), and makes systemd read its units again. It then sees that no process of the broker's user is left | takes the guard away, and puts the drop-ins back, then the unit file |
| 4 `audit` | syncs the journal and checks the audit log again. Now each entry must have an anchor, also the last one | nothing |
| 5 `folders` | renames `/var/lib/nodkey` to `/var/lib/sealtap`, and `/etc/nodkey` to `/etc/sealtap`, each in one rename, and leaves the links `nodkey -> sealtap` | removes the links, only if they are these links, and renames the folders back |
| 6 `user` | `usermod --login sealtap --home /var/lib/sealtap nodkey` and `groupmod --new-name sealtap nodkey`. The user ID and the group ID stay, so each file keeps its owner | the same the other way, with the old home directory |
| 7 `unit` | writes the drop-ins, then `sealtap.service`, with the new names, and makes systemd read them | removes `sealtap.service`, then its drop-ins |
| 8 `start` | enables and starts `sealtap.service`, only if the old unit was enabled and active, or if a person started the new one. It waits until the broker is ready, and then checks the audit log with the journal of both units | stops and disables `sealtap.service`, and waits until it is off |
| 9 `program` | puts a link to `sealtap` in place of `/usr/local/bin/nodkey`, and moves the unit of the Ansible role in `/etc/systemd/user` | puts the kept program and the kept user unit back |

At the end, the phase is `moved`. `--back` does the last begun step first,
and then the ones before it.

The move has four rules.

**Rule 1: after a stop, the same command goes on.** A stop is a kill at any
point, a restart, a power cut, a full disk, or a `systemctl` or a `usermod`
that fails. Nobody has to repair anything after it: the same command
finishes, and the other one goes the other way. This also holds when that run
stops too, in the same direction or in the other one. No check refuses a state
that the move itself can leave, but for two. At the last step of `--back`, the
copies can be gone, so `--back` must finish first. And when the firewall rules
are not loaded after a power cut, a person loads them first (below, "The
firewall in the move"). Two of these states need more than "do what is left":

- Between the rename of a folder and its link, `/etc/nodkey` leads nowhere,
  and `broker.toml` names files with this path. So the config is checked only
  when the links are there again, and always before a start.
- `usermod` writes `/etc/passwd`, `/etc/shadow`, `/etc/group` and
  `/etc/gshadow` one after the other, and `groupmod` the last two. When one
  stops in between, it leaves its lock files, and does not go on: it says
  that the name does not exist (measured on Debian 12 and 13, and on Ubuntu
  24.04 and 26.04, 2026-12-26). The move takes the lock of
  `/etc/.pwd.lock` first, which each such program holds while it works. With
  it, any other lock file is an old one, and it removes them. Then it gives
  the file that is ahead its old name back, with the same program, and
  begins the rename again. This works from each of the 16 mixes of the four
  files that a power cut can leave (measured on the same four systems).

One thing needs the person: a power cut can also take the last lines of the
journal, and then nothing proves the entries that had them. The error says how
to look at the gap, and how to accept it with `--accept-open`. This also works
when a move goes on. The mark file keeps each head, so a second gap needs only
its own. A new head must pass the check before it gets into the mark file:
else a wrong one would stop each later run.

**Rule 2: what a person changed is refused, and stays.** Before its first
change, each run looks at everything that the steps which are left need, and
at every entry of the list in the mark file. A file, a link or a folder that
is not exactly as the move found it or left it is a refusal: another
content, mode, owner or group, a link in place of a file, a file that is
gone, or a new file in the folder of the drop-ins. The same for a folder that
is there twice, a mount in a folder, another `audit_log` in the config, an
audit log that cannot be read, a user or a group with another ID, a link
in `*.target.wants` that `[Install]` does not name, or a new drop-in for each
service of the machine. The refusal comes while the broker still runs, so
nothing stops. It names each thing and the commands that put it right, and
changes nothing. The move never merges an edit into another file, and never
takes one away: the person puts the edit aside, and writes it again after the
move. `--check` shows the same for both ways. Right before each change, the
move looks once more at the one file that it replaces. So what the move makes
gets exactly the owner, the group and the mode that it looks for later, also
in a folder that gives new files its own group or an access control list.

**Rule 3: with no broker, there is always a way out.** When the start of a
broker fails, the person has to repair its unit, such as a drop-in that
names a file which is gone. So a run that begins with a start takes changed
files of the unit that is to start, and other drop-ins of it in any folder
of systemd, as long as nothing gets weaker: only root can change these
files, systemd has read them, and it shows the same value as before the move
for each setting that protects the broker (the list is `sandboxSettings` in
`internal/setup/moveunit_linux.go`; the commands count with what stands
before the path, such as `+` for root). Only the settings of the environment
can have other values, and a list such as `SupplementaryGroups=` or
`ExecStartPre=` can have less in it. No credential can become a plain one:
the files of the unit can name no other credential in `LoadCredential=`,
`SetCredential=` or `ImportCredential=` than before the move. The run says
that the files differ, and leaves them as they are. There is no option that
skips a check: to run the same command again after the repair is the way to
say "I looked at it". When all but the start of nodkey is undone, and only its
unit stands in the way, the text also says how to start it by hand, and that
the way back is done then.

**Rule 4: the look right before each start.** The move starts a broker, of
sealtap or of nodkey, only after one function (`mayStart`), also on a retry. It
runs before the unit is enabled, and again between that and the start. It
checks:

- the other broker is off, and nothing can start `nodkey.service` next to
  `sealtap.service`;
- the files of the unit are as the move wrote them or found them (or rule 3);
- systemd has read them, and has no other drop-in for the unit than before,
  also none from another folder;
- systemd shows each setting that protects the broker as before the move,
  with only the names changed. Another version of systemd has other settings
  and other defaults, and shows them in another way. So after an update of
  systemd, the files count, byte for byte, and changed files are refused. The
  mark file has the SHA-256 of each drop-in from another folder for this. Only
  those in `/usr/lib/systemd/system/service.d` can differ: they come with
  systemd. An update of libseccomp can change `SystemCallFilter=` too, with the
  same files and the same systemd. That is refused, and the text says to put
  the old version of the package back;
- the config loads, each file that it names passes its checks, and it names
  the same audit log;
- when the setup made firewall rules for the port, they are loaded, and
  `sealtap.service` waits for `nodkey-firewall.service` when that unit is there
  (below, "The firewall in the move").

These checks look at files, not at a process. A broker that runs already, from
a run that stopped or from a person, can have begun with other files: nothing
shows that afterwards. So the move stops it when all checks pass, and starts
it again after them. This costs a few seconds, and needs no clock. The process
does not prove enough by itself: `/proc` shows only a part of the sandbox.

After the start, the broker is ready when its status file (section 14,
"Reload") has the process ID of the unit, this process runs the program of
that side, and it has loaded the config with the SHA-256 that was checked.
The move waits 2 minutes, and 10 minutes for a broker that still is the first
process since the start: it is only slow. When the unit fails, does not get
ready, or has another config, the move stops and disables it: else systemd
would start it later (`Restart=`), with files that nobody has looked at since.

The files of the unit hold two things that the look at systemd leaves out:
the encrypted credentials, as systemd 255 and 257 show them as
`[unprintable]`, and the limits of memory and tasks, which depend on the
machine.

**Why never two brokers.** Before step 3, there is no `sealtap.service`.
From step 3 on, the old unit is a link to `/dev/null`: systemd starts it
neither at boot nor by hand. The new unit is written only in step 7, when
the folders and the user have their new names. So after a stop between
step 3 and step 7, no broker starts, also after a reboot. Every request
is refused, and nothing is lost. The example unit has
`Conflicts=nodkey.service` and `After=nodkey.service` too.

Something can put the old unit file back, such as an old Ansible role, and
make a new user `nodkey` with another ID. systemd then stops
`sealtap.service` for it. The old unit does not start: with the mask, the
move leaves the guard `/etc/systemd/system/nodkey.service.d/sealtap-move.conf`.
It has one setting, `ConditionPathIsSymbolicLink=!/var/lib/nodkey`: no start
while the old name is a link to the live files. Without it, it depends on
systemd (measured 2026-12-26): 252, 257 and 259 (Debian 12 and 13, Ubuntu
26.04) refuse a link for `StateDirectory=`, and 255 (Ubuntu 24.04) follows
it, gives the live files to the new user, and runs the old broker on them.
So no broker runs until a person starts `sealtap.service` again.
`sealtap doctor broker` says that the old unit is there again, how to take it
away, and to start sealtap. The last guard is the lock on the audit log
(section 9): both names of the folder lead to the same file.

**The unit with the new names.** The move changes only the names, and only
at these places: the paths `/usr/local/bin/nodkey`, `/etc/nodkey` and
`/var/lib/nodkey`, also with `%E` or `%S` for the folder, and what is below
them (`/etc/nodkey+proxy` is another file); `User=`, `Group=` and
`SupplementaryGroups=`; the names in `StateDirectory=` and
`ConfigurationDirectory=`; `Description=`, `Documentation=` and comments. It
adds the lines about `nodkey.service` and `nodkey-firewall.service`. Every
other line, such as
`MemoryMax=`, a proxy or a sandbox setting, stays byte for byte, in the same
order, in the same drop-in, with the same owner and mode. The unit of 0.15.x
becomes exactly the example unit of sealtap. The move names each setting that
still has the old name (never its value). The drop-ins are there before the
unit file, so systemd never sees the unit without them.

**What stays.** The user ID, the content of `/etc/nodkey` and
`/var/lib/nodkey` with owners and modes, `broker.toml` byte for byte (the
broker follows a folder link of root, section 14), the TLS key and so the
pin, each encrypted credential (it is bound to its name, not to the unit or
the path), the audit log and its chain, the standing and the scheduled
grants (section 8, "Grants after a restart"), and a pause. The short
grants end, as at each restart.

**The firewall in the move.** `nodkey setup broker` of 0.15.x could make the
file `/etc/nodkey/firewall.nft`, the unit `nodkey-firewall.service`, which
loads it at boot, and the loaded table `inet nodkey`. All three stay, with
these names, in both ways. The move never loads, unloads or replaces a rule,
so there is no moment without the rules. The file moves with its folder, and
the unit finds it through the link `/etc/nodkey`.

- **At boot, the broker waits for the rules.** The old unit has only
  `Before=nodkey.service`, and `sysinit.target` does not wait for it
  (`DefaultDependencies=no`). So `sealtap.service` has
  `After=nodkey-firewall.service`: for systemd, this is the same order from the
  other side, and both starts are in one transaction at boot. It waits also for
  a start that fails, as before, and does nothing on a host without that unit.
  A person can repair `sealtap.service` after a start that failed. So right
  before each start, the move asks systemd whether the order is there, when the
  old unit is. After `--back`, `Before=nodkey.service` counts again.
- **No broker starts without the rules.** When the file of the rules is there,
  by its old or its new path, one of the tables `inet nodkey` and `inet
  sealtap` must be loaded. `nft` that is missing or that fails counts as not
  loaded: the refusal then says how to see the error, and not to load the file.
  The file must also be a plain file, because a link can lead nowhere after the
  rename. The move and `--back` ask this before their first change, also in a
  run that goes on, and right before each start of a broker. They remember
  nothing about earlier runs. So the one question covers a power cut between
  the rename of `/etc/nodkey` and its link, after which the old unit does not
  find its file at boot, and rules that go away in the middle. The refusal
  names the parts of docs/setup.md section 9 that say how to check the file and
  load it, and what to do when nobody wants the rules any more. A host without
  the file needs no `nft`, and a config with a loopback address needs no rules.
- **The move does not compare the rules with the config.** It changes neither.
  When a person wrote another `listen`, a start by the move is as any restart
  of the broker: `sealtap setup broker --check` compares them.
- **`--back` refuses when something loads the rules from `/etc/sealtap` at
  boot**, because this folder is gone after it: any `sealtap-firewall.service`
  that systemd finds, and an enabled `nftables.service` that names
  `/etc/sealtap/`, in its `ExecStart=` or in the file that it loads with `-f` or
  `--file`, or whose file cannot be found or read. A person made that after the
  move. docs/setup.md section 13 says how to give it the old names first. The
  table can keep the name `inet sealtap`.

`--check`, the move and `--back` print one line about the firewall that stays:
what is there, and the command that checks it.

**What the move refuses, on a broker host.** Besides rule 2, each one before
it changes anything:

- systemd does not run, `usermod` or `groupmod` is not there, or an account
  tool has its lock (such as `/etc/passwd.lock`);
- `/usr/local/bin/sealtap` is not there, not only root can change it, or
  it has another version than the one that runs;
- `/usr/local/bin/nodkey` is not 0.15.x, or not only root can change it.
  The newest `broker_started` entry of the audit log must be of 0.15.x too:
  a broker before that wrote no entry that a rebuilt grant needs;
- the audit log does not pass `sealtap audit verify` with the whole
  journal of `nodkey.service`, or the journal has no anchor of it;
- a pullgate instance whose config names nodkey is not paused, an apply is
  in progress, or a `pullgate-old` or `pullgate-new` copy waits in
  `/etc/nodkey`. The move holds the lock of the applies until it ends;
- `/etc/sealtap`, `/var/lib/sealtap`, `sealtap.service`, its drop-ins, the
  user or the group `sealtap` is there already. The same for a file or folder
  of `sealtap.service` in another unit folder, such as
  `/run/systemd/system/sealtap.service.d`;
- a folder `nodkey.service.wants`, `.requires` or `.upholds` is there, or
  another unit has a link to `nodkey.service` that `[Install]` does not name:
  the move would lose them. The person writes them into a drop-in, or makes
  the link again after the move. `--back` looks in the same way at
  `sealtap.service`;
- the name in `User=`, `Group=`, `SupplementaryGroups=`, `StateDirectory=` or
  `ConfigurationDirectory=` is in a form that the move does not change, such
  as a value that goes on in the next line: the unit would have half of its
  names changed;
- `/etc/nodkey` or `/var/lib/nodkey` is a link, has another file system
  than its parent, or a mount in it; it has another owner than root (or
  the broker's user), or a mode that lets others in (`/var/lib/nodkey`) or
  write (`/etc/nodkey`). The same for the folders above them;
- the unit is not `/etc/systemd/system/nodkey.service` with drop-ins next
  to it, systemd did not read its newest text, it does not run
  `/usr/local/bin/nodkey broker` with `/etc/nodkey/broker.toml` as the user
  `nodkey`, it is neither enabled nor disabled, or one of its files is a
  link or not only root can change it;
- a file or a folder that the move replaces has an access control list, which
  the new one would not have;
- the folder of its drop-ins has so many files that the mark file would be
  too large;
- the config does not load in this sealtap, or a file that it names does
  not pass its checks: the new broker would not start. The same for a
  config that names `/run/credentials/nodkey.service` itself and not
  `${CREDENTIALS_DIRECTORY}`: the new unit has another folder. And for one that
  names a file with `~/`: that is the home directory of the broker's user,
  which the move changes;
- the user or the group is not in `/etc/passwd` and `/etc/group`, or a
  process of the user runs outside the unit: `usermod` would stop;
- both `nodkey-ssh-agent.service` and `sealtap-ssh-agent.service` are in
  `/etc/systemd/user`.

When a step finds something that was not so at the checks, it stops with an
error, and changes nothing of it. The error says when no broker runs.

`--back` also refuses when `broker.toml` names `/etc/sealtap` or
`/var/lib/sealtap`: nodkey would not find them. The same for a firewall that
loads its rules from there at boot (above). The same when the last
broker that started is a sealtap newer than 0.16.x, and not of the version
that made the move. Grants stay on the way back, as long as sealtap wrote only
entries that 0.15.x knows. The release after 0.15.x adds none. With an entry
that it does not know, all grants end at its start (section 8), so nothing
gets wider. The config is read with the reader of this sealtap, and 0.16.x
knows the same keys as 0.15.x.

**On a client host** there are only the steps `keep` and `program`. Any
version of nodkey is good. The move never writes into a home folder. It
names what it finds there: `~/.config/nodkey`, a user unit
`nodkey-ssh-agent.service`, and the processes that still run the old
program, with the commands for the person.

**While a move is not finished**, or did not begin on a host with a nodkey
broker, `sealtap setup broker` does nothing and names `sealtap setup move`:
it would set up a second broker. `sealtap setup key` does the same. The
`--check` of the setup and `sealtap doctor broker`
show that one step only, as each other fix would be wrong there. The step
says which state it is:

| what is there | what the step says |
|---|---|
| a part of nodkey, and no mark file | look with `sealtap setup move --check`, then move |
| a mark file that this user cannot read | run this as root. The folder of a finished move is only for root too, so nothing more is known |
| a mark file with a format that this version does not know | use the sealtap that began the move |
| the phase `move` or `back` | the step where it stopped, and how to go on or undo it |
| the phase `moved`, or no mark file but `/etc/nodkey` or `/var/lib/nodkey` is the link `sealtap`; and a part of nodkey | this machine was moved, and that part is there again: how to take it away, and to start sealtap. The folders of sealtap are the live ones, also when the person has removed `/var/lib/sealtap-move` |

No text of these commands tells a person to remove `/etc/sealtap` or
`/var/lib/sealtap`. When an audit log is there, `--check` says to keep both
folders and to find out which broker the clients use.

**Nothing else moves a host.** The Ansible role and the pullgate recipe of
sealtap (section 18) have no copy of these steps. Both look for nodkey
before any change, and stop with a fix on a host that is not moved, or not
to the end. The role runs `sealtap setup move --check` and then the move
only with the setting `sealtap_move`, which is not a key of its data file. The
recipe never runs the move. So no commit, no tap and no timer moves a host by
accident: the move stops the broker and ends the short grants, and a person
must be there when it cannot go on. For a host with pullgate, the
recipe has `move-host.sh`, which root starts by hand (docs/setup.md section
13). It has no logic of its own for the move: it checks pullgate, gets the
checked files, pauses both instances, runs the move, and gives both instances
the new recipe with one `pullgate bootstrap --add --replace-config`. Each step
can run again.

- `pullgate recipe fetch` checks the SHA-256 and the attestation of the recipe
  before the script is on the host. The script runs only in that folder, and
  only when each file there still has the SHA-256 of pullgate's record. Its
  version is the one of the folder.
- `pullgate bootstrap` gets the recipe again. So the first step, and `--check`,
  run `pullgate recipe fetch` too: a missing `gh` stops the script before the
  move, and not after it. In the middle of a move it leaves this out, because
  the broker comes first.
- It finds the instances by the records of pullgate, `/etc/pullgate/NAME.recipe`,
  which say the project and the kind. It stops when it finds none, two of
  one kind, an instance that names nodkey but has no record, or one that a
  pullgate manager owns. A person can give the names. Then it stops when one
  is left out, unless another one of its kind is there: the last line says
  never to resume that one, because it still has the recipe of nodkey. When
  both kinds are given, an instance with no record is none of them, and
  `sealtap setup move` refuses as long as it is active.
- systemd runs it, as the unit `sealtap-move-host`, so it goes on when the
  connection of the person ends. The same command shows its lines then, also
  when two persons start it at once: a lock lets one start at a time.
- `--back` is the way back, in the same order: pause, `sealtap setup move
  --back`, the recipe of nodkey, resume. The version of nodkey is the one in
  the state of the move, or the installed one when nothing is left to undo.
  It goes on from each point where the move, the way back or a person
  stopped: it leaves out the move when nothing is left to undo, and the
  bootstrap of an instance that still has the recipe of nodkey.
  It gets the recipe of nodkey before it pauses anything. It says first what
  the two repos need. A path in `broker.toml` that nodkey does not have stops
  `sealtap setup move --back` before it stops sealtap, and then the script
  resumes the instances.
- `pullgate bootstrap` writes `mode = "ask"`. So an instance with another mode
  stops the script in the first step: one that is `off` would be on at the end.
- It says `DONE` or `READY` only when the broker of this host runs. It does
  not begin when nodkey is off, because `sealtap setup move` leaves sealtap
  off then. In the same way, `sealtap setup move --back` leaves nodkey off when
  it was off before the move. When sealtap ran, `--back` of the script
  starts nodkey after that.
- It never resumes an instance while the recipe of the instance is not the
  one of the broker of this host. It does not tell a person to do it either,
  but to pause it again at once, which ends the state "broken".
- `--check` does the same checks and runs `sealtap setup move --check`. It
  changes nothing: when this version of sealtap is not installed yet, a
  checked copy in a folder of root does it, which goes away. Two refusals of
  that command are no fault here, because the script does this work itself:
  this sealtap is not installed, and its own instances are not paused.

`sealtap update` refuses in the middle of a move, so that one version does
the whole move; `install.sh` by hand still works, for a release that fixes
the move itself. All of them work as before when the move is done.

## 16. Implementation rules

- No secret value in any log, error text, audit entry or Telegram message.
- The broker runs store programs by absolute path, with no shell, with only
  the environment they need (tokens and the `bw` session go in environment
  variables, never in arguments), with a timeout and a cap on output size.
  Their output is never logged. The details are below.
- `bw` keeps a local copy of the vault. The broker runs `bw sync --force`
  before each fetch, so a changed or removed item is not handed out from an
  old copy.
- `bws` and `bw` write state files in their home directory. Each store gets
  its own home directory, `NAME` in the store directory, such as
  `/var/lib/sealtap/stores/vault`. The store directory is `stores` in the
  directory of the audit log, which is the broker's state directory. It
  has mode `0700` and is owned by the broker user, so only that user can
  write to it (section 14). The broker makes it if it is missing; the
  example systemd unit makes it too (`StateDirectory=`).
- Limits on every input: request size (2 MiB, see section 10), number of
  secrets per request (32), field lengths. JSON decoding rejects unknown
  and repeated keys, and missing and `null` fields.
- The broker turns off core dumps and marks itself not dumpable
  (`PR_SET_DUMPABLE`). For core dumps, it sets its own soft and hard
  `RLIMIT_CORE` to 1 at start, and the example systemd unit sets
  `LimitCORE=1`. The store programs inherit this limit, and cannot raise
  it above the hard limit; Go's `os/exec` cannot set a limit for one
  child. If a store program crashes, a core handler such as
  systemd-coredump would write the program's environment, with the token
  or the session key, into the journal. With a limit of exactly 1 and a
  pipe (`|`) or file `core_pattern`, such as the default of systemd, the
  kernel calls no core handler and writes no core file. A limit of 0 does
  not stop a core handler, and a socket `core_pattern` (`@`) does not look
  at the limit at all. So keep a pipe or file `core_pattern` on the broker
  host. The broker reads both settings back, and does not start if it
  cannot make them. A hard limit of 0 is such a case, because the soft
  limit cannot be higher than the hard limit.
- `sealtap run` and `sealtap agent-browser-plugin` mark themselves not
  dumpable (`PR_SET_DUMPABLE` 0) before they ask. For `sealtap run`, this is
  before it sends its request, so it writes no core dump while it holds the values,
  also when the agent sets `GOTRACEBACK`, and other processes of the user
  cannot read its memory. `execve` makes the command dumpable again. It
  does not change `RLIMIT_CORE`, which the command would inherit. When it
  masks the output, sealtap stays not dumpable while the command runs, as it holds
  the values to mask. macOS has no such mark; section 22.3 says what sealtap
  does there.
- Time limits use Go's monotonic clock, so setting the wall clock does not
  move them. The monotonic clock stops while the host sleeps (suspend), so
  a request and a grant also end when the wall clock reaches their end:
  they end at whichever clock gets there first. A grant from 11:55 for 15
  minutes ends at 12:10 on the wall clock, also if the host slept from
  12:00 to 20:00. A request whose end the wall clock has passed takes no
  answer.
- A systemd unit with sandbox settings ships as an example:
  [contrib/systemd/sealtap.service](contrib/systemd/sealtap.service). Its
  sandbox must let `bw` run: Node.js needs memory that is both writable
  and executable, so the unit must not set `MemoryDenyWriteExecute=yes`
  when it has a `bw` store. It must not set `PrivateUsers=yes` either:
  then the credentials and the config, owned by root, would look owned
  by `nobody`, and the broker would refuse them. The unit has one
  `LoadCredentialEncrypted=` line for each key, token and password file
  (section 11), and sets `StateDirectory=` (the audit log and the store
  directory, mode `0700`), `UMask=0077`, `LimitCORE=1`, `MemoryMax=`,
  `MemorySwapMax=0` and `MemoryZSwapMax=0` (no swap, section 11;
  `MemoryZSwapMax=` needs systemd 253 or newer, an older one ignores it
  with a warning, and `MemorySwapMax=0` alone is enough),
  `TimeoutStopSec=90s`, `RestartPreventExitStatus=64 76 77` (section 15)
  and `LogRateLimitIntervalSec=0`, so that journald never drops an anchor
  of the audit log. `Conflicts=nodkey.service` and `After=nodkey.service`
  keep a broker of nodkey, the name up to 0.15.x, from running next to this
  one: systemd stops one, waits until it is off, and starts the other
  (section 15, "The move from nodkey"). `Conflicts=` alone has no order.
  `After=nodkey-firewall.service` is for the firewall unit that such a host can
  still have.
- Swap and hibernation write memory to disk, and the broker's memory
  holds keys, tokens and, for a moment, secret values. So the broker host
  uses encrypted swap or none, and no hibernation (section 11).

A `1password` store runs no program. The rules for it are in
[The 1password store](#the-1password-store), below the rules for the
programs. So is the one for [The infisical store](#the-infisical-store).

### Store programs

The broker runs `bws` and `bw` like this (`internal/store`). The same
rules hold for the programs of a `sops` and a `command` store; what is
different is in [The sops and command stores](#the-sops-and-command-stores):

- By the absolute path from the config, with no shell. stdin is
  `/dev/null`, and the working directory is the store's home directory.
  Right before each run, the program must pass the checks of the start
  (section 14), also after a reload that was refused. Only root or the
  broker's user can swap it between this check and the run.
- With only these environment variables: `HOME` (the store's own home
  directory), and `BWS_ACCESS_TOKEN` for `bws`, or `PATH` and
  `BW_SESSION` for `bw`. `PATH` is `/usr/local/bin:/usr/bin:/bin`, so that
  a bw from npm, a script that starts with `#!/usr/bin/env node`, finds
  `node`. The broker checks these directories and the `node` in them at
  start and before each run (section 14). bws
  gets no `PATH`: it starts no other program. Nothing comes from the
  broker's own environment. So a variable such as `NODE_OPTIONS`, `LD_PRELOAD` or
  `BW_CLEANEXIT` (which makes bw exit with 0 after an error) cannot change
  what the program does. Neither can a proxy setting (`HTTPS_PROXY`) or
  extra CA certificates for bw (`NODE_EXTRA_CA_CERTS`): version 1 does not
  support them.
- The arguments are fixed words, the item's UUID and the path of the
  password file, never a token, a password or a session key. The broker
  checks again that the ID is a UUID, so it never starts with `-`.
- In a process group of its own. Each run has a time limit of 30 seconds.
  The output counts too: a value that comes after the limit is refused.
  When the time is up, when the request ends (for example, the client
  hangs up), or when the program writes more than 1 MiB to stdout or
  64 KiB to stderr, the broker kills the whole process group, and the run
  fails. After each run, the broker kills the group again, in case the
  program left a process behind. If such a process keeps the output open
  for 2 seconds after the program ended, the run fails too. If the broker
  ends during a run, for example in a crash, the kernel kills the program
  (`Pdeathsig`).
- At most 4 runs of `bws` at the same time for one store, and one run of
  `bw` (section 11).
- The broker reads stdout, never stderr, and logs neither. An error names
  the store and the step, and gives a fixed reason and the exit code, such
  as `store "vault": bw sync: the program failed (exit code 1)`. It ends
  with a fixed hint for the kind of store. For `bw`: `; to check the login,
  run as the broker's user: env -i -C HOME HOME=HOME PATH=PATH PROGRAM
  status; never bw unlock, lock or logout`, with the path of the program,
  of its home and the fixed PATH of bw. It is the check of the setup guide,
  and it shows no secret. Unlock, lock and logout would end the session of
  the broker. For `bws`: `; to check the setup, see section 5 of
  docs/setup.md; the token goes in the environment, never in an argument`.
  The hint holds no argument and no output of the program, so T18 holds.
  Any error means deny.
- The broker clears the output, the token and the session key in its
  memory when it no longer needs them. This is best effort: Go strings,
  such as the environment variable for a run, and buffers of the operating
  system are not cleared.
- bws keeps its login state in `.config/bws/state/` and its config in
  `.config/bws/config` in its home directory. For Bitwarden's EU cloud or
  your own server, run `bws config server-base URL` with that home, as for
  bw in section 11. bw keeps its copy of the vault and its login in
  `.config/Bitwarden CLI/data.json`. But if a directory named `bw-data`
  is next to bw's executable, bw keeps its state there and ignores
  `HOME`; so the broker refuses to start then (section 14).

What the broker runs, and what it reads. We checked this in the source of
bws 2.1.0 and bw 2026.9.1 on 2026-10-14
([bws](https://github.com/bitwarden/sdk-sm/tree/bws-v2.1.0/crates/bws),
[bw](https://github.com/bitwarden/clients/tree/cli-v2026.9.1/apps/cli)):

| when | command | what the broker reads |
|---|---|---|
| a `bws` fetch | `bws secret get ID --output json --color no` | stdout: one JSON object with `id`, `organizationId`, `projectId`, `key`, `value`, `note`, `creationDate` and `revisionDate`. The broker reads only `id` and `value`. |
| a project secret, first (section 14, "Projects") | `bws secret list PROJECT --output json --color no` | stdout: one JSON array of such objects, with the values of all secrets of the project. The broker reads only `id`, `key` and `projectId` of each, and clears the whole answer. `PROJECT` must be a UUID. |
| a project secret, then | `bws secret get ID --output json --color no` | as a `bws` fetch, and also `key` and `projectId`: they must be the key and the project of the list, else the request is denied. |
| a `bw` unlock | `bw unlock --passwordfile FILE --raw --nointeraction` | stdout: only the session key, in base64. |
| a `bw` fetch, first | `bw sync --force --nointeraction` | only the exit code. |
| a `bw` fetch, then | `bw get item ID --nointeraction` | stdout: one JSON object, the item. The broker reads only `id`, `login.password`, `deletedDate` and `archivedDate`. |
| a website login (section 21) | `bw list items --collectionid ID --nointeraction`, and `bw get item ID --nointeraction` | see section 21.9. |
| after a `bw` step failed | `bw status --nointeraction` | stdout: one JSON object. The broker reads only `status`: `unauthenticated` (logged out), `locked` (the session key does not work) or `unlocked`. |

- Both programs write errors to stderr and exit with 1; `bws` exits with
  2 on wrong usage. bw writes no newline at the end when stdout is not a
  terminal. `--nointeraction` makes bw fail instead of asking for the
  password when the vault is locked.
- An answer must be exactly one JSON object in valid UTF-8, with only
  whitespace around it. A key may be in an object only once, and keys
  must match exactly: `Value` is not `value`. A lone surrogate escape is
  refused. Other fields are skipped, so a newer version with more fields
  still works. Any other answer is refused, and the request is denied.
- `id` must be the asked ID, in upper or lower case. An answer without
  it, or for another item, is refused.
- The answer of `bws secret list` is one JSON array, not one object, with
  the same rules for each element. Each must have a UUID `id`, a `key`
  and the `projectId` of the asked project, else the whole answer is
  refused. A secret whose `key` breaks the name rule is skipped, and its
  key is never kept or shown. The answer is capped at 1 MiB, as every
  answer: a project too big for that is refused.
- A value that is missing, `null` or empty is refused. So is a value with
  a NUL byte: the environment of a command cannot hold it. So is an item
  that is not a login item, an item in the trash (`deletedDate` is not
  `null`) and an archived item (`archivedDate` is not `null`). bw 2026.9.1
  leaves both dates out of a normal item.
- bws exits with 0 and prints nothing when the token belongs to no
  organization. That is refused too.
- Other fields can hold secrets too, such as `note` for bws, and `notes`,
  `fields`, `passwordHistory` and `login.totp` for bw. The broker skips
  them without keeping them, and clears the whole answer after reading it.
- Without `--force`, bw downloads the vault only when the server's
  revision date of the account is later than bw's last sync, and bw takes
  the time of each sync from the broker's clock. With that clock ahead, bw
  would not download again, and a changed, trashed or archived item would
  still be handed out. `--force` downloads the whole vault each time. That
  is more traffic, but the account holds only the items that sealtap may
  hand out (section 11).

### The sops and command stores

Issue #26. Both run a program with the rules above: its absolute path, no
shell, stdin `/dev/null`, its own home directory and process group, 30
seconds, 1 MiB of stdout and 64 KiB of stderr, at most 4 runs at a time for
one store, and never a word of its output in an error or a log. The program
gets no `PATH`, as `bws`. The error of a failed run ends with `; to check
the setup, see section 5 of docs/setup.md`: a hint to run the program by
hand would print the secret.

```toml
[store.files]                        # one file that sops encrypted to an age key
type = "sops"
program = "/usr/local/bin/sops"
file = "/etc/sealtap/secrets.enc.yaml"
age_key_file = "${CREDENTIALS_DIRECTORY}/sops-age-key"

[store.tool]                         # any program that prints one secret
type = "command"
program = "/usr/local/bin/get-secret"
args = ["show", "{id}"]              # optional; default ["{id}"]; {id} is the id of the secret
token_file = "${CREDENTIALS_DIRECTORY}/tool-token" # optional, with token_env
token_env = "TOOL_TOKEN"             # the variable in which the program gets the token

[secret.db-password]
store = "files"
key = "db/password"                 # the place of the value in the file
access = ["laptop"]

[secret.tool-secret]
store = "tool"
id = "infra/db"                     # what the program gets in place of {id}
access = ["laptop"]
```

**sops** (`internal/store/sops.go`). For each fetch the broker runs
`sops decrypt --output-type json FILE`, with `HOME` and
`SOPS_AGE_KEY_FILE=PATH`. We checked this with sops 3.13.3 on 2026-12-26;
`sops decrypt` needs sops 3.9 or newer.

- The answer is one strict JSON object, as for `bws`, with every value of
  the file. The broker reads only the text at `key`, skips the others and
  clears the whole answer. It does not use `--extract KEY`: sops then prints
  a part of the file, or a number, in a form that sealtap cannot tell from a
  text.
- **Only UTF-8 text.** In JSON, sops writes U+FFFD in place of a byte that
  is not UTF-8, so sealtap could not see that a value changed. So a value
  with U+FFFD in it is refused. Store binary data as base64 text.
- The value must be a text. A number, `true`, a list or a whole part of
  the file is refused: write a number in quotes. sops picks the format from
  the end of the name of the file (`.yaml`, `.json`, `.env`, `.ini`). For
  another file, the whole content is the key `data`.
- sops checks the MAC of the file, so a file that was changed without the
  key is refused.
- The broker checks both files at start and before each run: the key file
  as a token file, and the encrypted file as `known_hosts` (anyone may read
  it, but only root or the broker's user may change it).
- Only age is supported. sops can also ask a key service that the file
  names, but it gets no login for one here, and gpg is not found with no
  `PATH`.

**command** (`internal/store/command.go`). For each fetch the broker runs
`program` with `args`, and the `id` of the secret in place of `{id}`. The
environment is `HOME`, and the token in `token_env` if there is one.

- The value is stdout, without one line break at the end (`\n` or
  `\r\n`). An empty value and one with a NUL byte are refused, and so is
  any exit code that is not 0.
- The broker cannot check that the answer is the secret of that `id`, as it
  does for `bws`: the program decides. The owner picks a program that fails
  when it does not find the secret.
- The `id` can change with the config, also from a config repo (section 18).
  So the program must take it only as the name of a secret. With a program
  such as `cat`, an `id` can name every file that the broker can read, and
  with `curl --form`, `x=@FILE` sends a file.
- With no `PATH`, a script must call other programs by their absolute path.
  The broker checks the file of `program`, not the interpreter of a script
  or the programs that it calls.

The names work as for `bws`: a request, a message, the audit log and
`doctor` use the name of the `[secret.*]` section. `config-diff` shows the
program, the arguments, the file and the key or `id` in full. They are
names, not secrets. A grant that is opened again after a restart (section
8) needs the same `file` and `key`, or for a `command` store the same store
section, `program`, `args`, `token_file`, `token_env` and `id`: the `id` alone
does not say which account it is in.

Two sections that reach one value share the checks of "never" and `strong`
rules: the same `file` and `key`, or the same `program` and `id`. An `id`
counts there without a `/` at its start and in lower case: many programs
take `/prod/db`, `Prod/DB` and `prod/db` as one name. The program, a grant and
`config-diff` have the `id` as it is in the config.

sealtap cannot know more. Two files or two programs can hold one secret, and
one program can have two names for it, such as a name and a UUID. Then the
owner must mark both: `strong` on each of the sections, and `ask = "never"`
on at most one of them. And the token of a `command` store can choose the
account, so that one `id` is two secrets. When this token comes from a config
repo, a commit can put a copy of one token in place of another one (section
18): set `credential_signers`, or keep the token out of the repo
(THREAT-MODEL.md T56).

Two `sops` files can also become one after the owner wrote the config, with a
link or with a copy:

- **A link.** The broker refuses two `sops` stores with two paths of one
  file at the start and at a reload. A link that comes later is found at the
  next start or reload.
- **A copy of a credential.** The broker never sees a copy. A commit of a
  config repo can make one of two credentials (section 18): it puts
  `credentials/a.age` in place of `credentials/b.age`, without decrypting it,
  and the question says only that `b` changed. So `file` must not be a
  credential. The file is encrypted, so it needs none.
- **A copy of a file elsewhere.** The recipes of section 18 write no such
  file, so no commit can. Only root or the broker's user can, and what they
  let write there, such as a tool that copies the file from a git repo: then
  who can change that repo can. Before each run, the directories on the way
  to the file must pass the checks of section 14.

### The 1password store

The `1password` store has no program. It calls the 1Password SDK inside
the broker (section 4, `internal/store/onepassword.go`). The rules of the
programs still hold in the same words where they make sense:

- **Login.** At start, the broker reads the token file once and logs in.
  If the login fails, the broker still starts, and the next fetch tries
  again. The client is kept after a login. `Close` clears the token and
  drops the client.
- **A fetch.** The broker passes `ITEM_ID/FIELD`. The store calls
  `Items.Get(vault, item)`, with the vault from the config. It checks that
  the item ID and the vault ID in the answer are the asked ones, and
  refuses an item over 1 MiB (the fields and the notes together).
- **The field.** The store looks for the field by its ID first, and then
  by its title. If two fields have the asked title, the request is denied
  and the error says to name the field by its ID. A value that is empty or
  has a NUL byte is refused, as for `bws` and `bw`.
- **Memory.** The store copies the value and drops the item. Go cannot
  clear the strings that the SDK made, so this is best effort, as for the
  programs.
- **Time limit.** Login and get together have the 30 seconds of the
  stores. The SDK's calls do not stop when a context ends. So `Fetch` stops
  waiting at the time limit and denies, and the hung call keeps its place.
  The SDK runs every call in one core, under one lock, so there is one
  place for all 1password stores together: a hung call cannot be followed
  by an endless row of new ones. While it hangs, every 1password store
  denies at its time limit.
- **Errors.** An error is a fixed text. The text of the SDK is never
  shown or logged, because it can repeat the request or the token (T19).
  The errors are: `ErrOPFailed` ("1Password refused the request, or could
  not be reached": a missing item, a wrong or expired token, and a network
  error all look the same), `ErrRateLimited`, `ErrNoField`,
  `ErrManyFields` and `ErrTooLarge`.
- **Rate limit.** 1Password limits the requests of a service account
  (seen 2026-10-29,
  [rate limits](https://www.1password.dev/service-accounts/rate-limits/)).
  Individual and Families: 1,000 requests a day for the whole account, and
  1,000 reads an hour for each token. Teams: 5,000 a day. Business: 50,000
  a day. When 1Password says the limit is reached, the broker denies the
  request, and the log line says why. It also sends one alert to the phone
  for each store in each hour: "The store NAME reached the rate limit of
  1Password ...". It sends no second alert for the same store within the
  hour.
- **Sandbox.** wazero needs memory that is writable and executable. The
  example unit does not set `MemoryDenyWriteExecute=yes`, which `bw`
  needs off too.

### The infisical store

The `infisical` store has no program. It calls two functions of the
Infisical SDK in the broker (section 4, `internal/store/infisical.go`):

- **Login.** At start, the broker reads the client secret file once and
  logs in with Universal Auth (`POST /api/v1/auth/universal-auth/login`).
  If the login fails, the broker still starts, and the next fetch tries
  again. The access token stays in memory only. The store logs in again 10
  seconds before the TTL of the token ends, or once after a 401 on a kept
  token. A second 401, or a 403, denies. `Close` clears the client secret
  and the token.
- **A fetch.** The store reads one secret by project ID, environment,
  path and name, of the type `shared`, with no imports and no expanded
  references. It checks that the name, environment, project and path in
  the answer are the asked ones. An answer over 1 MiB is refused.
- **The value.** An empty value or a NUL byte is refused, as for the other
  stores. A value with `${` is refused too, so that the tap shows every
  secret that goes out.
- **Time limit.** Login and read together have the 30 seconds of the
  stores, and a call stops when its context ends. At most 4 calls run at
  the same time for one store.
- **Errors.** An error is a fixed text. The text of the SDK and the text
  of the server are never shown or logged (T19). The errors are
  `ErrInfFailed`, `ErrInfLogin`, `ErrInfDenied`, `ErrInfNotFound`,
  `ErrInfTooLarge`, `ErrInfReference` and `ErrInfRateLimited`.
- **Rate limit.** A 429 denies the request. It matches `ErrRateLimited`,
  so the broker sends one alert to the phone for each store in each hour,
  as for 1Password. Limits of the free cloud plan were not measured.

## 17. Testing

- **Unit tests** for each package: config, rules and grants (with a fake
  clock), limits and the queue, audit chain, tamper checks and torn-line
  recovery, session-bind and authentication request parsing, masking, message
  text and escaping, and the Telegram client against a fake Telegram server
  (wrong user, wrong chat, inline message, wrong message, bad button data,
  unknown ID, early tap, late tap, double tap, a tap sent again after a
  restart, a message that someone else edited, with an Approve and a
  Deny on it, also after a flood of forged taps, polling conflict, code
  429 and server errors, and a canary bot token that must not appear in
  any error or log line). The ntfy approver runs against a fake ntfy
  server with tokens made by the test: a wrong value, the value of
  another request or of another button, a late answer, a second answer,
  a replayed answer, an answer that is not in the exact form, a flood of
  bad answers and of long lines, a lost subscription, a server that
  closes each connection at once, no keepalive, a refused token, the
  size of the message and of the body, and a token that must not appear
  in any error or log line. A child process checks the HTTP client with
  `GODEBUG=http2debug=2` and a proxy. The lookup of a newer release runs
  against a fake GitHub server: every kind of answer that is not valid,
  403 and 429, a redirect, a time-out, an answer over 1 MiB, and, in a
  child process, a proxy. The broker's check runs with a fake lookup, a
  fake notice and a fake clock. The SSH checks also use real data:
  from an in-process SSH server and client, and from the OpenSSH client
  and, when it is installed, `sshd`.
- **Fake approver**: a test approver that says yes, no, nothing, or answers
  late, on command. It and a fake clock are in
  `internal/approval/approvaltest`, for the tests of the broker too.
- **Broker tests**: the broker's service runs behind the real transport
  server, over mutual TLS on the loopback address, with the real approval
  core, the fake approver and clock, fake stores in memory, and an audit
  log in memory that refuses what the real one refuses. SSH logins are
  real: an in-process SSH server checks the signatures.
- **Tests of `sealtap broker`**: the command runs in a child process, with
  a config whose files pass every check of section 14, fake store
  programs, and the real Telegram approver. The approver reaches a fake
  Telegram server through a fake HTTPS proxy that answers TLS with a
  certificate of a test CA, so nothing goes to the real Bot API. The
  same server answers for GitHub's API, for the check for a newer
  release, so nothing goes to the real GitHub either. The tests check the
  order of the start and the stop, the exit codes, that core dumps are
  off, a store that does not start, the notice about a newer release,
  and a canary from the request to the fake Telegram server, end to end.
  With `[ntfy]`, the command runs against a fake ntfy server: a press of
  Approve once approves a request, and a refused token stops the broker
  with code 77, without the token in the log.
- **Fake 1Password**: the `1password` store reaches the SDK through a
  small interface, `opItems` (`internal/store/onepassword_test.go`). The
  tests use a fake behind it and check the deny paths: a missing item, an
  item of another vault or with another ID, an item over 1 MiB, a field by
  ID and by title, two fields with one title, a missing field, an empty
  value, a NUL byte, a wrong token, a login that fails and then works, a
  call that hangs past the time limit, and the token file. The broker's
  tests check the rate limit and its one alert an hour. Canary values must
  not appear in any error. No test reaches the real 1Password
  or loads the real WebAssembly core for a request.
- **Fake Infisical**: the tests of the `infisical` store use a fake
  server over HTTPS (`internal/store/infisical_test.go`) and check the deny
  paths: a wrong project, environment, path or name in the answer, a
  missing secret, an empty value, a NUL byte, a `${` value, a refused
  login, an access token that ended, a time-out, an answer that is too
  large or encoded, and the client secret file. A canary test checks that
  the client secret and the access token appear in no log, error or audit
  entry. No test reaches the real Infisical.
- **Fake stores**: the test binary of `internal/store` acts like `bws` or
  `bw` when it runs under that name. It records its arguments and its
  environment, so the tests can check that no token, password or session
  key is ever an argument.
- **End-to-end test** (`test/e2e`): the real programs, with only Telegram
  and the store faked. It builds the `sealtap` binary from the repository,
  with the race detector when the test runs with it.
  - The SSH targets run in one Docker container, built from
    `test/e2e/testdata/sshd`: OpenSSH's `sshd` and git from Debian, on a
    base image pinned by its digest. Each target is an `sshd` of its own,
    with its own throwaway host key: `web-1` (Ed25519), `web-2` (ECDSA),
    `db-1` (RSA) and `web-3` (Ed25519). The broker's `known_hosts` has the
    first three, not `web-3`. The remote users `deploy` and `ops` have the
    public half of the broker's throwaway key `deploy` in their
    `authorized_keys`. Only the broker holds its private half. `deploy`
    has a bare git repository. The container has no capability but those
    that `sshd` needs, no new privileges, limits on its processes and
    memory, and `DisableForwarding yes`. It publishes its ports on
    `127.0.0.1` only, from a network of its own.
  - `sealtap broker`, `sealtap run`, `sealtap ssh-agent`, `sealtap ssh-grant`,
    `ssh` and `git` run on the test machine. The files of the broker and
    the clients are in a private directory that passes every check of
    section 14, with TLS keys from `sealtap keygen`. The store is a fake
    `bws`, a shell script. The broker's Telegram code is the real one: it
    reaches a fake Telegram server through a fake HTTPS proxy and a test
    CA, as in the tests of `sealtap broker`. The test taps "Approve once",
    "Approve 15 min" or "Deny" there. Three clients, `laptop`, `ci` and
    `laptop-old`, have their own keys and home directories.
  - The cases: `sealtap run` passes the secret into a command, which proves
    it with the SHA-256 of the value; after a Deny, the command does not
    run; an SSH login after "Approve once"; an unknown host key is refused
    before any message; after `ssh-grant` for `web-1` and `web-2`, these
    hosts need no tap, and `db-1` and the remote user `ops` still ask;
    `git clone` and `git push` over SSH, where one "Approve 15 min" covers
    the logins after it; the client `laptop-old`, which has every old name
    of section 14 (its files in `~/.config/nodkey`, the socket of nodkey,
    `NODKEY_REASON`, and a link `nodkey` to sealtap), logs in with ssh and
    runs a command with the secret; a denied login, after which the grants of the key
    have ended. Each case also checks what the message shows, what the
    clients print, the entries in the audit log, and that no other
    message goes out. The config has no "never ask" rule, nothing in the
    test makes an alert, and the client and the broker are the same build
    from the source, so no notice about a version goes out either: every
    message must have buttons. The Release check runs the test with two
    releases, also with a nodkey up to 0.15.x on one side
    ([docs/releasing.md](docs/releasing.md), "The checks"): then the test
    expects the exact notice and warning about each version, and no other. A build from the source never asks GitHub
    for a newer release, and the test checks that the broker says so.
    At the end, `sealtap audit verify` checks the whole audit log with every
    anchor of the broker's journal, and a copy of the log with one changed
    entry fails.
  - The root-only test of `internal/client` runs as root in a container
    without a network, with only the capabilities `SETUID` and `SETGID`:
    a process of another user connects to the socket of
    `sealtap ssh-agent`, and the agent refuses it (`SO_PEERCRED`).
  - `TestSetupBroker` runs `sealtap setup broker` and `sealtap setup key` as
    root in a container of its own (`test/e2e/testdata/setup`) with the real
    `systemd-creds`; systemd does not run there. Then a broker loads the SSH
    key that was made there, and `ssh` logs in to a container with it. It
    turns off the swap of the machine, so it runs only in the CI of GitHub.
  - `TestSetupFirewall` runs `sealtap setup broker` on a terminal in such a
    container, which may change its own network, with the real `nft`. Then
    a container with the address of the list reaches the port, and one with
    another address does not. It too runs only in the CI of GitHub.
  - `TestFirewallAtBoot` does the same in a container where systemd is PID
    1, and restarts that container. It shows that `sealtap-firewall.service`
    loads the rules at each start: also with an `nftables.service` that
    removes all rules first, and before the network and the broker start.
    The same for the unit of nodkey, as on a moved host.
    It also shows the cases of docs/setup.md section 9 where the rules go,
    and what the unit and `--check` say about a broken file. systemd needs
    `SYS_ADMIN` and no AppArmor profile there, so this test too runs only
    in the CI of GitHub. All other tests use a fake `nft`.
  - Run it with `go test -race -tags e2e ./test/e2e/...`. It needs
    Docker, OpenSSH's `ssh` 8.9 or newer, and `git`. Once the image and
    the binaries are built, it takes about 10 seconds. The CI job `e2e`
    runs it.
  - Each run of the test has a run ID: its start time and a random part.
    The names and labels of its containers, its network and its image
    hold it, and so does the name of its private directory, in
    `$XDG_RUNTIME_DIR`, or else in the cache directory (`$XDG_CACHE_HOME`,
    or else `~/.cache`). While it runs, the test holds a lock on the file
    `sealtap-e2e-RUNID.lock` in the temporary directory (`$TMPDIR`, or else
    `/tmp`). At the end, it removes everything that it made, and fails if
    something is left. A run that is killed, such as by the `-timeout` of
    `go test` or by Ctrl-C, cannot do that: the kernel stops its programs,
    its containers end on their own after 15 minutes, and the rest stays.
    So each run first removes
    what runs that have ended left: those whose lock file nobody holds,
    and those older than an hour whose lock file it cannot check: it is
    not there, or not a regular file. It never touches a run that holds
    its lock, or anything without a run ID. By hand, when no end-to-end
    test runs:

    ```sh
    docker ps --all --quiet --filter label=sealtap-e2e | xargs -r docker rm --force
    docker network ls --quiet --filter label=sealtap-e2e | xargs -r docker network rm
    docker image ls sealtap-e2e-sshd --format '{{.Repository}}:{{.Tag}}' | xargs -r docker image rm
    rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}"/sealtap-e2e-* "${TMPDIR:-/tmp}"/sealtap-e2e-*.lock
    if [ -n "$XDG_RUNTIME_DIR" ]; then rm -rf "$XDG_RUNTIME_DIR"/sealtap-e2e-*; fi
    ```
- **The move from nodkey** (section 15). The Go tests of `internal/setup`
  have a fake root folder, a fake systemd that knows masks, drop-ins,
  conditions, `Conflicts=` and what it has loaded, and a fake `usermod` that
  writes one file after the other, as the real one. The config reader, the
  audit log and its lock are the real ones. They have two tables. The first
  one stops the move, and the way back, after each single change: a kill, a
  restart, a start of a unit by hand, half a file, or a power cut on a disk
  that loses what had no sync. The same for each call of a program and each
  sync that fails. Then the same command goes on, or the other one goes the
  other way. After each change, at most one broker runs, systemd could start
  at most one, and no mode is wider. At the end, every file is as after a move
  without a stop, or as before the move. In the second table, a person
  changes one thing, for each file, link and folder that the move changes and in
  each way: both ways refuse, the broker still runs, and no file is another
  one. Then the test does what the refusal says, and the command goes on. Other
  tests repair the unit of a broker that did not start, change something right
  before each start, start a broker with files that are gone then, update
  systemd, and run the old Ansible role after each change. With a firewall of
  nodkey, they restart the machine after the changes that its unit needs: no
  broker starts without the rules. One table looks at
  the owner, the group, the mode and the access control list of everything
  that the move makes, both ways.
  `test/move/ci.sh` does the same with the real systemd in a container: a
  broker of nodkey 0.15.0, built from its commit, with encrypted
  credentials, a drop-in and a standing grant. It kills both ways at each
  step, between a rename and its link, and between the files that `usermod`
  and `groupmod` write. A kill that comes too late fails the test. It also has
  restarts of the container, edits by a person, repairs, a broker that runs
  with a weaker sandbox than its files say, and the old role in the middle.
  It also pauses the broker and ends grants on the phone, before and after the
  move: the pause stays on, and no ended grant opens again, in both ways.
  Its build of sealtap waits 20 seconds, not 2 minutes, for a broker that
  systemd starts again and again: `go build` gets a changed copy of the file
  with the limits, as an overlay. `TestMoveLimits` checks the two limits of a
  start in the source, and `TestNoOverlay` that nothing else in the repository
  builds with an overlay.
  It can name another base image, such as `ubuntu:24.04`. It needs Docker,
  and removes what it makes. No test runs the move on the machine itself.
- **Canary test**: part of the end-to-end test. The first canary is the
  value of the secret in the store. The second canary is a random word in
  the command line of a wrapper process, which runs `ssh` and `git`: as
  the value of `--api-token=`, and as a word of its own. The test searches
  every log (the broker's journal, `sealtap ssh-agent` and the `sshd`s),
  the audit log, every call to the fake Telegram server, and every output
  of the clients. It looks for the first canary as it is, in lower and
  upper case, in hex, and in base64 and base64url at each offset, and for
  each part of 12 characters of its random part in the same forms, so
  that a value that was cut is found too. It looks for the made-up bot
  token and the token of the store in the same forms, and for the second
  canary in any case. Any hit fails the test. The command line of the
  wrapper is claimed text, so section 7 shows it only in the message and
  in the audit log, masked. The test checks that every message and every
  audit entry of an SSH login shows `***` in place of both forms. It also
  checks that no other call to Telegram, and no output of `sealtap`, holds
  claimed text: a reason, a word of a command line, the working
  directory, or the variable name. Guards make sure that there was
  something to find: the broker handed out the secret (a `secret_sent`
  entry), and SSH logins went through the wrapper. So a `-run` filter
  that leaves out the cases makes the search fail, not pass.
- **Contract tests** (`test/contract`, #198): what a program or a
  script that calls `sealtap run` sees, as section 5 ("What the command
  gets") documents it. They run the built `sealtap` against a trial broker
  (`sealtap try`), with stdout and stderr on pipes and on a
  pseudo-terminal, masked and with `execve`: the password command, the
  parent of the command, exit codes and signals, stdin and inherited file
  descriptors, and a deny (exit 77, the command never runs). The command
  reports only facts and a SHA-256 of the value, never the value. They
  run in the `go test -race ./...` job of every pull request. A change to
  one of them is a change in behavior for callers (section 18,
  `test/contract/README.md`).
- **One manual test with a real Telegram bot**, written down in
  [docs/manual-telegram-test.md](docs/manual-telegram-test.md). The token
  comes from a local file and is never committed. It ran on 2026-10-15,
  and its results are in issue #17. It could not test a double tap: in
  Telegram Web, the client used in the test, the buttons went away right
  after the first tap. So only the unit tests check a double tap, such
  as those with the fake Telegram server above.
- **One manual test with a real 1Password account** (optional), as
  check 16 in the same guide. It checks a real vault, a real service
  account and the real rate limit counter. It must write down the number
  of requests for one fetch, measured with `op service-account ratelimit`
  before and after. Without this number, a user cannot know how many
  fetches a day the account allows. It has not run: on 2026-11-28 the
  owner accepted the fake tests without it (issue #126). So the requests
  per fetch, the plans with service accounts and the real answers of
  1Password to an error are not proven. Every error still means deny,
  but the rate-limit text and its alert need the SDK's own rate-limit
  error type, and only the fake shows that the SDK returns it. docs/setup.md says
  so in
  "1password: a vault only for sealtap".
- **One manual test with a real Infisical machine identity** (optional),
  as check 17 in the same guide. It checks a real project, the Viewer
  role, the TTLs and the refusal of a secret that the identity may not
  read. It has not run: on 2026-11-28 the owner accepted the fake tests
  without it (issue #127). So the real cloud and self-hosted servers,
  the Viewer role, a new login after the token ends, the real answers
  to an error and the free plan's rate limits are not proven. Every
  error still means deny, but the rate-limit text and its alert need a
  429 status in the SDK's API error, and only the fake shows that.
  docs/setup.md says so in "infisical: a project only for sealtap".

## 18. Build, CI and releases

- CI on every pull request: `go test -race`, `go vet`, `golangci-lint`,
  `govulncheck`, `shellcheck` on `install.sh`, and the end-to-end job.
  ShellCheck is a fixed release, checked by its SHA-256.
- GitHub Actions are pinned to a commit SHA.
- Pull request titles follow Conventional Commits. Pull requests are squash
  merged.
- Every pull request says if it changes behavior for existing callers
  (defaults, stdout and stderr, exit codes, signals, which process runs
  the command, config meaning, time limits). For `yes`, the title has `!`,
  so release-please lists it under "⚠ BREAKING CHANGES", and the pull
  request adds a section to `docs/updating.md`. A change to an existing
  file under `test/contract/` (not a new test, not its README) is
  always `yes`. `tools/prgate` checks this in the PR
  title workflow, a `pull_request` workflow (a pull request from a fork
  gets a token that can only read; see THREAT-MODEL.md). It runs `tools/prgate` from the base commit of the pull request;
  the steps of the workflow come from the pull request, so a change to
  `pr-title.yml` needs a careful read. It reads only the title, the
  description, the author, the branch name and the changed files
  (names, status, and the added lines of `docs/updating.md`). See
  docs/releasing.md.
- Pull request titles may use the type `security` (also `security(deps)`)
  for a real security fix. It puts a `### Security` section first in
  CHANGELOG.md and in the release notes; a line may name advisory IDs
  (`GHSA-...`). sealtap reads this line to flag security releases
  (section 15). See docs/releasing.md.
- release-please keeps a release pull request open. Its footer shows the
  Release check results and timing report for the current candidate
  commit. The `release-ready` status tracks the eight automated checks.
  The owner records approval in the checklist before merging. See
  docs/releasing.md.
- Merging the release pull request tags the
  version and creates the GitHub Release. A job then builds the binaries
  for Linux and macOS (`CGO_ENABLED=0`, amd64 and arm64, `-trimpath`), the tarball
  of the pullgate recipe (`sealtap_<version>_pullgate.tar.gz`: the files
  of `contrib/pullgate/` and `LICENSE`), the tarball of the Ansible
  recipe (`sealtap_<version>_ansible.tar.gz`, below), a `SHA256SUMS` file
  of all tarballs, and a build provenance attestation of all of them. The
  attestation is also a file of the release
  (`sealtap_<version>.sigstore.json`), so it can be checked with no GitHub
  login. The same bundle is also `sealtap_<version>_pullgate.sigstore.json`:
  `pullgate recipe fetch` looks for the bundle of `FILE.tar.gz` as
  `FILE.sigstore.json`, and keeps that name for each later update. The
  verify gate checks that both are the same file, and that the pullgate
  tarball is a recipe of the version (`scripts/release-check/recipe.sh`). It
  runs after the tag exists. So the Release check compares the names of the
  files with the version before that (`scripts/release-check/files.sh`).
- The pullgate recipe (`contrib/pullgate/`, issue #102) lets the broker
  host pull `broker.toml` and `known_hosts` from a git repo with
  pullgate, which asks the owner on its own bot and applies a commit only
  after a tap (THREAT-MODEL.md T52). It is four scripts and a shared
  `lib.sh`. `check.sh` (check user): both files are plain files,
  `sealtap broker check --files` passes, and the commit changes no part
  of the gate (`nkp_host_parts` in `lib.sh`: `listen`, `tls_key`, the
  paths of `known_hosts` and `audit_log`, `[telegram]` and `[ntfy]` but
  for `timeout` and `ssh_timeout`, a new or changed `[store.*]`);
  `apply.sh` checks this again as root, also in
  a rollback. The rule is a list of the `config-diff` lines that a commit
  may cause: a client, secret, project, logins or SSH key, a host of
  `known_hosts`, a removed store, `[updates] check`, the limits of
  `[preapprove]` and `[standing]`, and `timeout` and `ssh_timeout` of the
  approval channel. With `approvers_from_repo = true` in the host
  settings (below; off by default, issue #300), it also has the lines of
  `user_ids` and `user_id`, and of `names` when a list without names gets
  them. A new name or no name for a person who stays, the name of a
  person who left on a new person, and a name with letters or spaces that
  do not show are refused: a block can name its approvers by these names,
  and messages show them. Only a rollback may take all names away again.
  A commit changes the approvers only when the live ones are those of the
  last applied commit. Otherwise somebody changed them by hand, such as
  to remove a person whose account was stolen, and a commit without that
  change would bring the person back: also one whose question was sent
  before the change. A rollback goes to the last applied commit, so it
  needs a proof: `apply.sh` writes the commit of the apply and the
  SHA-256 of the new `broker.toml`
  to `/etc/sealtap/pullgate-approvers-go-back`, just before it installs
  that file over the approvers of the last applied commit, and empties
  the note at its start, after a rollback, when it stops before it
  installs the files, and when it puts the old files back itself. The
  rollback changes the approvers only when it takes back the commit of
  the note and this very file is live. In every other case it is refused:
  such as after an apply that stopped early, after a change by hand, and
  with a note of another commit or of none.
  A rollback may also bring back a store that the failed commit removed.
  The proof is `/etc/sealtap/pullgate-files-go-back`: the commit of the
  apply, and the sums of `broker.toml` and `known_hosts` before and after
  it. `apply.sh` writes it before it installs the files, and empties it when
  it empties the note about the approvers.
  The rollback must take back this very commit, over the files that it
  installed, to the files that were live before it: so it brings back only
  what the host had. A new store is refused in every other case.
  `summary.sh` prints each line about the
  approvers since the last applied commit first, with `WARN: `, so that pullgate shows it in the head
  of the question, which it never cuts; more than 10 of them are refused.
  The lines of a sealtap older than the recipe are refused too: they say
  less. Any other line is refused, with or
  without `⚠`: a line that the scripts do not know, one that is hidden
  (`[hidden: too long]`), and one that is cut (it ends with `…`).
  `known_hosts` and `audit_log` must be plain lines at the top of the new
  file too (`nkp_paths_plain`): the health check, the rollback and the
  next commit read them there.
  `summary.sh` (check user):
  `sealtap broker config-diff --short --max-chars 1200` from the live
  config, the files that an apply replaces, with
  `⚠ needs a broker restart: short grants end` first when needed (the
  next line says that all grants end if the broker still runs nodkey
  0.14.0 or older), and a
  `⚠` line when the live config is not the applied commit. `apply.sh`
  (root): checks the files again with the credential names, refuses to
  run while a copy of the old files from an earlier apply is
  left (`/etc/sealtap/pullgate-old`), installs
  them with the owner and mode of the live files, then reloads or
  restarts; on a failure it puts the old files back, but not over a change
  that root made meanwhile, reloads or restarts
  again, and fails. `health.sh` (root): waits until `reload-status.json`
  names the unit's main process, a result of `started` or `loaded`, and
  the SHA-256 of the live `broker.toml`. On the first apply, the old
  files stay in `pullgate-old` until health passes, with a file `pending`
  that holds the SHA-256 of both new files. On timeout the config check
  restores both before restarting, but only when the live files still have
  these sums: a change that root made after the apply stays. The host
  check with `--binary` leaves this copy alone. The one rule for "reload or
  restart" is in `lib.sh`: a reload only when `config-diff --reload` says that the
  broker takes it, and the list has no new SSH key and no new key file
  (credentials load only at the start); anything else, or a failed
  compare, is a restart. Its
  tests (`contrib_pullgate_linux_test.go`) run the scripts with `/bin/sh`
  against a fake `systemctl` and a fake `sealtap broker reload`, with the
  real `sealtap` for the check and the diff. CI runs shellcheck on them.
- **Credentials from the config repo** (issue #257, THREAT-MODEL.md
  T56). The broker config instance may take broker credentials from
  `credentials/NAME.age` next to `broker.toml`: one file per credential,
  in age armor, encrypted to the host's age identity, at most 16 KiB.
  `NAME` is the name of a `LoadCredentialEncrypted=NAME:` line of the
  unit (or a drop-in) whose file is `/etc/sealtap/credentials/NAME.cred`
  (`nkp_unit_creds` in `lib.sh`, the one place of this list), and never
  `age-identity`. A tree with no `credentials/` folder, on a host with no
  record, changes nothing: the scripts work as before.
  - The identity: `setup.sh broker` runs `sealtap broker age-keygen` once.
    It makes a post-quantum hybrid identity of age (ML-KEM-768 with
    X25519, recipient `age1pq1...`), stores it as the systemd credential
    `/etc/sealtap/credentials/age-identity.cred` (`--name=age-identity`,
    with `credential_with_key`), and prints the recipient, which setup
    also writes to `/etc/sealtap/age-recipient` (0644) for `check.sh`.
    An identity that is there is kept. `sealtap broker age-recipient`
    prints the recipient again. The library is `filippo.io/age` (the
    reference implementation of age; it brings `filippo.io/hpke`).
  - The host settings `/etc/pullgate-recipes/sealtap-broker/settings.toml`
    (pullgate's rule: root, 0644, no secret; `setup.sh` writes the
    defaults from `settings.default.toml`): `credential_signers`, a
    list of public SSH keys, and `credential_with_key` (`host+tpm2`,
    `host` or `tpm2`; setup writes `host+tpm2` when `systemd-creds
    has-tpm2` passes), and `approvers_from_repo` (`true` or `false`; not
    there means `false`). An unknown key is an error, and a file with an
    error, or that a group or others can write, turns nothing on. The
    repo never sets them.
  - `check.sh` (check user, no key): only `NAME.age`, `NAME.age.sig`,
    `recipient.txt` and `README.md`, as plain files; each name in the
    unit list; `sealtap broker age-check` (armor, the header parses,
    exactly one `mlkem768x25519` stanza; which recipient only the
    identity can tell); `recipient.txt`, if there, is the host's
    recipient and nothing else (at most 8 KiB); with `credential_signers`, `ssh-keygen -Y verify` of
    `NAME.age.sig` with namespace `nodkey-credential:NAME` by one of the
    keys.
  - The record `/etc/sealtap/pullgate-credentials` (0644, no secret):
    one line `NAME SHA256` per applied ciphertext, `NAME -` for a
    removed one; the last line of a name is the one in use. `summary.sh`
    compares the tree with it, by name only: `⚠ credential "NAME"
    (ROLE): new in the repo (it replaces the value on the host, if there is
    one)`, `changed`, `changed back to a value that was in use
    before (...)` for a ciphertext that the record had before, and
    `removed from the repo (the host keeps it)`. ROLE comes from the
    live config: the approval bot, the ntfy approval channel, the TLS
    key, the access of a store, an SSH key. A new value puts
    `⚠ needs a broker restart` first. A failure of the list is a failed
    summary, so no question with a gap.
  - `apply.sh` (root) makes the checks of `check.sh` again (also in a
    rollback), with `recipient.txt` against the identity itself. For each
    name whose ciphertext is not the one in use, `sealtap broker
    age-to-cred` decrypts it in memory (all of it, before any byte goes
    on), drops one line break at the end, refuses an empty value, and
    runs `systemd-creds encrypt --name=NAME --with-key=KEY - NEW` with the
    value on stdin, into `credentials/pullgate-new/`. A file that the
    host cannot decrypt stops the apply before any change. Then it keeps
    a copy of each old `.cred` (a mark `NAME.none` for a new name) and of
    the record in `credentials/pullgate-old/`, with a mark `pending`,
    renames the new files into place, writes the record, syncs, and
    restarts. A removed file changes only the record.
  - `health.sh`: a pass removes `pullgate-old`; a failure puts back the
    old files, removes the `.cred` of a new name, puts back the record,
    and restarts. A failed restart in `apply.sh` does the same. A
    restore removes `pending` first and puts the record back last, so a
    copy that a failed restore left is never removed by a script: the
    next apply and health stop until root looks.
- The pullgate tarball is a **pullgate recipe** (issue #224): its
  manifest `pullgate-recipe.toml` (the build writes the version) names
  two instances with a config template each, so `pullgate bootstrap
  --recipe URL --instance sealtap-broker --repo URL1 --instance
  sealtap-host --repo URL2` sets up a broker host with one command. The
  templates (`sealtap-broker.toml.in`, `sealtap-host.toml.in`) name the
  scripts by `@RECIPE_DIR@`, the repo by `@REPO_URL@` and `@BRANCH@`, and
  set no mode, key or check user: pullgate sets `mode = "ask"` and those
  itself. Both `apply` commands take one lock, `flock` on
  `/run/nodkey-broker-apply.lock`, so the two never restart the broker at
  the same time. The lock keeps this name for good: on a host of nodkey, one
  instance can have the new recipe and the other one the old, and
  `sealtap setup move` takes the same lock (section 15). The host instance
  waits up to 25 minutes for it (an apply of the broker config is short);
  the broker config instance up to 46 minutes, longer than the `apply_timeout` of the host instance (45
  minutes), so its apply and its rollback do not fail while a long
  update runs. `setup.sh broker|host` is the recipe's setup: it runs
  once at the bootstrap, as root, before pullgate writes a config, and
  checks what were steps by hand: the installed sealtap is the version of
  the recipe (the host instance also takes an older one, from 0.16.0 on:
  a takeover, below); the host does not run nodkey; `broker.toml` and
  `known_hosts` are plain files, with the `known_hosts` line and one `audit_log` line at the top; the check user
  (with no other group, as pullgate runs it) can read them, or run
  `sealtap`; for the host instance, the Ansible recipe of the installed
  version (`host-get-recipe.sh`) and the unit of its role; and
  `health.sh`. A failure stops the bootstrap with a fix.
- The **host instance** (`host-*.sh`) applies `host.yml` of a data repo
  (`sealtap_version`, `sealtap_broker_config`, `sealtap_restart` and the
  other keys of the broker side) with `playbooks/broker-host.yml` of the
  Ansible recipe, as root, with `--connection local`. The data repo holds
  only data, in a fixed layout: `host.yml`, `README.md`,
  `schema/host.schema.json`, `.github/workflows/check.yml` and
  `.github/pull_request_template.md`. `host-check.sh` (check user): only
  these files, in the tree and in `$PULLGATE_CHANGED_FILES` (so a
  submodule fails too); `check-data` of the Ansible recipe of the
  installed sealtap, with `--installed`; `sealtap_broker_config` is
  `/etc/sealtap/broker.toml`; a commit that changes `sealtap_version`
  changes no other key. `host-summary.sh` (check user): the `⚠` lines
  first (a held commit: `⚠ the last apply failed part way: a broker
  restart may be due`; a new version, a new unit, or a drop-in of the
  role (`credentials.conf`, `ssh-keys.conf`) whose lines are not the ones
  of the new data: `⚠ broker restart: short grants end`, or `all grants
  end` when the last applied version is 0.14.0 or older; SSH keys that
  `ssh-keys.conf` on the host loads and the new data does not list, also
  when no commit ever listed them: `⚠ SSH keys that the broker loses at
  the restart`; an `ssh-keys.conf` or a drop-in directory that the check
  user cannot read; an SSH key that the drop-in, changed by hand, loads
  from another file; a new SSH key name: `⚠ new SSH keys for the broker`; credentials that the broker
  loads now and the new data drops; a size of a unit changed by hand that
  goes back to `1G`), then the changed keys, old → new. `host-unit.py`
  (run by `host-check.sh`, `host-summary.sh` and `setup.sh`) reads the
  unit and its drop-ins in `/etc/systemd/system/sealtap.service.d` as files,
  the way systemd treats these settings; it prints only the names of
  settings, credentials and drop-ins, and sizes, never another value of a
  unit. `host-check.sh` fails a commit whose apply the role would stop, or
  that would replace a unit changed by hand and lose a credential. The
  setup of the host instance takes a unit that differs from the unit of
  the release only in `LoadCredentialEncrypted=` and `MemoryMax=` lines,
  and lists its credentials and size. `host-apply.sh` (root,
  `on_failure = "pause"`): checks the file again; for a new version it
  first gets the recipes of that release (`host-get-recipe.sh
  --with-pullgate`: the Ansible recipe into
  `/opt/sealtap-ansible-X.Y.Z`, after `SHA256SUMS` and `gh attestation
  verify` with a gh pinned by SHA-256 as `install.sh` does, and `pullgate
  recipe fetch` of the pullgate recipe), then runs the playbook, and only
  after the playbook passed runs `pullgate recipe use NAME X.Y.Z` for
  each instance whose record (`/etc/pullgate/NAME.recipe`) names this
  recipe. So a script of a new version never runs with an older sealtap,
  and a failed playbook leaves both instances on the recipe they had.
  Forward only: `check-data`, the role and `pullgate recipe use` refuse
  an older version. The host scripts take their paths from fixed
  defaults; pullgate runs them with only `PATH` and the `PULLGATE_`
  values, so only the tests set the `NKH_` values. The tests
  (`contrib_pullgate_host_linux_test.go`) run them with fakes;
  `contrib/pullgate/test/ci.sh` runs `pullgate bootstrap --recipe` of a
  pinned pullgate release on a test build, in a Debian container with
  systemd, a real broker, a fake release server, a fake gh and a fake
  Telegram, and applies the first commit of both data repos.
- **On a host with nodkey**, the old name of sealtap, `setup.sh`,
  `check.sh`, `apply.sh`, `host-check.sh` and `host-apply.sh` stop first of
  all, with the fix (`nkm_moved` in `moved-lib.sh`). A program
  `/usr/local/bin/nodkey` that is not the link of the move is enough: the
  move puts the link there in its last step, and `--back` takes it away in
  its first. The check user can see this. Root also reads the phase in the
  mark file. When a person removed that file, the link `/etc/nodkey` still
  says that the host was moved, so the fix is `sealtap setup move --check`
  and not the move. So such a host is never a new, empty host. After the move, the
  recipe takes what stays: instances with their old names
  (`--recipe-instance`), `known_hosts = "/etc/nodkey/known_hosts"` when
  `/etc/nodkey` is the link of the move, and the old keys in `host.yml`. A
  commit may not change the line `known_hosts` to the new path, as any other
  path there. An instance that still has the recipe of nodkey stops
  `host-apply.sh` before any change: else a new version would leave it
  behind.
- A **takeover** by the host instance: sealtap A is installed, older
  than the recipe B, and not older than 0.16.0 (`NKH_OLDEST` in
  `host-lib.sh`, the first release with this name). Never a newer
  one: the role never goes back. `setup.sh host` says
  `sealtap A is installed; the first Apply updates it to B (the broker
  restarts, short grants end)`, gets the Ansible recipe of B, and takes a
  stock unit of any release from 0.16.0 on (`sealtap_stock_unit_sha256s`
  of B), or a unit changed by hand whose credentials and `MemoryMax` the data covers. Until the installed sealtap
  is B, `host-check.sh` and `host-apply.sh` run `check-data` of B with
  `--installed A`, and refuse any `sealtap_version` but B;
  `host-apply.sh` does not move this instance (it runs B already), only
  other instances of the recipe after the playbook. The first question
  starts with `⚠ sealtap A → B: Apply updates sealtap and restarts the
  broker; short grants end` (with `sealtap_restart: false`:
  `⚠ sealtap A → B: Apply updates sealtap` and the line of the restart by
  hand). The log of A shows which grants started, so the new broker opens
  the scheduled and standing grants again (section 8, "Grants after a
  restart"). When the broker may run an older binary than A, they add
  `all grants if the broker still runs nodkey 0.14.0 or older`.
  `setup.sh broker` still needs the version of the recipe: the
  host instance comes first.
- A **new host** (#254): sealtap is not installed (no file and no link at
  `/usr/local/bin/sealtap`). The manifest does not name `sealtap` in
  `requires`, because pullgate checks the programs of all instances
  before any setup runs; `setup.sh` checks sealtap itself. `setup.sh
  broker` refuses such a host and names the host instance. `setup.sh host`
  installs the version of the recipe: `host-get-recipe.sh` gets and checks
  the Ansible recipe, then the same playbook run as in `host-apply.sh`
  (`nkh_playbook` in `host-lib.sh`), with a data file that names that
  version and `sealtap_broker_config: ""`. There is no tap for it: root
  started the bootstrap on the host. It installs nothing when someone
  other than root can change the folders of the binary; when
  `sealtap.service` is in another state than `inactive` or `failed`, or
  systemd cannot be asked; when `broker.toml`, `known_hosts` or
  `/var/lib/sealtap` is there (a broker host that lost its binary: a person
  picks the version); or when another unit file, or a drop-in that the
  role would remove, is there. After the playbook the version must be
  the one of the recipe, and the unit the one of the role (`cmp`). It
  starts no broker. The mark `/etc/pullgate-recipes/NAME/new-host`
  (`installing X.Y.Z`, then `installed X.Y.Z`; only root can write it)
  lets the next bootstrap go on after a cut install. While the mark is
  there and the broker does not run, setup accepts that both config files
  are missing, and does not run `health.sh`; `host-check.sh` fails a commit
  while the config is missing or the broker does not run. When it cannot
  ask systemd, the question starts with `⚠ a new host: Apply stops with no
  change if you did not start the broker yet`, and `host-apply.sh` does so,
  as root, before any change. A broker that systemd starts again and again
  does not count as running. While the mark is there, both scripts also
  refuse a `host.yml` with no `sealtap_credentials` when the drop-in
  `credentials.conf`, written by hand, sets credentials: the role would
  remove it, and the broker could fail to start. The role writes that
  drop-in again with its own comment lines, so the question shows the
  restart. The first Apply whose playbook passed removes the mark. A host
  with sealtap and no mark goes through every check. A mark of another
  version, while the broker does not run, makes setup name the recipe of
  that version.
- **The broker runs the installed binary.** The role, as root, reads
  `/proc/MAINPID/exe` of `sealtap.service`: when it ends in ` (deleted)`,
  or its device and inode are not those of `/usr/local/bin/sealtap`, it
  marks the restart as due (`restart-due.yml`), so the handler restarts
  the broker, or says that it is due with `sealtap_restart: false`. A
  broker that does not run, or that runs the file on disk, is not
  restarted. `health.sh --binary` (only the host instance) fails, with
  a fix, when the broker's process does not run the installed file,
  unless `sealtap_restart` is `false` in the applied `host.yml` (then a
  note). `host-summary.sh` runs as the check user, which cannot read
  `/proc/PID/exe` of the broker: it compares `ExecMainStartTimestamp`
  of the unit (`systemctl show`) with the time the file was last written (mtime), in
  whole seconds, and shows the restart line and why.
- The Ansible recipe (`contrib/ansible/`, issue #193) installs sealtap
  on the broker host or an agent machine (THREAT-MODEL.md T53). It is a
  plain role, `contrib/ansible/roles/sealtap`, not an Ansible collection:
  a host uses it from a checked release file by its path, with no Galaxy
  and no second place to publish. Two fixed playbooks
  (`playbooks/broker-host.yml`, `playbooks/agent-host.yml`) run it from
  one data file, and `check-data` checks that file. `build.sh` makes the
  recipe of one release: it copies `install.sh` and
  `contrib/systemd/sealtap.service` of the tag into the role, and writes
  their SHA-256 and the version into `roles/sealtap/vars/main.yml`. The
  release packs it as `sealtap_<version>_ansible.tar.gz`. The source in
  the repository has none of these files, and refuses to run. The rules:
  - The role of release X installs only sealtap X, with the `install.sh`
    and the unit of the tag vX. `sealtap_version` must be X.
  - Before any change, the role checks the SHA-256 of its `install.sh`
    and its unit against the pins, and the SHA-256 of `install.sh` again
    after the copy to the host. Before it runs the installed sealtap
    (`tasks/installed.yml`, also run by the playbooks), it checks that the
    file is a plain file and no link, and that only root can change it
    and `/`, `/usr`, `/usr/local` and `/usr/local/bin`.
  - The first install runs that `install.sh` with `--version X`: the
    checks of the SHA-256 in `SHA256SUMS`, of the attestation and of the
    version. An update runs only `sealtap update --version X` of the
    installed binary, so the checks come from the checked sealtap on the
    host, never from the role. Forward only: the role refuses a version
    older than the installed one, and an installed sealtap that is not a
    release. Then `sealtap version` must print X.
  - Broker side: the user and group `sealtap`, `/etc/sealtap` (root,
    `0755`), `/etc/sealtap/credentials` (root, `0700`) and the
    unit of the tag, unchanged, in `/etc/systemd/system/sealtap.service`.
    It never writes `broker.toml`, `known_hosts` or a credential from
    outside. With `sealtap_broker_config`, it runs
    `sealtap broker check --config` as the user `sealtap`. A changed binary
    or unit writes the mark `/var/lib/sealtap-ansible/restart-due` at once,
    and a handler at the end of the play runs `systemctl daemon-reload`
    and `systemctl try-restart sealtap` (only a `daemon-reload` and a
    message when `sealtap_restart` is false), then removes the mark. A run
    that finds the mark does the restart, so a play that failed after an
    update does not leave it undone. It never enables or starts the
    broker. A unit that differs is kept as a backup file.
  - Broker side, SSH keys (issue #206): for each name of
    `sealtap_ssh_keys` whose `/etc/sealtap/credentials/ssh-NAME.cred` is
    not there, the role makes the key on the host, as
    docs/setup.md section 6 does by hand. One task with `no_log` does
    it: `ssh-keygen` (Ed25519, or ECDSA P-256, P-384 or P-521; no
    passphrase; the comment `sealtap-NAME`) into a private directory on
    tmpfs (`/run`), `systemd-creds encrypt --with-key=… --name=ssh-NAME`
    to a temporary name in the credentials directory, the public key to
    `/etc/sealtap/ssh-NAME.pub` (`0644`), and last a hard link of the
    credential (`0600`, root) to its name, which fails if a file is
    there. So the `.cred` is the mark that the key is done, and is never
    half. An `always` block and a trap remove the private directory and
    the temporary credential, and each run first removes what a killed
    run left there. A lock (`flock`) lets one run at a time make keys.
    The role refuses a name whose credential ID the unit already loads
    from another file (read with `busctl`), so it never swaps the key
    behind a name. The private key is never in a variable, a
    register or a log, and never leaves the host. `--with-key` is
    `sealtap_ssh_key_with_key`: `auto` (the default) takes `host+tpm2`
    when `systemd-creds has-tpm2` says yes, else `host`. The role never
    replaces or removes a key, also when its type in the list changed.
    It writes one drop-in, `sealtap.service.d/ssh-keys.conf`, with a
    `LoadCredentialEncrypted=ssh-NAME:…` line for each listed name, and
    removes it when the list is empty. The line for `ssh-deploy` is the
    same as the line of the stock unit, with the same file, and systemd
    loads that credential once. The file sorts after `local.conf` and `override.conf`, so
    an empty `LoadCredentialEncrypted=` there does not remove its lines.
    A new key or a changed drop-in writes the restart mark (above). A
    name that leaves the list keeps its files; the role warns once, on
    the run that takes its line out. It prints each new public key and
    its fingerprint. In `--check` mode it makes nothing and says what it
    would make. It never writes `[key.NAME]` into `broker.toml`.
  - Broker side, credentials and `MemoryMax` (issue #255):
    `sealtap_credentials` (a list of names, `^[a-z0-9][a-z0-9-]{0,63}$`,
    each once, at most 64, not `ssh-NAME` of a key of
    `sealtap_ssh_keys`) and `sealtap_memory_max` (a size,
    `^[1-9][0-9]{0,5}[KMGT]$`). With one of them set, the role writes
    the drop-in `sealtap.service.d/credentials.conf`: an empty
    `LoadCredentialEncrypted=` and a line `NAME:/etc/sealtap/credentials/NAME.cred`
    for each name, only when `sealtap_credentials` is set, and
    `MemoryMax=` only when `sealtap_memory_max` is set. Its name sorts
    before `ssh-keys.conf`, so the lines of the SSH keys stay; one name
    always loads the one file `NAME.cred`. With neither key, it removes
    the drop-in. A changed drop-in writes the restart mark. Before any
    change (before the install or the update), with a key set, the role
    checks as root: each listed `.cred` is a plain file of root, not a
    link (a missing one would stop the broker at its start); no other
    drop-in in systemd's `DropInPaths` or in `sealtap.service.d` sets the
    same setting (it would win over the data, or load a credential that
    the data does not list); and a unit that is not a stock unit (its
    SHA-256 is not in `stock-units.txt` or the unit of the tag) differs
    from the unit of the role only in these two settings, comments and
    empty lines, and every credential that systemd loads for it
    (`busctl`, after a `daemon-reload`) is in the data. The error names
    the setting or the credential, never a value of the unit. A
    `MemoryMax=` of such a unit that the data does not keep gets a
    warning. Without both keys, the role works as before.
  - **A host with nodkey**, the old name of sealtap: `tasks/nodkey.yml`
    looks for the program, the folders and the units of nodkey that are not
    the links of the move, and at the phase in the mark file of
    `sealtap setup move` (section 15). It is before the first change, also
    before the install. Something of nodkey and no `sealtap_move: true`: the
    role stops. The phase `move` or `back`, a mark file that it cannot read,
    or something of nodkey after a finished move: it stops, also with
    `sealtap_move`. Else `tasks/move.yml` runs `sealtap setup move --check`
    and `sealtap setup move` with the new program, looks again, and the role
    goes on. A move starts the broker with the new program and unit, so its
    restart mark goes; the mark folder of the old role goes too.
  - **Old names.** `check-data` and the playbooks take each key also with
    its old name (`nodkey_version`), and a path in `/etc/nodkey/`, but not
    both names of one key. The data repo of a host still has them on the day
    of the move, `sealtap setup move --back` needs them again, and a commit
    can change them only after the move. A setting of a play with only the old
    name stops the role: Ansible gives a play each variable, so the role would
    not see that, for example, `nodkey_restart: false` does nothing.
  - Agent side, with `sealtap_ssh_agent_user`: the user unit
    `/etc/systemd/user/sealtap-ssh-agent.service` with `ConditionUser=`,
    enabled for all accounts by a link in
    `/etc/systemd/user/default.target.wants`, and linger for the
    account. It has `Conflicts=` and `After=` for `nodkey-ssh-agent.service`,
    as the unit of the broker has for `nodkey.service`: after a move, the old
    agent, which still runs, stops before the new one starts. The role never
    writes into a home directory, which the agent can change (a link there would turn a write as root into a
    write anywhere). With no account, it removes the unit and its link.
  - The playbooks take the path of the data file
    (`-e sealtap_data_file=PATH`), copy it to a private temporary
    directory, run `check-data` on the copy, and only then read the same
    copy into one variable with `include_vars name:`. So no key of the
    file becomes a variable of its own, which could change a pin of the
    role. `check-data` accepts only the keys of the side, each with its
    type, refuses a key that is there twice, and a version older than
    the installed one (`--installed`, which is required; it never runs
    sealtap). A text value may hold only the characters of a path or an
    account name, so no value is an Ansible template, and a config path
    must be in `/etc/sealtap/`. An SSH key name must match
    `^[a-z0-9][a-z0-9-]{0,31}$`, and its type is one of the four above.
    A credential name and a size have the patterns above, so neither can
    add a line to the drop-in. It prints no value of the file, and a key
    name only if it is plain. The role needs ansible-core 2.19 or newer.
  - Its tests: `contrib_ansible_linux_test.go` tests `check-data` and
    `build.sh`; `contrib/ansible/test/ci.sh`, in the CI job `ansible`,
    runs both sides in a Debian stable container with systemd. It uses a
    build of the commit, which the real gh must refuse, so the test puts
    that binary on the host by hand. It also moves a broker host and an
    agent machine that the real role of nodkey 0.14.0 set up, and goes back.
    It does not test an install or an update by the role itself, with the real
    check of an attestation (#400); the CI job `pullgate-takeover` does the
    update on a broker host. For the SSH keys, a broker in that container
    signs a real SSH login with a key that the role made, approved by a
    fake ntfy server (`test/fake-ntfy.py`, `test/sign-setup.sh`). CI runs `ansible-lint` with the `production`
    profile on it.
- `install.sh`, at the root of the repository, installs a release on the
  host itself, as root: the broker host or an agent machine. It needs
  `sh`, `curl`, `tar`, `gzip`, `sha256sum`, `install`, `mktemp`, `stat`
  and `uname`, and no GitHub login. On macOS it runs `shasum` in place of
  `sha256sum`, and also `unzip`, `ls`, `df`, `mount`, `awk` and `sed`.
  `sealtap update` runs the copy that is
  built into sealtap with `go:embed` (section 15). First, the script makes
  its environment safe. It removes the variables that change what its
  programs do: `TAR_OPTIONS` (tar can run commands from it), `GZIP`,
  `POSIXLY_CORRECT`, `CURL_HOME`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`, `SSLKEYLOGFILE`, `OPENSSL_CONF`, `OPENSSL_MODULES`,
  `OPENSSL_ENGINES` (an OpenSSL config can name a library for curl to
  load), `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH`,
  `CDPATH`, `IFS`, and for macOS the `DYLD_` names, the options of Perl
  (`shasum` is a Perl program) and of `unzip`. It sets `LC_ALL=C`. As
  root, it sets `PATH=/usr/sbin:/usr/bin:/sbin:/bin`. curl always gets
  `-q`, so it reads no `.curlrc`. Then the script:
  1. runs only on Linux and macOS, on amd64 or arm64. Section 22.5 says
     what is different on macOS;
  2. checks the places that it runs programs from and writes to, before
     it downloads anything: the bin directory, the old `sealtap` in it,
     the gh of `--gh`, and the temporary directory (`TMPDIR`, or `/tmp`).
     Each of them, and each directory above it up to `/`, must be owned
     by root, and group and others must not be able to write to it. A
     directory above them, and `TMPDIR` itself, may let others write only
     with the sticky bit, as `/tmp` does. Links in the path are resolved
     once, and the script uses the real path from then on. The old file
     and the gh must be files, not links. When the script does not run
     as root, the user who runs it may own these paths too: the tests run
     it so;
  3. takes the version of `--version`, or asks the GitHub API for the
     newest release, with no login; only a tag `vX.Y.Z` counts. It refuses
     a version before 0.16.0: that is nodkey, whose release files have
     other names and another workflow identity;
  4. stops when the installed `sealtap version` says that version already,
     unless `--reinstall` is given. It says that it did not check the
     installed file. Without `--version`, it does not install a version
     older than the installed one. A build from the source (`dev`, or not
     `X.Y.Z`) has an unknown version, and any release replaces it;
  5. downloads the tarball for the machine, `SHA256SUMS`, and the
     Sigstore bundle of the attestation, `sealtap_<version>.sigstore.json`,
     over HTTPS only, into a new private temporary directory. Each
     download has a size limit: 64 MiB for the tarballs (of sealtap and of
     gh), 1 MiB for the other files;
  6. checks the SHA-256 of the tarball against its own line in
     `SHA256SUMS`;
  7. gets `gh`: it downloads gh 2.102.0 and checks it against the SHA-256
     in the script, one for each CPU, or it takes the gh of `--gh PATH`.
     That gh must be 2.93.0 or newer: older ones have known bugs in
     `attestation verify` (GHSA-fgw4-v983-mgp8, GHSA-8xvp-7hj6-mcj9). The
     first line of `gh --version` must be `gh version X.Y.Z`, so a version
     such as `2.93.0-rc.1` does not count. Newer advisories
     (GHSA-mm27-mwq9-fr5g, GHSA-wjmr-j3rp-mh2g, GHSA-4mq3-hpgx-9cx8) are
     about `--signer-repo`, `--signer-workflow` and `--source-ref`, which
     the script does not use;
  8. runs `gh attestation verify --bundle` with the identity of the
     release workflow on `main` (as in
     [docs/releasing.md](docs/releasing.md#verify-a-download)) and
     `--deny-self-hosted-runners`. gh gets no login and an empty config:
     no `GH_TOKEN`, `GITHUB_TOKEN`, `GH_HOST`, `GH_ENTERPRISE_TOKEN` or
     `GITHUB_ENTERPRISE_TOKEN`, and `HOME`, `GH_CONFIG_DIR` and the
     `XDG_*` directories in the temporary directory. Its update notices,
     prompts and telemetry are off. It still gets the trusted root of
     Sigstore online;
  9. takes only `sealtap` out of the tarball, copies it under a new name
     into the directory of the old file, and checks that its
     `sealtap version` prints exactly `sealtap <version>`. The attestation
     proves which workflow built a file, not which version the file is.
     Without this check, an attested older build under a newer name
     would pass. The new sealtap runs only after the attestation passed;
  10. renames the new file over `/usr/local/bin/sealtap` (or `DIR/sealtap`
      for `--bin-dir DIR`), with mode `0755`, owned by root when the
      script runs as root. A rename in one directory replaces the old
      file in one step, never half;
  11. says what to restart: the broker (`systemctl restart sealtap`, which
      ends the short grants) and each `sealtap ssh-agent`. It restarts nothing
      itself. When a file `nodkey` is next to the new `sealtap` (not the
      link that a move leaves), it says instead that nodkey goes on as
      before, and names the next step, `sealtap setup move --check`. When a
      `sealtap` was there before too, it says both. It never changes
      anything of nodkey;
  12. removes the temporary directory, also after a failure or a signal.

  With `--notes`, the script does steps 1 to 8, then runs the new binary
  from the temporary directory to print its changes (section 15), and
  installs nothing (steps 9 to 11 do not run).

  Any failed step stops the script with a clear last line, and nothing
  is installed. All the work is in functions, and only the last line
  starts it, so a download through `curl ... | sh` that stops in the
  middle runs nothing. THREAT-MODEL.md T20 says what the script trusts.

## 19. How the work is done

- One GitHub issue per piece of work, each with a "Done when" checklist.
- One feature branch and one pull request per issue.
- Each change gets a review from the security reviewer agent in
  `.claude/agents/security-reviewer.md` before it is committed.

## 20. Prior art

We read these projects on 2026-10-12 for ideas. We copy no code from them.

| project | license | what we take as an idea |
|---|---|---|
| [Ladulås](https://github.com/hugowetterberg/ladulas) | MIT | Mutual TLS with pinned keys. The broker parses the signed bytes again and denies what it cannot classify. Host taken from the session-bind and the "hostbound" auth bytes. Grants scoped by key, host key and user. 90 seconds for SSH requests. A pre-approval command. |
| [secret-gate](https://github.com/johnuopini/secret-gate) | MIT | Telegram long polling; the value only in the child's environment. Also what to avoid: it does not check who pressed the button, and its CLI prints values. |
| [agentbell](https://github.com/MoodTechBasti/agentbell) | MIT | Only an explicit yes counts. The request ID is in the button. Stale and foreign answers are refused and logged. Buttons are cleared after an answer. |
| [agent-keyring](https://github.com/devonpmack/agent-keyring) | Apache-2.0 | Strip control characters from the agent's reason and label it unverified. One-time use with one atomic step. Flood limits. A canary leak test. |

We also looked at [Bitwarden Agent Access](https://github.com/bitwarden/agent-access)
and [opaque](https://github.com/opaque-dev/opaque) and chose not to fork
them. Agent Access has no SSH support, ties approval to a terminal screen,
and would need protocol changes that break compatibility with Bitwarden's
own clients. opaque is very large, has a different focus (it never returns
values), and has no SSH agent or phone approval.

Standards we use or borrow names from:
[OpenSSH agent restrictions and `session-bind@openssh.com`](https://www.openssh.com/agent-restrict.html),
[OpenSSH PROTOCOL (`publickey-hostbound-v00@openssh.com`)](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL),
[OpenID CIBA](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
(a request ID, a short code shown on both sides, an expiry), and
[RFC 4252](https://www.rfc-editor.org/rfc/rfc4252) (the SSH authentication
request).

## 21. Website logins

Issue #103. An agent logs in to a website with a browser that it drives.
sealtap hands it one login (a username and a password, and later one TOTP
code) after a tap, from a shared collection of the owner's Bitwarden
vault. The only browser that sealtap supports is agent-browser, through
its credential plugin (#104). sealtap has no Chrome DevTools Protocol
command of its own.

**What is built.** The broker part of #103 is built: the config, the
three requests, the URI match, TOTP codes, the messages, the grants, the
one-use pre-approval and the audit events. The agent-browser plugin of
#104 is built (21.10). Not built yet: standing grants for logins (a
request with a grant token is refused), and a reload that changes
`[logins.*]`.

### 21.1 The owner's setup

No sealtap code. The owner's main Bitwarden account makes an organization
with one collection, for example `agents`. The separate account of the
broker's `bw` store (T24) is the second member. It has access to that
collection only, with "Can view": it cannot change items. The owner
moves the logins that agents may use into the collection. The owner still
sees, fills and changes them in the normal vault. The Free plan allows 2
users and 2 collections
([organizations](https://bitwarden.com/help/what-is-an-organization/),
seen 2026-10-21). `docs/setup.md` shows the steps.

The master password on the broker still opens only what the separate
account can see (section 11): the collection, not the owner's vault.
Putting an item into the collection is the "allow" step: no config edit,
no restart.

### 21.2 Config *(built: `internal/config/logins.go`)*

```toml
[logins.web]                          # any name
store = "vault"                       # a store of type bw
collection = "00000000-0000-0000-0000-000000000000"
access = ["web-window"]               # blocks with always or window (section 8, "Access blocks")

[[logins.web.items]]                  # optional; the rule of one item
id = "11111111-1111-1111-1111-111111111111"
access = ["web-always"]               # this item's access replaces the collection's

[access.web-window]
clients = ["laptop"]
ask = "window"                        # always or window
window = "15m"
preapprove = true                     # optional; `sealtap preapprove --login` may ask for it
standing = false                      # optional; standing grants of one item

[access.web-always]
clients = ["laptop"]
ask = "always"
```

- `store` must be a `bw` store. `collection` and `id` are UUIDs, in
  upper or lower case.
- `ask = "never"` is refused, for the collection and for an item, also
  in a block that they list: a website login always needs a tap, or a
  grant that came from a tap.
- **The item's rule wins, completely** (owner, 2026-11-11). Its rows (its
  blocks, or its `clients` and rule in the old form) replace the
  collection's rows. Nothing is merged. A client that is in the
  collection's `clients` but not in the item's `clients` is refused. The
  item's rule may be looser than the collection's: the owner wrote it for
  that one item. Two rules for one item, in one section or in two, are
  an error at start and at reload.
- The broker applies the rule on each request, after it has found the
  item, not only at start.
- The same collection in two `[logins.*]` sections is an error at start
  and at reload.
- An item that leaves the collection is no longer served, even if it has
  its own rule.
- For now, a change of `[logins.*]` needs a restart: a reload refuses
  it and names `[logins.*]` (section 14, "Reload"). So does a change of
  an `[access.*]` block that changes a row of a `[logins.*]` section or
  item. This ends when the
  broker keeps login grants per item (21.7).
- `sealtap broker config-diff` lists the changes of `[logins.*]`. A new
  or a removed item rule is marked as one that widens: either rule can
  be the looser one.

### 21.3 Requests *(built: `internal/broker/logins.go`)*

The paths are `/v1/logins/list`, `/v1/logins/login` and
`/v1/logins/totp` (`internal/api/logins.go`). The client names the item
by its ID only. The broker looks for it in the stores of the
`[logins.*]` sections that may allow the client, and finds the section
from the item's `collectionIds`.

The client sends a page URL. **The page URL is claimed** (T43): the
broker cannot check that the browser is on that page.

1. **List** (no tap). The client sends a page URL. The broker runs
   `bw sync --force` and `bw list items --collectionid ID`, and returns
   the items that have a URI that matches the page (21.4): the item ID,
   the item name and the username. Never a password or a TOTP seed. A
   tap only to see a list would teach the approver to tap without
   reading, so a list needs none. It has a rate limit per client of
   `LoginListRate` (10 lists a minute). Every list has an audit entry:
   one for each section of the client, with a count of 0 when nothing
   matches. A refused list (rate limit, bad URL, store failure) has one
   entry with a `cause`, at most `refusedEntriesPerMinute` a minute.
2. **Login** (a tap, a grant, or a pre-approval). The client sends a
   page URL and one item ID from the list. The broker runs
   `bw sync --force` and `bw get item ID` (at most `LoginRequestRate`,
   10 a minute per client, for logins and pre-approvals together; more
   get 429 before the store runs), and checks that the item:
   is a login item; is not in the trash; is not archived; has
   `collectionIds` that hold the configured collection and no other
   configured collection; has no item rule in another section; and has a URI that matches the page. Each
   check that fails means deny, with an audit entry. Then it applies the
   item's rule (21.2). The broker clears the password and the TOTP seed
   at once: they are not kept while the request waits for the tap.
   **`bw` syncs once per request, after the tap** (#190): before the tap
   the broker reads the item with `bw get item ID` and no sync, from
   bw's own copy of the vault. Only when bw does not have the item, or
   its copy fails any check of this list (such as trash, archive, no
   password, no matching URI, another collection), does it run
   `bw sync --force` and look once more: bw's copy may be older than
   the item. `LoginRequestRate` limits these runs. On
   approval it runs `bw sync --force` and `bw get item ID`: a tap can
   come minutes later, and a password change, a trashed item, a removed
   URI or a collection taken away in that time must be seen. It runs
   every check again, and the username, the item name and the rule must
   be the same as in the message. Then it returns the username and the
   password. A login that a pre-approval covers runs no `bw` at all
   (21.7, "The remembered login"). A login under a `window` grant still
   runs `bw` three times (about 18 s on a small host), so on such a host
   it can still miss the time limit of agent-browser.
   A request with the header of a standing grant token is refused:
   standing grants for logins are not built yet.
   An item with Bitwarden's "Master password re-prompt" (`reprompt` is
   1) needs a tap for each login, whatever its rule: no `window` grant
   and no standing grant hands it out. A pre-approval is a tap for that
   one login, so it works.
3. **TOTP code.** When the item has `login.totp`, the broker makes the
   current code itself (*built*: `internal/totp`). This code is only for
   the login on the page; a code for a CLI tool is a `run` secret with
   `totp = true` (section 5, "TOTP codes"). The seed never leaves
   the broker. The client asks for the code after the password step,
   when the site shows its code page. It sends the same page origin and
   item ID.
   - An approved login (a tap, a window grant or a pre-approval) leaves a
     ticket for (client, item ID, page origin). It covers **one** code,
     for `LoginTOTPTime` (2 minutes) after the login. The second ask for
     a code needs a new login. The broker keeps at most 1024 tickets.
   - A `window` grant covers codes during its window, like logins.
   - A request with no ticket and no grant is answered with 403 and an
     entry, at most `LoginTOTPNoTicketRate` (10) a minute per client;
     more get 429 and no entry. A store failure is `store`, status 503.
   - Standing grants for logins are not built yet (21.7).

Several logins for one site: the list shows them all, and the client
names one item ID. The page must match that item.

### 21.4 URI match *(built: `internal/loginmatch`)*

The broker follows the match type of each URI of the item, as Bitwarden
does:

| match | Bitwarden name | the page matches when |
|---|---|---|
| `null` or `0` | base domain | the base domains are the same: the public suffix and one label more (`shop.example.co.uk` → `example.co.uk`) |
| `1` | host | the host and the port are the same |
| `2` | starts with | the URI is `https`, its host and port are the page's, and the page URL, with no fragment, starts with the URI, as plain text |
| `3` | exact | the URI is `https`, its host and port are the page's, and the page URL, with no fragment, is the URI |
| `4`, `5`, other | regular expression, never | never |

- A URI with no match type uses the base domain (#103 open question 5).
  The real default is a setting of each Bitwarden app, which the CLI
  cannot read. Base domain is the loosest type: an item with the URI
  `https://app.example.com` and no match type also serves
  `https://other.example.com`. Set the match type of each URI to "Host"
  when other hosts of the same domain are run by other people (T43).
- The public suffix list comes from `golang.org/x/net/publicsuffix`
  (BSD-3-Clause, the same authors and licence as `golang.org/x/crypto`).
  It holds the private suffixes too, so `alice.github.io` and
  `bob.github.io` do not match. A host that is itself a public suffix
  matches nothing. An IP address and a name with no dot are their own
  base domain.
- Bitwarden's equivalent domains are not used.
- A URI with no scheme is read as `http://`, as Bitwarden does. A URI of
  another scheme, such as `androidapp://`, matches no page.
- **The page URL must be `https`** (owner, 2026-11-11). An `http` page,
  such as a router on the local network, is refused for now.
- The page URL must be at most 2048 bytes, in plain ASCII, with a host
  name in plain ASCII (punycode for other letters), no user name or
  password, no trailing dot, and a port from 1 to 65535. Port 443 is
  dropped. Anything else is refused, and the error never holds the URL.
- "Starts with" and "exact" are stricter than in Bitwarden. In
  Bitwarden, the URI `https://example.com` with "starts with" also
  matches `https://example.com.example.net/`. In sealtap the host and the
  port must be the same as the page's first.
- A host whose last label is all digits, or starts with `0x`, is refused
  unless it is an IP address: a browser reads `https://192.0.2.01/` as
  an IP address.
- The public suffix list is the one in the `golang.org/x/net` version in
  `go.mod`. It changes only when that dependency is updated.

### 21.5 TOTP forms *(built: `internal/totp`)*

- A plain base32 secret: SHA1, 6 digits, 30 seconds. Spaces, dashes,
  lower case and missing padding are accepted.
- An `otpauth://totp/...?secret=...` URI with `algorithm` SHA1, SHA256 or
  SHA512, `digits` from 6 to 8, and `period` from 1 to 3600 seconds.
- Everything else is refused with an error that says what to fix:
  `steam://`, `otpauth://hotp`, another algorithm, other digits, two
  values of one parameter. The error never holds the field.
- The tests use the test vectors of RFC 6238, appendix B.

### 21.6 Messages *(built)*

The message shows the item name and the username as read from Bitwarden
(verified), and the page origin as sent by the client (claimed):

> log in to https://example.com as alice@example.com (Example shop), from laptop

The pre-approval message says what the tap allows, and for how long
after the tap:

> approve one login to https://example.com as alice@example.com (Example shop), from laptop, in the next 60 s

The message never names a time limit for the tap itself.

The item name and the username come from the owner's vault, but they can
hold any text, for example from an import. They get the same treatment
as claimed text (section 7): one line, no control characters and no
characters that change the direction of the text, a length limit, and
escaped HTML. The claimed origin comes after the verified lines.

### 21.7 Grants and the one-use pre-approval *(built)*

Grants are kept per (client, item ID), and the one-use pre-approval per
(client, item ID, page origin). They are not kept per config section
name: a grant must not move to another item through a rename. A grant
for one login does not hand out another login of the same site. On
reload, a grant stays only if the new config still gives the same rule
to that item (`RuleFor` gives the same clients and rule).

**The pre-approval** (step 9 of #103, owner 2026-10-27) is
`sealtap preapprove --login ITEM --url URL`, on the grant core of
`sealtap preapprove` (section 8). It asks for a tap and hands out nothing.

- It waits for the tap as long as any other request: the broker's
  `timeout` setting. No extra limit for logins (owner, 2026-11-11).
- After the tap, the broker keeps a one-use approval for (client, item
  ID, origin) for `LoginPreapproveTime` = **60 seconds**.
- The next login request with the same client, item and origin gets the
  login without a tap, and uses the approval up, in one atomic step. A
  request from another client, for another item or another origin does
  not use it.
- It works for items with `ask = "always"` too, when the rule has
  `preapprove = true`.
- Why: agent-browser waits only 15 seconds for a credential plugin, and
  a tap often takes longer. So the wait runs in a sealtap command.

**The remembered login** (#190, owner 2026-11-16). On a small host one
run of `bw` takes about 6 s. A login that ran `bw sync --force` and
`bw get item` could not answer in the 12 s of `PluginResolveTime`. So
the fetch happens at the pre-approval, which has no short limit:

- After the tap, the broker runs `bw sync --force` and `bw get item ID`
  once more, runs every check of 21.3 again, and compares the item with
  the message, as after the tap of a login. A change denies the
  pre-approval; then no grant starts. The grant still ends 60 s after
  the tap, not after this fetch: the core keeps the moment of the answer
  on both clocks, so a wall clock that is set back during the fetch
  cannot make the grant longer. The remembered login ends at the same
  time: the broker counts 60 s less the time since the answer, on the
  core's monotonic clock (`Result.SinceTap`). A fetch that takes the
  whole 60 s denies the pre-approval, and the journal points to
  docs/agent-browser.md, "A slow store".
- It keeps that login (the item's fields and the password, never the
  TOTP seed) in memory, with the grant of the pre-approval (`internal/broker/remembered.go`). It is
  never written to disk or to a log. Without it, no grant starts: at
  most `maxRememberedLogins` (64) logins are kept for all clients; one
  more pre-approval is denied (cause `limit`, 429). The request keeps a
  copy; it clears its own copy of the item it read (the password and
  the TOTP seed) before it answers, when it allows and when it denies
  (#205). Before #219, the request cleared these values when its handler
  returned. The client could receive the reply while both values were
  still in broker memory, which caused the timer test failure in #217.
  The remembered copy has its own password bytes and no TOTP seed.
  `TestLoginPreapproveClearsBeforeTheAnswer` checks the fetched bytes
  before the grant starts and before a denial is recorded.
- The login request that the core allows by that grant gets the login
  from memory, with **no run of `bw`**. Before the core decides, the
  broker runs every check of 21.3 on the remembered item against the
  config of now: the section, the rule, the client, the origin, and the
  item ID. After the decision it checks them once more, as for any login.
- The remembered login is cleared at its use, at the end of its grant
  (`LoginPreapproveTime`, 60 s after the tap), when the grant is
  cancelled or ended by a reload, at a reload that changes `[logins.*]`
  (a reload refuses that change today; the broker clears it anyway), and
  at the stop. A timer clears it at its end even when no request comes.
  The timer runs on the monotonic clock, which stops while the host
  sleeps: after a suspend, the login goes at the next request (each
  check also compares the wall clock) or when the core ends the grant,
  and it cannot be used after its end.
  When the core allows a login by the grant, the login request takes the
  remembered login at once, before any step that can fail; so a failed
  notice, a failed audit write, a hang-up or a stop after that point
  still clears it. Every grant end that comes with the answer of a
  request (its last use, a Deny) clears the login of that grant too.
- The TOTP seed is not kept: the login hands out only the username and
  the password, and `sealtap.totp` reads the item again (21.10).
- When the remembered login is gone but the grant still lives, a login
  without the no-tap header uses the grant and fetches the item, with
  one `bw sync --force`. With the no-tap header it gets 428 (21.10).
- The trade-off: one password stays in the broker's memory for up to
  60 s after the tap. The store's session key alone does not open the
  items: bw also needs its encrypted copy of the vault on disk. But who
  can read the broker's memory can also read that file, as the same
  user, so one password in memory for 60 s adds little. In those 60 s, a
  changed password, a trashed item, an item moved out of the collection
  or a removed URI each go out once in the old form; the next login
  fetches the item again. `bw serve` was not chosen: it keeps an
  unlocked vault behind a local HTTP port.
- Each run of a store program is logged at debug level, with the store,
  the step and the time (`store.StepTimer`). A run of 2 s or more is
  logged at info level: a slow store shows in the journal, not only as
  "no answer from the broker in time".

### 21.8 Audit events

*(Built.)* New events: `login_list` (client, collection section, page
origin, the number of items; or the `cause` of a refused list, such as
`paused`), `login_totp` (client, section, item ID,
page origin, the decision and why), the request events of section 9 with
the kind `web_login` and the subject fields `logins`, `item` and
`origin`, and the `preapprove` events of section 9 with these subject
fields. No event holds a
password, a TOTP seed, a TOTP code or a username.

### 21.9 What the broker reads from bw *(built)*

| when | command | what the broker reads |
|---|---|---|
| a list | `bw sync --force`, then `bw list items --collectionid ID --nointeraction` | stdout: one JSON array of items. Of each item: `id`, `type`, `name`, `reprompt`, `deletedDate`, `archivedDate`, `collectionIds`, `login.username`, and `uri` and `match` of each `login.uris`. It checks `login.password` and `login.totp` (a string or `null`) and keeps neither. |
| a login, before the tap | `bw get item ID --nointeraction`, with no sync; only when bw does not have the item or its copy fails a check (21.3), `bw sync --force` and `bw get item` once more | the same fields, and `login.password` and `login.totp`, each into its own buffer that is cleared after use. |
| a login, after the tap | `bw sync --force`, then `bw get item ID --nointeraction` | the same. |
| a pre-approval, before the tap | as a login before the tap | the same. |
| a pre-approval, after the tap | `bw sync --force`, then `bw get item ID --nointeraction` | the same; the broker keeps a copy of the password, not of the seed, for the one login (21.7). |
| a login by a pre-approval | nothing | the remembered login (21.7). |

- `bw list items` returns whole items, with every password of the
  collection. The broker skips every other field without keeping it, and
  clears the whole answer at once.
- Items that are not logins (`type` is not 1), in the trash, archived,
  or whose `collectionIds` do not hold the collection are left out of a
  list.
- A login with no password, or a password with a NUL byte, is refused.
- Limits: 500 items in a collection, and 1 MiB for the whole answer, as
  for every store program; 100 URIs and 100 collections of an item, 1024
  bytes of a name or a username, 2048 bytes of a URI. An answer over a
  limit is refused: the broker never cuts a field. One bad item refuses
  the whole list, so the list fails closed.
- `reprompt` is read too (21.3).

### 21.10 The agent-browser plugin *(built: `internal/client/abplugin.go`)*

Issue #104. `sealtap agent-browser-plugin` is the credential plugin of
[agent-browser](https://github.com/vercel-labs/agent-browser). It is a
subcommand of `sealtap`, so it ships in the same signed release (#104
open question 4). agent-browser runs it once for each request: it writes
one JSON request to the plugin's stdin and reads one JSON answer from
its stdout. This is the protocol `agent-browser.plugin.v1`.

**Tested version: agent-browser 0.38.1** (`PluginVersion`). The tests
send requests that agent-browser 0.38.1 wrote to a recording plugin on
2026-11-13 (`internal/client/testdata/agent-browser-0.38.1/`). Another
version may change the protocol: test it before you use it.

The config of agent-browser (`~/.agent-browser/config.json`) runs it:

```json
{"plugins": [{"name": "sealtap", "command": "/usr/local/bin/sealtap",
              "args": ["agent-browser-plugin"],
              "capabilities": ["credential.read", "command.run"]}]}
```

agent-browser does not split `command` at spaces: the subcommand goes in
`args`.

**The flow.** agent-browser waits only 15 seconds for
`credential.resolve` and 60 seconds for `plugin run`. A tap often takes
longer. So the tap comes first, in a sealtap command that waits as long
as any other request (21.7):

1. `sealtap preapprove --login ITEM --url URL`. The person taps Approve.
2. Within `LoginPreapproveTime` (60 s) after the tap:
   `agent-browser auth login NAME --credential-provider sealtap --item ITEM --url URL`.
   The plugin asks the broker for the login with the no-tap header. The
   pre-approval covers it, and is used up.
3. If the site asks for a code:
   `agent-browser plugin run sealtap sealtap.totp --payload '{"itemRef":"ITEM","url":"URL"}'`,
   within `LoginTOTPTime` (2 minutes) after the login (21.3).

**The no-tap header.** The plugin's login request has the header
`Nodkey-No-Tap: 1` (`api.NoTapHeader`). When the broker keeps no
remembered login (21.7) for the client, item and origin, and no
`window` grant covers the item, it answers 428 Precondition Required at
once, before any run of `bw`, with a `denied` entry with the cause
`no_tap`. That entry has no `logins`, `item` or `origin`: the section is
not known without the store. Else the broker runs every check of 21.3 as
for any login; when nothing covers the login then, it answers 428 in
the same way, with the full subject. It sends no message, so the
phone never shows a request that agent-browser has already given up on. The
plugin's error for 428 tells the agent to run `sealtap preapprove --login`
first, and adds that a refused pre-approval means that the item does not
cover the page or the client: the early 428 cannot tell that apart.
Another value of the header is refused (403, `not_allowed`). The header
only takes away the tap: it never allows what a tap would not. Other
paths ignore it.

**Requests and answers.** Each answer has `"protocol":
"agent-browser.plugin.v1"` and `success`.

| request `type` | capability | request fields | answer |
|---|---|---|---|
| `credential.resolve` | `credential.read` | `itemRef`: the item ID (a UUID); `url`: the page; `profileName` is not used | `credential`: `username`, `password`, and `url` (the page of the request, without its fragment) |
| `sealtap.list`, or its old name `nodkey.list` | `command.run` | `url`: the page | `data.logins`: `id`, `name` and `username` of each item that matches the page (21.3 step 1); never a password |
| `sealtap.totp`, or its old name `nodkey.totp` | `command.run` | `itemRef`, `url` | `data.code`: one TOTP code (21.3 step 3) |
| `plugin.manifest` | any | none | `manifest`: the name `sealtap` and the two capabilities |

- An old name of a type gets the same checks and the same answer. No
  answer holds the type. The error for a wrong capability names the type
  that was asked for.
- `itemRef` must be an item ID, not an item name: names can repeat
  (#104 open question 2). `sealtap.list` shows the IDs.
- A request with no `url`, or `url` null, is refused (#104 open question
  3): the broker always needs a page to check and to show. agent-browser
  sends null when the command has no `--url` and its auth profile has
  none.
- The plugin checks the page as the broker does (21.4) before it loads
  the config: an `http` page is refused at once.
- The plugin waits for the broker at most `PluginResolveTime` (12 s) for
  `credential.resolve`, and `PluginCommandTime` (50 s) for the others,
  so its answer comes before agent-browser stops it.
- **A refusal** is `"success": false` with an `error` that starts with
  `sealtap: `, and one line on stderr. For a `403` it has the text of
  section 15, such as `sealtap: login: denied` (`sealtap.totp` has a text of
  its own). The plugin always sends the no-tap header, so its own request
  never waits for a person: a Deny or a timeout of the tap shows in
  `sealtap preapprove --login`. The error is a fixed text of sealtap, or an
  error of the client config (with its path, or the broker's address). It
  never holds a value, the item reference or the page. The
  exit code is 0 whenever an answer is written, because agent-browser
  0.38.1 drops the answer of a plugin that exits with another code. For
  `credential.resolve`, agent-browser shows only "returned
  success=false", not the error; `plugin run` shows the error.
- **The password** is written into one buffer of exactly the size of the
  answer, which is cleared after the write. A password that is not UTF-8
  text is refused: a JSON string cannot hold it.
- The plugin reads at most 64 KiB from stdin. It ignores fields of the
  request that it does not use, so a new optional field of agent-browser
  does not break it. A field that it uses must have the right type.

**Where the values go.** agent-browser's daemon reads the answer of
`credential.resolve` and fills the form. agent-browser's normal output
shows only "Logged in as NAME". The TOTP code of `sealtap.totp` is
printed by `plugin run`, for the agent to fill: it is good for one
period, and only one is given for each login. Neither the plugin nor the
broker writes a password, a seed or a code to a log or the audit log.
The agent can still read a filled field, and it has the session after
the login (THREAT-MODEL.md T48).

**Chrome's "Save password?" prompt.** A Chrome that an agent drives
offers to save a filled password in Chrome's own password manager.
`docs/agent-browser.md` shows the `agents` Chrome profile that turns it
off.

## 22. The client on macOS

Issue #35. The client is built. Releases up to 0.16.x have no files for macOS.
Nobody has tried it on a real Mac: it is tested only in CI.

Many people run their agent on a Mac. So the client runs there too: `sealtap
run`, `ssh-agent`, `ssh-grant`, `preapprove`, `agent-browser-plugin`,
`keygen`, `pair`, `doctor` and `version`. The broker stays on Linux.

### 22.1 What runs where

| command | Linux | macOS | other systems |
|---|---|---|---|
| `run`, `ssh-agent`, `ssh-grant`, `preapprove`, `agent-browser-plugin`, `keygen`, `pair`, `doctor` | yes | yes | no: they stop with an error |
| `run --secret-file` | yes | no: macOS has no safe private file in memory | no |
| `broker` and its subcommands, `try`, `revoke`, `setup`, `doctor broker` | yes | no | no |
| `update`, `install.sh` | yes | yes, from the first release with files for macOS | no |
| `version`, `changes`, `audit verify` | yes | yes | not tested |

A command that does not run on macOS says so in one line before it does
anything else: `sealtap: sealtap broker runs on Linux only; the broker needs a
Linux host (docs/setup.md section 3) (exit 1)`. The help of each command works
everywhere. `sealtap setup move` says that there is nothing to move: nodkey,
the old name of sealtap, had no release for macOS. For the same reason
`install.sh` does not speak of nodkey there, and `ssh-agent` does not listen
at an old socket (section 22.4).

Windows is not planned here. It needs its own agent pipe, its own check of
the owner of a file, and its own lock (issue #35).

### 22.2 The protections, one by one

Every check that macOS cannot answer counts as failed: the client stops, or
it closes the connection. The only things that go on without an answer are
the claimed command lines and the claimed reason of an SSH login, as on
Linux. sealtap uses no cgo. The system calls come from the standard library
and `golang.org/x/sys/unix`, which other dependencies bring already.

| protection | Linux | macOS | as good? |
|---|---|---|---|
| The user at the other end of the agent socket | `SO_PEERCRED` | `LOCAL_PEERCRED`: the effective user ID that the kernel recorded at `connect`. An answer with another version number is refused | yes |
| The process at the other end | `SO_PEERCRED`, and a pidfd on Linux 6.5 and newer | `LOCAL_PEERPID`: only a number, and it is the process that used the socket last. A new process can get the number of a process that ended | no: a little weaker than Linux before 6.5. It counts only for claimed lines |
| The command lines of `ssh` and its parents, and `SEALTAP_REASON` | `/proc` | `sysctl`: `kern.proc.pid` for the parent and the start time, and `kern.procargs2` for the command line and the environment. The start time must be the same before and after the read. See "Arguments and environment" below the table | almost: with System Integrity Protection, macOS can hide the environment of its own programs, such as `/usr/bin/ssh`. Then the message shows no reason |
| Nobody reads the memory of sealtap | `PR_SET_DUMPABLE` 0 | `PT_DENY_ATTACH`, and a soft limit of 0 for core dumps | **no**, see 22.3 |
| Nobody else can read a private file or change a file or a directory: owner and mode | the owner, the mode, and the POSIX ACL behind the group bits | the owner and the mode, with the same rules. For a private file, any group bit is refused, as there is no POSIX ACL that could explain it | almost: macOS shows a file of the user `_unknown` (ID 99) to every user as their own. Such a file comes from root, or from a disk that was used with "Ignore ownership" |
| The same: the access list | the mode shows it | the mode does **not** show an ACL of macOS. So sealtap reads the ACL of each file (`fgetattrlist` on the open file) and of each directory on the way (`getattrlist`), and refuses one with an entry that is not `deny`. An answer that is cut, or that sealtap cannot read, is refused. The entry `everyone deny delete` that macOS puts on a home directory is fine | yes |
| A file that sealtap makes: the key, the client config, the token file of a standing grant, the lock | mode `0600`, or less with a strict umask | the same. A new file can also inherit ACL entries from its directory, and the mode does not remove them. So sealtap checks the ACL of the open file before it writes a secret into it, and of the token file each time it uses it. For the token file, a shared directory on the way is refused too, which passes on Linux when root or the user owns it (section 8): `/tmp/token` is refused | yes |
| File systems where the owner and the mode mean something | an allow list for the TLS key and other files with the checks of section 14 | `apfs` and `hfs` only, for these files and the config, and for each directory on the way, and never a volume with "Ignore ownership on this volume" | yes |
| One agent for one socket | `flock` | `flock`. A socket that is left over must refuse 11 connections in half a second before sealtap removes it: macOS also refuses one when the queue of a live socket is full. Another sealtap never loses its socket so, as it holds the lock; another program whose queue stays full that long can | almost |
| `ssh` hangs up while the request waits | `POLLRDHUP` | `poll`, asked for `POLLIN` and `POLLHUP`, reports `POLLHUP` when the other side closed the connection, or its half for writing, also when bytes wait that nobody read | yes |
| The mask of the output, and the signals of the command | section 5 | the same code. `TIOCGETA` says whether stdout and stderr are a terminal | yes |
| `keygen` removes the key when it cannot print the pin | it ignores `SIGPIPE` | the same | yes |
| Variable names that run or print a value | the deny list of the broker | the same list, checked by the broker for every client. `DYLD_*` is on it | yes: names that only programs of macOS read were checked on macOS too, on 2026-12-27, with the programs of macOS and Xcode, and Homebrew. The list has those that showed the value, such as `DEVELOPER_DIR`. The settings of the runtimes (`Malloc*`, `OBJC_PRINT_*`, `NSZombieEnabled`), `CFNETWORK_DIAGNOSTICS` and `TOOLCHAINS` did not show it |
| A secret in a file (`--secret-file`) | a sealed file in memory | nothing: a RAM disk is a volume that every process of the user can read, and shared memory has a name that others can open. sealtap stops before it asks | does not run |

**Arguments and environment.** `kern.procargs2` gives the arguments and the
environment in one piece, with the number of the arguments. A process can
write over its own arguments, such as Node.js when it sets a title. Then
counting can run on into the environment, and a variable, maybe a secret,
would look like an argument. So when a counted argument has the form
`NAME=value`, or the last one has a `=` at all, as in
`ssh web-1 'LANG=C apt upgrade'`, the message shows
`[hidden: it can hold a variable]` in place of this command line. An option
after `-o`, such as `-o ControlMaster=auto`, is not hidden.

One case is not seen: a program that writes a title which ends inside a
variable, and does not clear the rest of that variable. When this rest is the
last text that counts as an argument, and has no `=`, it can be in the message.
sealtap cannot tell this from a normal command line: macOS does not say where
the arguments end. The only other sign is a first argument that does not fit the
path of the program. Normal commands have that too, such as a program that a
small wrapper starts, and the person must see those. Node.js does not leave
such a rest: it writes a title only over its arguments, and clears what is
left of them.

sealtap clears the piece after use and keeps only `SEALTAP_REASON`, or its
old name `NODKEY_REASON`, of the environment.

### 22.3 The memory of sealtap

On Linux, another process of the same user cannot read the memory of
`sealtap run`. On macOS, sealtap can only make this harder. `sealtap run` and
`sealtap agent-browser-plugin` do this before they ask:

- `PT_DENY_ATTACH` stops a debugger that attaches with `ptrace`. It does
  **not** stop a program that gets the task port of sealtap. macOS gives that
  port to root, and to programs that are signed as a debugger, when the user
  allows them.
- When a debugger is attached with `ptrace` already, the kernel ends sealtap
  at this call.
- sealtap sets its soft limit for core dumps to 0, so a crash writes no core
  file. The hard limit stays. This is a difference from Linux (section 16):
  the command inherits the soft limit. It is 0 by default on macOS. A
  command that must write a core file has to raise it.
- If one of the two calls fails, sealtap stops before it asks. On a system
  where sealtap has neither these calls nor those of Linux, it stops too.

**The agent can run its own code inside sealtap.** A Go program for macOS
always loads the system library with the dynamic loader. So who starts
sealtap with `DYLD_INSERT_LIBRARIES` gets code into its process, which none
of the calls above stops. On Linux the binary is static, and `LD_PRELOAD`
does nothing to it. The deny list of the broker is about the names of
secrets, not about the environment of sealtap. The hardened runtime of macOS
would close this way, but the binary has to be signed for that. The releases
do not have it.

All this changes less than it seems. After the approval, the value is in the
environment of the command, and on both systems a process of the same user
can read that (THREAT-MODEL.md section 5, item 1; on macOS with `ps eww`,
but for the programs of Apple). That user can also read the TLS key of the
client. No way here gets a value without an approval.

### 22.4 The files of the client

- The config is `~/.config/sealtap/client.toml`, as on Linux, not a file in
  `~/Library`. So the docs, `SEALTAP_CONFIG` and `--config` mean the same on
  both systems. The old folder `~/.config/nodkey` and the old names of the
  variables count too, by the rules of section 14.
- The key and the config must not be in a folder that iCloud Drive copies,
  such as `~/Documents` or `~/Desktop` when it is on. sealtap cannot see
  that. docs/setup.md section 11, "On a Mac", has this warning.
- The default socket of `sealtap ssh-agent` is `~/.sealtap/agent.sock`: macOS
  has no `XDG_RUNTIME_DIR`. When that variable is set, it counts, as on
  Linux. sealtap makes the directory with mode `0700`. The rules of the
  socket are those of section 15. A path of a socket has at most 103 bytes
  on macOS (107 on Linux). There is no `~/.nodkey/agent.sock` next to it:
  `ssh-agent` never ran on macOS under the old name.
- `sealtap ssh-agent` starts at login with a LaunchAgent of the user.
  docs/setup.md section 11, "On a Mac", has the file. The user, and so the
  agent, can change it, as a systemd user unit on Linux.

### 22.5 Install and releases

A release gets the files `sealtap_VERSION_darwin_arm64.tar.gz` and
`sealtap_VERSION_darwin_amd64.tar.gz`, built as the others: without cgo,
with `-trimpath`, in `SHA256SUMS`, and with the same build attestation.
`install.sh` takes them with the same checks (section 18). On macOS it also
refuses a file or a directory that has an ACL entry that is not `deny`, and
one on a volume that ignores owners, or that is not `apfs` or `hfs`. It reads
the ACL with `ls -lde`, which does not say when it cannot read one; as root,
on a local disk, that needs a broken disk. It
uses only programs that macOS brings, and `gh`, which it downloads and
checks as on Linux. When it refuses `/usr/local/bin`, which Homebrew often
gives to its user, it says to use `/opt/sealtap/bin`.

It gets `SHA256SUMS` first. When that has no file for macOS, as in releases
up to 0.16.x, `install.sh` says so and stops, before it downloads anything
else.

sealtap is not signed or notarized by Apple. The build attestation is what
proves where the file comes from. `curl` in a terminal normally sets no
quarantine mark, so Gatekeeper does not look at the file. When macOS does
block it, `install.sh` stops, because it runs the new file before it puts it
in place.

### 22.6 Tests

The tests of the client and of the config run on macOS as they do on Linux.
Tests of what only Linux has are in `*_linux_test.go`. CI runs them on a
macOS runner of GitHub, also with real ACLs, a real socket and a `ssh` that
hangs up, and `install.sh` with the programs of macOS
(`scripts/release-check/macos-install.sh`). No test needs a real broker host. Until a person
tried it on a real Mac, the docs say "tested only in CI".
