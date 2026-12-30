# sealtap-seal: put a secret into an encrypted file

A git repo with the config of your hosts often keeps secrets encrypted
with [age](https://github.com/FiloSottile/age) or
[sops](https://github.com/getsops/sops). Someone has to encrypt each
value. `sealtap-seal` does that under `sealtap run`: you put the value into a
store, the agent runs one command, you tap once, and the agent sees only
the encrypted file.

```sh
sealtap run --secret SEAL_VALUE=db-password --reason "seal the new password of db-1" -- \
  sealtap-seal --recipient age1HOST_KEY --recipient age1RECOVERY_KEY secrets/db-1.age
```

It prints the path and the size of the encrypted file and the public
keys, never the value.

## What it protects, and what not

It keeps the value out of the chat, the logs and the files of an agent that
does what it should. **It does not stop a hostile agent that gets a tap.**
The phone shows the machine and the secret as checked by the broker, but
the command only as the agent claims it. The agent can name
`sealtap-seal` and run something else. For a short time, the value is in
the environment of a process on the agent machine, and each process of
the same user can read it there. See [THREAT-MODEL.md](../../THREAT-MODEL.md),
T63 and section 5.

Do not use it for a value that must never be on an agent machine. Encrypt
such a value on a trusted computer.

## Install it

You need `age`, or `sops` for `--sops`, on the agent machine. Get the
script from a release that you trust, look at it, and install it as root:

```sh
export HOME=/root
VERSION=X.Y.Z
curl -q -fL -o sealtap-seal "https://raw.githubusercontent.com/code6x/sealtap/refs/tags/v$VERSION/contrib/seal/sealtap-seal"
less sealtap-seal
install -o root -g root -m 0755 sealtap-seal /usr/local/bin/sealtap-seal
```

The script must belong to root, so that the agent cannot change it.
Install `age` and `sops` in the same way: the script takes the first ones
in the `PATH`.

## Set it up

1. Make a key pair on each host that opens the secrets, as root on that
   host: `age-keygen -o /etc/age.key`. The private key stays there. Make a
   recovery key too, on a trusted computer, and keep it offline.
   `age-keygen -y FILE` prints the public key, `age1...`. A public key is
   not secret, but the right one matters: whoever has its private key can
   read the value. Keep the list of the public keys in git, and look at
   each change of it.
2. Put the value into your store, from the phone or a trusted computer
   ([docs/setup.md section 5](../../docs/setup.md#5-stores)).
3. Let the agent machine ask for it, with a tap each time, in
   `/etc/sealtap/broker.toml` on the broker host:

   ```toml
   [access.seal]
   clients = ["laptop"]
   ask = "always"

   [secret.db-password]
   store = "main"
   id = "00000000-0000-0000-0000-000000000000"
   access = ["seal"]
   ```

4. The agent runs the command at the top.

**Before you tap,** check that you asked for this now, that the machine and
the secret are the right ones, and that the command is the one that you
expect. The command is what the agent claims. When you are not sure, deny.

The phone does not show the public keys: sealtap hides long random text in
a command, so you see `--recipient ***`. **Before you commit or deploy the
file,** compare the keys that `sealtap-seal` printed with your list in git.
A file of age does not hold them, only how many there are. A file of sops
holds them.

## The arguments

```text
sealtap-seal [--sops KEY] [--replace] --recipient AGE_PUBKEY... OUT_FILE
sealtap-seal --random [--sops KEY] [--replace] --recipient AGE_PUBKEY... OUT_FILE
```

- `--recipient AGE_PUBKEY`: a public key of age, `age1...`. Give it once for
  each key. Each of them alone can open the file. Another kind of key,
  such as an SSH key, is refused.
- `OUT_FILE`: the encrypted file. Without `--sops`, it is a file of age that
  holds exactly the bytes of the value.
- `--sops KEY`: write a YAML file of sops with this one key. The value can
  have many lines, but it must be UTF-8 text.
- `--replace`: write over `OUT_FILE`. Without it, a file that is there stops
  the command. The whole file is replaced, also other keys of a sops file.
  So use one file for each secret.
- `--random`: do not take a value, make one (below).

The value comes only from the environment variable `SEAL_VALUE`. The
exit code is 0 when the file was written, 64 for wrong arguments, and 1 for
any other error. After an error there is no new file, and an old file is as
it was.

**sops and `.sops.yaml`.** `sealtap-seal` does not read `.sops.yaml`, and it
takes no setting of sops from the environment. The file has only the
recipients that you give, and the value is always encrypted. When you
change the file with sops later, sops uses what the file itself says.

## A value that nobody needs to know

For a password that only your own services use, no store and no tap is
needed:

```sh
sealtap-seal --random --recipient age1HOST_KEY --recipient age1RECOVERY_KEY secrets/queue.age
```

It makes 32 random bytes, as 43 letters, digits, `-` and `_`, and encrypts
them. It never shows them.

## Later

- **Open a file** on its host: `age -d -i /etc/age.key db-1.age`, or
  `SOPS_AGE_KEY_FILE=/etc/age.key sops decrypt db-1.yaml`. Never do this on
  an agent machine.
- **Change a value:** put the new value into the store, and run the same
  command with `--replace`. Commit the file and deploy it. Then turn the
  old value off where it is used: git keeps the old file for ever.
- **Add a host key, or remove one:** run the same command again, with
  `--replace` and all the public keys that the file needs now. A value of
  `--random` is in no store: open the file with the recovery key on a
  trusted computer and encrypt it again there, or make a new value.
  A key that you remove can still open the old file in git, so change the
  value too.
