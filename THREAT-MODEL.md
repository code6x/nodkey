# sealtap threat model

Status: accepted for version 1 on 2026-10-12.

This file says what sealtap protects, from whom, and where it stops. Read
[DESIGN.md](DESIGN.md) first for the words and the flows.

## 1. The problem in one paragraph

An AI coding agent works on a machine where it can do almost anything. It
can be wrong, it can be tricked by text it reads (prompt injection), and
anything it prints may end up in its context and in the model provider's
logs. If an SSH key or an API token sits on that machine, the agent can use
it at any time, for anything. sealtap moves the keys and the secret-store
access to another machine and asks a person before each use.

## 2. What we protect

| asset | where it lives |
|---|---|
| SSH private keys | broker memory; encrypted credentials on the broker host's disk |
| secret-store access (`bws` token, `bw` master password and session key, 1Password service account token, Infisical client secret and access token) | broker host |
| secret values | the store; for a moment the broker; after approval, the one command on the agent machine |
| the approval decision | Telegram, the broker |
| the audit log | broker host, and hash copies in the broker's journal |
| the Telegram bot token | broker host |

## 3. Who we trust, and how much

| actor | trust |
|---|---|
| the approver (the person) | Trusted. Their judgment is the security check. With `[telegram] user_ids`, each listed person is an approver, and each is trusted alike: any of them can approve any request of the broker. |
| the approver's phone and Telegram account | Trusted. Anyone who can use this account can approve. So the account must not be logged in on any agent machine (see T7). With more than one approver, this holds for each account, and the weakest of them decides how safe the broker is (see T5). |
| Telegram's servers | Trusted to deliver messages and to say truthfully who pressed a button. They see the message text, never a secret value that sealtap fetched. |
| the ntfy server and its operator (only with `[ntfy]`) | Trusted to deliver messages and answers, and not to change them. Whoever runs the server can forge an answer, as Telegram could, and sees the message text, never a secret value that sealtap fetched. Use a server that you run yourself (see T40). |
| everyone who can read the ntfy request topic (only with `[ntfy]`) | Trusted as the approver. ntfy does not say who pressed a button, so anyone who can read the request topic can approve. So it must be read only on the approver's phone, never on an agent machine (see T40). |
| the broker host | Fully trusted. Root on the broker host can read and change everything. |
| the agent machine | **Not trusted.** The agent may be root there. |
| the agent | **Not trusted.** It may make mistakes, lie, or follow injected instructions. |
| the network between client and broker | Not trusted. |
| target SSH hosts | Trusted to be who their host key says. |
| the secret stores and the `bws` / `bw` programs | Trusted. Install them from the official source and check what you install. |
| 1Password's servers, and the 1Password SDK with its WebAssembly core | Trusted. The SDK runs inside the broker's process, and 1Password's servers answer it. Both could hand out a wrong value, or keep the token and the vault. Use the official SDK at a version you checked, and a service account that can read one vault only (see T39). |
| Infisical's servers, and the Infisical SDK | Trusted. The SDK runs inside the broker's process, and Infisical's servers answer it. Both could hand out a wrong value, or keep the client secret. The store uses the SDK for two calls only (log in, read one secret). Use the official SDK at a version you checked, and a machine identity that can read one project only (see T41). |
| the Bitwarden accounts that can read the secrets of the stores | Trusted. Anyone who can use such an account can read these secrets in Bitwarden's own apps, with no tap. So these accounts must not be logged in on any agent machine (see T32). |
| GitHub's API (`api.github.com`) | Trusted only to name the newest release. A false answer can only give a wrong notice or hide one; it cannot install anything (see T34). |

## 4. What sealtap promises

1. **No use without a yes.** The agent cannot get a secret or an SSH
   signature unless the approver tapped Approve for that request, or a grant
   or a "never ask" rule allows it. With more than one approver
   (`[telegram] user_ids`), one Approve of any listed approver is enough:
   the first valid tap decides.
2. **The SSH key stays on the broker.** The agent gets signatures, never the
   key.
3. **A signature works for one session only.** It is bound to one SSH
   session with one host and one remote user. It cannot open a session to
   another host, or a later session. (The session itself can stay open for
   a long time; see section 5.)
4. **The host shown is the real host.** The broker checks the host key from
   `session-bind@openssh.com` against its own list, and refuses clients that
   do not send it. This holds when each host has its own host key; the
   broker refuses a list where two names share one key.
5. **No value in the agent's output by accident.** sealtap has no command
   that prints a secret. Values go only into the environment of the one
   command, or into a private file in memory for it (T65).
6. **A record.** Every request and decision is in a hash-chained log, and
   nothing is approved unless its record is on disk first. A grant from an
   "Approve N min" tap starts only after its decision is on disk.

## 5. What sealtap does not promise

Read this part carefully. These are real limits.

1. **After approval, the secret is on the agent machine.** It is in the
   environment of the command, or in a file in its memory (T65). The
   command runs as the agent's user, so a hostile agent can read it from
   that process while it runs (for example from `/proc/PID/environ`); it
   needs no root. It can also ask for it with
   a command that prints it. The message shows the command, but the
   command is claimed and a script can hide what it does. sealtap limits
   *when* and *which* secret; it does not stop a hostile agent from
   keeping a secret it was given.
2. **After an approved SSH login, the agent has a shell on that host.** It
   can do anything that user can do there. It can keep the connection open
   and reuse it without new taps (`ControlMaster`, `ControlPersist`). It can
   add its own key to `authorized_keys` and come back later without sealtap.
   Manage `authorized_keys` with configuration management, so unknown keys
   are removed.
3. **The command and the reason are claims.** The agent can write anything
   there. The message marks them as claimed.
4. **A "never ask" rule is an open door** for that one secret or key, for
   anything on that client. See DESIGN.md decision 3.
5. **The broker host is the root of trust.** Root on it, or a copy of its
   memory, gives every key and token.
6. **Anyone who can use the approver's Telegram account can approve.** That
   includes a Telegram Desktop or Web session on the agent machine.
7. **The audit log on its own does not stop a careful attacker** who can
   write to it (see T17). It needs a copy of the hashes somewhere else.
8. **Keys that were on the agent machine before.** If an SSH key or token
   was ever readable on the agent machine, assume the agent may have a
   copy. Make a new key for the broker and remove the old one from the
   target hosts.
9. **Anyone who can use a Bitwarden account that can read the secrets can
   read them**, without sealtap and without a tap. That includes a login
   on the agent machine: the web app in a browser, the browser extension,
   the desktop app or the CLI (see T32). The same holds for everyone who
   can open the sealtap vault in 1Password's apps (see T39) and for everyone who can open the sealtap project in Infisical's
   apps (see T41).
10. **With ntfy, anyone who can read the request topic can approve.**
   That includes whoever runs the ntfy server, and an ntfy web app or
   desktop client on the agent machine that subscribes to the topic (see
   T40).

## 6. Threats and answers

Each item: what could go wrong, what sealtap does, and the risk that
remains.

**T1. The agent asks for a secret it should not have.**
Only names in the broker config exist, and each lists the clients that may
use it. Unknown names are denied without a message.
The answer tells the names apart, though. The broker checks the names
before the limits of DESIGN.md section 8. So when a limit denies a
request, such as in the pause of 60 seconds after a Deny, a request with
valid names gets `429`, and one with a name that does not exist, or that
the client may not use, gets `403`, both without a message. So an agent
can learn, without a message, which secret names it may use, and with
`sealtap ssh-grant` which hosts are in the broker's `known_hosts` and in
the `hosts` of a key, and the rule and window of a key. For a grant that
is longer than the window of a key that the client may use, the broker
says the window outright (header `Nodkey-Window`, DESIGN.md section 13),
so that a refusal by a rule is not taken for a Deny. We accept this small leak: these are names, not
secret values. (The client may list its key names anyway, with
`/v1/keys`.)
After a wait, the client also learns whether an approver denied the
request or it was not approved in time (header `Nodkey-Denied`, DESIGN.md
section 10). It could guess this before: from the time that passed, and
from the `429` that a new request gets in the pause after a Deny. The
header comes only when the client got the short code, so a name that does
not exist, or that the client may not use, gives the same `403` without
it. It never says who denied, or how many of N approvals came. A `403`
after the short code with no header, from a broker that knows the header,
means that a check stopped the request while it waited or after the tap,
such as a reload that changed its approvers. We accept that the client
can tell this from a Deny.
Risk that remains: the agent can learn the names of the secrets and hosts
that it may use; nothing beyond the rules the approver wrote. An agent
that reads "not approved in time" may ask again at once, and a timeout
starts no pause. The text tells it to tell the approver first; a hostile
agent does not care, but it could do this before too, and the limits of
T9 hold it.

**T2. The agent lies about the command or the reason.**
These fields are marked as claimed, below the verified ones. For
`sealtap run`, the program in the command line is the absolute path of
the file that the client runs, as `PATH` found it. So when a directory
early in `PATH`, such as `node_modules/.bin` of a package or a directory
that direnv adds, has its own `gh`, the person sees that path, not only
`gh`. A name that `PATH` finds only through a relative directory, such as
`.`, is refused. A program that is a symbolic link shows as the link, and
the kernel follows the link at `execve`, so if the link changes while the
request waits, its new target runs. Whoever can change the link, its
directory or the file already controls that program (for `/usr/bin`, only
root). This helps against honest mistakes and tricks, not against a
hostile agent: the client runs on the agent machine.
For an SSH login, `sealtap ssh-agent` reads the command lines of `ssh` and
its parents, and the reason, from `/proc` (DESIGN.md section 6). A
process can change its own command line and environment. So these are
claims too. A process ID can also be used again by a new process: if `ssh`
ends before the agent opens `/proc/PID`, the open could land on another
process (issue #61). So on Linux 6.5 and newer the agent gets a pidfd of
`ssh` (`SO_PEERPIDFD`), opens `/proc/PID`, and then checks with the pidfd
that `ssh` still runs; its files are read through that open directory. If
`ssh` has ended, or the kernel has pidfds but gives none, the request goes without
the command lines and the reason. A parent counts only if its child still
names it as its parent after the open of the parent's directory, as a
process whose parent ends gets another parent. Tests check both: no text
of a new process with the same ID is sent. On an older kernel the open of
`/proc/PID` of `ssh` can still land on a new process, also of another
user. Then its command line and those of its parents can be sent as
claimed text; its reason only if it runs as the same user, as Linux shows
the environment only to that user.
Risk that remains: the person can still be fooled. Deny any request that
looks strange.

**T3. The agent fakes the look of the message.**
It could put new lines, fake "✅ machine:" lines, direction marks, HTML or
links in its text. Claimed text is made one line per field, control and
invisible characters are removed, symbols that draw nothing become spaces,
stacked combining marks are capped and none starts a field, length is
capped, HTML is escaped, the text sits in `<code>`, link previews are off,
and claimed fields always come after the verified ones. The verified part holds only names from the
broker's config and data the broker checked. The broker itself checks that
the remote user name matches a strict pattern, and that environment
variable names match `[A-Za-z_][A-Za-z0-9_]{0,63}`; variable names are shown as
claimed. The broker never relies on checks done by the client. The
approval core checks again that each claimed field is one clean line, and
denies the request if one is not. The Telegram code cleans each claimed
field once more and escapes all text it shows. It cuts claimed fields so
that a message fits in one Telegram message, but it never cuts a verified
line: if the verified lines alone do not fit, no message is sent and the
request is denied. After a decision, the broker may omit repeated names
or the request body (all but its title) to fit the result and all part
decisions. This
does not change what anyone sees before they approve.
Risk that remains: low.

**T4. An old or repeated tap approves something new.**
Each request has a new random 128-bit ID in the button. It works once, only
on its own message, only while the request waits, and only before it
expires. A restart forgets all IDs. The approval core checks all of this
again after the Telegram code, also the user and the button. Taking the
request out of the waiting list and deciding it is one step under one
lock, so two taps cannot both count. A tap that fails a check changes
nothing. The button data is read strictly. A copy of a message with the
same buttons, which someone with a stolen token can send as the bot, has
another message ID, so its buttons do not count. (A forwarded copy has
no buttons at all: the manual test of issue #17 showed this on
2026-10-15.) An Approve on a message that was edited, or
whose buttons are not the ones the broker sent, never counts, because
the broker never edits a message while its request waits (T6), except
for the second tap on a strong key, and it knows that edit (T61). A Deny
there still counts: a Deny is safe whatever the message shows. A second
tap does not change the result that a message shows, and after a
restart, the broker only removes the buttons of an old message and keeps
its text. The message of a grant that opened again is different: it keeps
or gets its **Revoke** button, and shows the end of the grant (T59).
Risk that remains: none known.

**T5. Someone else presses the button.**
The broker accepts only the configured Telegram user IDs (`user_id`, or
the list `user_ids`), each in the private chat with that user, on the
message that the broker sent to that user. A tap on the message of
another approver, or in another chat, does not count. With more than one
approver, each request goes to each approver's private chat, not to a
group: a group can get new members, and every member reads every
request. Only a block with `request_chat_id` sends its part of a request
to a group; see T58.
The bot also reads text messages, for four commands only (DESIGN.md
sections 7 and 8). It answers the text `/grants` (or `/grants@`
and a name) from an approver, in the private chat with that
approver, at most 3 times in any 60 seconds for each approver, and only
in that chat. The
answer lists the standing grants that approver may act on: the machine, the secrets, the windows,
the last use and the end. It never has a token or a hash.
`/pause` and `/resume` are for approvers only, in the private chat; T60
has their rules. The last command is `/id`, and anyone may send it in their private chat
with the bot. The answer is that person's own Telegram user ID: it says
nothing about sealtap, the approvers or the grants. A stranger learns
only that a program answers, and all people together get at most 3
answers in any 60 seconds, one at a time and in the background, so no
tap waits for them. Someone who sends `/id` again and again can keep a
new approver from an answer as long as they do that, no more. An ID gives
no right: only the owner puts it in the config. The person must give it to the owner in person or on a
call: a message with an ID can be from somebody else.
Any other text, and `/grants`, `/pause` or `/resume` from another user or
chat, is ignored
without an answer, so nobody else learns of the grants, and nobody can
make the bot send many messages. A command can approve or renew
nothing, and only `/pause` ends something. `/resume` alone changes
nothing: it needs a tap on its button.
Risk that remains: see T7. Someone who can use the approver's account
can read the list. With more than one approver and no `approvers` on
the `[access.*]` blocks, **any listed approver can approve any request**
of the broker, so the weakest Telegram account among them decides: one
account that is taken over, or logged in on an agent machine, can
approve everything. With `approvers` on a block (DESIGN.md section 7,
"Approvers of a block"), **an approver's account decides only for that
approver's rows**: the block's requests go only to its approvers, and
the core checks the user ID of each tap against the approvers of the
part it is on, after all the checks above. A tap by another approver of
the broker changes nothing and is written as `foreign_tap` with cause
`not_approver`. A request whose secrets have different approvers is
split in parts, and needs the approval of every part, so a taken-over
account can approve only its own part; a Deny by any approver denies all
of it. Revoke, Renew, `/grants`, the warning of a standing grant and the
weekly summary follow the approvers of the grant's rows; Renew needs an
approver of every part. A reload that changes a row's approvers denies
its waiting requests, so a person who was just removed cannot decide
one. The list of all approvers is still the list of who may decide for
a block without `approvers`. List only people who need to approve,
check each account as in T7, and read `sealtap broker config-diff`: it
marks an added approver, and every change of a row's approvers, with
⚠. The audit log names who tapped (`user_id` in
`decision`, `foreign_tap`, and `grant_ended` with cause `revoked`), so a
tap of the wrong person can be found later. The message shows the name
of who decided from the config, never Telegram's display name, which the
user chooses.
**With `required_approvals = N` of 2 or more on a block** (DESIGN.md
section 7, "N of M approvals"), **one account is not enough**: the
block's part of a request passes only after taps by N different
approvers of the block, counted by user ID, each after all the checks
above. A taken-over account counts once, however often it taps; its
second tap changes nothing and is written as `foreign_tap`. Each
approval has its own `approval` entry, and the `decision` entry lists
every approver who approved (`approved_by`). The grant ends at the
earliest end that one of the taps chose, so the taken-over account
cannot make it longer, and one Deny by any approver of the part denies
the request. Scheduled and standing grants and their Renew need N taps
too; Revoke needs one, as ending a grant is always safe. N cannot be
more than the block's approvers, and a reload that lowers N ends the
row's grants, denies its waiting requests, and is marked with ⚠ by
`sealtap broker config-diff`. Risk that remains: N accounts that are
taken over together, or one person who holds two of the approvers'
accounts, still approve. A Renew tap counts until the grant ends, so
the N taps of a Renew may come days apart. With N equal to the number
of approvers, one approver who is away, or one message that cannot be
sent, blocks every request of the block: it is denied at once when its
message reached fewer than N approvers. ntfy cannot tell who tapped,
so it cannot have N of M.

**T6. The bot token is stolen.**
With the token, an attacker can read updates before the broker does, send
messages as the bot, and edit or delete the bot's messages. They cannot
press a button as the approver. Stolen updates make requests time out,
which means deny. A fake message from the bot with fake buttons sends IDs
the broker does not know, so they are refused, and each refused tap is
written to the audit log with a cause, so a forged button can be told
from a person's second tap. At most 20 refused taps a minute of other
users are logged and written, and, as a separate budget, at most 20 of
the approver's own taps. The broker counts the others, so the journal
and the disk do not fill up, and forged taps cannot crowd out the
entries of the person's taps. The broker only queues these entries in
the polling, so a slow disk does not stop the answers; it drops more
than 64 waiting entries, and logs how many. An attacker can also edit a message that
waits for an answer, to show other names, or swap the labels of its
buttons, so that the person approves without knowing it. The broker
edits a waiting message only for the second tap on a strong key (T61), so
it refuses every Approve on a message with any other edit
or with other buttons, writes it with cause
`edited_message`, and sends an alert, at most one in 10 minutes. A Deny
on such a message still counts, if it is the Deny button that the broker
sent there: a Deny is safe whatever the message shows, so the pause and
the end of grants after it still work (T8). The alert goes out then too,
and the tap is written with cause `edited_message`, next to the Deny.
**Revoke all** on an answer to `/grants` with a changed text or label
counts in the same way, with the entry and the alert. A button with other
data on that answer, or on the answer to `/resume`, does not count, and
gives them too. For a message older than about 48 hours, or a deleted one,
Telegram does not show what it looks like now. A tap on it that gives a
right does not count. One that takes a right away counts, but without the
alert, so an attacker who changes a message and waits that long can hide
the change. They gain no right.
When another program polls with the same token, Telegram reports a
conflict. The broker logs an alert, sends an alert message, and stops
taking answers: every request that waits for the person is denied. Then
`sealtap broker` stops with exit code 76, and the example systemd unit
does not start it again, so the alert does not come again at each
restart. With the token, an attacker can stop the broker this way, but
they can deny service anyway, by reading the updates. When the broker
stops, it closes the connection of its waiting `getUpdates` call at once
and polls no more. Still, in rare cases a `getUpdates` request of a
broker that just stopped is on its way, reaches Telegram after the new
broker started to poll, and causes a conflict and an alert although
nobody else has the token (DESIGN.md section 7).
A proxy that inspects TLS, with its own certificate authority in the
system's store of the broker host, sees the token, and it can fake
Telegram's answers, so also taps. The broker logs at start which proxy
it uses (DESIGN.md section 7). Do not use such a proxy for the broker.
Risk that remains: denial of service, misleading text in the chat, and,
rarely, a false conflict alert right after a restart.
Only the button data says what a tap is, never the label. So a tap on a
"Deny" label that the attacker gave the data of an Approve does not
count: that request only expires, without the pause after a Deny. A tap
on an "Approve" label with the data of a Deny denies, with the pause and
the end of grants: that is denial of service too.
Keep the token in an encrypted credential; make a new one if it leaks.
When Telegram no longer accepts the old token, the broker stops with
exit code 77, and the example unit does not start it again until a
person puts the new token in place.

**T7. Someone else can use the approver's Telegram account.**
Telegram runs on several devices at once. If the approver's account is
logged in on the agent machine (Telegram Desktop, or Telegram Web in a
browser there), the agent can press Approve itself. It can also copy the
session files and use the account from anywhere. The same holds for any
other way to control the phone from the agent machine (for example `adb`
or KDE Connect). A taken-over account (for example by SIM swap) can approve
too.
What to do:
- Never log in to the approver's Telegram account on an agent machine.
  Check Telegram's Settings → Devices, and end every session you do not
  need.
- Better: use a Telegram account that is logged in only on the phone.
- Turn on Telegram's two-step verification and a passcode on the app.
- With more than one approver (`user_ids`), all of this holds for every
  listed account: each one can approve every request alone.
- A request group (`request_chat_id`, T58) is read by every member:
  each member's account and devices then see the requests, though only
  the block's approvers can tap.

Risk that remains: real. sealtap cannot see which device pressed a button.
Each added approver is one more account that can be taken over.
A passkey page is a possible later step.

**T8. Approval fatigue.** The person taps Approve without reading.
Grants for N minutes and `ssh-grant` cut the number of taps. One tap on
an `ssh-grant` message allows exactly what its verified lines show: logins
by that client, with that key, as that remote user, to each listed host
(by its host keys in the broker's `known_hosts`), until the end shown.
The broker checks all of it itself; the checks of the client only give
quick errors (DESIGN.md section 13). Limits stop floods. The message is
short and puts the verified lines first. Notices
about "never ask" uses can go to a separate chat, so the approval chat
stays for real decisions. When the person sees something strange and taps
Deny, the client's grants for that secret or key end at once (for a key:
at every host and for every user), so a grant does not keep handing it
out, and the client's new requests for it are denied for 60 seconds
(T9). This holds also when someone else changed the message (T6): a
Deny is safe whatever the message shows, so the Deny button that the
broker sent on it still counts.
Risk that remains: the person may still tap without reading.

**T9. The agent floods the phone.**
Per client: at most 5 waiting messages and 6 new messages in any 60
seconds (with more than one approver, these count requests: a request
to three approvers counts once, and each approver gets at most as many
messages as one approver would); a queue of at most 10; after a Deny, requests for the same secret
or key are denied without a message for 60 seconds, also those that
already wait in the queue. A request leaves the queue only with at least
30 seconds left, so no message comes that cannot be answered in time. A
"never ask" rule sends at most 6 notices in any 60 seconds per client; a
use over that is denied. So a client with such a rule cannot fill the
notice chat, or use up Telegram's limits so that messages for other
clients fail. The Telegram code also sends at most 20 notices in any 60
seconds for all clients together. A use over either limit is denied with
cause `limit`, and it does not count for `max_per_day`. So a burst of
notices of other clients cannot use up the uses of a night; it only
denies uses while the limit is full. A notice about the version of a
client (T33) counts toward neither limit. It has its own: at most 3 in
any 60 seconds, at most one try a minute for each client, and one notice
for each client in each start of the broker, rarely more than one. A
notice about a newer release (T34) shares that limit of 3, with at most
one try an hour after a failure. So do the notices about a security
release (T34): the one for the broker, which comes once a day and makes a
sound, and the silent one for a client, which comes at most once for each
client in each round of a daily check.
With more than one approver, notices go to `notice_chat_id`, which is then
required, so a notice is one message, and the notice limits stay as they
are. A part in a request group (T58) is one message in the group, and
counts as one waiting message, as a part in private chats does. The taps
of group members who are no approvers count in the budget of other users,
so they cannot hide an approver's. The budget of refused taps that the audit log gets is kept for each
approver, so one approver's taps cannot hide another's.
Risk that remains: low. Telegram counts all the messages of the notice
chat. With up to 3 notices about versions in a minute, such as right
after a start, about 18 notices of "never ask" uses already pass the
about 20 that Telegram allows. Then Telegram can refuse a notice of a
"never ask" use with its code 429. If the tries of that notice do not
get through in time, the use is denied, and it counts for `max_per_day`
(DESIGN.md section 7). This needs about 18 such uses in one minute, so
it is rare.

**T10. Someone on the network reads or changes the traffic.**
TLS 1.3, with both sides' keys pinned. The pin is checked on every
connection, and TLS session resumption is off: the broker sends no session
tickets, the client keeps no sessions, and both sides refuse a resumed
session. Each side must send exactly one certificate and prove
that it holds its private key, so a copy of a certificate is not enough.
The client never uses a proxy and follows no redirects. It sends each
request once, and only a final `200` with a valid answer counts. Before
the pin check, anyone on the network can answer. So the errors that the
client prints hold only fixed text, errors of the operating system and
the pins, never text that the other side chose, such as a field of its
certificate: the agent reads that output.
Risk that remains: low.

**T11. The client's TLS key is copied.**
The agent is root on its machine, so it can copy the key. With it, the
attacker can only ask, like the agent. To block a client, remove its pin
from the broker config and restart the broker.
Risk that remains: same as the agent itself.

**T12. A signature is used for a different host or a different purpose.**
The broker only signs SSH authentication requests for the asked key. It
parses the data to sign itself and refuses any other kind of data (for
example git commit signatures), also a request with bytes after its last
field. It checks the session-bind signature and the session identifier.
It refuses a host that is not in the key's `hosts` list, when the key has
one. It refuses clients without a session-bind, more than one
session-bind, and forwarded binds. It refuses weak or unclear algorithms:
a key exchange with SHA-1, RSA signatures with SHA-1 (from the host or from the broker's
own key), unknown sign flags, and host certificates. Signing takes the
result of the checks, not raw bytes, so the broker signs only data that
it checked. The forwarding flag comes from the client, so refusing it
stops honest mistakes, not a hostile agent; the host check above does not
depend on that flag.
`sealtap ssh-agent` sends the broker every session-bind of the agent
connection, at most 2, with the exact bytes of the key, the data and the
flags; it refuses a third session-bind, and then asks nothing for that
connection. It gives `ssh` a signature only after it checked that the
format fits the key and the flags, and that the signature is valid for
the data. That is a check of the broker's answer, as for `sealtap run`
(T10); the checks that matter are the broker's.
Risk that remains: low.

**T13. The agent keeps access after an approved login.** See section 5,
item 2.
Risk that remains: real; outside sealtap.

**T14. The agent keeps a secret after approval.** See section 5, item 1.
With `--no-mask` (and by default on a terminal), `sealtap run` itself
keeps no value: it replaces itself with the command (`execve`), so the
value is only in the environment of the command, or in its file in memory
(`--secret-file`, T65). When it masks the
output (the default), it holds the values while the command runs, to
mask them, and stays not dumpable. Before it asks, it marks itself not
dumpable, so it writes no core dump while it holds the values, also when
the agent sets `GOTRACEBACK`, and other processes of the user cannot read
its memory then. The command itself is dumpable again. Use short-lived or narrow secrets, and rotate a
secret after a strange request.
Risk that remains: real.

**T15. A secret leaks by accident into logs, messages or the agent's
output.**
No print command. Values that sealtap fetched are never logged, never in
errors, never in the audit log, never in Telegram. Store program output is
never logged. `sealtap run` prints only its own fixed text, the short code
of the `102 Processing` answer, the HTTP status, names from its
arguments and its config, and in a warning the broker's version from
the header `Nodkey-Version`, only when it is a release version: digits
and dots (DESIGN.md section 10). It never prints an answer body or any
other header, and nothing after the command started. A command line can hold
a secret the agent typed in (for example `mysql -pSECRET`), and it would
go to Telegram and the audit log. So
the broker masks values that look like secrets in every claimed field, and
shows at most 8 arguments. DESIGN.md section 7 lists what is masked, and
gives examples of what is not. It masks values of options with secret
names, `-p`, options of some programs such as `redis-cli -a`, values after
keys such as `password=` or `"token":`, headers, passwords in URLs, PEM
blocks, known token shapes, and long random-looking words. A field longer
than 64 KiB is not shown at all, so no field is cut before it is masked.
The variable name decides what the command does with the value. With some
names, common programs print the value, write it into a file or a file
name, send it to a server, or run it, for example `LD_PRELOAD`,
`JAVA_TOOL_OPTIONS`, `GIT_TRACE`, `PS4` or `PYTHONWARNINGS`. The person
sees the name in the message, but may not know what it means. So the
broker refuses these names, before any message, grant or rule, and the
client refuses them before it asks. The match ignores case, because some
programs read a name in lower case too (`npm_config_*`). DESIGN.md
section 5 lists them, with the reason for each.
Risk that remains: the proxy names (`HTTPS_PROXY`, `http_proxy` and the
like) stay allowed, because a proxy URL can hold a password on purpose.
A secret in them that is not a proxy URL, such as a bare token, is
printed by curl and wget and looked up as a host name. The person sees
the name in the message (`as:`). Masking is best effort and finds the
common forms only.
A secret in another form is shown as it is, for example a plain word
(`htpasswd -b users.txt dev SECRET`) or an option of a program the broker
does not know. A hostile agent can always get a secret past masking. The
claimed text stays a claim. The command itself may print a secret. By
default, `sealtap run` replaces each fetched value in the command's
stdout and stderr with `***`, also when the value comes in more than one
read (DESIGN.md section 5). This stops a mistake, not a hostile agent or
command: a value in another form, such as in base64, reversed, split
between stdout and stderr, or written to a file, is not masked. The
output is not filtered with `--no-mask`, nor by default when stdout and
stderr of `sealtap run` are both a terminal: then a person reads it, and
the command owns the terminal. An agent that runs its commands in a
pseudo-terminal of its own gets the values unmasked there; `--mask`
masks also on a terminal. The deny list of variable names
covers common programs only: a setting of another program can still show
its value, such as `UNZIP` for unzip. The agent also sets the rest
of the command's environment, which the message does not show, so a
hostile agent can set `LD_PRELOAD` there and read any value (section 5,
item 1). The deny list stops mistakes and simple tricks with the name that
the person sees.

**T16. The broker host is broken into.** Everything is lost. Advice: a
dedicated user, the systemd sandbox settings in the example unit
(`contrib/systemd/sealtap.service`), secrets as encrypted credentials
sealed with the TPM, no agent running on that host, updates. The broker
marks itself not dumpable, so other processes of its user cannot attach
to it or read its memory. Swap and hibernation write memory to disk, with
the keys, the tokens and, for a moment, secret values in it: use
encrypted swap or none, and no hibernation, on the broker host. The
example unit lets the broker use no swap (`MemorySwapMax=0`,
`MemoryZSwapMax=0`).
Risk that remains: real; out of scope.

**T17. The audit log is changed.**
Each entry holds the hash of the one before. That finds accidental damage
and simple edits, but not a careful attacker: with write access they can
change a line and compute every later hash again, or remove entries from
the end. So the broker also writes each entry's number and hash to the
systemd journal (`audit anchor SEQ:HASH LOGID`, where LOGID is the SHA-256
of line 1 of the log), after the entry is on disk. When it opens the log,
it also writes `audit open SEQ:HASH LOGID` with the head it found. The
broker's own user cannot change the journal, so a break-in as that user
cannot hide its tracks there, if the journal is kept on disk long enough.
Forward the journal to another machine, and not even root on the broker
host can change the copies. Check the log with every anchor since it began
(`sealtap audit verify --anchors`), not only with the newest one: after a
restart, the broker builds on the log as it finds it, so its new anchors
also cover a change made while it was stopped. With every anchor, a changed
entry and a cut log are found, also when the broker wrote more entries
after the cut. The open line closes the gap of a stop: `audit verify`
checks that each open line equals the last anchor of the same log before
it, so an entry added, removed or changed while the broker was stopped is
found. `audit verify` checks every open line and reports each one that
fails. An anchor line from an earlier version has no log ID; it takes the
log ID of the first open line with a non-zero log ID after it, so old
anchors of earlier logs do not fail the check of a newer log. Since issue 111 the log is also an input: the broker reads it at start to
rebuild standing and scheduled grants (T59). A torn line from a power cut is not part of the chain, but
its `log_recovered` entry holds the torn line's length and hash, so a
change to it or its removal is found too. The broker locks the log, so a
second broker cannot write to it. `sealtap audit verify` never prints the
text of a line, only line numbers, because a line can hold a secret that
the masking missed (T15). On Linux, `chattr +a` makes the file append-only
for everyone except root.
The anchor lines are trusted only because no other broker output can
print a line that is exactly `audit anchor SEQ:HASH LOGID` or
`audit open SEQ:HASH LOGID`: not a log line, a
panic, a server error or a child program's error output. A false anchor
line could make a good log fail, or make entries after the newest real
anchor look checked. So the broker logs with slog's text handler, whose
lines start with `time=` and escape a line break in a value. It never
logs claimed text or a panic value, and it cuts every other value, such
as an error text, to 1 KiB. The transport cuts net/http's lines to
printable ASCII, and store programs' error output is never read. The
usage error of a wrong argument is one plain line with a reason of at
most 256 bytes, with the user's text quoted and cut, so it is short and
cannot be an anchor line. A test
puts a line break and `audit anchor 1:…` into claimed text, errors, a
panic value and the certificate of a refused client, and finds no such
line.
Risk that remains:
- Without a copy of the journal on another machine, root on the broker
  host can rewrite the log unseen.
- Entries after the newest copied anchor can be removed unseen.
- When a write to stderr fails, the entry is on disk but its anchor is
  not in the journal. The broker denies the request, stops and exits with
  1 (DESIGN.md section 15). At the next start, the open line names that
  entry, and `audit verify --anchors` reports a gap. A failed sync or a
  power cut that loses journal lines does the same. This fails closed,
  but a person must then check the log by hand and check the rest of the
  journal with `--since` after that start, or accept the gap with
  `--accept-open` (see the accepted gap below). A broken stderr does not kill
  the broker by SIGPIPE in the middle of its stop.
- `chattr +a` does not stop the broker user from appending entries that
  look right. An entry appended while the broker is stopped, with the
  right `seq` and `prev`, becomes the last entry at the next start, and
  the later anchors cover it. The anchors alone do not find it, but the
  open line does: its head is not the last anchor, so `audit verify`
  fails. (Only a journal from before the open line was added has just the
  missing `audit anchor` line to show it.) An appended
  `log_recovered` entry can also make the last real entry look like a
  torn line. The anchor of that entry finds this. When the forged entry
  is the last entry, the next start also sends one alert about a torn
  line; when more entries were appended after it, nothing alerts at the
  start.
- A crash after the entry is synced but before its anchor reaches the
  journal (journald can lose its last lines in a power cut) makes the next
  open line differ from the last anchor. `audit verify` fails. This fails
  closed, but it looks like an attack. The person checks the log and the
  time of the crash.
- An accepted gap is not proven. With `--accept-open SEQ:HASH`, a person
  accepts, on their word, an open line that does not match. If they accept
  without a check, an entry that was added or changed while the broker was
  stopped stays hidden at that open line. Entry SEQ must still have hash
  HASH, but the head is not counted as a proven anchor, and only that one
  head is accepted. An open line with no anchor of the log before it can
  be accepted only as the first `audit` line in the journal copy: with a line of
  another log before it, old anchors of this log could have gone to that
  log ID, and accepting it would turn off their check. Every other failing open line still fails the check. The result
  shows `accepted gaps`, so a script or a reviewer can see them. An
  `--accept-open` that matches no open line that can be accepted is an
  error.
- A log that was removed or moved away looks like a new log. Its lines in
  the journal have another log ID. `audit verify` shows the old log as
  "other log in the journal" and does not fail, because a log that a
  person moved on purpose looks the same as a deleted one. A restart at
  entry 1 after a deletion is shown this way, but only the person can
  tell if the move was on purpose. A moved log is not a cut. Keep the old
  file.

**T18. The store programs leak a token.**
(A `command` store gets its token in one variable, as `bws`. A `sops`
store gets only the path of its age key. See T66.)
(The `infisical` store is like the `1password` store: no program, no
environment. The client secret is read from its file once, kept in the
broker's memory, and sent only to the login of Infisical. The access
token stays in memory only. `Close` clears both, best effort. The SDK
needs the client secret, the token and the value as Go strings; those
copies stay in memory until the garbage collector frees them. The SDK's
error text and the server's error text are never shown or logged. The
errors are fixed texts, and a canary test checks them.)
(For the `1password` store, there is no program and no environment. The
token is read from its file once, kept in the broker's memory, and passed
only to the SDK. The broker clears it in `Close`, best effort. The
SDK's error text is never shown or logged, because it can repeat the
request or the token. The errors are fixed texts, and a test checks them
with a canary token. Section 3 says how far the SDK is trusted.)
Tokens and the `bw` session go in environment variables, never on the
command line, so other users cannot see them in the process list. The `bw`
master password is not in a variable either: bw reads the password file
itself. The broker passes only `HOME`, the one variable with the token
or the session key, and for bw a fixed `PATH`, and nothing from its own
environment, so a variable such as `NODE_OPTIONS` or `LD_PRELOAD` cannot
change what the program does. The broker never logs the programs'
output, and its errors hold only a fixed text and the exit code. They
also hold the path of the program and the store home from the broker
config, and a fixed check command (for bw `env -i ... status`, with the
fixed PATH of bw). Tests
check all of this with made-up secrets and fake programs that record what
they get. If a store program crashes, a core handler such as
systemd-coredump would write its environment, with the token or the
session key, into the journal. So the broker sets its soft and hard
`RLIMIT_CORE` to 1, which the programs inherit and cannot raise, and the
example unit sets `LimitCORE=1`: with exactly 1 and a pipe (`|`) or file
`core_pattern` (the systemd default), the kernel calls no core handler. A
limit of 0 does not stop one, and a socket `core_pattern` (`@`) does not
look at the limit (DESIGN.md section 16). The broker reads the limits
back, and does not start if it cannot set them.
Risk that remains: low. The broker clears the token and the session key
in its memory, but only as best effort: Go strings and the copies that the
system call makes are not cleared.

**T19. The bot token leaks in an error message.**
Go's HTTP errors include the URL, and the URL holds the token. So no
error and no log line of the Telegram code holds Go's error text: only
the Bot API method, a fixed reason, and at most a number such as
Telegram's error code. Telegram's description of an error is never shown
either, because it can quote the message text. The Telegram code speaks
only HTTP/1.1, so Go's HTTP/2 debug output cannot print the URL, and it
follows no redirect, so no other server gets the URL. The types that hold
the token hide it when they are printed. A test with a made-up token
searches every error, log line and audit report for it. The log line
about a proxy shows only its host, never a user name or a password from
the setting.
Risk that remains: low.

**T20. A dependency or the build is tampered with.**
Few dependencies. Actions pinned to commit SHAs. `govulncheck` in CI.
Release binaries come with `SHA256SUMS` and a build provenance attestation.
The attestation proves which workflow built a file, not which version the
file is: `gh attestation verify` compares only the SHA-256 of the file. An
attested build of 0.1.0, renamed as 9.9.9, still passes. So a check must
also run `sealtap version` of the new file, and compare it with the version
it wants (step 3 of
[docs/releasing.md, "Verify a download"](docs/releasing.md#verify-a-download)).

The installer, `install.sh`, and `sealtap update` do all these checks
before they install anything (DESIGN.md section 18). What they trust:
- The first install runs `install.sh` from `main`, as GitHub serves it.
  Whoever can change `main` can change the script. But they can also
  change the code of the next release, which the release workflow then
  builds and attests. So the script from `main` is as trusted as a build
  from `main`. A person can read the script before running it, or install
  by hand ([docs/setup.md section 2](docs/setup.md#2-get-sealtap)).
- An update with `sealtap update` runs the copy of the script that is
  built into the installed sealtap. That build was checked when it was
  installed. So nothing fresh from the network decides how a new release
  is checked.
- Both trust the gh that checks the attestation: gh 2.102.0, downloaded
  and checked against the SHA-256 in the script (its tarballs, and its zip
  files for macOS, passed `gh attestation verify --repo cli/cli` when they
  were pinned), or the gh of
  `--gh`. They trust Sigstore: its trusted root, which gh gets online,
  and its certificate authority. They trust GitHub to say truthfully which
  workflow, on which branch and on which kind of runner, signed: the
  identity `.github/workflows/release.yml@refs/heads/main` and
  `--deny-self-hosted-runners`.
- The `build` job of the release workflow builds the files with
  `scripts/build-release.sh` of the tagged commit, with read access only.
  So the script is as trusted as the code of the release, which that job
  builds anyway. The Release check workflow (docs/releasing.md) builds a
  candidate with the same script, but it can only read: it has no
  secret, no OIDC token and no write access, so it cannot sign or publish
  a file. Its update check uses a made-up bundle and a fake gh, so it
  proves nothing about the attestation; only the release workflow on
  `main` can make one.
- The Release checklist workflow runs code from the base branch. It
  reads a bounded result artifact as data from the Release check run
  for the release PR head and run attempt. It can update the checklist
  and the commit status. Owner approval, the merge, and publication
  are separate steps. The checklist and `release-ready` are records for
  the owner, not access checks: anyone who can edit the PR can tick a
  box. The merge permission and the `verify` gate protect a release.
  The Release checklist workflow starts only from `workflow_run`, never
  from an event of a pull request.
- The PR title workflow (the title check and the behavior-change gate,
  a required check of `main`) is a `pull_request` workflow: its steps
  come from the pull request. A pull request from a fork gets a token
  that can only read and no secrets; a pull request from a branch here
  needs write access, which can already change workflows. It runs
  `tools/prgate` from the base commit. A pull request
  that changes `pr-title.yml` can change its own check, so the owner
  reads such a change before trusting its check (docs/releasing.md).
  The gate is a record for the reader of the release notes, not an
  access check.
- The release is published only after the `verify` job has checked the
  files of the draft, with read access only: their names, `SHA256SUMS`,
  the attestation with the production identity, the version in each
  binary, and an install with `install.sh` as a user does it
  (docs/releasing.md, "The verify gate"). So a broken or wrong file stops
  the release while it is still a draft, before anybody can download it.
- Both trust root on the host where they run, and the way the person got
  root. As root, the script runs only the programs of the system, removes
  the variables that change what they do (such as `TAR_OPTIONS`), and
  refuses a bin directory, an old file, a gh of `--gh` or a temporary
  directory that another user can change. `sealtap update` gives the
  script a fixed environment. But a root shell that comes through the
  account of the agent, such as `sudo` in the agent's terminal, trusts
  that account: the agent can put its own `sudo` first in `PATH`, or type
  into the terminal. So on an agent machine, get root on the console, or
  with SSH as an admin user from a trusted computer
  ([docs/setup.md section 2](docs/setup.md#2-get-sealtap)). Never set up
  or update the broker host through an agent machine.
- On an agent machine that the agent controls, sealtap cannot keep its
  own client safe (section 3: the agent may be root there). The broker
  trusts nothing from the client, so a changed client gets no more than
  what the person approves on the phone.

The `bws` and `bw` programs are outside sealtap. They can be attacked too:
a malicious `@bitwarden/cli` 2026.4.0 was on npm for about 90 minutes on
2026-04-22
([Bitwarden's statement](https://community.bitwarden.com/t/bitwarden-statement-on-checkmarx-supply-chain-incident/96127)).
Risk that remains:
- Normal open-source risk.
- Accepted on 2026-10-14: the release App `code6x-release` is shared with
  other code6x repositories, and each of them holds one of its keys. With
  any of these keys, someone can get a token that writes to sealtap:
  - They can create a new `v*` tag and publish a release with their own
    files and their own `SHA256SUMS`, with no pull request and no CI. Only
    the build attestation shows that the release workflow did not build
    these files. The installer and `sealtap update` refuse such a release.
    A check by hand must run `gh attestation verify` (see
    [docs/releasing.md](docs/releasing.md#verify-a-download)).
  - They can publish a new tag with the attested files of an older
    release under new names, such as the files and the bundle of 0.2.0
    as 0.3.0. The checksum and the attestation pass, and an old build,
    maybe one with a known security bug, would be installed. The
    installer and `sealtap update` refuse it: the new sealtap does not say
    that it is the version of the tag. A check by hand must run
    `sealtap version`.
  - They can make an older release the newest one on GitHub. Then
    `sealtap update` installs nothing, as it never installs an older
    version without `--version`. But a first install gets that older
    release. The installer prints the version that it installs.
  - A release that the installer refuses also stops `sealtap update`
    without `--version`, until a good newer release comes.
  - They can open a pull request, merge it once CI passes (`main` needs no
    human approval), and get it released. Such a release even has a valid
    attestation, and the installer installs it. In the same way they can
    change `install.sh` on `main`, which a first install runs.

  The rulesets still stop them from moving or deleting a `v*` tag, and
  immutable releases stop changes to a published release.

**T21. Telegram, the network or the phone is down.**
Requests expire and are denied. The agent waits, then fails. `sealtap run`
waits at most 15 minutes for the broker's answer, then exits with 69, so
a broker that hangs does not hold it for ever. A request whose message
cannot be sent is denied. If the polling stops for good, the
broker denies every request from then on, also one that a grant would
allow, and it stops. Also, the
requests that wait for the person are denied at once, and a message or
notice that is still being sent stops. A "never ask" use whose notice
cannot be sent is denied too, and it still counts for `max_per_day`,
because the broker cannot tell if the notice went out. If the broker host
sleeps, requests and grants still end on the wall clock.
Telegram may restart update IDs after a quiet week. The broker drops
the old offset before then so it can still receive taps, including
Revoke. A lower ID can also start a new sequence. Every tap still goes
through the same checks. A repeated approval cannot count twice.
Risk that remains: the agent's work stops. That is the safe way to fail.

**T22. A client uses a secret meant for another client.**
Each secret and key lists its clients. The client name comes from the
pinned TLS key, not from anything the client says: not from the request,
not from the names in its certificate, and not from the server name it
asks for. The TLS layer stores the name for the connection, and the broker
refuses a request without it.
Risk that remains: none known.

**T23. Telegram learns about the household or company.**
Messages show machine names, host names, secret names, commands and
reasons. Telegram can read them.
Risk that remains: accepted. Choose names with this in mind.

**T24. The `bw` master password is on the broker host.**
The Password Manager CLI cannot unlock without it, so an unattended broker
must keep it. A break-in on the broker host then gives the whole vault.
sealtap supports `bw` only with a separate account that holds nothing but
the items sealtap may hand out. Prefer `bws`, whose token sees only the
projects you give it.
Risk that remains: everything in that separate account.

**T25. Two machines share one host key.**
Cloned machines often do. Then a grant for one also covers the other, and
the message names the wrong machine. The broker refuses a `known_hosts`
file where one key has two names.
Risk that remains: a host key that was copied to a machine the broker does
not know about.

**T26. Another user on the broker host reads a key or changes what the
broker trusts.**
A key, token or password file that others can read gives them the secret.
A config file, `known_hosts` file or store program that others can change
lets them change the rules, the host names, or the program that gets the
store token. So at start the broker checks these files (DESIGN.md section
14). It refuses a key, token or password file that group or others can
read, also through an ACL entry. It refuses such a file if it is a
symbolic link, or if it is not on a local file system that sealtap knows
(such as ext4 or tmpfs); a network file system or FUSE is refused. On
overlayfs and ecryptfs, sealtap checks the file you name. It refuses a
config file, `known_hosts` file or store program that group or others can
write to. It refuses an audit log that is a symbolic link, that another
user owns, whose mode gives more than read and write to its owner, or that
is another file the broker reads or runs, such as a key file or the config
file (people read and copy the log, and the broker adds to it). It refuses
all of these below a directory that group or others can write to, also a
directory that holds a symbolic link on the way.
sealtap opens each file once, checks the open file, and reads from that
same open file. So the file cannot be swapped between the check and the
read. The client checks its own TLS key in the same way, and reads its
config file as the broker reads its config file: other users must not be
able to change `broker_pin`, the client's only trust in the broker.
`sealtap keygen` writes a new key file with mode `0600`, never over a file
or a link that is there. It checks the directories and the new, empty file in the same
way before it writes the key.
Each store program keeps its state, such as bw's copy of the vault, in
its own home directory, with mode `0700`, owned by the broker user, below
directories that pass the same checks. The broker refuses a `bw-data`
directory next to bw's executable, where bw would keep its state instead.
bw reads its password file by its path; the broker checks the file right
before each unlock. The directories in bw's `PATH` pass the same checks,
and the `node` in them passes the checks of a store's program, also after
its links, so nobody else can put or change the `node` that a bw script
starts.
The broker checks a store's program, the directories in bw's `PATH`, the
`node` in them, and the way to each of them, again before each run. So when
root replaces a program or that `node` while the broker runs, with a mode
that lets a group change it, the requests of this store are denied, and the
program gets no token.
Risk that remains: root and the broker user can still change everything
(T16); for example, they can swap the bw password file between the check
and bw's read. The libraries that a store program loads are not checked.
On overlayfs, sealtap sees only the mode bits of the top copy of a file; a
lower copy of a key can be readable by others who can reach the lower
layer (DESIGN.md section 14). Keep keys and tokens out of lower layers and
image layers.

**T27. A mistake in the config file allows more than the approver meant.**
A typo must never turn a rule off. Config files are strict: an unknown key,
a key in another case (`ASK`), a key outside the header of its own section
(a dotted key or an inline table), a missing key, or a value out of range is
an error, and the broker does not start. A "never ask" rule names exactly
one client. A `window` shorter than one minute is an error, so it cannot
quietly act like `always`. The approval core checks the rules again: it
denies an `ask` value it does not know (also an empty one), a `window`
outside 1 minute to 8 hours, a "never ask" rule that does not name
exactly one client, and a "never ask" rule for a key without hosts. With
`[access.*]` blocks, these checks run on each (client, section) row, and
the approval core checks the rule of the row again (T57). Two
"never ask" secrets cannot use one store item, and two `[key.*]` sections
cannot use one key file. A copy of a key in a second file passes that file
check, so when the broker loads the keys, it also refuses two `[key.*]`
sections with the same public key. `max_per_day = 0`
is an error, not "no limit". `listen` must be one IP address, so the
broker does not listen on every network by mistake; a multicast or
broadcast address, an IPv6 zone and an IPv6 link-local address are
refused too. An error may show a file path, or a section name or key name
that looks normal, but never a secret value. A name that does not look
normal is not shown, because a mistake can put a token there. An error
can show a path, so do not paste a secret into a path setting.
Risk that remains: a rule that is valid but wider than the approver meant.
The broker cannot know what the approver meant. Review each change to the
config.

**T28. A peer sends large, slow, broken or many requests.**
A hostile agent has the client's key (T11), so it can send any request.
Any other machine that can reach the broker port can at least start a TLS
handshake.
- The broker reads at most 2 MiB of request body, and at most 12 KiB of
  request headers. It drops a peer that is too slow: 10 seconds for the
  TLS handshake and the headers, 30 seconds for the whole request, and 30
  seconds to take each answer.
- A body must be one strict JSON object: no unknown keys, no repeated
  keys, keys only in lower case, at most 16 levels deep, at most 256 keys
  in one object and 65,536 values in all. The broker checks this in one
  pass over the bytes before it decodes the body. Measured on 2026-10-14
  on a desktop computer, the worst body of 2 MiB then costs about 70 ms of
  CPU time and 20 MiB of memory; without the limits, it cost 180 ms and
  250 MiB.
- An error answer gives only the HTTP status. A panic in a handler drops
  the connection, and the log shows where it happened, never the panic
  value. The request is denied, and the audit log records it, also when
  the panic came before the approval core gave the request an ID; only a
  broken audit log cannot record it.
- The broker works on at most 32 requests of one client at a time, and
  refuses more at once (429). The approval core lets at most 15 requests of
  a client wait for the person (5 messages and a queue of 10), and grants
  let more pass quickly, such as the parallel logins of Ansible. So the cap
  does not stop normal work.
- Reading and cleaning the largest valid body takes about 20 MiB for a
  moment. So the broker reads and decodes at most 4 bodies of one client
  and 16 in all at the same time; another request waits for a place, at
  most 10 seconds, and then gets 429. That bounds this memory to about
  80 MiB for one client, and 320 MiB in all.
- The broker's log holds no text that a peer chose. A refused handshake
  gives one short line with the remote address and a fixed reason. The
  broker logs at most 60 lines about connections per minute, 60 with the
  pins of keys that no client has, and 60 about the requests of the
  clients, so other peers cannot crowd out the lines about the clients
  (DESIGN.md section 10). So a peer cannot flood the journal, or write a
  line into it that looks like an audit anchor.

Risk that remains: there is no limit on the number of connections. Any
peer that can reach the broker port, even without a key, can hold a
connection for up to 10 seconds, and makes the broker do a key exchange
for each new one. A client with a valid key can send up to 32 requests at
once, and many requests one after the other. A request that a limit
denies, or that comes after the approver stopped, costs the client
nothing, so the broker writes the entries of at most 20 such requests of
a client in a minute, and counts the others in its log; it also logs at
most 20 lines a minute about SSH logins and variable names that a check
refused. Every other request writes at least two audit entries, also
when it is denied, such as one for a name that does not exist, so such a
client can still fill the disk over time. All of this uses memory, CPU
and disk on the broker host. That is a denial of
service, not a way to get a secret or an approval. The answer is a
firewall that lets only the agent machines reach the broker port
(DESIGN.md section 10), and a check of the log's size.

**T29. A store program hangs, floods, or answers wrong or old data.**
The broker gives each run of a store program 30 seconds and caps its
output: 1 MiB on stdout and 64 KiB on stderr. Over a limit, or when the
request ends, it kills the program's whole process group, and the request
is denied. If the broker itself ends during a run, the kernel kills the
program. The broker reads only one strict JSON object, and denies
anything else: an answer without the asked ID or for another item, and a
missing or empty value, or one with a NUL byte. bw keeps a copy of the
vault, so the broker runs `bw sync --force` before each fetch, and denies
the request if the sync fails. Without `--force`, bw would compare the
server's time with the broker's clock, and with that clock ahead it would
never download again. An item in the trash or in the archive is refused,
because `bw get item` still returns such an item by its ID. If bw is
logged out, every request for that store is denied until a person logs in
again (DESIGN.md sections 11 and 16). With a pipe or file
`core_pattern`, a crashed program writes no core dump and starts no core
handler (T18).
Risk that remains: a process that leaves the program's process group (for
example with `setsid`) is not killed; systemd stops it when the service
stops. Such a process keeps the token or the session key in its
environment.

The `1password` store has no program to kill. Its answers are checked in
the same spirit: the item ID and the vault ID in the answer must be the
asked ones, an item over 1 MiB is refused, an empty value or one with a
NUL byte is refused, and a field title that two fields share is denied.
The SDK's calls do not stop when a context ends. So the broker stops
waiting after 30 seconds and denies, and a hung call keeps its place:
there is one place for all 1password stores, as the SDK runs one call
at a time. Risk that remains: a hung call keeps running in the broker,
with its memory, until it ends or the broker stops, and every 1password
store denies until then. A rate limit of 1Password denies the request, and one alert a
store an hour goes to the phone.

The `infisical` store has no program to kill either. Each call has the
30 seconds of the stores, and it stops with its context. An answer over
1 MiB is refused. An empty value, a NUL byte or a `${` in the value is
refused: a value with `${` refers to another secret, and the tap must
show every secret that goes out. The store asks Infisical not to expand
references and not to include imports. A rate limit of Infisical (a 429)
denies the request, with one alert a store an hour to the phone.

**T30. Another user on the agent machine uses the agent socket.**
With the socket, a user could ask for signatures in the name of this
client, and the message would show this machine. `sealtap ssh-agent` puts
its socket in a directory of the user with mode `0700`, below directories
that no other user can change, and gives the socket mode `0600`. It also
asks the kernel who connected (`SO_PEERCRED`, or `LOCAL_PEERCRED` on
macOS), and closes the connection
of any other user, also of root, before it reads a request. It never
removes a file that is not a socket of the user, or a socket that a
program serves, and it holds a lock while it runs, so a second agent on
the same path does not start (DESIGN.md section 15). On macOS, a program
other than sealtap whose queue stays full for half a second counts as gone
(section 22.2).
On Linux, without `--socket`, the agent also listens on the default socket
of its old name, `$XDG_RUNTIME_DIR/nodkey/agent.sock`. That one is a second
way to the same keys, for the same user only: it has every check of the first
one. It gives a process of the user nothing that the first socket does
not give, and each request needs the same tap. A nodkey ssh-agent that
still runs there is never removed or replaced.
Risk that remains: root on the agent machine can still act as the user,
and so use the socket. Root can read the client's TLS key anyway (T11),
and every request still needs the approver. Any process of the user can
keep the agent busy, but it serves at most 128 connections at the same
time, and a message takes memory only as its bytes come. That is a
denial of service, which a process of the user can cause anyway.

**T31. A process on the agent machine writes into the agent's log.**
Any process of the user can send `sealtap ssh-agent` requests, and the
agent's stderr may go to a terminal or to the journal. The agent server
of `golang.org/x/crypto` writes the text of each error to Go's global
logger, without escaping and without a limit. So `sealtap ssh-agent`
serves the agent protocol itself, and sends Go's global logger nowhere.
Its own lines hold fixed text, numbers, the short code, the broker's
release version, the broker's address, the socket's path and errors of
the operating system, never text that a process sent. A process can also cause many lines with a short
code: the broker sends one for every request that starts to wait, also in
its queue, and a request that hangs up frees its place. So the agent
writes at most 60 lines with a short code, and 60 about refused and
failed requests, in a minute, each kind with its own budget, and says
how many it left out. A test checks that a refused request gives one
fixed line, and nothing in Go's global logger.
Risk that remains: low. A process can still fill a budget. Then the
other lines of that kind are left out for the rest of that minute, also
the short code of a real request. The person can still match the message
on the phone by its verified lines: the host, the key and the remote
user.

**T32. A Bitwarden account that can read the secrets is logged in on an
agent machine.**
sealtap keeps the store token and the `bw` master password on the broker
host, so the agent gets a secret only through the broker. But people can
also read the secrets with their own Bitwarden accounts, in Bitwarden's
own apps. Such a read needs no tap, and sealtap's audit log does not show
it. A common setup keeps the main Bitwarden account logged in on the
agent machine: in the web app in a browser, the browser extension, the
desktop app or the CLI. The agent may be root there. It can read what
these apps show, and it can record the master password when you type it.
So if that account can read the secrets, the agent can read them too,
without sealtap. The same holds for a device with such a login that the
agent machine can control, such as a phone through `adb` or KDE Connect
(T7).
These accounts can read the secrets:
- For `bw`: the separate account (T24), every account that you share its
  items with, and every account that you give emergency access to it.
  When an emergency access request is granted, a "View" contact gets
  "view/read access to all items in your individual vault, including
  login items' passwords"
  ([emergency access](https://bitwarden.com/help/emergency-access/), seen
  2026-10-16).
- For `bws`, by Bitwarden's documentation and source code (seen
  2026-10-16):
  - every owner and admin of the organization. They "automatically have
    Can read, write access to all secrets, projects, machine accounts,
    and access tokens"
    ([member roles](https://bitwarden.com/help/manage-your-secrets-org/));
  - the member who made the project. Bitwarden gives this member read and
    write access to it
    ([source](https://github.com/bitwarden/server/blob/96fe09af893006195e6ecc50e7f6c8b786dea25d/bitwarden_license/src/Commercial.Core/SecretsManager/Commands/Projects/CreateProjectCommand.cs)),
    and its help page says such a member "can edit these objects once
    created"
    ([member roles](https://bitwarden.com/help/manage-your-secrets-org/));
  - the members and groups that you added to the project. They "will be
    able to view existing secrets in this project"
    ([projects](https://bitwarden.com/help/projects/));
  - the people that you gave access to one of its secrets directly. That
    lets them "interact with it from the Secrets view"
    ([secrets](https://bitwarden.com/help/secrets/));
  - the members and groups that you added to a machine account that can
    read the project or one of its secrets. They can "generate access
    tokens for the machine account and interact with all secrets the
    machine account has access to"
    ([machine accounts](https://bitwarden.com/help/machine-accounts/)).

What to do:
- Never log in on an agent machine to a Bitwarden account that can read
  the secrets: not in the web app, the browser extension, the desktop app
  or the CLI.
- Do not save the master password, the API key or the key of the
  two-step login of these accounts in a password manager that is open on
  an agent machine, such as your main Bitwarden account. With them, the
  agent could log in to the account from anywhere.
- If your main Bitwarden account is logged in on an agent machine, make
  the organization for Secrets Manager with a separate account, and do
  not add your main account to it.
- For `bw`, share the items of the separate account with no other
  account, and give no account emergency access to it.
- After each change to the organization, check who is an owner or an
  admin, and who is on the People tab of the project, its secrets and its
  machine accounts.
- Turn on two-step login for these accounts, with an authenticator app or
  a security key. A code by email does not help if you read that email on
  an agent machine.

**Website logins (DESIGN.md section 21, owner 2026-11-11).** The logins
that agents may use are in a collection of an organization that the
owner's main account owns. So the main account can read them, and the
rule above needs other words for it. These are the owner's own logins,
and the owner uses them every day. The rule is:
- The separate account of the `bw` store stays off agent machines, in
  every app, as above.
- The owner's main vault is never unlocked in a browser or an app that
  an agent can drive: not in agent-browser, not in a browser that the
  agent reaches over the Chrome DevTools Protocol, and not in a browser
  profile that such a browser uses. An agent that drives a browser with
  the unlocked extension can open the extension's own page in a tab and
  read every item (T46).
- The owner may keep the main vault unlocked in a browser that only the
  owner uses, on a machine with no agent.

Risk that remains: real. sealtap cannot see a read in Bitwarden's own
apps, and it cannot check where an account is logged in.

**T33. A client claims a false version.**
Each request has the client's version in a header, and each answer the
broker's (DESIGN.md section 10). Anyone with the client's key (T11) can
send any value there. So the broker takes it only as a claim: it changes
no answer, no check and no audit entry, and the request never waits for
it. A value that does not match the strict rule of a version counts as
none, and is never logged or shown. A false claim can cause one wrong
line in the journal and one wrong notice for that client in each start
of the broker, rarely more than one notice, however many values the
client sends. The same holds for the notice about a security release
(T34): a client that claims an old version gets at most one silent notice
in each round of the daily check, and it can only cause the notice of
its own name.
A notice that did not go out is tried again, at most once a minute for
each client, with a journal line for each failed try. The notice is
silent, shows only the client's name from the config and release
versions, which are digits and dots, and has its own limit of 3 in a
minute. So it does not take from the limits of the notices of "never
ask" uses (T9), and it cannot fill the notice chat. The check is cheap,
so it adds nothing to T28.
For a claim up to 0.15.x, the texts say how to get from nodkey, the old
name, to sealtap. A false claim can choose only between these fixed
texts, and each of them points to steps that check the release.
The other way, the client takes the broker's version only from the
pinned connection (T10), and shows only release versions from it. So
every pinned client, also a hostile agent with the client's key (T11),
learns the exact version of the broker: whether it misses a security
fix of a newer release. A peer without a pinned key learns nothing: the
TLS handshake fails before any answer. After a security release, update
the broker first.
Risk that remains: low. A false claim can only send the person to update
a machine that is up to date (also the broker host), or hide that a
client is old. To know what runs on a machine, run `sealtap version`
there.

**T34. The check for a newer release tells GitHub about the broker, or
gets a false answer.**
A release of the broker asks GitHub's API for the newest release of
sealtap: 10 minutes after its start, and then once a day, unless
`[updates]` says `check = false` (DESIGN.md section 15). `sealtap version`
does the same on a terminal. The call has no login and holds no secret.
GitHub learns the address of the host, or of its proxy, the time of each
check, and the exact version of sealtap from the User-Agent: so it can
tell whether the broker misses a security fix. A proxy learns that the
host talks to GitHub.
A false answer can come from GitHub itself, from a proxy that inspects
TLS, or from any CA that the host trusts: one in the system's store, or
one in `SSL_CERT_FILE` or `SSL_CERT_DIR` (DESIGN.md section 7).
- It can name a newer release that does not exist, hide one, or make
  the check fail. The notice and the line of `sealtap version` show only
  release versions, which are digits and dots, and a link that sealtap
  makes from the version: never text or a link from the answer. A tag
  that is not `vX.Y.Z`, a draft or a prerelease does not count. A list
  without a release that counts, a redirect, or an answer over 1 MiB is
  an error. From the notes, sealtap reads only the line `### Security`
  and at most 3 IDs in the strict GHSA form, in the first 64 KiB. A
  false answer can mark a release as a security release, or hide the
  mark. A security release older than the last 20 releases is not
  found. Each error gives one line with a fixed text,
  and no notice. The flag is a claim from the answer, and the notice
  says so: "the flag is not checked". No notice, line or header shows
  text or a link from the answer, which can be fake and is cut by
  Telegram at 4,096 characters. The broker also puts the newest security
  release version (digits and dots) in a header to a client that claims
  an older release (DESIGN.md section 10). The client takes only a value
  that is a release version and newer than its own, and prints one fixed
  line. So a false answer can add a false flag, or hide a real one, but
  it cannot install anything.
- It cannot install anything. The notice only says what to run. Only the
  checked notes come from an attested release: `sealtap update --notes`
  makes the same checks as `sealtap update` and installs nothing, and
  `sealtap changes` reads the CHANGELOG.md that is built into the binary.
  `sealtap update` checks the attestation of the release and the version
  of the new binary before it installs (T20). A release that does not
  exist, or a file that the release workflow did not build, fails there.
- The check never touches a request, a secret, the audit log or an
  approval. The notice of a normal release is silent. The notice of a
  security release makes a sound, so a false answer can ring the phone,
  once in each daily check, rarely more than once (a try that times out
  after Telegram took the message is tried again 1 hour later): it comes
  at each daily check, until the broker runs that release. The notice
  for a client is silent. All of them share the limit of 3 in any 60
  seconds with the notices about versions (T9, T33). A normal release gets one notice in each start, rarely more than
  one: a try that times out after Telegram took the message sends it
  again, at the next check 1 hour later. The first check of a start comes
  10 minutes after it. So a broker that systemd starts again and again
  sends no notice, unless each start runs for 10 minutes or more; then it
  sends at most one in each start, about 6 an hour. A security release
  sends one notice with a sound in each check, and a check comes at least
  23 hours after the last one, but a new start counts as a new check, so
  a broker that restarts after 10 minutes each time can ring about 6
  times an hour. The limit of 3 a minute stays, so it cannot fill the
  notice chat.

Two cases are worse than a wrong notice:
- GitHub allows 60 calls an hour without a login from one address. An
  agent machine behind the same public address as the broker host can
  use them up, such as with `sealtap version` on a terminal in a loop, or
  with `curl`. Then each check of the broker gets 403 or 429, and a
  security release gets no notice. Only the journal shows it: one line for each
  failed check.
- A release that the release workflow built from a merged pull request
  passes the attestation check of `sealtap update` (the risk that T20
  accepts). Within a day of each release, the notice asks every owner to
  install it. So such a release reaches more brokers, and sooner.

Risk that remains: low. A false answer, or calls that an agent uses up,
can hide a security release for a while: also watch the releases of the
repository on GitHub, and read the release notes before you update. A
false answer can send the person to run `sealtap update` for no reason,
which then installs nothing. To keep the address and the version from
GitHub, set `check = false` in `[updates]`, and use
`sealtap version --offline`.

**T35. A planned grant is used by something else on the same client, or
is asked for with a false reason.**
A scheduled grant (DESIGN.md section 8) lets a client use named secrets,
or a key at listed hosts, inside a time span, a number of times, without
a tap. The broker knows the client only by its TLS key. So anything on
that client can use the grant inside its time: the agent, another
program, or the job that was meant to. This is the risk of a "never ask"
rule (DESIGN.md section 12, decision 3 B) again, but smaller.
- The agent can ask for a scheduled grant at any time, with any reason,
  such as "job nightly-backup". The reason is claimed, as all text of the
  client (T2, T3). The person cannot check that such a job exists, so a tap
  must be read as "this client may use these secrets in this time", and
  nothing more. The message shows the secrets, the uses and the span as
  verified lines, and the reason below the claimed line.
- It needs a tap, which a "never ask" rule does not. It ends by itself.
  Its uses are counted. If something else uses up the grant, the real
  job fails, and that is a visible sign. Each use sends a silent notice
  (T9), and a use whose notice cannot be sent is denied.
- It is off unless the rule of the secret or key says `preapprove = true`.
  The limits of `[preapprove]` bound it: how far ahead it starts, how long
  it is open, how many uses, and how many grants a client holds. The
  `window` of the rule does not cap it, so a rule with a short window
  does not mean a short grant: the owner who sets `preapprove = true`
  accepts the limits of `[preapprove]`.
- A grant covers a request only as a whole, and is not mixed with other
  grants or rules. A run that asks for one more secret needs a tap.
- A Deny of the same client for a secret of the grant ends it, also before
  its start. The client can cancel its own grant, which only takes a right
  away. So can the person, with the **Revoke** button on the message of the
  grant. A forged or replayed Revoke tap can only take a right away, so it
  cannot start or widen a grant. A Revoke skips the check of a changed
  message (T6), because it only takes a right away, and it never raises
  the alert about a changed message, except on a message whose request
  may still wait: there it is refused as a changed message, with the
  alert. The alert still comes from the other taps. Every other check stays: the approver's user ID, the private chat,
  not an inline message, strict button data, and in the core the grant of
  the request ID on that very message. So a Revoke also counts on a
  message that Telegram sends without content (older than 48 hours). A
  tap on a grant message with the button of another request is refused
  as a changed message, with the alert. A Revoke on a grant that has ended is
  refused as a late tap. A Revoke that does not count is a `foreign_tap`
  entry. One that counts is the `grant_ended` entry with cause `revoked`.
  Another client's ID and an unknown ID get the same answer, so a
  client cannot learn which grants others hold.
- The agent can fill the phone with requests for grants. They count as
  other requests toward the limits per client (DESIGN.md section 8), and
  `max_grants` bounds the grants that wait or stand.
- Time: the start is read on the wall clock; the end has come when either
  clock reaches it. A wall clock that someone sets forward on the broker
  host can start a grant early (T16 covers that host). One that is set
  back cannot make a grant last longer, and cannot give more uses.
- Grants live in memory. A broker restart drops the grants of an "Approve
  N min" tap and the login pre-approvals; scheduled grants are rebuilt
  from the audit log (T59). A grant that ends with uses left sends a
  silent "not used" notice, and a stop sends one notice that lists the
  dropped grants, so the person learns that a job will ask for a tap. These notices are the broker's own text, with names
  from the config and checked IDs; the "not used" notice also shows the
  claimed reason below the claimed line, cleaned and masked as in every
  message; for a grant rebuilt after a restart it shows no reason (T59).
  If they cannot be sent, they are
  logged; the audit log has every end.
- A grant must not outlive the client that asked for it. If the client
  hangs up, or its answer cannot be written, after the grant started, the
  broker cancels the grant and writes `grant_ended` (`cancelled`), as for
  a cancel of the client. An answer that the client does not
  read (a signal, a connection that breaks after the flush, a timeout)
  leaves a live grant whose ID the client does not have (a small window,
  as for `sealtap ssh-grant`, DESIGN.md section 13). The client says so,
  and the ID is in the `grant_id` of the audit entries of the request. The grant is bounded by its
  limits, and the person can cancel it.

Risk that remains: for the time of a grant, anything on the client can
use up to N uses of what it names. After a use, the secret stays on the
agent machine (section 5, item 1). Choose short spans, few uses and
narrow secrets, as for a "never ask" rule.

**T36. A standing grant is used by something else on the same client.**
A standing grant (DESIGN.md section 8) lets a client use named secrets,
or one SSH key, in daily or weekly windows for weeks, without a tap. The broker knows the
client only by its TLS key, so the grant also has a token that changes at
each use. The token is in a file on the client.
- **The honest limit.** The token finds a theft; it does not stop it. The
  same user can read the token file, and can rewrite it. A thief who
  copies the token and uses it first gets the secrets once. The real job
  then comes with the old token, and the broker ends the grant and sends
  an alarm. A thief who reads the file and writes back the new token each
  time can use the grant like the job. Then the one-use-per-window rule
  (`over_uses`) and the missed-window alarm are what catch it.
- The broker keeps only the SHA-256 hash of each token. A token works only
  with the TLS key of its client, so a copy on another machine gets an
  alarm and no secret.
- Old token, or more uses than allowed: the request is denied, the grant
  ends and an alarm comes. A retry after a lost answer looks the same, so
  the client saves the new token before it uses the secrets and never
  retries by itself. A new grant is one tap, so there is no pause state.
- A valid token outside the windows is denied with an alarm, and the grant
  stays; this holds also before the start of the grant, and the day's
  alarm counts only if it was sent. The current or old token of another
  client's grant has left its machine: the request is denied and that
  grant ends, with an alarm that names it. An unknown token is denied with
  a rate-limited alarm; it may be a guess. Alarms have sound, count toward
  the 20 notices in all, and one grant sends at most one in a window.
- Run the job as its own system user, so an agent that runs as another
  user cannot read the token file. The client refuses a token file that
  others can read or write, or that it does not own. Root can still read
  it.
- Another user who can write to a directory on the way to the token file
  cannot read the token, but could remove or replace the file, so the job
  loses its grant. So the client refuses such a file. On Linux, a directory
  with the sticky bit, such as `/tmp`, passes when root or the user owns it
  (DESIGN.md section 8). There, another user can still make a file with the
  same name first, and then the client refuses that file. So keep the file
  in a private folder.
- A standing grant is wider than a scheduled grant, so it has its own rule
  flag (`standing = true`), its own limits (`[standing]`), and a weekly
  list of all standing grants on the phone.
- A Deny of another request does not end a standing grant, so a Deny
  cannot be used to break the job. The person ends it with **Revoke**.
- **Renew** gives a right, so a Renew tap has every check of an Approve
  (T6): the approver's user ID, the private chat, strict button data, a
  warning message that nobody changed, and in the core the grant of the
  request ID with that very warning. A Renew never counts on a warning that
  Telegram no longer shows to the broker (after about 48 hours). So the
  broker sends a second warning 2 days before the end (when `warn_days` is
  more than 2), and then only that one counts: at any time, one message can renew the grant (one for each
  approver, with more than one). Its `decision` entry is on disk before
  the new grant exists. The edited warning shows the machine, secrets or
  SSH key, windows and new dates beside Revoke so the approver can tell
  which grant it ends. The new grant has no token: only the next use of
  the old grant's token, which the job holds, gets one. So a forged Renew
  cannot give a new token to anyone who does not hold the old one. The old
  tokens pass to the new grant, so a stolen old token is still an alarm,
  and an alarm or Revoke of the old grant also ends a renewal that waits.
- Standing grants survive a broker restart: the broker rebuilds them from
  the audit log (T59). A restart records a handover as `renewed` so
  another restart can replay it. An end without a handover gives the
  waiting renewal no token.
- **An SSH key.** A standing grant may cover one key, for one remote user
  and listed hosts. Each signature is one use and rotates the token, so
  each SSH login is counted and a stolen token is found as for secrets.
  The private key never leaves the broker: a thief gets signatures for
  the covered logins only, inside the windows, at most `uses` in each.
  `sealtap ssh-agent --grant-token` sends one request with the token at a
  time and saves the new token before `ssh` gets the signature, so the
  job does not race with itself into an old-token alarm. It never asks
  for a tap, so a login outside the grant cannot turn into a message
  that the person approves by habit at night.

Risk that remains: the same as T35, for weeks. Choose few uses, short
windows, narrow secrets and a near end date.

**T37. `sealtap doctor` reads the broker host or calls the broker.**
`sealtap doctor` and `sealtap doctor broker` (DESIGN.md section 15) are
for the person who sets up sealtap, and they must not become a way to get
a secret or to change a decision. They change nothing. The broker check
does not decrypt a credential: it reads the unit with `systemctl cat`, and
only checks that the credential files exist. It opens the private files
of the broker only to run the broker's own owner, mode and ACL checks,
and it never reads their content. It never calls Telegram, so it is never a
second `getUpdates` poller, which would make the broker stop with exit
code 76 (T6). Its only network calls are the `/v1/keys` call to the broker
and, without `--offline`, the check for a newer release on GitHub (T34).
The call to the broker needs no tap, and a pinned client learns the
broker's version in any case (T33). It shows the last error lines of the
service in the journal since the boot: at most 5 lines of at most 300
bytes, with each byte that is not printable shown as `?`. They are the
broker's own log lines, which hold no secret. It runs as root, so it
runs `systemctl` and `journalctl` only from a fixed system `PATH`.

**T38. Try mode becomes a way around the phone.**
`sealtap try` (DESIGN.md section 15) runs the broker parts on the agent
machine, and takes the answers in a terminal there. On that machine the
agent can type, so an answer in this terminal proves nothing about a
person. So try mode must never reach a real secret, and `sealtap broker`
must never take answers from a terminal.

- The terminal approver and the test store live only in the code of
  `sealtap try`. `sealtap broker` has no flag, config key or variable that
  turns them on. Its only approval core takes the Telegram approver. A
  test reads the source of the command and fails if any other file uses
  the parts of `sealtap try`.
- The trial reads no config file and no credential. Its broker config is
  made in memory, with one store that has no type, so no `[store.*]`
  section can name it, and `store.New` cannot make it. It never starts
  `bws` or `bw`. Its only values are random, made at the start, and start
  with `TRY-`. It has no SSH key and no bot token.
- `sealtap try run` reads only the client config of the trial, never
  `~/.config/sealtap/client.toml`, and it pins the trial's broker key. So
  it cannot send a request to a real broker by mistake, and a real
  client cannot reach the trial broker: the trial knows only its own
  client key.
- Its files are in one directory, mode 0700, that it removes when it
  stops. It makes this directory only where group and others cannot
  write, and otherwise does not start. Each message of `sealtap try` says `TRY MODE`, and each line that
  `sealtap try run` prints starts with `TRY MODE`, so a person does not take
  the trial for a setup. The trial allows no scheduled and no standing grant.

Risk that remains: the agent on the same machine can answer a request of
the trial, or read its fake values. That is fine: they open nothing. A
person who copies the trial's way of working to a real setup loses the
phone. The last lines of `sealtap try` and the guides say what a real setup
adds: a separate broker host, a store, Telegram and the rules.

**T39. Everyone who can open the sealtap vault in 1Password reads its items,
with no tap.**
sealtap keeps the service account token on the broker host, so the agent
gets a secret only through the broker. But a person who can open the vault
in 1Password's own apps reads its items there. Such a read needs no tap,
and sealtap's audit log does not show it. This is the same problem as T32,
for 1Password. A common setup keeps the main 1Password account logged in
on the agent machine, in a browser extension, the desktop app or the CLI.
The agent may be root there, and it can read what these apps show.
These can read the items of the vault:
- every account that is a member of the vault, with its own permission or
  through a group;
- the people who manage the 1Password account, as far as its rules let
  them manage or recover vaults (check the rules of your plan);
- every service account that you give the vault, and everyone who holds
  its token. The token reads the whole vault with no tap.

What to do:
- Make a vault only for sealtap. 1Password does not let a service account
  read the built-in Personal, Private or Employee vault, or the default
  Shared vault
  ([service accounts](https://www.1password.dev/service-accounts/get-started/),
  seen 2026-10-29), so a vault of its own is needed in any case.
- Put into it only the items that sealtap may hand out.
- Give the vault to no more people and groups than needed. Do not add your
  main account if it is logged in on an agent machine.
- Make the service account with the permission `read_items` only, on that
  vault only, and with an expiry. These permissions cannot change later: a
  change means a new service account and a new token.
- Keep the token as an encrypted systemd credential on the broker host, as
  the `bws` token is. Never put it on an agent machine.
- After each change, check who is a member of the vault and which service
  accounts can read it.
- Turn on two-step login for the accounts that can open the vault.

Risk that remains: real. sealtap cannot see a read in 1Password's own apps
or with the token, and it cannot check where an account is logged in. A
leaked token reads the whole vault until it expires or is revoked.

**T40. The ntfy server, or someone who can read the request topic,
answers a request.**
With `[ntfy]` in its config, the broker sends its messages through an
ntfy server, in place of Telegram (DESIGN.md section 7, "ntfy details").
This channel is weaker than Telegram in four ways:
- **ntfy does not say who pressed a button.** Each button holds its own
  random value, and the value is the only proof. So anyone who can read
  the request topic can approve: whoever runs the server, and everyone
  that the server lets read the topic. An ntfy web app or desktop client
  on the agent machine that subscribes to the topic lets the agent
  approve itself. This is T7, for ntfy.
- **The server can change a message, and the broker cannot see it.**
  Telegram shows an edit, so the broker refuses an Approve on an edited
  message (T6). ntfy shows nothing of the kind. A server that its
  attacker controls can show other names on a waiting message, or swap
  the labels of its buttons.
- **The server sees the text:** machine names, host names, secret names,
  the claimed command and reason. This is T23, for the ntfy server. It
  never sees a secret value that sealtap fetched.
- **A topic with no access rules is open to anyone who knows its name.**
  On such a server, anyone who guesses the request topic can read the
  messages and approve.

What sealtap does:
- Each button of each request has its own value: 16 random bytes from
  `crypto/rand`. It is only in the message and in the broker's memory,
  never in the audit log or the journal, and it is not the request ID. An
  answer counts only with the value of that very button of its own
  request, compared in constant time. The value of the Deny button never
  approves.
- The rules of the core stay (T4): the first valid answer wins, only
  while the request waits and before it expires. After an answer that
  counted, or that came too late, the broker forgets the values of that
  request, so a second or replayed answer changes nothing. A restart
  forgets all values.
- Anyone may write to the answer topic, so refused answers have a
  budget: at most 20 log lines in a minute. They are never written to
  the audit log, so a flood cannot fill the disk or the journal.
- The `decision` entry has `user_id` 0 and the `channel`: `ntfy:` and
  the answer topic (DESIGN.md section 9). It does not claim a person.
- A config with `[ntfy]` and `[standing]` does not load (DESIGN.md
  section 7). The alarm of a standing grant (T36) is Telegram only.
- The token goes only in the `Authorization` header, never in a URL or
  a log line. The server must use `https`.

What to do:
- Run the ntfy server yourself, with `auth-default-access: deny-all` and
  access tokens. Then no third party can read the topic or forge an
  answer. Give the broker's user only write access to the request topic
  and read access to the answer topic, and the phone's user only read
  access to the request topic. The buttons send no token, so anyone
  (`everyone`) may only write to the answer topic. Give nobody else read
  access to either topic: only the broker reads the answer topic.
- Never subscribe to the request topic on an agent machine: not in the
  ntfy web app, not in a desktop client, not with `curl`. Never keep the
  phone's ntfy login on an agent machine.
- For quick delivery on iOS, the server needs `upstream-base-url`. Then
  the upstream server gets only the message ID and a hash of the topic
  URL, never the text.
- Use topic names that are hard to guess, in case an access rule is
  wrong.

A stronger later step is the passkey page (issue #25). Then ntfy is only
the alert: a button opens the page, and a passkey on the phone signs the
request. Nobody in the middle can forge that.

Risk that remains: real. Whoever runs the server, or can read the request
topic, can approve, and the server can change what a waiting message
shows. sealtap cannot see either. With a self-hosted server and strict
access rules, this is the owner of the server and the phone.

**T41. Everyone who can read the sealtap project in Infisical reads its
secrets, with no tap. Anyone who can write to it changes what a name
holds.**
sealtap keeps the client secret of the machine identity on the broker host,
so the agent gets a secret only through the broker. But the members and
the admins of the Infisical project read its secrets in Infisical's own
apps. Such a read needs no tap, and sealtap's audit log does not show it.
This is the same problem as T32 and T39, for Infisical. Also, a name picks
the secret: a person with write access to the project can change what a
name holds, and the next tap shows the same name with a new value.
These can read the project:
- every member and every admin of the project, and the admins of the
  organization, as far as its rules let them;
- every machine identity that you give the project, and everyone who holds
  its client secret.

What to do:
- Make a project only for sealtap. Put into it only the secrets that sealtap
  may hand out.
- Give it to no more people than needed. Do not add your main account if
  it is logged in on an agent machine. Give write access to few people.
- Give the machine identity the built-in Viewer role. It reads the whole
  project, every environment. A custom role for one environment or one
  path, and trusted IPs, need a paid plan (seen 2026-10-29).
- Set a short TTL for the access token and a TTL for the client secret. By
  default the client secret never ends.
- Without trusted IPs, the client secret gets an access token from
  anywhere. So keep it as an encrypted systemd credential on the broker
  host only. Never put it on an agent machine.
- After each change, check who is a member of the project and which
  machine identities can read it.
- Turn on two-step login for the accounts that can open the project.

Risk that remains: real. sealtap cannot see a read in Infisical's own apps
or with the client secret, and it cannot check where an account is logged
in. A leaked client secret gets tokens until it ends or is revoked.

**T42. A reload of the config leaves access that the new config takes
away, or is used to send a signal to another process.**
A reload (DESIGN.md section 14, "Reload") must end every grant that the
new config takes away, at once, and a removed client must not go on with
a connection that it opened before.

What sealtap does:
- The broker checks the new config with the same code as a start. Any
  error refuses it, and the old config stays (fail closed). A change of a
  part that holds sockets, tokens or running stores is refused: it needs
  a restart.
- A grant stays only when its client has the same pin, and each secret
  or key, with its store item, key file, public key and rule, is the same
  and still lists the client, and each host of a key grant is still
  allowed. Every other grant ends before the reload is done. A change
  that sealtap does not know as harmless ends the grant.
- An open connection of a removed client, or of a client with a new pin,
  gets `403` at its next request and is closed; a new handshake checks
  the new pins.
- A request that waits for a tap during a reload starts no grant. Before
  each value is fetched or a login signed, and again before the answer, the
  broker checks the request against the config of now: the pin of the
  client's key, and each secret or key, from the config of the start of
  the request and from the config that the core decided with.
- Each reload that the broker took has a `config_reloaded` entry. A
  refused one is in the journal.
- `sealtap broker reload` runs as root. It sends SIGHUP only to the process
  in the status file, and only when that process runs as the owner of
  the file (never root) and has the start time in the file. It does not
  follow a symbolic link to the file. So a stale file, or one that the
  broker's user wrote, cannot make root signal another user's process.
  `sealtap revoke --all` sends SIGUSR1 with the same checks, and only when
  the file says the broker takes it (`revoke_all`): SIGUSR1 would stop an
  older broker.

Risk that remains: low. An answer that passed the last check just before
the reload ends can still go out. Whoever can
write the config can widen access with a reload, as with a restart; the
config file must stay writable by root only (section 14). The broker's
user can write the status file, so it can make `sealtap broker reload`
signal another process of the broker's user, or report a false result;
that user owns the broker already. The command cleans the text of the
file before it prints it.

`sealtap broker check` (issue #173) checks a config before it is applied.
It reads the config and `known_hosts`, from the paths in the config or
from `--files DIR`, and runs as any user. It opens no credential and no
key file: with `--credentials DIR` it only looks for the names. So a
config from a branch or a pull request can be checked in CI without a
secret. (A `known_hosts` in the credentials directory is read: it is not
secret.) It cleans each line of its output (`claim.Line`), so text in a
config from a pull request, such as a line break in a path, cannot add
lines to a CI log. A config that passes the check can still fail at the reload, on
a check that needs a credential; the reload then keeps the old config.
The check is no part of what the broker trusts: the broker checks every
config again when it loads it. All three paths (startup, reload and
`broker check`) reject a `${CREDENTIALS_DIRECTORY}/` suffix that is
empty, absolute or leaves the directory when cleaned.

`sealtap broker config-diff` (issue #174) shows the owner what a config
change means, before it is applied. Its risk is a change that widens
access but is shown as harmless. So it marks each change that it does
not know as narrowing, and a field of the config that it does not
compare by name is still compared and marked; a test fails when a field
is in neither list. The short form never drops a line that widens: when
they do not all fit, it says how many there are. It reads no credential.
A writer of the config could keep the name of a secret that the owner
trusts and point it at another item, project or collection. So each
line about a new or changed reference names its ID by the last 8
characters, and a change of only the ID is a line with `⚠` (issue #196).
The owner checks the ID against the item they made. The field of a
1Password item is shown so that two different fields never give the same
text: each extra space is marked, and a letter that is not plain ASCII
also shows its code (issue #311). So is each path, such as the program of a
store. Two ASCII letters, such as `l` and `I`, can
still look alike in the font of a phone.
It is no control of the broker: it only helps a person to decide.

**T43. A website login goes to a page that the client claims.**
The client sends the page URL of a login (DESIGN.md section 21). The
broker cannot check that the browser is on that page: the agent can
claim `https://example.com` and paste the password into another site.
What sealtap does:
- The message shows the page origin as claimed, and the item name and
  the username as read from Bitwarden. The tap is for that login, from
  that client.
- The page must be `https`, and it must match a URI of the item, by
  Bitwarden's match type of that URI. So a login for one site is never
  handed out for a page of another site, by mistake or by a prompt
  injection that names a wrong site.
- "Starts with" and "exact" also need the same host and port as the
  page, which is stricter than in Bitwarden.
- A URI with no match type uses the base domain, the loosest type
  (DESIGN.md section 21.4). Where other people run other hosts of the
  same domain, set the URI's match type to "Host".
- The page URL is checked strictly and is never in an error.
What sealtap does not do: it cannot stop an agent that has the password
from using it anywhere. This is the same as for every secret (section 5).
Risk that remains: real, and the same as for a secret.

**T44. A list of logins shows item names and usernames on the agent
machine.**
A list needs no tap (DESIGN.md section 21.3). It shows the item ID, the
item name and the username of each item of the collection that matches
the page. These are not secrets, but they tell the agent which accounts
the owner has on a site.
What sealtap does: a list shows only items that match an `https` page,
never a password or a TOTP seed. Each list is in the audit log, even an
empty or refused one, and lists have a rate limit per client. The owner puts into the collection only
the logins that agents may use.
Risk that remains: low.

**T45. The broker reads TOTP seeds.**
The broker makes TOTP codes itself, so it reads the seed of each login
it hands out. Anyone who controls the broker can make codes. And a login
with its seed in the same item is one factor, not two, for anyone who
can read the item.
What sealtap does:
- The seed never leaves the broker: not in an answer, an error, a log or
  the audit log. Its type hides it in every format, and its buffer is
  cleared after use.
- A code is handed out only after an approved login, for one code within
  2 minutes, or during a `window` grant.
- `bw list items` returns every seed of the collection: the broker checks
  the field and keeps none of it, and clears the whole answer.
- Only base32 secrets and `otpauth://totp` are read; `steam://` and other
  forms are refused.
Risk that remains: the broker host is trusted (section 3). Put a login
whose second factor matters more into the collection with no seed, and
type the code yourself.

**T46. The owner's vault is open in a browser that an agent drives.**
An agent that drives a browser with an unlocked Bitwarden extension can
open the extension's own page in a tab and read every item. Then sealtap
gives no protection. See the rule for website logins in T32.
What sealtap does: the setup guide says it, and the agent-browser how-to
(#104) uses a separate browser profile with no password manager.
Risk that remains: real; it depends on the owner.

**T47. A login grant or a pre-approval hands out another login.**
A `window` grant or a one-use pre-approval (DESIGN.md section 21.7)
lets a login go out without a new tap. An agent could try to use it for
another item of the same site, from another client, for another page, or
later than the person meant.
What sealtap does:
- A `window` grant covers (client, item ID), never a config section or a
  site. A pre-approval covers (client, item ID, page origin).
- A pre-approval is used at most once, in one atomic step, and ends
  `LoginPreapproveTime` (60 seconds) after the tap. The message says
  this. It names no time limit for the tap itself.
- An item with "Master password re-prompt" needs a tap for each login;
  no `window` grant hands it out.
- The broker does not keep the password while the request waits for the
  tap. After the tap it reads the item again and runs every check again;
  the username, the item name, the rule and the re-prompt flag must be
  unchanged. bw syncs after the tap (#190), so a change made during
  the wait for the tap is seen. The read before the tap uses bw's own
  copy, and syncs only when bw lacks the item or its copy fails a check
  (limited by the login rate limit of the client).
- **The remembered login of a pre-approval** (#190). After the tap of a
  pre-approval, the broker reads the item once more, checks it, and
  keeps the login in memory with the grant: only the login request that
  the core allows by that grant gets it, and it runs no `bw`. Before it
  hands it out, the broker runs every check of DESIGN.md 21.3 on it
  against the config of now (section, rule, client, origin, item ID). A
  request from another client, for another item or another origin, a
  second use, a use after 60 seconds, after a cancel, after a reload that
  ends the grant or changes `[logins.*]`, or after the stop finds no
  remembered login. With the no-tap header it is denied before the store
  runs. The login is cleared at its use, at the end of the grant, by a
  timer at 60 seconds, and at the stop; at most 64 are kept. The request
  that uses the grant takes the login before any step that can fail, so
  a failure after that clears it too. The 60 seconds are counted from
  the tap on the monotonic clock: a wall clock set back during the fetch
  does not make them longer. After a suspend of the host, the login may
  stay in memory longer, until the next request or the end of the grant
  in the core, but it cannot be used. The TOTP seed is not kept. The
  pre-approval request clears its own copy of the item that it read
  after the tap (the password and the seed) before it answers, also when
  it denies (#205).
- Logins and pre-approvals have a rate limit per client, before the
  store runs.
- A reload keeps a login grant only when the item has the same rule.
Risk that remains: low. In its 60 seconds, a pre-approval can be used by
any process of that client that asks for that item and origin (as T35).
For up to 60 seconds after the tap, one password is in the broker's
memory: a core dump or a read of the broker's memory would show it. The
store's session key alone does not open the items (bw also needs its
encrypted copy of the vault on disk), but who can read the broker's
memory can also read that file, so this adds little. During those 60
seconds, a changed password, a trashed item, an item moved out of the
collection or a removed URI each go out once in the old form; the next
login reads the item again. A login under a `window` grant still runs
`bw` three times (about 18 seconds on a small host), so there it can
still miss the time limit of agent-browser.

**T48. The agent-browser plugin hands a login to the agent.**
The credential plugin (DESIGN.md section 21.10) answers agent-browser
with the username and the password, and `sealtap.totp` (or its old name
`nodkey.totp`, with the same checks) prints a TOTP code. agent-browser
fills the form.
What sealtap does:
- The plugin never asks for a tap: its login request has the no-tap
  header. A login goes out only on a pre-approval that the person
  tapped for that client, item and page (T47), or a `window` grant of
  that item. Without one, the broker answers at once and sends no
  message, so the phone never shows a request that nobody waits for.
- The header only takes away the tap. Every check of a login runs as
  before: the client, the item, the collection, the page, the rule.
- The plugin sends the page of the request to the broker, which checks
  it against the item's URIs (T43). It answers with that page, without its
  fragment, as the credential's URL; agent-browser then opens it, or with `--no-navigate`
  checks that the open page has its origin. This protects an agent that
  is fooled by a wrong page.
- A request with no page, an `http` page, or an item name in place of an
  item ID is refused.
- The plugin writes the password only into its answer on stdout, in one
  buffer that it clears after. Its errors are texts of sealtap (with
  at most the path of the client config or the broker's address), never
  a value, the item reference or the page. The audit log has no password, username,
  seed or code (DESIGN.md section 21.8).
What sealtap does not do:
- The agent can read a filled field, and it gets the session cookies
  after the login. The tap is the guard; the password is not secret from
  the agent.
- The page in the request is the agent's claim. An agent that attacks
  can run the plugin, or call the broker, itself, and use the password
  on another page (T43).
- A TOTP code passes through the agent's output. It is good for one
  period, and the broker gives one code for each login.
- agent-browser's own code is not sealtap's: a bug in it could show the
  password in its output. The tests pin version 0.38.1.
- Chrome offers to save the filled password. With a lasting profile, a
  person who clicks Save leaves the password on the agent machine's
  disk. The `agents` Chrome profile of docs/agent-browser.md turns the
  offer off.
Risk that remains: medium, as for every value that an agent gets (section
5).

**T49. Anyone who can write to a Secrets Manager project changes what
agents can get.**
A `[project.*]` section allows every secret of one project (DESIGN.md
section 14, "Projects"). A person or a machine account that can write to
the project can add a secret, or give the key of a secret to another
secret, with no change of the config.
What sealtap does:
- `ask = "never"` is an error in a `[project.*]` section, so a secret that
  is added to the project always needs a tap or a grant from one.
- Grants, pre-approvals and standing grants of a project secret are kept
  per secret ID, not per name. When a key moves to another secret, a
  grant for `SECTION/KEY` does not hand out the other secret: the broker
  asks again.
- The tap message shows the name, that a project rule applies, and the
  last 8 characters of the secret's ID, so the person can see that it is
  another secret.
- Two secrets with the same key in the project are refused, with an audit
  entry: the broker never guesses which one is meant.
- After the tap, the answer of `bws secret get` must have the key and the
  project of the list; a rename or a move in between denies the request.
- One project may be in one section only, and a `[secret.*]` entry with
  the same ID wins completely, so one secret never has two rules that
  could both apply.
- docs/setup.md says: the broker's machine account gets "Can read" on the
  project and nothing more, and only the owner may write to the project.
What sealtap does not do:
- It cannot see who wrote to the project. A person with write access to
  the project can put any secret there, and a client of the section can
  then ask for it with a tap.
Risk that remains: medium while others can write to the project; low when
only the owner can.

**T50. A key from Bitwarden is shown in the tap message.**
The key of a project secret is typed by whoever can write to the project,
and the message shows it.
What sealtap does:
- Only a key that follows the name rule (letters, digits, `.`, `_` and
  `-`, at most 64) can be asked for by its key or shown. The broker never
  keeps or shows another key: only its SHA-256, to check the answer of
  `bws secret get`. Such a secret can be asked for only by its ID
  (`SECTION/ID`), and the message then shows the ID.
- A name `SECTION/ID` with a UUID is matched only with the IDs, never
  with the keys. A secret whose key is another secret's ID cannot take
  that secret's place.
- The key is matched exactly; a client cannot reach another secret with
  another case.
- Telegram and ntfy check the form of the secret text again before they
  send a message.
Risk that remains: low. A key can still be a misleading word, such as
the name of another secret; the end of the ID in the message helps here.

**T51. `bws secret list` brings every value of the project into the
broker's memory.**
The answer of `bws secret list` holds the values of all secrets of the
project, also secrets that no request asks for.
What sealtap does:
- The broker reads only `id`, `key` and `projectId` of each secret, never
  keeps a value or a note from the list, and clears the whole answer
  right after reading it.
- The answer is capped at 1 MiB, as every answer of a store. A project
  too big for that is refused; the setup guide says to keep a project
  small, or to split it.
- The list runs only for a client that the section, or an entry of a
  `bws` store, lists, and only once for each project of a request. The
  request keeps its place for a request body while the list runs, so the
  cap per client of bodies in progress also caps its lists.
What sealtap does not do:
- A client that a section lists can make the broker list the project
  without a tap, as often as its caps allow. Each list is denied if the
  key is wrong, but it uses the machine account's API limits.
- Go keeps copies that sealtap cannot clear, such as in the buffers of
  the pipe from bws (section 5). For a short time, more values are in the
  broker's memory than for one `bws secret get`.
Risk that remains: low, for a broker host that is safe (section 7).

**T52. A change of the config from git, with pullgate, gives access that
the owner did not mean.**
With the recipe in `contrib/pullgate/` (docs/setup.md, "Change the
config from git with pullgate"), the broker host pulls `broker.toml` and
`known_hosts` from a private git repo. pullgate applies a commit only
after the owner taps Apply on its own Telegram bot. The new parties: who
can write the repo, the read-only deploy key, the git host, pullgate's
bot token, and the scripts that run as root.
A second instance of the same recipe, the **host instance**, pulls
`host.yml` from a private data repo: the version of sealtap and the
settings of the Ansible role (T53), applied as root by
`playbooks/broker-host.yml`. Its new parties: who can write the data
repo, and the downloads of a new release.
What sealtap does:
- **The gate is the tap on the host, not CI.** A writer of the repo,
  or of its CI, can push any commit, also one that widens access. CI
  can check a config, but it runs where the writer has power, so it is
  only a help. The broker host applies nothing without the owner's tap
  on the exact commit that pullgate shows, and pullgate refuses an older
  commit or a rewritten branch.
- The question shows `sealtap broker config-diff` (T42 and DESIGN.md
  section 15): each change that widens access starts with `⚠`, and
  these lines come first in the summary. A line about a secret names its store item by
  the last 8 characters of its ID, so a commit cannot point a trusted
  name at another item unseen. A change that needs a restart says so
  before them, because it ends the short grants. The check that the broker
  runs on a reload decides this, and an unclear answer means a restart. The list is from the live config,
  which the apply replaces. A live config that differs from the applied
  commit (a change by hand) is a `⚠` line too, and the list shows what
  the commit takes back of it. A new section shows what decides about its
  access, such as the pin of a client, the file of an SSH key, a host key
  and the approvers, so a trusted name cannot stand for something else
  unseen. The guide
  says: tap Skip on a `⚠` line that you did not ask for.
- **A commit cannot change the gate.** The approval channel
  (`[telegram]`, `[ntfy]`; not its two wait times, see below), `listen`, `tls_key`, the paths of
  `known_hosts` and `audit_log`, and a new or changed `[store.*]` are
  refused by `check.sh` and again by `apply.sh` as root, also in a
  rollback. Else a commit could point the channel at its own server, or
  a token file at another credential that the broker holds, and approve
  its own requests. These changes stay a step on the host, as root.
  One exception: a rollback may bring back a store that the failed commit
  removed. A note of root on the host proves it: the rollback takes back
  the commit of the last apply, the live files are the ones that it
  installed, and `broker.toml` and `known_hosts` of the rollback are the
  ones that were live before it, byte for byte. So it opens nothing that
  the host did not have before this apply, and with a change by hand of
  one of the two files, the store stays refused.
  A commit may change `timeout` and `ssh_timeout` of the channel (issue
  #295): how long a request waits, from 15 seconds to 10 minutes (110
  seconds for an SSH login). They name no approver and no place that a
  request goes to. They count for new requests only: one that waits
  already keeps its end. A longer time leaves each new request open for
  a tap longer, and a message that nobody answers keeps its place (of 5
  for each client) longer. With `[ntfy]`, someone who can read the
  request topic has that longer time to answer (T40). So `config-diff`
  marks a longer time with `⚠`. A shorter time opens nothing, but the
  person has less time to read: with 15 seconds, a request can expire
  before anyone read it, and unlike a Deny, that starts no pause, so the
  agent can ask again at once (the limit of 6 new messages in a minute
  stays). Its line has no `⚠`. A change of a wait time together with any
  other key of the channel is refused (but for the approvers, when root
  lets commits change them, see below).
  The rule is a list of the changes that a commit may make, not of the
  ones that it may not: a line of `config-diff` that the scripts do not
  know is refused, with or without `⚠`, and so is a line that is too
  long to show in full. The `server` of `[ntfy]` has at most 256
  bytes.
  **The approvers, only when root turns it on** (issue #300). With
  `approvers_from_repo = true` in the host settings, a commit may add
  and remove approvers of `[telegram]`. This is for an owner who has no
  easy login on the broker host. What it costs: the gate no longer stops
  a commit that adds its own writer as an approver; only the reading of the question
  does. So **whoever can tap Apply on this repo decides who approves
  every request**, and one careless tap can give all secrets away. What
  stays: the setting is a file of root on the host, which no commit of
  this repo can write; at least one approver must stay (the config check);
  each added and removed person, and another first one, is a `⚠` line
  with the name and the user ID, which the owner compares with the ID
  that the person told them. These lines are in the head of the question,
  which pullgate never cuts, and a commit with more than 10 of them is
  refused. The name of a person who stays never changes, and in one
  commit a name never goes to another person, so a
  block that names its approvers keeps the same people. **Only the ID
  counts**: names can look alike, such as with a letter of another
  alphabet. The token, the notice chat, the channel and the stores stay a
  step on the host, also in the same commit. After a change by hand,
  no commit and no rollback changes the approvers until a commit has the
  same ones as the host: so nothing brings back a person whom root had
  removed, but a tap on a question that names this person: its first
  lines are the changes since the last applied commit. A person who left keeps
  what they can read in the notice chat and in a request group until
  somebody removes them there; when the notices go to their private chat,
  a `⚠` line says so. A restart ends short grants, and a grant that the
  approvers of now did not give does not open again. A commit can also remove
  the owner: then the owner fixes it with the next commit and Apply,
  because pullgate has its own list of approvers.
  One exception, by design: a commit may bring a new **value** for a
  credential that the unit loads, such as the bot token or the TLS key,
  as `credentials/NAME.age` (T56). That is a `⚠` line that names the
  role, such as `(the approval bot)`, and `credential_signers` can limit
  it to the owner's keys.
- **The scripts are installed on the host, never run from the repo
  tree.** They come from the release asset
  `sealtap_VERSION_pullgate.tar.gz`, which is in `SHA256SUMS` and
  covered by the build attestation of the release, as the binaries are.
  The guide installs them only after both checks, owned by root. A
  commit cannot change the scripts, the instance config or the units:
  they are not in the repo.
- `check.sh` and `summary.sh` run as an unprivileged check user and read
  the commit only as data, with sealtap's own parser. Both files must be
  plain files, not symlinks, and pullgate refuses a symlink out of the
  tree and a large tree (`refuse_symlinks`, `max_files`,
  `max_tree_bytes`). A commit may not change the paths of `known_hosts`
  and `audit_log`, a store's program or files, or the channel's token
  file (see below). It can still name another SSH key file: that is a
  `⚠` line and a restart, and the gate is the owner's tap.
- `apply.sh` checks the files again as root with `sealtap broker check`,
  with the names of the credentials, before it installs them. The broker
  checks the config a third time when it loads it (fail closed). On a
  failed reload or restart, the old files go back, and pullgate rolls
  back to the last good commit; if that fails too, it says that the
  instance is broken, and asks only about a newer commit. The first
  apply has no rollback commit. The config health check
  restores the saved files on timeout and still reports failure. It never
  restores over a `broker.toml` or `known_hosts` that root changed after
  the apply (for example a client that root removed), and `apply.sh`
  neither installs nor restores over a change that root made while it
  ran. A retry cannot
  discard the saved files.
- The repo holds no plain secret value: the config names secrets only by
  credential paths and item IDs. A credential value may be in the repo
  only encrypted to the host (`credentials/NAME.age`, T56). A new
  credential name (a new `LoadCredentialEncrypted=` line of the unit) is
  still a step on the host, as root.
- **The recipe is checked like an install.** `pullgate bootstrap
  --recipe` and `pullgate recipe fetch` take it only from a GitHub
  release of `code6x/sealtap`, after the SHA-256 in `SHA256SUMS` and `gh
  attestation verify` with the identity of the release workflow on
  `main`; its manifest must name the version of the tag. The templates
  set no mode, deploy key, host key or check user: pullgate sets `ask`
  mode and those itself, so a recipe cannot turn the tap off. The
  recipe's setup checks the host before any config is written.
- **A host with nodkey is not a new host.** The scripts of this recipe
  stop before any change on a host that still has nodkey, the old name of
  sealtap, or whose move stopped in the middle. So a commit and a tap can
  neither set up a second broker next to it, nor move it (T69).
- **The host instance runs only checked code, and moves forward
  only.** `host.yml` is data: `check-data` of the Ansible recipe of the
  installed sealtap allows only its keys, each with its type, and no
  older `sealtap_version`; the data repo may hold only five known files
  (a submodule counts too, so a commit cannot push the summary out of
  the question); `sealtap_broker_config` must be `/etc/sealtap/broker.toml`,
  so the new sealtap checks the live config before a restart; a new
  version comes alone in its commit. The question says
  `⚠ broker restart: short grants end` (`all grants end` when the last
  applied version is 0.14.0 or older) first for every change that makes
  the role restart the broker (a new version or unit, a change of its
  drop-ins on the host), `⚠ SSH keys that the broker loses at the
  restart` for each key of the drop-in that nothing loads after the
  Apply, and
  `⚠ new SSH keys for the broker` for a new key. For a new version the apply
  checks the Ansible recipe (SHA-256 and attestation, with a gh pinned
  by SHA-256) and the pullgate recipe before any change, and moves both
  instances to the new recipe only after the playbook passed: a script
  of a new version never runs with an older sealtap. One exception, the
  **takeover** of a host with an older sealtap (from 0.16.0 on, never a
  newer one): the scripts of the host instance of B run with sealtap A
  until the first Apply. They run sealtap only for `sealtap version
  --offline`; the playbook of B runs `sealtap update --version B` with A,
  as any update does, and checks the config with the new binary before a
  restart. Until then `sealtap_version` must be B, and the first question
  says `⚠ sealtap A → B: Apply updates sealtap and restarts the broker;
  short grants end`. A broker that runs an older binary than the file on
  disk (an update by hand with no restart) is restarted by the role,
  and fails `health.sh --binary`; the role never restarts a broker that
  runs the file on disk with no other change. On a **new host** with no
  sealtap, the setup of the host instance installs sealtap with no tap:
  root runs the bootstrap on the host, as with `install.sh` by hand. The
  code is the checked Ansible recipe of the same version, and its
  `install.sh` checks the release. No value from the data repo is used.
  The setup writes no broker config and no credential, starts no broker,
  and installs nothing on a host where `sealtap.service` runs, or where a
  broker config, broker state or another unit is there: so it cannot put
  an older sealtap under a broker that lost its binary. The playbook runs
  outside the tree, with its own `ansible.cfg`. Both applies take one
  lock, so they never restart the broker at the same time.
What sealtap does not do:
- It cannot protect the owner who taps Apply without reading the `⚠`
  lines. A careless tap applies what a writer of the repo wrote.
- pullgate puts the summary after the commits and the changed files, and
  cuts a long message from the end. A writer of the repo can push many
  commits with long subjects, so that the summary, with its `⚠` lines,
  is cut off. The recipe keeps the summary short (1200 characters) and
  the repo small (`max_files = 64`), and the guide says: tap Skip when
  the question has no complete summary, and read the full list on the
  host.
- Who can read the repo learns the names of the clients, secrets, keys,
  hosts and item IDs, and the approver's Telegram user ID. Keep the repo
  private, and give the deploy key read access only.
- pullgate's bot token, the deploy key and pullgate itself are outside
  sealtap: pullgate's own THREAT-MODEL.md covers them.
- The git host is one more outbound connection of the broker host.
- A writer of the data repo can ask for any newer release of sealtap,
  and for any value of the keys of the broker side. The gate is the
  owner's tap on the question that names the change; the downloads are
  checked, but a newer release is not always one that the owner wants.
- An Ansible run is not a transaction: a failed apply of the host
  instance may leave the host part way (the summary says so with a `⚠`
  line on each later question), and the instance pauses until a new
  commit fixes it forward.
Risk that remains: low, when the owner reads every `⚠` line.

**T53. The Ansible role installs a changed sealtap or unit, as root.**
The role in `contrib/ansible/` (DESIGN.md section 18) runs as root on
the broker host or an agent machine, and downloads a release. The new
parties: the copy of the role on the machine that runs Ansible, and,
with the playbooks, the data file of the host and who can write it.
What sealtap does:
- **The same checks as `install.sh`, and no way to skip them.** The
  first install runs the `install.sh` of the tag, which checks the
  SHA-256 in `SHA256SUMS`, the attestation with `gh attestation verify`
  and the version of the new binary (T20). An update runs only
  `sealtap update --version X` of the installed sealtap, so its checks
  come from the checked binary on the host, not from the role, a play or
  a repo. The role has no setting to skip the attestation or any other
  check.
- **The role comes checked, from the release.** The release file
  `sealtap_VERSION_ansible.tar.gz` holds the role, the playbooks and
  `check-data`, with the `install.sh` and the unit of the tag in the
  role, and their SHA-256 pinned in `roles/sealtap/vars/main.yml`. It is
  in `SHA256SUMS` and covered by the build attestation of the release,
  as the binaries are. The guide (`contrib/ansible/README.md`) checks it
  with both, and unpacks it into a directory that only root can change.
  The role checks the pinned SHA-256 of its `install.sh` and unit before
  any change, and the source in the repository refuses to run.
- **It runs no file that someone else can change.** Before it runs the
  installed `/usr/local/bin/sealtap` as root, the role and the playbooks
  check that it is a plain file, no link, and that only root can change
  it and each directory above it, as `install.sh` does. On an agent
  machine, the agent may be able to change such a file.
- **Forward only.** The role refuses a version older than the installed
  one, so a change of the version cannot take a host back to an older
  release with a known bug. It installs only the version of its own
  release, with the unit of the same tag.
- **It never moves a host from nodkey by accident.** On a host that still
  has nodkey, the old name of sealtap, the role stops before any change, also
  before the install. Only `sealtap_move: true` in the play or on the command
  line lets it run `sealtap setup move`, after its `--check`. The data file
  cannot set it. A move that stopped in the middle always stops the role (T69).
- **The data file is only data.** The playbooks copy the file to a
  private directory, run `check-data` on the copy, and read the same
  copy with `include_vars name:` into one variable: only known keys,
  each with its type. A key of the file cannot set a pin or another
  setting of the role. Ansible renders a text value with `{{` as a
  template; `check-data` allows only the characters of a path or an
  account name, so no value of the file is a template. A config path of
  the file must be in `/etc/sealtap/`, so a failed check shows no line of
  a file elsewhere. Keep no secret in `/etc/sealtap/` that the user
  `sealtap` can read: the credentials are in `credentials/`, which only
  root can enter. The role writes no
  `broker.toml` and no credential from outside.
- **SSH keys that the role makes stay on the host.** With
  `sealtap_ssh_keys`, the role makes each missing SSH key of the broker
  on the broker host, never on an agent machine (section 5, item 8). The
  private key is made in a private directory on tmpfs, encrypted with
  `systemd-creds` at once, and the plain file is removed, also when the
  run fails. If the run is killed, the file stays only in memory, in
  `/run`, and the next run removes it before anything else. One task with `no_log` does it, so the key never goes into
  an Ansible variable, a register, a log or the report of a pull tool.
  The role never replaces a key and never deletes its files, so the
  data file cannot swap a key that the target hosts trust for a new
  one. It also refuses to make a key whose credential name the unit
  already loads from another file. The credential is written last, by a
  link that fails if a file is there, and one run at a time makes keys
  (a lock), so a run that stops leaves no half key. The drop-ins that
  the role writes are `ssh-keys.conf`, with one line per listed key in a
  fixed form, and `credentials.conf` (below).
- **Credentials and `MemoryMax` as data.** With `sealtap_credentials`,
  the drop-in `credentials.conf` loads only the listed credentials, each
  `NAME` from `/etc/sealtap/credentials/NAME.cred`: a fixed directory and
  a name of `[a-z0-9-]`, so the data cannot point a credential at
  another file, and one name loads one file. The size of
  `sealtap_memory_max` is a number and a unit letter. So no value adds a
  line to the unit. The role writes no credential: the files stay a
  step as root, encrypted with `systemd-creds`, and no value is in the
  data, a log or the summary. Before any change, the role checks that
  each listed file is a plain file of root (else the broker would not
  start), that no other drop-in sets the same setting (it would win over
  the data, or load a credential that the data does not show), and that
  a unit that was changed by hand differs only in these two settings and
  loads no credential that the data does not list (systemd's own view).
  An error names a setting or a credential, never a value of the unit,
  which may hold a secret.
- On an agent machine, the role writes no file in the home directory of
  the account, which the agent controls: a link there would turn a
  write as root into a write anywhere.
What sealtap does not do:
- It cannot protect a role that is run from a place that someone else
  can change: then that person can change any task, which runs as root.
  Run it only from the checked release file, from a directory that only
  root can change.
- Who can write the data file can only confirm the version of the
  recipe that is installed on the host, turn the restart on or off,
  and, on an agent machine, choose the account of the user unit. On the
  broker host, approved host data can also make new SSH keys, choose
  their `--with-key` (`host` is weaker than `host+tpm2`, setup.md
  section 3), take a key out of the drop-in, and with that restart the
  broker, which ends the short grants (`sealtap_restart: false` turns the
  restart off). A new key is no use until the owner adds `[key.NAME]`
  to the config and its public key to the target hosts; a key that
  leaves the drop-in makes the broker fail to start if the config still
  names it, which fails closed. Approved host data can also choose
  which of the credential files in `/etc/sealtap/credentials/` the broker
  loads, and its memory limit: a credential that leaves the list, or a
  size that is too small, makes the broker fail to start or stop, which
  fails closed (no request is approved). The summary shows each
  credential that goes with a `⚠` line. Who
  installs a newer recipe on the host chooses the release. A restart
  ends the short grants. Nobody can choose an older release or a file that is
  not checked through the data file.
- A version that the role pins was checked only by its build; a bad
  release is a bad release (T20).
- When a play fails after an update, the old binary may still run until
  the next run that passes: the mark `/var/lib/sealtap-ansible/restart-due`
  makes that run restart it.
Risk that remains: low, when the role comes from a checked release file.

**T54. A TOTP code for a CLI command is used for another write.**
`sealtap run --totp` (DESIGN.md section 5, "TOTP codes") hands the
current TOTP code of a Bitwarden login item to one command, for example
`npm publish --otp`. A code is a second factor for **any** write of that
account, not only for the command in the message, for as long as the
site takes it: its time step (about 30 s), often one step more. The
command line in the message is claimed by the client: an agent can show
`npm publish pkg.tgz` and run something else with the code, or read it
from the command's environment, and the agent's session with the site
then has both factors (section 5, item 1).
What sealtap does:
- **Closed by default.** Only a `[secret.*]` section with `totp = true`
  hands out a code, for the clients in its list. An item that is allowed
  for website logins (`[logins.*]`) is not allowed for CLI codes.
- **One tap per code.** Such a secret needs `ask = "always"`: no window
  grant and no standing grant. A scheduled grant (`sealtap preapprove`)
  has a time span and a number of uses that the owner approved with one
  tap, and each use has a silent notice.
- **The seed never leaves the broker.** The broker makes the code and
  clears the seed; the client gets the code only, so a leak of it ends
  with its time step. A leaked seed would give codes for ever.
- **The kind is checked.** The broker refuses `--totp` for a secret that
  is not a TOTP code, and `--secret` for one that is, before any
  message. At most one code per request.
- **One `secret_sent` entry per code**, with no code and no seed.
What sealtap does not do:
- It cannot bind a code to the command in the message, or to one write.
  The approver reads the command as a claim and taps only when the agent
  should have one write with that account in the next 30 s.
- The password or the token of the account is a separate matter: a code
  alone does not log in. Keep the token (such as `NPM_TOKEN`) as its own
  `[secret.*]`, with its own rule.
Risk that remains: medium for one approved code (any write of that
account for about 30 s), and the number of uses for a scheduled grant.

**T55. The agent chooses another broker, or a secret goes into
`SEALTAP_CONFIG`.**
A client machine can be a client of two brokers: `--config FILE` or
`SEALTAP_CONFIG` chooses the client config (DESIGN.md section 14). The
agent can choose either broker for each command. The old names of
sealtap give more places for a config: `NODKEY_CONFIG` and
`~/.config/nodkey/client.toml`.
What sealtap does:
- **No gain from the choice.** The agent could already choose with
  another `HOME`. Each broker trusts only the pins in its own config,
  checks each request as before, and asks its own approver. The message
  shows which client asks, so a request to the wrong broker is a request
  that its approver denies.
- **An absolute path only.** A relative path from the flag or the
  variable is an error, so the working directory cannot change the
  config. The file gets the checks of the default file: owner and modes,
  and strict keys.
- **No other config wins silently.** The order is fixed: the flag,
  `SEALTAP_CONFIG`, `NODKEY_CONFIG`, then the default file. When the two
  variables name two files, a warning line says which one is used. The
  first config that is there is the one: when it cannot be used, such as
  with a wrong owner or mode, the command stops with its path, and no
  other config takes its place. The same holds between the new and the old
  folder, also when the new one is a link that leads nowhere, and the files
  of both folders get the same checks.
  `sealtap doctor` names the file that is used and one that is not.
  `sealtap run` gives its command the chosen path only under the old name,
  `NODKEY_CONFIG`, so a nested call, also of an old nodkey, asks the same
  broker. A config that a script in the command sets for its own call wins,
  under either name: an inherited `SEALTAP_CONFIG` would win over its
  `NODKEY_CONFIG` and send the request to the outer broker. The reason goes
  on in the same way, so the phone shows the reason of the call that asks.
- **The plugin does not read the variables.** agent-browser may start
  `sealtap agent-browser-plugin` with the environment of its daemon; only
  `--config` in its plugin entry chooses its config.
- **The broker commands never read them.** `sealtap broker`, `broker check`,
  `broker reload`, `doctor broker` and `sealtap try` use only their own
  config, so a variable in root's shell cannot change them.
- **No secret in a `SEALTAP_` variable.** `SEALTAP_*` is a refused VAR, on
  the client and in `api.DeniedVar`, and so is `NODKEY_*`, the old name,
  which sealtap still reads. Else `--secret SEALTAP_CONFIG=NAME`
  would put a value where a nested `sealtap` call prints it in an error,
  and `SEALTAP_REASON` would put it into the approval message.
Risk that remains: none beyond T11. A person who taps for the wrong
broker still reads the client and the command in the message.

**T56. A credential from the config repo is changed, read or replayed.**
With the pullgate recipe, a broker credential (such as the bot token, the
TLS key, a store token or an SSH key) may come from the config repo as
`credentials/NAME.age`: the value encrypted with age to the identity of
the broker host (docs/setup.md, "Credentials from the config repo").
`apply.sh` decrypts it as root and makes `NAME.cred` with `systemd-creds`
(DESIGN.md section 18). The new parties: everyone who can write the repo
or get a commit applied, everyone who can read the repo or its history,
and the age identity on the host.
What sealtap does:
- **The value is never plain outside memory and the `.cred` store.** It
  is encrypted on the owner's own device. `sealtap broker age-to-cred`
  decrypts it in memory, checks all of it (age checks each chunk and the
  end), and gives it to `systemd-creds encrypt` on a pipe. It is never
  in a file, an argument, the environment, a log line, the report or the
  question; a test runs the scripts with `sh -x` and looks for a test
  value in every output, argument, environment and file. A plain file in
  `credentials/` is refused.
- **Only the host can decrypt.** The identity is itself a systemd
  credential (`age-identity.cred`, with the `--with-key` of the other
  credentials, so bound to the TPM2 chip when there is one), and it is
  never printed. A copy of the git history is of no use without it. It
  is of age's post-quantum type (ML-KEM-768 with X25519), because a
  ciphertext stays in the git history for good. `credentials/recipient.txt`
  must be the host's recipient: else a writer could swap it for a key of
  their own, and the next value that someone encrypts would be readable
  by them.
- **Who can change a credential: anyone who can get a commit applied.**
  Encryption hides a value, but it does not say who made it: the
  recipient is public, so every writer of the repo can encrypt a value
  of their own, such as their own bot token. That would send the
  approval questions to their bot. The guard is the tap: each change is
  a `⚠` line by name, never by value (`⚠ credential "telegram-token"
  (the approval bot): changed`), and a new value needs a restart, which
  the question says first. The name must be one that the unit already
  loads from `/etc/sealtap/credentials/NAME.cred`, so a commit cannot add
  a credential, write another file, or replace the identity.
- **A copy of another credential.** A `NAME.age` is encrypted to the host,
  not for its name. So with no signers (below), a commit can put a copy of
  `a.age` in place of `b.age` without knowing the value, and the question
  says only that `b` changed. This must not hide from the rules of `a`, such
  as `strong`, that `b` gives the same:
  - The token of a `bws`, `bw`, `1password` or `infisical` store: it hides
    nothing. An item counts by its ID or its place in the service, not by
    the token.
  - **The token of a `command` store: it can hide this**, when the token
    chooses the account, such as one token for prod and one for dev, with the
    same `id` in both. A copy of the prod token in place of the dev token
    then gives the prod secret under the rule of the dev secret, and sealtap
    cannot know it. Use the signers option (below), or keep such a token out
    of the repo.
  - An SSH key: two `[key.*]` sections with one public key are refused at the
    start. That holds only while both sections are in the config: a commit
    that also removes the section of `a` can use its key under the rule of
    `b`, for the hosts of `b`. The question shows the removed section and the
    changed credential. The signers option stops this too.
  - The encrypted file of a `sops` store counts by its path, so it must not
    be a credential (T66).
- **The signers option.** With `credential_signers` in the host
  settings of root (never in the repo), each `NAME.age` needs a
  `NAME.age.sig` from `ssh-keygen -Y sign` by one of these keys, in the
  namespace `nodkey-credential:NAME`. `check.sh`, and `apply.sh` again
  as root (also in a rollback), refuse an unsigned file, a signature by
  another key, of another file, or for another name. Then a writer of
  the repo without a signing key cannot change a credential, even with
  a tap by mistake.
- **Replay of an old ciphertext.** A revert, or a copy from the git
  history, brings back an older ciphertext, which decrypts to an older
  value (likely revoked, or one that a former writer knew). A signature
  does not stop it: the old signature is still good. What limits it:
  the host keeps the SHA-256 of every ciphertext that it applied, and
  the question then says `changed back to a value that was in use
  before`, not just `changed`; the guide says to read it as any other
  `⚠` line, and to Skip when you did not ask for it. Revoke an old token
  at its service when you rotate it: then a replayed value does not work.
- **A failed start goes back.** `apply.sh` keeps the old `.cred` files
  (and marks a name that was new) until `health.sh` passes. A failed
  restart or a failed health check puts them back, removes the `.cred`
  of a new name, and restarts. A copy that could not be put back is
  never removed by a script: the next apply stops until root looks.
What sealtap does not do:
- It cannot tell who wrote a value without the signers option, and it
  cannot stop a replay of a value that was once good: only the tap and
  the revoke at the service can.
- A removed `NAME.age` does not remove the credential on the host: that
  is a step by hand.
- Who has the identity and the git history has every value that was
  ever committed. Rebuilding a host makes a new identity; encrypt every
  value again to it, and rotate the values if the old host was lost.
Risk that remains: a careless tap on a credential line, with no
signers, gives the writer of the repo that credential (for the bot
token: the approval questions). Set `credential_signers` when others can
write the repo.

**T57. One edit of an `[access.*]` block gives more than the owner
meant.** A block holds clients and one rule, and many secrets, keys,
projects and logins can list it (DESIGN.md section 8, "Access blocks").
So one edit of a block, such as a new client or a looser `ask`, changes
the access of every section that lists it, also sections that the person
who edits does not look at. A client in two blocks of one section could
get the looser rule of the two.
Answer:
- Each (client, section) pair is one row, and the checks of the config
  run on each row: a `"never"` block has exactly one client, so it still
  opens only one client; one store item may have one `"never"` row in all
  sections; a project, a logins section and a logins item cannot list a
  `"never"` block; a key with a `"never"` row needs `hosts`; a `totp =
  true` secret takes only blocks with `ask = "always"` and no `standing`.
  A client in two blocks of one section is an error: nothing is merged.
  A section with the old form and `access` is an error.
- The approval core finds the row of the client and checks its rule
  again. A hand-made config with a client in two blocks of a section, a
  section with both forms, or a block without a name gives no row, and
  the request is denied.
- `sealtap broker config-diff` compares the rows, not the text: it lists
  each row that a block change adds, removes or loosens, marked with `⚠`,
  and a row that goes to `"never"` gets its own NO tap line. Read it
  before a reload, or tap it with pullgate (T52).
- `hours` and `max_per_day` count per (client, section), so a shared
  block does not share uses. A grant stays at a reload only while its row
  has the same block and the same rule. A change of a block that a
  `[logins.*]` section or item lists needs a restart, as any change of
  `[logins.*]` does.
- The message and the audit entry name the block of each row from a
  block, so the person sees which block allowed a request.
Risk that remains: a person who approves a block change without reading
each row of config-diff can open more secrets than meant. Keep blocks
small and named after the machines and the rule.

**T58. A member of a request group sees or taps a request that is not
theirs.** An `[access.*]` block with `request_chat_id` sends its part of
each request as one message to a Telegram supergroup (DESIGN.md section
7, "A group chat for a block"). Every member of the group reads it, also
members who join later and read the history, and any member can tap its
buttons. A hostile member, or the bot token's thief (T6), could also try
a forwarded copy, another chat, an edit, or a bot.
Answer:
- Only the block's approvers' taps count, checked by user ID: the core
  checks the user ID of each tap against the approvers of the part (or
  every approver of the broker for a block without `approvers`), after
  all the checks of T4 and T5. The tap must be in that supergroup, on the
  message that the broker sent there. A tap of anyone else, in another
  chat, on a forwarded message, on an edited message, or from a bot,
  changes nothing, and is written as `foreign_tap` with its `user_id`,
  `chat_id` and cause. A member who is no approver of the broker gets no
  popup.
- The first valid tap decides, under one lock; the message is never
  edited while the request waits, so an edit is still the sign of a
  stolen token (T6). When the request ends, the message names who
  decided, from the config, never "you" and never a display name.
- The `decision` entry names the group (`chat_id`) and the approver
  (`user_id`).
- At start and at reload, the broker checks each `request_chat_id` with
  Telegram (`getChat`): it must be a supergroup that the bot can open. A
  config with a wrong ID is refused, so requests never go to an
  unexpected chat. `sealtap broker config-diff` marks a new or changed
  request chat with `⚠`, and a reload that changes it denies the waiting
  requests of the row and ends its grants.
- The bot keeps privacy mode on and is no admin: it needs only the right
  to post. Button taps reach it anyway; other messages of the group do
  not, so a busy or hostile member cannot flood the bot with group
  messages. `/grants` is never answered in a group. Notices and alerts
  do not change.
Risk that remains: every member of the group, now and later, reads each
request: the machine, the secret names and the claimed lines (never a
value), and the approvers' names, or their user IDs without `[telegram]
names`. Keep a request group to the block's people and bots: invite
nobody else, turn off invite links, hide the history from new members,
and remove a person who leaves the team from the group and from
`approvers` at once. A member who taps the buttons again and again
changes nothing, but each tap costs the bot a short answer, so the taps
of the approvers can come a little later. Each approver's account still
decides for the block (T5, T7).

**T59. A changed, cut or old log brings a grant back. A restart no longer
ends all grants.**
The broker rebuilds standing and scheduled grants from the audit log at
start (DESIGN.md section 8, "Grants after a restart"). So the log makes
grants, not only records them. Someone who can write to it while the broker
is stopped could add a `decision`, cut the log back to before a Revoke, or
put an old copy back (a backup restore), and a revoked or unapproved grant
would be open again.
- **The whole chain must verify.** A changed line or a removed line in the
  middle breaks it.
- **The head file** (`audit.jsonl.head`, DESIGN.md section 9) names the
  last grant-making entry, or the last use or end of a scheduled or
  standing grant. It must be in the log with the same hash, with the same
  log ID. A cut or an older log, also one from before a revoke, is
  shorter than the head, so nothing is rebuilt. A `decision` added while the broker was stopped is
  after the head and is ignored.
- **Barrier and alarm.** When the broker refuses to rebuild, it sends an
  alarm and writes `grants_reset`. Later starts read only after it, so the
  bad log is not trusted at the next start.
- **Clock.** A wall clock earlier than the last entry rebuilds nothing, so
  a clock set back does not make a grant last longer. After a crash with a
  torn line, or a start that stopped early, the last entry before the
  `log_recovered` and `broker_started` entries counts too: a start writes
  these with its own clock.
- **An end that is not in the log.** When a write to the log fails, a
  Revoke, a Deny or an alarm still ends its grants in the running broker,
  but the log does not have it. So the broker marks the log
  (`audit.jsonl.broken`), and the next start rebuilds nothing. `sealtap
  revoke --all` and **Revoke all** then report a failure. When the disk
  refuses the mark too, such as one that is read-only, a grant can come
  back: the command, and the alert that the log cannot be written, say to
  run `sealtap revoke --all` after the restart.
- **A grant that never started.** A crash between the tap and the start of
  the grant leaves an approving `decision` with no end, also when a Deny
  or the emergency stop came between them. So a grant opens again only
  with its `grant_started` entry, which the broker writes just before it
  answers the client. What remains: a crash between that entry and the
  answer. The person did approve that grant, the client has no ID or
  token of it, and the notice after the start lists it as open.
- **A crash right after a Deny or a Revoke.** Both end grants, and the
  broker writes their `grant_ended` entries at the tap, before it answers
  the phone or updates a message. A crash before that leaves the grant
  open, and the phone shows no answer to the tap. The notice after the
  start lists the grant.
- **Uses.** A use of a scheduled grant counts with its `grant_used`
  entry, also when nothing was sent for it. A use of a standing grant
  counts only with a `secret_sent` or `signed` entry after it: a crash
  before that entry gives this one use back, because the client got no
  secret and no new token.
- **The approvers of now.** A person who left `user_ids` or the
  `approvers` of a block, or a higher `required_approvals`, while the
  broker was stopped: a grant opens only when the approvals in the log
  are still enough for the config of now. A grant of a request in parts
  opens only when every part was approved.
- **A cut right after a use.** The `secret_sent` or `signed` entry of a
  use of a scheduled or standing grant moves the head, so a log that is
  cut between it and its `grant_used` does not match the head file.
- **The Revoke button of a grant from before.** It works from the message
  that the `decision` names. The message must be in the private chat
  of an approver of now, or in the group chat of its block, and the tap
  must pass every check of section 7 of DESIGN.md. Someone who can write
  to the log and the head file can name another message: then the button
  fails, and the broker writes the end of the grant on that other message
  of its own, over its buttons. That takes no right from the person:
  `sealtap revoke --all` still ends every grant.
- **A name that means something else now.** The log holds names, and the
  config can give a name another store item, key file, host key or client
  TLS key while the broker is stopped. The person did not approve that.
  So each approval has a digest of what the names mean (`scope_sha256`,
  DESIGN.md section 8), and a grant whose digest is missing or different
  does not open. The rest: the digest names the item, not its value. A new
  value in the same item, or another account behind the same store
  section, is not seen; a reload does not see a new value either.
- **Strict decoder.** An entry after the last `grants_reset` that does not
  decode drops every grant.
  Claimed text never changes what is rebuilt.
- **Emergency stop.** A restart no longer ends all grants. `sealtap revoke
  --all` and the **Revoke all** button end every grant, each with a
  `grant_ended` entry of cause `revoked`, and write a `grants_reset` entry,
  so no grant from before it opens again, also one that was approved but
  had not started. The person must use it when
  they doubt the host, because a restart does not do it any more. The
  button counts only from the first approver, in the private chat, on the
  newest answer to `/grants`, with the random value of that answer, and
  only once. A forged or copied press is refused and reported. The worst
  a stolen bot token can do with it is end every grant, which is safe:
  each later request needs a tap again, unless a "never ask" rule
  allows it.
- **Gaps while stopped.** A standing grant raises the missed-window alarm
  for a window that ended while the broker was stopped, with no use. A
  scheduled grant whose end passed with uses left gets the "not used"
  notice. That notice has no claimed reason, as the log keeps none for
  it, and a rebuilt grant gets a new short code. The scan starts at the
  last entry of the log that is not `log_recovered`, also an entry after
  the head. A forged last
  entry can so hide a missed-window alarm, but it gives no use: a use
  still needs the rebuilt grant and its token. A scheduled grant whose
  end passed and whose client is gone from the config is dropped with
  the reason "client", with no "not used" notice; the notice after start
  lists it.
Risk that remains: root or the broker user can rewrite the log and the
head file together so that they agree, or put both back from a backup. Root
is the root of trust (section 5). `sealtap audit verify --anchors` against
the journal still shows such a change. Low, with a copy of the journal on
another machine.

**T60. The pause is ended by someone else, gets lost, or is used to stop
the work.**
`/pause` in Telegram stops the broker from giving anything (DESIGN.md
section 8, "The pause"). It is for the moment when the owner doubts an
agent, a client or an approval. Then it must hold.
- **Taking away is easy, giving back is not.** Every approver may pause
  with one message. Only the first approver of `user_ids` ends the pause,
  with `/resume` and a tap on a button that has a random value, counts once
  and dies at the next `/pause`. A command in a message can be a link that
  one tap sends, so `/resume` alone does nothing. A client can do neither:
  no request has a way to ask for it.
- **No way around it.** The check is at the door, before the broker reads
  a request, and again just before each value, signature, grant, TOTP
  code, list of logins and answer of a pairing goes out, after its audit
  entry is written. An answer that starts before the pause still arrives.
  So an approval from a moment before gives nothing after it, also when the
  pause has ended since. A pairing of a new client (T67) obeys it too: a
  paused broker opens none, and a pause ends the open one, so that neither
  side gets a pin.
- **It survives a restart.** The mark is a file of the broker user next
  to the audit log, not an entry in the log: a broken or cut log does not
  end the pause. A file that cannot be read is a pause.
- **It is recorded.** The start and the end each have an entry with the
  user ID, and an alert to every approver. So nobody ends a pause without
  the others seeing it. When the log cannot be written, the broker is
  paused all the same, and the alert says that the entry is missing. After
  a crash in the middle of a `/pause`, only the pause file has the user
  ID.
Risk that remains: someone who uses an approver's Telegram account can
pause, and stop all work until the first approver resumes: that is safe,
and the alert and the log say who began the pause. Someone who uses the **first** approver's
account can also resume, as they can approve (T7). A stolen bot token
gives neither (T6): Telegram says who sent a message, and the thief cannot
send as the approver. When the thief changes the message with the Resume
button, so that it says something else, the tap does not count, and an
alert says so (not for a message that is too old, T6). The broker edits that message itself only after its button
ended, so its own edit never gives that alert. When the thief reads the messages first, a `/pause`
may not reach the broker: no alert `PAUSED` comes then, so stop the
broker on its host. Root or the broker user can remove the file; root is
the root of trust (section 5). What a client got before the pause it
keeps, and an open SSH session goes on: change the secret, and end the
session on its host. A config with another `audit_log`, and a sealtap from
before the pause, do not see the file.

**T61. The person approves a very strong key by habit.**
A request for a token that can change a whole account looks like the
request for a small one. The owner marks such a key with `strong` in the
broker's config (DESIGN.md section 8, "Strong keys").
What it stops:
- **A tap by habit, by mistake, or a double tap.** The first line of the
  message says what the key can do. One tap releases nothing: the person
  must tap another button, at least 1 second after it came. With no second tap the
  request is denied.
- **A client that plays the warning down.** The text comes only from the
  config. The words of the client come after it, below "claimed by the
  agent", with no line breaks and cut to their limits, so they cannot
  push it away or stand before it.
- **Access without a tap.** A strong key has no window, no scheduled and no
  standing grant. A config that sets both does not load.
- **A way around, by another name.** Another section of the config for the
  same item gets the warning too, or the config does not load. What the
  broker learns only at the request, a login in a collection or a secret
  of a strong project that has its own section, is asked as a strong key,
  and no grant covers it.
- **An edit between the taps.** With the bot token, someone could change
  the text or the labels while the person reads. The broker compares each
  later tap with what Telegram answered to its own edit: the text
  with its formatting, the buttons and the `edit_date`. An Approve on anything else does not count,
  and the alert of T6 goes out.
What it does not stop:
- A person who does not read taps twice. The warning helps only when few
  keys have it.
- The agent can still write a false reason, also with the same emoji. It
  stands below the warning, after `reason:`.
- After the second tap, the command has the value, as with any secret
  (section 5).
- An approver's stolen Telegram account can tap twice as well. Use
  `required_approvals` against that.
- A key that the owner did not mark. Also, a `[secret.*]` section whose
  item is in a strong `[project.*]` or `[logins.*]` collection, and is not
  listed in `[[logins.*.items]]`, gets no
  warning when a client asks for it by its own name, and its own window
  or grants still work: the broker does not know that they are the same
  until it asks the store. Mark both.
- In a group chat, the buttons for the second tap are there for everyone
  once one person has tapped. Telegram does not say when a tap was made. So
  when it brings the second tap of a fast double tap more than a second
  late, that tap can count.
- An edit that puts back the exact text and buttons in the same second as
  the edit of the broker has the same `edit_date`. The person then saw a
  false text only for less than a second.

**T62. The setup command shows, loses or changes a secret.**
`sealtap setup broker` (DESIGN.md section 15) runs as root on the broker
host. It trusts root, the system programs (`systemd-creds`, `systemctl`,
`systemd-analyze`, `journalctl`, `nft`) from a fixed `PATH`, and the binary itself, which the
installer checked. It never runs on an agent machine.

- `--check` changes nothing. It opens each credential with `systemd-creds
  decrypt` to see that it works. The value goes through a pipe into one
  buffer of a process with no core dumps that is not dumpable, and the
  buffer is cleared at once. Only the length is shown, and the pin of the
  TLS key. The length of a token is no secret: it is fixed for most
  tokens. For a master password it is a hint, and only root sees it.
- The setup makes the TLS key in memory and gives it to `systemd-creds
  encrypt` on stdin. The plain key is never in a file, an argument, the
  environment or the output. The setup refuses to make it while the
  machine has swap on a disk that is not encrypted.
- `sealtap setup key` makes an SSH key of the broker in the same way (#339):
  in memory, then only on the stdin of `systemd-creds encrypt`. With
  `ssh-keygen`, the plain key was in a file in `/run` for a moment. To print
  the public key it opens the credential, as `--check` does, and prints
  nothing else of it. It never replaces a key, and never takes over a
  credential that the unit gets in another way. A new key opens nothing by
  itself: root still adds `[key.NAME]` with its rule, and the public key on
  each host.
- Tokens are typed only on the broker host, on its console or from a
  trusted computer (T32), with hidden input. A token goes from the terminal
  into memory, and from there only to `systemd-creds encrypt` on stdin
  and, for the check, to `bws`. `bws` takes a token only from its
  environment or an argument, so it gets it in its environment, as in the
  broker: it runs as the user `sealtap`, whose processes only root and that
  user can look into. The setup refuses to ask while the machine has swap
  on a disk that is not encrypted.
- The check of a `bws` token asks for the list of the secrets. The answer
  holds their values too. sealtap reads only the IDs and the names, and
  clears the answer. A name comes from Bitwarden, so it is cleaned before
  it is shown.
- The approver decides everything later (T6), so a wrong user ID would be
  the worst mistake of the setup. It takes only the sender of a random code
  that only this terminal shows, in a private chat, and asks for a yes with
  the name and the ID. The name is chosen by the sender, so it proves
  nothing and is cleaned; the code is the proof.
- The bot token is in the address of the calls to Telegram, as in the
  broker. The rules are the same: no redirect, HTTP/1.1, TLS 1.2 or newer,
  and no error with the address or a text of Telegram.
- The setup never calls `getUpdates` while the service runs or starts, so
  it is not the second reader that T6 warns of. A broker with the same bot
  on another machine would stop with exit code 76, which fails closed.
- The setup installs `bws` only after a yes, only from the release with
  the version and the SHA-256 written in sealtap (T20), and never over a
  file that is there.
- It never replaces a key, a credential, the config or a folder. It
  replaces a unit with other settings only with `--replace-unit`, and
  keeps the old one, readable only by root. A file is there complete or
  not at all.
- A unit from the binary cannot come from another version or another
  place: it is covered by the check of the release.
- The firewall rules (#338) could lock the person out, or open what another
  rule closed. They are only about the port of the broker, in a table of
  their own, and an accept there does not undo a drop in another table. The
  person sees them whole before the yes. An address goes into the rules only
  after it was read as one IP address, so an answer cannot add a rule. `nft`
  takes the file whole or not at all, and the setup compares what is loaded.
  It reads the config again after the yes, and offers no rules while the
  running broker can use another config, so rules for a new port do not hide
  that the old one is open.
  A file, table or unit with something else is never replaced, and
  `/etc/nftables.conf`, ufw and firewalld are never changed. The table and the
  unit of nodkey on a moved host get the same checks (T69), so there are never
  two sets of rules that a person has to keep the same.
- On a host with a broker of nodkey, the name up to 0.15.x, it makes
  nothing: a second broker next to the first one would have another key,
  another audit log and no grants. It names the move (T69).
- It names the settings of a unit that differ, never their values: a
  proxy in `Environment=` can hold a password.
- It starts `bws` only for its version, with no token, and only when
  nobody but root can change the program or the way to it, also after
  links.

Risk that remains: the firewall is a second wall, after the pinned keys. When
its unit fails at boot, when someone runs `nft flush ruleset`, or when
`nftables.service` flushes the rules as it stops, or as it starts while the
unit of the setup is active already, the port is open to the network again,
and only `sealtap setup broker` and its `--check` say so. It is also open
for a moment at each restart or reload of `nftables.service` that flushes
the rules, until the unit loads them again: about a second in our test.
When the rules get a new port while the broker runs, the old port is open
until the broker stops. `--check` says then that the running broker does not
use the saved config, and docs/setup.md section 9 has the order that avoids
it. A broker that starts before the rules have its new port is open too: so
`--check` has the step `firewall` before the step `service`. `--check` trusts
the status file, which the user `sealtap` writes, about the config that the
broker uses. While `sealtap.service` runs, the file must be of its main process,
so a second broker with the saved `audit_log` cannot hide the port of the
service. But a broker that somebody took over can make this step say `done`. An address can be faked by a machine in the same network; it still
needs a pinned key.
`--check` opens every credential, where `sealtap doctor
broker` opens none (T37). Root can do that in any case. The output holds
names, paths, versions, lengths, the pin, errors of the config, which hold
no value, and, when the service does not run, its last error lines, as in
T37. Read it before you show it to others: it says a lot about the host.

**T63. The seal recipe gives the value to the agent, or to a wrong key.**
`contrib/seal/sealtap-seal` runs under `sealtap run` on the agent machine. It
encrypts one value to age public keys, with `age` or `sops`.

- It takes the value only from its environment, and removes it from there
  before it starts another program. The value then goes only through
  pipes: never into an argument, a file in clear or the output.
- `age` and `sops` get an empty environment but for `PATH`, and their
  messages are not shown, because they can repeat the input.
- `sops` gets no `.sops.yaml` and no setting from the environment. Such a
  setting could add a recipient or leave the value in clear.
- It takes only age public keys, never shows a text that it refuses (it
  can be a private key), and checks that the file has as many recipients
  as it gave. The file gets its name only after that.

Risk that remains: this helps against an agent that makes a mistake, not
against a hostile one. The message shows the machine and the secret as
verified, but the command only as claimed (section 5), and it hides the
public keys as `***`, as all long random text. So a tap does not approve
the keys: the README says to compare them after it. After a tap, a hostile agent can run another command, use
its own public key, or put its own `age` first in the `PATH`. While the
script starts, the value is in the environment of a process of the agent's
user, who can read it there (`/proc/PID/environ`), also after the script
removed it from its own variables. A value that must never be on an agent
machine must be encrypted on a trusted computer.

**T64. One tap approves an SSH login that the person did not see.**
With `merge_ssh_logins` one message can have up to 5 logins (DESIGN.md
section 7, "Merged SSH logins"). A hostile agent would like to add a login
to a list that the person reads already, or to hide one in it.
What stops it:
- The list is closed before the message is made, and never changes. A later
  login is in another message.
- Each login shows its host, its host key, its user, its claimed command
  line of `ssh` and its claimed reason, whole. A login where one of these two
  is long has a message of its own, so it never pushes another login out. A
  list that does not fit is denied, not cut.
- The claimed command lines of the parents of `ssh` are not in a list, however
  long or strange they are. Each login says how many it leaves out, and the
  audit log has them, masked and shortened (#354). What a tap allows does not depend on them: the
  host, its key and the user are verified.
- The claimed texts are one clean line each, below "claimed by the agent"
  (T3), so they cannot look like another login.
- The buttons say how many logins a tap is for. An approval on a message
  that someone else changed does not count (T6).
- A login with a strong key (T61) is never in a list.
Risk that remains: a list needs more reading than one login. A person who
looks only at the first line can approve a host in the last one. An agent
decides what arrives together, so it can put a login that it wants to hide
between harmless ones. A person who would have seen something odd in the
command line of a parent does not see it in a list. So the key is off by default. Keep it off where one
key opens hosts of a very different weight, or give those hosts a key of
their own.

**T65. A secret in a file is read by another program, or stays on the
machine.**
`sealtap run --secret-file` gives the command a file with the value
(DESIGN.md section 5, "Secrets as files"). A usual temporary file would be
open to each process of the user, would survive a crash, and could reach a
backup.
What sealtap does:
- **The file is in memory and has no name** (`memfd`). No process finds it
  in a directory. It is sealed, so no process can change what the command
  reads. sealtap makes it only after it marked itself as not dumpable, so no
  other process can open it early and wait for the value.
- **Nothing is left** after a crash or `kill -9`: the kernel frees the file
  when the last process that holds it ends.
- **It never falls back to the disk.** A system without such a file gets an
  error before anyone is asked.
- **The message says it**: `as: KUBECONFIG (file)`. It is claimed, as the
  command line is: a client can say one and do the other. The value and the
  client are the same in both cases.
What sealtap does not do:
- Keep the open file in the command. Every program that the command starts
  gets it, also with an empty environment (`env -i`), where a variable does
  not go, or as another user (`setpriv --reuid`), until a program closes its
  inherited file descriptors. The mode `0400` protects only the path against
  another user, not the open file.
- Hide the file from the agent. The agent runs as the same user, so it can
  open `/proc/PID/fd/N` of the command while it runs, as it can read its
  environment (section 5, item 1). The command can copy the file.
- Mask a part of the file. A tool that prints one line of it shows that
  line to the agent.
- Keep the file out of swap, as for all memory of the command.
- Know every program that runs its file, or prints parts of it when it is
  not valid. The broker refuses such names for a file, such as `INPUTRC` and
  `MAKEFILES` (DESIGN.md section 5), but only the ones that it knows.
Risk that remains: as for a secret in a variable, and also a program that
the command starts with a clean environment, or as another user, can read
the file. Use `--secret` when the tool can read a variable.

**T67. Someone else gets paired as a client, or a client trusts a false
broker.**
Pairing (DESIGN.md section 10, "Pairing a new client") gives each side the
pin of the other. An attacker on the network could send a wrong or a guessed
code, send an old message again, or stand between the two sides.
Defense: only root or the broker's user on the broker host can open a
pairing, over a socket that is not on the network, one at a time and for at
most 5 minutes. The code has 100 random bits and works once. Each
side proves that it knows the code with an HMAC over both pins, and each
takes the other's pin from its own TLS connection. So a proof made for
another key is wrong, and a person in the middle gets nothing. A right proof
is not enough: the phone shows the name and the pin of the new key, and
only a tap adds it. While no pairing is open, an unknown key does not get
through the TLS handshake, as before. While one is open, it reaches one
path only, with small limits. `/pause` (T60) ends an open pairing, and no new
one opens until the pause ends.
Risk that remains: someone who sees the code in time, such as an agent that
reads the terminal, can use it first with their own key. The phone then
shows the pin of that key. A person who taps without comparing it adds it.
The new client is in no access block, so it gets nothing until the owner
adds the name to one, but then it gets what the owner meant for the real
machine. The real machine shows an error, because the code is used up, and
says to tap Deny. If you approved a wrong pin: remove the section, and the
name from every `clients` list (the broker refuses a config that names a
client without a section, and goes on with the old one), then check that
`sealtap broker reload` says that the config is loaded. A pause that comes
after the pairing is done does not remove the client: it gets nothing while
the broker is paused, but its section stays. An agent on the same
machine gains little: it can copy the key of the client anyway (T11).
Someone who has the code and is on the network path can also answer the real
machine: it then writes the pin of a false broker, which would see its
requests and could give it false values. `sealtap pair` says to delete that
config when `sealtap broker pair` does not say that it is done, or when you
did not tap Approve.
A stranger on the network can keep the places for new keys full, so that no
pairing works. Pair again later, or copy the pins by hand.

**T66. The program of a `sops` or `command` store hands out another value,
or runs something else.**
A `command` store runs a program of the owner's choice as the broker's user
(DESIGN.md section 16, "The sops and command stores"). It can read all that
the broker can read.
What stops it:
- **Only the config names it.** The path, the arguments and the `id` come
  from the broker config, never from a client. A client sends the name of
  the `[secret.*]` section. There is no shell, and an `id` never starts with
  `-`, so it cannot be an option, or with `@`, so `curl` and programs like it
  do not read a file of that name.
- **The file is checked** as `bws` is, at the start and before each run:
  only root or the broker's user may change it or a directory on the way.
  `config-diff` marks each new store,
  and each change of its program, its arguments or its files, and shows them
  in full, so the person who approves a change of the config sees what will
  run.
- **The rules of `bws` hold for a run**: a clean environment, a time limit,
  a limit of the output, and no output in an error or a log.
- **sops answers are strict.** The broker takes one text at one key, and
  sops refuses a file whose MAC is wrong. The file itself must be safe from
  other users too: anyone who has the public key can encrypt a new file.
What sealtap does not do:
- Check that a `command` program gives the value that belongs to the `id`,
  or what else it does with the `id`. A commit of a config repo (T52) may
  change an `id`, not the store: the question has a `⚠` line with the whole
  `id`. With a program that reads the file of that name, such as `cat`, this
  `id` can be a credential of the broker. So use a program that takes only
  the name of a secret, and tap Skip on an `id` that you do not know.
- See that two items are the same secret, when a value is in two files, or
  when two programs (or two paths of one program) give it. A program can also
  have other names for one secret, such as a name and a UUID, which sealtap
  cannot know. Then a `strong` or "never" rule of one says nothing about the
  other. So the owner must mark both: `strong` on each of them, and
  `ask = "never"` on at most one. sealtap stops only the other spellings of
  one `id`: `infra//db`, `infra/./db`, `infra/x/../db` and `infra/db/` are
  refused, and `/infra/db` and `Infra/DB` count as `infra/db`.
- Know which account the token of a `command` store opens. With the config
  from git and no `credential_signers`, a commit can put a copy of one token
  in place of another one (T56).
- See that one of two `sops` files became a copy of the other, or a link to
  it after the start. A link is refused at the next start or reload; a copy
  never is. Who can make one: root, the broker's user, and who can change a
  source that the owner lets write the file, such as a git repo that a tool
  of their own copies it from. A commit of the config repo cannot: the
  recipes (T52, T53) write no such file, and the config refuses a credential
  as the `file`. Else a commit could put a copy of one credential in place of
  another one (T56), and a `strong` secret would come out under the looser
  rule of the other file.
- Check the interpreter of a script, or the programs that it calls.
- Show a change of the encrypted file in `config-diff`. A new value in the
  store never shows there, as for `bws`.
Risk that remains: the program is trusted as `bws` is. Each `sops` fetch
brings every value of the file into the memory of the broker for a moment,
as `bws secret list` does (T51). Put only secrets for sealtap into the file.

**T68. The client runs on a Mac.**
Issue #35, DESIGN.md section 22. Releases up to 0.16.x have no files for macOS.
The broker does not trust
a client on a Mac, as it trusts no client, and each request needs the same
yes. What differs is how well the Mac keeps other programs
and other users away from the client.
What stops it:
- **Other users of the Mac** cannot use the agent socket: a directory with
  mode `0700`, and the user of each connection from the kernel
  (`LOCAL_PEERCRED`). They cannot read the TLS key, or change it
  or the config: the owner and the mode, as on Linux, and also the ACL of each file
  and directory, because on macOS the mode does not show an ACL. A volume
  that ignores owners, and any file system but `apfs` and `hfs`, is refused.
  This does not hold for files and directories of the user `_unknown` (ID
  99): macOS shows them to every user as their own, so sealtap cannot refuse
  them. sealtap never makes one. Root can, and so can a disk that was used
  with "Ignore ownership on this volume".
- **What cannot be checked is refused.** The client stops when it cannot
  read an owner, an ACL or a file system, or cannot take the lock.
- **sealtap writes no value into a file.** macOS has no safe private file in
  memory, so `--secret-file` stops before it asks. macOS can still move
  memory to its swap, which it encrypts.
- **Files that sealtap makes** are checked for an ACL that they inherited,
  before a secret goes in.
What is weaker than on Linux:
- **Another program of the same user can get at the memory of sealtap.** Who
  starts sealtap with `DYLD_INSERT_LIBRARIES` runs code inside it, as the
  binary is not static as on Linux. `PT_DENY_ATTACH` stops only a debugger
  that uses `ptrace`. A program that is signed as a debugger, and that the
  user allowed, can still get in, and so can root. sealtap holds a value only
  from the answer until the command starts, and with the mask on, until the
  command has ended and its output is closed (DESIGN.md section 22.3).
- **The claimed lines of an SSH login can be those of another process**,
  when `ssh` ended and a new process got its number, or when another
  process used the same connection last.
  They are claims on every system. The verified lines do not depend on them.
- **The message can show no reason for an SSH login**: with System Integrity
  Protection, macOS can hide the environment of its own `/usr/bin/ssh`. It
  shows no command line when an argument looks like a variable, because
  sealtap cannot tell it from a variable (DESIGN.md section 22.2).
- **The end of a variable can be in the message of an SSH login**, and so in
  Telegram and the audit log. This needs `ssh`, or one of the 3 programs above
  it, to write a title over its arguments and its environment that ends inside
  a variable, and to leave the rest of it there. macOS gives both in one piece,
  so that rest looks like an argument, and sealtap cannot see it (DESIGN.md
  section 22.2). When a whole variable counts as an argument, sealtap sees it
  and shows no command line. So at most the end of one variable comes out. The
  broker still masks it when it looks like a secret (T15).
- **The file is not signed by Apple.** The build attestation, which
  `install.sh` checks, is the only proof of where it comes from (T20).
Risk that remains: a hostile program of the user can get each value that
the user's commands get after an approval, as on Linux (section 5, item 1).
It gets none without one. So use sealtap on
a Mac as on every agent machine: the values are short-lived or narrow, and
the approver's Telegram account is not logged in there (T7). A Mac is often
also the computer where that person uses Telegram: then the agent can
approve its own requests.

**T69. The move from nodkey loses data, runs two brokers, or weakens the
protection.**
`sealtap setup move` (DESIGN.md section 15, "The move from nodkey") runs as
root, once, on a host that has nodkey. It stops the broker, renames its
folders, its user and its unit, and starts the broker of sealtap. It can be
killed, and the machine can lose its power, at any moment.
What could go wrong, and what stops it:
- **Two brokers run.** Both would answer clients and count grants, and both
  would write to one log. The old unit is masked before anything moves, and
  the new unit is written after everything moved, so systemd never knows two
  units that it could start. `Conflicts=` and `After=` in the new unit stop
  one before the other starts, also when an old Ansible role or a person puts
  the old unit back. A drop-in that stays with the mask, `sealtap-move.conf`,
  keeps such a unit off while `/var/lib/nodkey` is a link. The lock on the
  audit log is the last guard: both names of the folder lead to one file.
- **A stop or a power cut leaves half of a step, and nobody knows, or nobody
  can go on.** Before each mark, all changes so far go to the disks, and a
  disk that did not take one is an error. The mark file has what each file is
  before and after the move, so the next run knows which half is done. No
  check refuses a state that the move itself can leave, also when the run that
  goes on stops again: such as a renamed folder without its link, or the half
  of the four account files that a killed `usermod` wrote. Only the last step
  of `--back` must finish first: the copies can be gone then.
- **A broker that works is stopped, and the move or the way back cannot go
  on.** Everything that a step which is left needs is checked before the
  first change of each run, also for `--back`. One example is a new user
  `nodkey` with another ID, from an old Ansible role.
- **A change of a person is lost, or gets into the other unit unseen.** The
  move knows the content, the mode, the owner and the group of each file,
  link and folder of units that it replaces or removes. It refuses when one
  of them is another one, or when a file is new, before it stops the broker,
  and looks once more right before the change. It merges nothing: the person
  puts the edit aside.
- **A fix text does harm in another state.** After a move, `/etc/sealtap` and
  `/var/lib/sealtap` are the live folders, and `/var/lib/nodkey` is a link to
  one of them. No text tells a person to remove these folders, or to run
  `userdel -r`. When a user cannot read the mark file, the text only says to
  run the command as root: it does not name `--back`, which would undo a good
  move.
- **The audit log is lost, or a change of it is hidden.** The move never
  copies, writes or removes a file in the two folders: each folder gets its
  new name in one rename, on one file system. The log must pass its check
  with the whole journal before the move, again when the old broker is off
  (then also its last entry must have an anchor), and at the end with the
  journal of both units. A missing part of the journal is an error. Only
  the person can accept a known gap, with `--accept-open`, as in `sealtap
  audit verify`. A head gets into the mark file only after it passed the
  check. So a move is no moment at which a changed log looks new.
- **A folder or a file opens to others.** The user ID stays, so no owner and
  no mode changes in the folders. The copies of the units, of the drop-ins and
  of the program are in a folder that only root can enter (a drop-in can hold a
  proxy with a password), and each new file has only root as a reader until it
  is complete; then it gets the group and the mode of the old one, and no
  access control list from the folder around it. An old file with such a list
  is refused before the move. The mark file holds hashes and names, never a
  line of a unit, and no output shows a value.
- **The new broker is less protected, or the old one after the way back.** The
  move changes only names in the unit and the drop-ins. Right before each
  start, of sealtap or of nodkey, also on a retry, and once more after the unit
  was enabled, it checks the files byte for byte, the list of the drop-ins that
  systemd loaded, the config with its audit log, and each setting that protects
  the broker, as systemd shows it: the sandbox, the commands with their
  privileges, core dumps and swap, and what journald gets of the anchors. They
  must be as those of the old unit before the move. On a difference, nothing
  starts, and the unit is not enabled. After the start, the broker must have
  loaded exactly the config that was checked. A broker that runs already, from
  an earlier try or from a person, starts again after these checks: it can
  have begun with a weaker drop-in that is gone now. After an update of
  systemd, its settings show nothing, so each drop-in counts byte for byte,
  also one for all services that does not come with systemd itself. Refused
  before anything changes: a drop-in of the old unit in another folder, which
  would not move; a file for the new unit in another folder; the links and
  folders with which systemd starts other units with nodkey, which would be
  lost; and a name in a form that the move would change only in half.
- **A repair weakens the broker.** When a start failed, a person has to repair
  the unit. The next run then takes other files than those that the move wrote,
  but only files that only root can change, and only when systemd shows each
  setting of the sandbox as before. A credential that was encrypted cannot
  become a plain one this way. No option skips this check, or the one of the
  audit log.
- **Someone uses the links.** `/etc/nodkey`, `/var/lib/nodkey` and
  `/usr/local/bin/nodkey` are links of root in folders that only root can
  change; the move refuses when that is not so. They are relative and lead
  to the folder next to them.
- **The port of the broker opens.** The firewall rules of nodkey (T62) stay
  loaded in both ways: the move loads, unloads and replaces none. Their unit
  goes on to load them at boot, through the link `/etc/nodkey`, and the unit
  of the new broker waits for it: the move starts none that does not, such as
  one that a person has repaired. When the file of the rules is there, the
  move and `--back` start no broker unless `nft` shows that a table of the
  setup is loaded, whatever was before: after a power cut without the link,
  the rules are gone at the next boot. A file that is a link is refused too,
  because it can lead nowhere after the rename. `--back` refuses when something
  loads the rules from `/etc/sealtap` at boot, which is gone then, or when the
  file that `nftables.service` loads cannot be found or read.
- **A grant gets wider.** The broker rebuilds a grant only for the scope that
  the person approved (T59). The scope of a `command` store names the path of
  its token, and the name of the unit is in this path
  (`/run/credentials/nodkey.service/NAME`). A grant from before the move
  matches when everything is the same but this one folder. Both folders are
  made by systemd, only for the unit of the broker, from the credential with
  this name. A config that names such a folder itself does not get this rule
  for any other path.
- **The script that moves a host with pullgate is another one than the
  release has.** A person pastes only the address of the recipe and the path
  of `move-host.sh`. pullgate checks the SHA-256 and the attestation of the
  recipe before the script is on the host. The script then compares each
  file of its folder with the record of pullgate, so a folder that was
  changed later, or only in part, runs nothing. This finds faults, not an
  attacker who is root already. The other code that it runs is the checked
  release. It takes no instance that it is not sure about.
- **The connection of the person ends in the middle.** `move-host.sh` runs
  as a unit of systemd, so it ends also when the shell is gone. The same
  command shows its lines then, and no second one runs next to it. It
  resumes pullgate only when nothing began, or when both instances have the
  recipe of the broker that runs. It stops when an instance is broken or an
  apply was cut off, because a resume would remove this state without a look
  at the host. It looks for this before the pause, after it, and again right
  before each resume.
- **The way back brings an old state back.** `--back` renames the same
  folders again, so the broker of nodkey goes on with the log as it is now,
  not with an old copy. Grants that were used up or revoked after the move
  stay so, and so does a pause of the broker. It checks the hash of each kept
  file, and refuses when sealtap wrote entries that nodkey may not know. With
  pullgate, `move-host.sh --back` runs it. The recipe of nodkey that the
  instances get is a release that pullgate checked again, before anything
  stopped. Its version comes from the state of the move, or from the installed
  nodkey, which only root can write.
- **An apply of the config repo runs in the middle.** The move refuses
  active instances of pullgate and unfinished applies, and holds the lock of
  the applies, with the old and the new name, until it ends.
Risk that remains: from the stop of the old broker to the start of the new
one, every request is refused. After a stop in the middle, that lasts until
a person runs the command again. An old Ansible role, or an old recipe of
pullgate, that runs after the move can put `nodkey.service` back and start
it, and that stops sealtap. The old unit then does not start: the guard next
to the mask keeps it off, with each version of systemd. So it fails closed, but
someone has to start sealtap again. If something removes the guard too, and
makes a new user `nodkey`, most versions of systemd refuse the link
`/var/lib/nodkey` for its `StateDirectory=` (exit code 238). But systemd 255
(Ubuntu 24.04) follows the link: then this unit runs the only broker, with the
settings that the role gave it and without the owner's drop-ins, and the audit
log and the files of the stores belong to the new user until sealtap starts
again. The credentials stay only for root. After a finished
move, the role of 0.15.0 stops before that, at the link that is in place of
the old program; in the middle of a move, or with another role, it can happen.
Run no role and no recipe of nodkey after the move (docs/setup.md section 13).
When systemd is updated between the begin and the end of a move, its settings
cannot be compared: then only the files of the unit and its drop-ins count,
which must be byte for byte as before. A power cut in the first seconds after the stop can
take the last lines of the journal, and the move then stops at its check of the
audit log: the owner has to go back, and accept the open line as a known gap.
The copies in `/var/lib/sealtap-move` stay until the owner removes them. Root
can always start a unit by hand, also one that the move refuses to start. The
move looks at the firewall only in the places of the setup. It does not compare
the rules with the port of the config, does not find rules in a file with
another name, and does not read the files that the file of `nftables.service`
includes. When someone removes the link `/etc/nodkey` after the move, the
firewall unit of nodkey loads no rules at the next boot, and the broker starts
with an open port, as when this unit fails (T62): `sealtap setup broker
--check` says so before.

## 7. Assumptions

- The broker host is patched, has no agent on it, and only the owner has
  root. It has a TPM2 chip, or the owner accepts that a full disk copy
  gives the credentials.
- The broker host is set up from its console, or from a trusted computer
  where no agent runs. Its tokens and passwords are made and copied only
  there or on the phone, never through an agent machine. No agent
  machine holds a way to get root on the broker host, such as an SSH
  key, an SSH agent or a `ControlMaster` socket.
- Root installs the sealtap binary on each host, from a root shell that
  does not come through the account of the agent, and the user of the
  agent never downloads, builds or copies it. Root runs `install.sh` or
  `sealtap update` on the host itself, which check the release (T20). Or
  the binary comes straight from a trusted machine where it was built or
  downloaded and checked, and its SHA-256 is checked on the broker host
  ([docs/setup.md section 1](docs/setup.md#where-you-do-the-setup)).
- Only root can change the sealtap binary and its directory, such as
  `/usr/local/bin`. `sealtap update` runs, as root, the script that is
  built into that binary.
- The approver's Telegram account is not logged in on any agent machine.
- With ntfy: the ntfy server is run by the owner, with
  `auth-default-access: deny-all`, and nothing on an agent machine can
  read the request topic.
- No Bitwarden account that can read the secrets of the stores is logged
  in on any agent machine, and no agent machine can read its master
  password.
- The approver reads the verified lines before tapping, and the `⚠`
  lines of a pullgate question before Apply.
- The `ssh` program on the agent machine is OpenSSH 8.9 or newer, so it
  sends session-bind. It uses a key exchange with SHA-2, as it does by
  default.
- The broker's `known_hosts` file is correct, and each host has its own
  host key.

## 8. Review

This file changes with the code. Every pull request that changes what a
message shows, what the broker checks, or where a secret goes, must update
this file in the same pull request.
