# Manual test with a real Telegram bot

The tests of sealtap use a fake Telegram server. It cannot prove that the
real Bot API behaves the same. This test runs a throwaway broker with a
real bot, and you tap the buttons on your phone. It is the test of issue
[#17](https://github.com/code6x/nodkey/issues/17). Write the results into
that issue. The results of the first run, on 2026-10-15, are there too.
Some checks below say what that run saw.

What the test checks, in the words of issue #17:

| issue #17 asks | checks |
|---|---|
| Approve once, Approve N min, Deny and expiry work on the phone. | [1](#check-1-approve-once), [2](#check-2-approve-n-min), [3](#check-3-deny), [4](#check-4-expiry) |
| A late tap and a double tap are refused. | [5](#check-5-double-tap), [6](#check-6-late-tap-after-a-restart) |
| Buttons disappear after each answer. | each check |
| Telegram sends the buttons of the message (`reply_markup`) with every tap. | [1](#check-1-approve-once) and [2](#check-2-approve-n-min) |
| What an edit without `reply_markup` does to the buttons. | [7](#check-7-an-edit-without-reply_markup) |
| A tap on a message edited by another client is refused (`edit_date`). | [7](#check-7-an-edit-without-reply_markup) or [8](#check-8-an-edit-that-keeps-the-buttons) |
| How "message is not modified" is handled. | [9](#check-9-message-is-not-modified) |
| A second poller gets a 409, and the broker stops with an alert. | [10](#check-10-a-second-poller) |
| (Also: the errors of the real Bot API never put the token into a log, THREAT-MODEL.md T19.) | [13](#check-13-the-bot-token-in-the-logs) |

[DESIGN.md section 7](../DESIGN.md#7-approval-messages) says what the
broker does in each case.

## Rules

- Make a new bot for this test. Never use the bot of a real broker:
  Telegram lets only one program read the updates of a bot, and the test
  makes the broker stop on purpose.
- The bot token goes into one file with mode `0600`, outside of every
  repository. Never paste it into a chat with a person or an AI
  assistant, an issue, a commit or a command line.
- Tap only on your phone.
- Delete the bot at the end.

## What you need

- A phone with Telegram. Its account is the approver.
- A Linux machine with the sealtap source at the commit that you test,
  Go 1.26 or newer, `git`, `curl` and `jq`. It does not need systemd.
- Three terminals on that machine: **terminal 1** runs the broker,
  **terminal 2** runs the client, and **terminal 3** calls the Bot API.

## Set up

### 1. Make a test bot

In Telegram, open the chat with [@BotFather](https://t.me/BotFather) and
send `/newbot`. Choose a name, such as `sealtap test`, and a user name
that ends in `bot`. BotFather answers with the token. Then open the new
bot and tap **Start**.

### 2. Save the token

In terminal 3:

```sh
T=~/.config/sealtap-test
install -d -m 0700 "$T"
# paste the token, then press Enter; it is not shown
read -rs TOKEN
(umask 077; printf '%s\n' "$TOKEN" > "$T/telegram-token")
unset TOKEN
# must show -rw-------
ls -l "$T/telegram-token"
```

### 3. A helper for the Bot API

The helper `tg METHOD JSON` calls the Bot API with the token from the
file. `printf` is part of the shell, and curl reads the address from its
input, so the token is not in the list of processes. In terminal 3:

```sh
tg() {
  printf 'url = "https://api.telegram.org/bot%s/%s"\n' "$(cat "$T/telegram-token")" "$1" |
    curl -sS --config - -H 'Content-Type: application/json' -d "$2"
  echo
}
tg getMe '{}'
```

`getMe` must answer `"ok":true`, with the user name of the test bot.

### 4. Find your user ID

Tapping **Start** sent the message `/start` to the bot. In terminal 3:

```sh
tg getUpdates '{"allowed_updates":["message"]}' | jq '.result[].message.from.id'
```

Keep the number in a variable:

```sh
# your user ID; the private chat with the bot has the same ID
CHAT=123456789
```

From now on, never call `getUpdates` while the broker runs, except in
[check 10](#check-10-a-second-poller).

### 5. Build sealtap, and make the files of the broker

In terminal 3, in the sealtap source:

```sh
# write this commit into the results
git rev-parse HEAD
go build -o "$T/sealtap" ./cmd/sealtap
install -d -m 0700 "$T/bin" "$T/state" "$T/home" "$T/home/.config" "$T/home/.config/sealtap"
"$T/sealtap" keygen --out "$T/broker.key"
HOME="$T/home" "$T/sealtap" keygen --out "$T/home/.config/sealtap/client.key"
```

The two `keygen` commands print the pin of the broker, then the pin of
the client. The broker runs as you, with its files in `$T`. The client
uses `$T/home` as its home directory, so that its config does not touch
a real one in your own home directory.

A fake store program. It acts like `bws` for two made-up secrets, and
fails for every other ID:

```sh
cat > "$T/bin/fake-bws" <<'EOF'
#!/bin/sh
# A fake bws for the manual Telegram test of sealtap.
case "$1 $2 $3" in
'secret get 11111111-1111-4111-8111-111111111111')
  printf '%s' '{"id":"11111111-1111-4111-8111-111111111111","value":"made-up-value-1"}' ;;
'secret get 22222222-2222-4222-8222-222222222222')
  printf '%s' '{"id":"22222222-2222-4222-8222-222222222222","value":"made-up-value-2"}' ;;
*) exit 1 ;;
esac
EOF
chmod 0700 "$T/bin/fake-bws"
(umask 077; echo made-up-store-token > "$T/bws-token")
install -m 0644 /dev/null "$T/known_hosts"
```

The config of the broker, `$T/broker.toml`. Put in your user ID and the
pin of the client:

```toml
listen = "127.0.0.1:7743"
tls_key = "~/.config/sealtap-test/broker.key"
audit_log = "~/.config/sealtap-test/state/audit.jsonl"
known_hosts = "~/.config/sealtap-test/known_hosts"

[telegram]
token_file = "~/.config/sealtap-test/telegram-token"
user_id = 123456789          # your user ID
timeout = "60s"

[client.test]
pin = "sha256:...client..."  # the pin of the client

[store.fake]
type = "bws"
program = "~/.config/sealtap-test/bin/fake-bws"
token_file = "~/.config/sealtap-test/bws-token"

[secret.demo-always]
store = "fake"
id = "11111111-1111-4111-8111-111111111111"
clients = ["test"]
ask = "always"

[secret.demo-window]
store = "fake"
id = "22222222-2222-4222-8222-222222222222"
clients = ["test"]
ask = "window"
window = "2m"
```

The config of the client, `$T/home/.config/sealtap/client.toml`. Put in
the pin of the broker:

```toml
broker = "127.0.0.1:7743"
broker_pin = "sha256:...broker..."
tls_key = "~/.config/sealtap/client.key"
```

Make both files private, so that the broker and the client accept them:

```sh
chmod 0600 "$T/broker.toml" "$T/home/.config/sealtap/client.toml"
```

### 6. Start the broker

In terminal 1. The log goes to the screen and to `$T/broker.log`, and
the last line shows the exit code of the broker:

```sh
T=~/.config/sealtap-test
"$T/sealtap" broker --config "$T/broker.toml" 2> >(tee -a "$T/broker.log" >&2); echo "the broker exited with $?"
```

Wait for the line `sealtap broker: listening; the broker is ready`. If
the broker stops instead, its last lines say why. For example, it
refuses a file or a directory that group or others can write to.

In terminal 2, define the client command `ask SECRET REASON`. It asks
for the secret in `DEMO_TOKEN`, and the command prints only the length
of the value:

```sh
T=~/.config/sealtap-test
ask() {
  HOME="$T/home" "$T/sealtap" run --secret DEMO_TOKEN="$1" --reason "$2" -- \
    sh -c 'echo "the command got ${#DEMO_TOKEN} characters"'
  echo "exit code: $?"
}
```

## The checks

Each check says what to do, and what you should see. Write what you saw
into the [results table](#results). If something else happens, write it
down exactly, with the time, and keep `$T/broker.log`.

In each message, check the lines with ✅ (`machine: test`, `secrets:`
and the name), the claimed lines below them, and the expiry line. The
short code in the first line of the message must be the code that
terminal 2 prints.

### Check 1: Approve once

1. Terminal 2: `ask demo-always "check 1"`
2. Terminal 2 prints `sealtap: waiting for approval (request XXXX)`. On
   the phone, a message `🔑 Secrets · request XXXX` comes, with the
   buttons **Approve once** and **Deny**.
3. Tap **Approve once**.

Expected:

- The phone shows `Approved.` for a moment.
- Terminal 2 prints `the command got 15 characters` and `exit code: 0`.
- The message keeps its text, the expiry line becomes
  `👍 approved once by you at HH:MM:SS`, and the buttons are gone.

This also shows that Telegram sends the buttons of the message with the
tap. Without them, the broker would refuse the Approve: the phone would
show `Someone else changed this message. This tap does not count.`, and
an alert would come.

### Check 2: Approve N min

1. Terminal 2: `ask demo-window "check 2"`. The message has three
   buttons: **Approve once**, **Approve 2 min** and **Deny**.
2. Tap **Approve 2 min**.
3. At once, terminal 2: `ask demo-window "check 2, inside the grant"`.
4. Wait until 2 minutes after the tap. Then, terminal 2:
   `ask demo-window "check 2, after the grant"`. Leave this message for
   check 3.

Expected:

- Step 2: the command runs, and the message shows
  `👍 approved for 2 min by you at HH:MM:SS`, without buttons.
- Step 3: no message. The command runs at once.
- Step 4: a new message with the three buttons.

### Check 3: Deny

1. Tap **Deny** on the message of check 2, step 4.
2. At once, terminal 2: `ask demo-window "check 3, inside the pause"`.

Expected:

- Step 1: the phone shows `Denied.`. Terminal 2 prints
  `sealtap: denied by an approver (exit 77)`. The message shows
  `⛔ denied by you at HH:MM:SS`, without buttons.
- Step 2: no message. Terminal 2 prints
  `sealtap: denied by a limit of the broker (exit 77)` at once: the
  broker denies new requests for this secret for 60 seconds after a
  Deny.

### Check 4: Expiry

1. Terminal 2: `ask demo-always "check 4"`. Do not tap.
2. Wait 60 seconds.

Expected: terminal 2 prints `sealtap: denied: not approved in time; tell the
approver before you ask again (exit 77)`. The message
shows `⌛ expired — denied`, without buttons.

### Check 5: Double tap

1. Terminal 2: `ask demo-always "check 5"`.
2. Tap **Approve once** two times, as fast as you can. If the buttons
   are gone before the second tap, write "not possible in this client"
   into the results, with the name of the Telegram client, and go on.

Expected:

- The command runs once.
- If a second tap was possible: the Telegram client shows
  `This request has ended.`, and the log of the broker (terminal 1) has
  `telegram: refused a button press` with `cause=unknown_request`. The
  message still shows `👍 approved once by you at HH:MM:SS`, and the log
  has no line `cannot update the message of a request that ended`.

In the run of 2026-10-15, the buttons went away in Telegram Web after
the first tap, so no second tap reached the broker. The Telegram apps
for phones and computers were not tried. Another client, another
version, or a slow network may still send a second tap. The tests with
the fake Telegram server check that the broker refuses it.

### Check 6: Late tap after a restart

1. Terminal 2: `ask demo-always "check 6"`. Do not tap.
2. Terminal 3, while the message waits, kill the broker hard, so that it
   cannot remove the buttons:

   ```sh
   pkill -KILL -f "sealtap broker --config $T/broker.toml"
   ```

   Terminal 1 prints `the broker exited with 137`. Terminal 2 prints an
   error and exit code 69.
3. Terminal 1: start the broker again, with the same command as in
   [step 6](#6-start-the-broker).
4. On the phone, tap **Approve once** on the old message.

Expected:

- The phone shows `This request has ended.`.
- The buttons of the old message are gone. Its text stays as it was,
  with the old expiry line: after a restart, the broker does not know
  the result, so it only removes the buttons.
- The log has `telegram: refused a button press` with
  `cause=unknown_request`.

If the new broker stops at once with exit code 76, the poll of the
killed broker was still active at Telegram. Write it down, and start the
broker again.

### Check 7: An edit without reply_markup

Here you play someone who has the bot token, and edits a message that
waits. You need its message number. The bot gives each message in its
chats the next number, so send a probe message first:

1. Terminal 3:

   ```sh
   P=$(tg sendMessage "{\"chat_id\":$CHAT,\"text\":\"probe 7\"}" | jq .result.message_id)
   M=$((P + 1)); echo "probe: $P, the next message: $M"
   ```

2. Terminal 2: `ask demo-always "check 7"`. Do not tap. Its message
   should be number `$M`.
3. Terminal 3, change the text of the message, without `reply_markup`:

   ```sh
   tg editMessageText "{\"chat_id\":$CHAT,\"message_id\":$M,\"text\":\"check 7: changed by another client\"}" | jq -c '.ok, .result.reply_markup'
   ```

   It prints `true`, then `null`: the changed message has no buttons.
   The phone must show the new text on the message of step 2. If the
   call failed, or another message changed, the number was not right:
   tap **Deny**, and start again at step 1.
4. Look at the message: its buttons are gone. Wait 60 seconds for the
   expiry.

Expected:

- The edit removed the buttons. After 60 seconds, terminal 2 prints
  `sealtap: denied: not approved in time; tell the approver before you ask
  again (exit 77)`. The message gets its own text back, with
  `⌛ expired — denied`. No alert comes, because there was no tap. This
  is what the run of 2026-10-15 saw.
- If the buttons stayed (not seen with the real Bot API): write that
  down. Tap **Approve once**, then **Deny**, before the request expires.
  Expect what [check 8](#check-8-an-edit-that-keeps-the-buttons)
  expects, and skip check 8.

### Check 8: An edit that keeps the buttons

Skip this check if the buttons stayed in check 7. Otherwise, edit a
message and give it its own buttons again, as someone with the token
could. The broker edits a waiting message only for the second tap of a
strong key, so it must
refuse the Approve because of the edit (`edit_date`) alone.

This check needs more than 60 seconds: in the run of 2026-10-15, 60
seconds were too short for it. So first give each request 3 minutes.

1. Terminal 3, change the timeout in the config of the broker:

   ```sh
   sed -i 's/^timeout = "60s"$/timeout = "180s"/' "$T/broker.toml"
   # must show: timeout = "180s"
   grep '^timeout' "$T/broker.toml"
   ```

2. Restart the broker, so that it reads the new timeout. First stop it
   cleanly, with SIGTERM. Terminal 3:

   ```sh
   pkill -TERM -f "sealtap broker --config $T/broker.toml"
   ```

   Terminal 1 prints `the broker exited with 0`. Do not use Ctrl-C
   here: in bash, it stops `tee` too, and then the broker cannot write
   its log, and does not stop cleanly. Then start the broker again in
   terminal 1, with the same command as in
   [step 6](#6-start-the-broker).
3. Terminal 3, a new probe:

   ```sh
   P=$(tg sendMessage "{\"chat_id\":$CHAT,\"text\":\"probe 8\"}" | jq .result.message_id)
   M=$((P + 1)); echo "probe: $P, the next message: $M"
   ```

4. Terminal 2: `ask demo-always "check 8"`. Do not tap.
5. Terminal 3, read the buttons of the message. A forwarded copy cannot
   help: in the run of 2026-10-15, it had no buttons (`reply_markup` was
   `null`). So pin the message, read it with `getChat`, and unpin it:

   ```sh
   tg pinChatMessage "{\"chat_id\":$CHAT,\"message_id\":$M,\"disable_notification\":true}"
   MARKUP=$(tg getChat "{\"chat_id\":$CHAT}" | jq -c .result.pinned_message.reply_markup)
   tg unpinChatMessage "{\"chat_id\":$CHAT,\"message_id\":$M}"
   echo "$MARKUP"
   ```

   It must show the two buttons of the message, with `callback_data`
   `o:...` and `d:...`.
6. Terminal 3, change the text, and keep the buttons:

   ```sh
   tg editMessageText "{\"chat_id\":$CHAT,\"message_id\":$M,\"text\":\"check 8: a harmless text\",\"reply_markup\":$MARKUP}" | jq -c '.ok, .result.edit_date'
   ```

   It prints `true`, then the time of the edit.
7. Tap **Approve once** on the changed message, then **Deny**.

Expected:

- **Approve once** shows
  `Someone else changed this message. This tap does not count.`, and
  terminal 2 still waits. An alert message comes:
  `⚠️ sealtap: Someone else changed a message of the broker while its
  request waited for an answer...`. The log has
  `telegram: ALERT: someone else changed a message of the broker`, and
  `telegram: refused a button press` with `cause=edited_message`. The
  buttons were the same as before, so the broker refused the Approve
  only for the edit (`edit_date`).
- **Deny** shows `Denied. Someone else changed this message.`, terminal
  2 prints `sealtap: denied by an approver (exit 77)`, and the message
  gets its own text back, with `⛔ denied by you at HH:MM:SS` and no buttons.
- The broker sends at most one alert about a changed message in 10
  minutes. So if you do this check again within 10 minutes, the alert
  may not come again. The line with `cause=edited_message` must be in
  the log anyway.

### Check 9: "message is not modified"

Ask Telegram for an edit that changes nothing: the probe of check 8, or
of check 7, with its own text.

```sh
tg editMessageText "{\"chat_id\":$CHAT,\"message_id\":$P,\"text\":\"probe 8\"}"
```

Use `probe 7` if `$P` is the probe of check 7. Expected:
`"ok":false,"error_code":400`, and a `description` that holds
`message is not modified`. The broker looks for exactly these words, and
takes such an answer as done. Write down the whole description. Check 5
shows the broker's side only when a second tap reaches the broker; in
the run of 2026-10-15, none did. The tests with the fake Telegram server
send this answer, and check that the broker takes it as done.

### Check 10: A second poller

The broker must run, and no request may wait.

1. Terminal 3, read the updates of the bot as a second program:

   ```sh
   tg getUpdates '{"timeout":5}'
   ```

Expected:

- The log has `telegram: ALERT: Telegram reports a polling conflict`
  and `broker: another program polls with the bot token`.
- An alert message comes:
  `⚠️ sealtap: Telegram reports a conflict: another program reads the
  updates of this bot, or a webhook is set. The bot token may be
  stolen...`.
- Terminal 1 prints `the broker exited with 76`.
- Write down only what kind of answer the `getUpdates` call got: an
  empty list, a number of updates, or an error code such as 409. Do not
  copy the answer itself: it can hold your name, your user name and your
  user ID.

### Check 11: A token that Telegram no longer takes (optional)

1. Terminal 1: start the broker again.
2. In BotFather, send `/revoke`, and choose the test bot. If BotFather
   says the bot is invalid, send its user name with the `@`, for example
   `@my_test_bot`, or use `/mybots`, choose the bot, then **API Token**,
   then **Revoke current token**. Do not save the new token.

Expected: within about a minute, the log has `Telegram refused
getUpdates` with `(401)`, and terminal 1 prints
`the broker exited with 77`. No alert comes: the token no longer works.

### Check 12: The audit log

Terminal 3:

```sh
"$T/sealtap" audit verify "$T/state/audit.jsonl" --anchors "$T/broker.log"
jq -c '{seq, event, secrets, answer, cause, code} | with_entries(select(.value != null))' "$T/state/audit.jsonl"
```

Expected: `audit verify` prints `ok:` and `anchors: ... checked, all
match`. The list of entries shows each check:

- `decision` entries with `approve_once`, `approve_window` and `deny`;
- a `grant_used` entry from check 2;
- `denied` entries with `approver`, `limit` and `expired`;
- `foreign_tap` entries with `unknown_request` (check 6, and check 5 if
  a second tap reached the broker) and `edited_message` (check 8, or
  check 7 if its buttons stayed);
- an `error` entry with `poll_conflict` (check 10).

### Check 13: The bot token in the logs

The real Bot API fails in other ways than the fake server of the tests,
so check once more that no error put the token into a log
(THREAT-MODEL.md T19). Terminal 3:

```sh
grep -cF -f "$T/telegram-token" "$T/broker.log" "$T/state/audit.jsonl"
```

`grep` reads the token from the file, so it is not in the list of
processes. Expected: it prints `0` for both files.

### Check 14: Scheduled grants (optional)

New in 0.3.0: skip it with nodkey 0.2.0.

This checks the Revoke button, the notice of a grant that was not used,
and the notice of a stop. In `$T/broker.toml`, add `preapprove = true`
to the section of `demo-always`, add an empty `[preapprove]` section,
and start the broker again. Then, terminal 2, with `NOW` and `LATER` as
times in the next 10 minutes (for example `2026-10-28T14:05` and
`2026-10-28T14:08`, in the local time of the broker):

```sh
HOME="$T/home" "$T/sealtap" preapprove --secret demo-always \
  --from NOW --until LATER --uses 2 --reason "check 14"
```

1. Tap **Approve**. Look at the message.
2. Tap **Revoke**. Terminal 2 prints nothing more. Then
   `ask demo-always "check 14, after the revoke"` asks for a tap. Tap
   **Deny**.
3. Do step 1 again. Wait until `LATER`.
4. Do step 1 again. Stop the broker with Ctrl-C.

Expected:

- Step 1: the message has the line `👍 approved by you at ...` and one
  **Revoke** button.
- Step 2: the phone shows `Revoked.`. The message has no button, and a
  line `⛔ revoked by you at ..., with 2 use(s) left`. A second tap on
  the old button is not possible; if you can make one, the phone shows
  `This request has ended.`.
- Step 3: after `LATER`, the message has no button and a line `⌛ ended at
  ... with 2 of 2 use(s) left`. A silent notice comes: `🔔
  Pre-approval ...` with `not used: grant ... ended with 2 of 2 uses
  left`.
- Step 4: the message has the line `⛔ dropped: the broker stopped at
  ...`. One notice comes, `ℹ️ sealtap: The broker stopped. It dropped 1
  scheduled grant(s) ...`, with the grant ID, `test`, `demo-always` and
  the uses left. The broker still stops within a few seconds.

### Check 15: Standing grants (optional)

New in 0.3.0: skip it with nodkey 0.2.0.

This checks a standing grant: a use with the token file, the alarm of an
old token, `/grants` and Revoke. In `$T/broker.toml`, add `standing =
true` to the section of `demo-always`, add an empty `[standing]`
section, and start the broker again. Then, terminal 2, with `START` and
`END` as a window that starts in 2 minutes and ends 10 minutes later
(for example `14:05` and `14:15`, in the local time of the broker), and
`UNTIL` as tomorrow (for example `2026-10-30T00:00`):

```sh
HOME="$T/home" "$T/sealtap" preapprove --secret demo-always \
  --daily START-END --until UNTIL \
  --grant-token "$T/home/token" --reason "check 15"
```

1. Tap **Approve**. Then `ls -l "$T/home/token"`.
2. Send `/grants` to the bot, in your private chat with it.
3. Save a copy of the token, and wait until `START`:
   `cp -p "$T/home/token" "$T/home/token.old"`. Then use the grant:

   ```sh
   HOME="$T/home" "$T/sealtap" run --grant-token "$T/home/token" \
     --secret DEMO_TOKEN=demo-always --reason "check 15, use" -- \
     sh -c 'echo "the command got ${#DEMO_TOKEN} characters"'
   echo "exit code: $?"
   cmp "$T/home/token" "$T/home/token.old"
   ```

4. Use the old copy: the same `sealtap run` command, with
   `--grant-token "$T/home/token.old"`.
5. Do step 1 again, with `--grant-token "$T/home/token2"`. Tap
   **Revoke**. Send `/grants` again.
6. Remove the token files: `rm -f "$T/home/token" "$T/home/token.old"
   "$T/home/token2"`.

Expected:

- Step 1: the message `🗓 Standing grant · request XXXX` has the lines
  `✅ window: daily START-END`, `✅ uses in each window: 1` and `A Deny of
  other requests does not end this grant. Use Revoke to end it.`. After
  the tap it has `👍 approved by you at ...` and one **Revoke** button.
  Terminal 2 prints the ID of the grant, and no token. The token file
  has mode `-rw-------`.
- Step 2: a message `📋 Standing grants · 1` comes, with `machine: test`,
  `secrets: demo-always`, `windows: daily START-END`, `last use: never`
  and the end. It has no token.
- Step 3: no tap. Terminal 2 prints `the command got 15 characters` and
  `exit code: 0`. A silent notice comes: `🔔 Standing grant · request
  ...` with `allowed by a standing grant, without a tap`. `cmp` says
  that the files differ: the token was changed.
- Step 4: exit code 77, and no tap. An alarm comes, with sound: `🚨
  Standing grant alarm · request ...` with `an old token was used again;
  it may be stolen. The grant is ended.` and the grant ID. The message
  of the grant has no button, and a line `🚨 ended by an alarm at ...`.
- Step 5: the phone shows `Revoked.`. The message has no button, and a
  line `⛔ revoked by you at ...`. `/grants` answers `No standing
  grants.`.

### Check 15b: The pause

1. Send `/pause` to the bot, in your private chat with it.
2. Ask for a secret in terminal 2, as in check 2.
3. Stop the broker, and start it again. Ask for the secret again.
4. Send `/resume` to the bot two times. Wait a moment, then tap
   **▶️ Resume** on the newest answer.
5. Ask for the secret again, and tap **Deny**.
6. Send `/grants` to the bot, and tap **Revoke all**.

Expected:

- Step 1: an alert `PAUSED. The broker refuses every request from now
  on.` comes at once, with the number of requests and grants that ended.
- Step 2: no message comes. Terminal 2 prints `denied: an approver paused
  the broker` and exits with 77 at once.
- Step 3: an alert says `STILL PAUSED since` and the time. The request
  ends as in step 2.
- Step 4: each answer to `/resume` says that the broker is paused, with
  one button. When the second answer comes, the first loses its button and
  keeps its text. Nothing else changes before the tap. After it the phone
  shows `Resumed. The broker takes requests again.`, and an alert
  `RESUMED.` comes. The message you tapped now has the same text as the
  phone showed, and **no button**.
- Step 5: the message comes, as before the pause.
- Step 6: the phone shows `Every grant ended: 0.`, and an alert says the
  same. The answer to `/grants` now has only this text, and **no button**.
- No alert says `Someone else changed`: the edits are the broker's own.

### Check 16: A 1Password store (optional)

This checks the `1password` store against a real account. It has not
run yet (2026-11-28): the store is tested only with a fake 1Password
(issue #126). It needs a
1Password account, the `op` CLI on your own computer (not on the broker
host), and a **test vault** with one test item. Use a throwaway vault
and a throwaway service account with `read_items` only on that vault
and a short expiry. Never use a real vault. Keep the token in a file with
mode `0600`, outside of every repository. Never paste it into a chat, an
issue or a command line.

1. Make the vault, the item (a field `password` with a made-up value, and
   a field `second` with another one) and the service account. Note the
   26-character ID of the vault and of the item. Do not write them into
   the results: the issue is public.
2. In `$T/broker.toml`, add a store of `type = "1password"` with `vault`
   and a `token_file` for the file with the token, and a secret
   `demo-op` for it with `id` = the item ID, `clients = ["test"]` and
   `ask = "always"`. Start the broker again.
3. Note the counter: `OP_SERVICE_ACCOUNT_TOKEN="$(cat FILE)" op
   service-account ratelimit`. Write down the numbers of the line for
   reads, and of the line for the day.
4. Terminal 2: `ask demo-op "check 16"`. Tap **Approve once**.
5. Note the counter again. The difference is the number of requests for
   one fetch. Do steps 4 and 5 once more with a tap, to see that the
   number does not change. Write it into the results.
6. Add `field = "second"` to the secret. Start the broker again, and
   ask again. Then use `field = "no such field"` and ask again.
7. Search `$T/broker.log` and `$T/audit.jsonl` for the token and for the
   made-up values. Put the token in a file and use `grep -cF -f FILE`,
   so the token is never on a command line. Write only the counts.

Expected:

- Step 4: the message shows `demo-op`. The command prints the length of
  the made-up value and `exit code: 0`.
- Step 5: the number of requests for one fetch is written down. It is the
  same for both fetches.
- Step 6: `second` gives the length of the other value. A field that does
  not exist gives exit 77, and the log says that the item has no field
  with this ID or title.
- Step 7: `0` for the token and for both values.
- Optional: stop the network of the broker, or let the service account
  expire, and ask. The request is denied with the fixed text `1Password
  refused the request, or could not be reached`, and the log has no text
  of the SDK.

At the end, delete the service account, the vault and the file with the
token.

### Check 17: An Infisical store (optional)

This checks the `infisical` store against a real Infisical project. It
has not run yet (2026-11-28): the store is tested only with a fake
Infisical (issue #127). It needs an Infisical account (cloud or your
own server), and a **test project** with two test secrets. Use a
throwaway project and a throwaway
machine identity with Universal Auth, the Viewer role, a short access
token TTL (60 seconds) and a client secret with a short TTL. Never use a
real project. Keep the client secret in a file with mode `0600`, outside
of every repository. Never paste it into a chat, an issue or a command
line.

1. Make the project, a secret `DEMO_TOKEN` with a made-up value, a second
   secret `OTHER` in the same environment with another value, and the
   machine identity. Note the client ID and the ID of the project. Do not
   write them into the results: the issue is public.
2. In `$T/broker.toml`, add a store of `type = "infisical"` with `server`,
   `client_id` and a `client_secret_file` for the file with the client
   secret, and a secret `demo-inf` for it with `project`, `environment`,
   `path = "/"`, `name = "DEMO_TOKEN"`, `clients = ["test"]` and
   `ask = "always"`. Start the broker again.
3. Terminal 2: `ask demo-inf "check 17"`. Tap **Approve once**.
4. Wait more than 60 seconds, so the access token ends. Ask again and tap.
5. Change `name` to `OTHER`, and ask again. Then use `name = "NO_SUCH"`
   and ask again.
6. In Infisical, put `${DEMO_TOKEN}` into the value of `OTHER`. Ask for
   `OTHER` again.
7. Search `$T/broker.log` and `$T/audit.jsonl` for the client secret and
   for the made-up values. Put them in a file and use `grep -cF -f FILE`,
   so they are never on a command line. Write only the counts.

Expected:

- Step 3: the message shows `demo-inf`. The command prints the length of
  the made-up value and `exit code: 0`.
- Step 4: the same, with no error. The broker logged in again.
- Step 5: `OTHER` gives the length of the other value. A name that does
  not exist gives exit 77, and the log says that the server has no such
  secret.
- Step 6: exit 77, and the log says that the value refers to another
  secret.
- Step 7: `0` for the client secret and for the values.
- Optional: let the client secret end, and ask. The request is denied
  with the fixed text `the Infisical server refused the login of the
  machine identity`, and the log has no text of the server.

At the end, delete the machine identity, the project and the file with
the client secret.

### Check 18: A strong key

1. Terminal 1, press Ctrl-C. Terminal 3, mark `demo-always` as
   strong: in the config of the broker, below its `ask = "always"`, remove
   the lines `preapprove` and `standing`, if check 14 or 15 left them, and add
   `strong = "Test: can change <everything>"`. Start the broker again.
2. Terminal 2, ask for `demo-always` as in check 1. The message starts with
   `🔴 STRONG KEY: Test: can change <everything>`, and has the buttons
   **Approve once** and **Deny**.
3. Tap **Approve once**. The phone shows "This tap approves nothing yet." The
   command does not run. The buttons are now **Yes, I expect this** and
   **Deny**, and the text of the message is the same.
4. Wait a second, and tap **Yes, I expect this**. The command runs, the buttons go away, and
   no alert comes. This shows that Telegram gives the same text,
   formatting and `edit_date` in the answer to the edit and in the tap.
5. Ask again, tap **Approve once** two times as fast as you can, and then
   nothing. The command does not run. After the timeout the message shows
   `expired — denied`, and the client ends with exit code 77.
6. `audit.jsonl` has a `first_tap` entry for each of the two requests, and
   one `decision`.
7. Terminal 1, press Ctrl-C, remove the line `strong` again, and start the
   broker.

### Check 19: Merged SSH logins

This check needs `sshd` (the package `openssh-server`) on this computer. It
runs a small SSH server of its own, as you, that only this computer can
reach. It does not use the SSH server or the SSH keys of the system.

1. Terminal 3, make the key of the broker, a host key, and the files for the
   SSH server and for `ssh`:

   ```sh
   install -d -m 0700 "$T/ssh"
   ssh-keygen -q -t ed25519 -N '' -C demo-key -f "$T/ssh/demo-key"
   ssh-keygen -q -t ed25519 -N '' -C demo-host -f "$T/ssh/host-key"
   cp "$T/ssh/demo-key.pub" "$T/ssh/authorized_keys"
   echo "demo-host $(cut -d ' ' -f 1,2 "$T/ssh/host-key.pub")" > "$T/known_hosts"
   cat > "$T/ssh/sshd_config" <<EOF
   ListenAddress 127.0.0.1
   Port 7722
   HostKey $T/ssh/host-key
   AuthorizedKeysFile $T/ssh/authorized_keys
   PidFile none
   StrictModes no
   UsePAM no
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   EOF
   cat > "$T/ssh/config" <<EOF
   Host demo-host
     HostName 127.0.0.1
     Port 7722
     HostKeyAlias demo-host
     UserKnownHostsFile $T/known_hosts
     IdentityAgent $T/ssh/agent.sock
     IdentityFile none
   EOF
   ```

2. Terminal 1, press Ctrl-C. Terminal 3, add `merge_ssh_logins = true` to
   `[telegram]` in `$T/broker.toml`, and this section at its end. Start the
   broker again.

   ```toml
   [key.demo-key]
   file = "~/.config/sealtap-test/ssh/demo-key"
   clients = ["test"]
   ask = "always"
   ```

3. Terminal 3, start the SSH server and the agent. They write to this
   terminal:

   ```sh
   "$(command -v sshd || echo /usr/sbin/sshd)" -D -e -f "$T/ssh/sshd_config" &
   HOME="$T/home" "$T/sealtap" ssh-agent --socket "$T/ssh/agent.sock" &
   ```

4. Terminal 2, start two logins at once, from a shell with a long command
   line, as an AI agent does:

   ```sh
   two_logins() {
     bash -c "ssh -F $T/ssh/config demo-host uptime & ssh -F $T/ssh/config demo-host uptime & wait; : $(printf 'x%.0s' $(seq 300))"
   }
   two_logins
   ```

5. One message comes, with `2 SSH logins` in its first line, the host
   `demo-host` two times, and buttons that say `all 2`. Each login has a line
   `command: ssh -F ... demo-host uptime`, and below it a line `not shown:`
   with the number of command lines of parent programs. (If the folder `$T`
   has a very long path, the line of `ssh` can be over 150 characters. Then
   two messages come.)
6. Tap **Approve all 2 once**. Both commands run.
7. Run `two_logins` again, and tap **Deny all 2**. Both fail.
8. Terminal 1, press Ctrl-C, remove the line and the section again, and start
   the broker. Terminal 3, stop the two programs: `kill %1 %2`

## Clean up

1. Terminal 1: stop the broker with Ctrl-C, if it still runs.
2. In BotFather, send `/deletebot`, and choose the test bot. If
   BotFather says the bot is invalid, send its user name with the `@`,
   for example `@my_test_bot`, or use `/mybots`, choose the bot, then
   **Delete Bot**.
3. Remove the files of the test, with the token: `rm -rf ~/.config/sealtap-test`.
4. Delete the chat with the test bot on the phone, if you want.

## Results

Copy this table into a comment on issue #17, and fill it in. The issue is
public. Leave out the token, your user ID, the name of the bot, every
raw answer of the Bot API, and the lines of the log with `user_id` or
`chat_id`.

- Date:
- sealtap commit:
- Phone, and its Telegram app and version:

| # | check | expected | result | notes |
|---|---|---|---|---|
| 1 | Approve once | the command runs; `approved once`; buttons gone | | |
| 1, 2 | Telegram sends `reply_markup` with each tap | Approve counts, no alert | | |
| 2 | Approve 2 min | the command runs; `approved for 2 min`; buttons gone | | |
| 2 | inside the grant | no message; the command runs | | |
| 2 | after the grant | a new message | | |
| 3 | Deny | exit 77; `denied by you`; buttons gone | | |
| 3 | inside the pause | `denied by a limit of the broker`, exit 77 at once, no message | | |
| 4 | expiry | exit 77 after 60 s; `expired — denied`; buttons gone | | |
| 5 | double tap | the command runs once; second tap: `This request has ended.` and the result stays, or "not possible in this client" (the buttons were gone) | | |
| 6 | late tap after a restart | `This request has ended.`; buttons gone; old text stays | | |
| 7 | edit without `reply_markup` | the buttons went away; exit 77 after 60 s; own text back; no alert | | |
| 7 or 8 | Approve on an edited message (`edit_date`) | refused; alert; `cause=edited_message` | | |
| 7 or 8 | Deny on an edited message | counts; exit 77; own text back | | |
| 9 | "message is not modified" | error 400 with these words; the description | | |
| 10 | second poller | alert; exit code 76; `getUpdates` got: empty list, N updates, or error code | | |
| 11 | revoked token (optional) | exit code 77; no alert | | |
| 12 | `audit verify` with the anchors | ok, all anchors match | | |
| 13 | the bot token in the logs | `0` for `broker.log` and for `audit.jsonl` | | |
| 14 | Revoke on a scheduled grant | `Revoked.`; button gone; `revoked by you` | | |
| 14 | grant ends with uses left | `ended at ... with 2 of 2 use(s) left`; silent notice `not used` | | |
| 14 | stop with a scheduled grant | `dropped: the broker stopped`; one notice that lists the grant | | |
| 15 | a standing grant | Approve; the ID, no token; token file `-rw-------`; one **Revoke** button | | |
| 15 | `/grants` | the list with `test`, `demo-always`, the window; no token; after Revoke `No standing grants.` | | |
| 15 | a use with the token file | no tap; exit 0; silent notice; the token file changed | | |
| 15 | the old token again | exit 77; alarm with sound; `ended by an alarm` | | |
| 15 | Revoke on a standing grant | `Revoked.`; button gone; `revoked by you` | | |
| 15b | `/pause` | alert `PAUSED`; the next request exits with 77 at once, no message | | |
| 15b | a restart while paused | alert `STILL PAUSED since ...`; still exit 77 | | |
| 15b | `/resume` and the button | `Resumed.` only after the tap; alert `RESUMED`; the next request asks | | |
| 15b | the message after **▶️ Resume** | the text is `Resumed. The broker takes requests again.`; button gone; no alert about a changed message | | |
| 15b | an older answer to `/resume` | button gone when the newer answer comes; the text stays | | |
| 15b | **Revoke all** under `/grants` | `Every grant ended: 0.` on the phone and in the message; button gone | | |
| 18 | a strong key: the first tap | the warning is the first line; `This tap approves nothing yet.`; new buttons; the command does not run | | |
| 18 | the second tap | the command runs; buttons gone; no alert | | |
| 18 | a double tap, then nothing | exit 77; `expired — denied` | | |
| 19 | two SSH logins at once | one message with both; one tap; both commands run | | |
| 19 | Deny on such a message | both logins fail | | |
| 16 | a 1Password store (optional) | the command gets the value; the requests for one fetch are written down (before and after `op service-account ratelimit`) | | |
| 16 | a field that is not there | exit 77; the log says that the item has no such field | | |
| 16 | the token and the values in the logs | `0` for `broker.log` and `audit.jsonl` | | |
| 17 | an Infisical store (optional) | the command gets the value; after the access token ended, the next fetch works | | |
| 17 | a missing name; a value with `${` | exit 77 for both; the log says why | | |
| 17 | the client secret and the values in the logs | `0` for `broker.log` and `audit.jsonl` | | |
