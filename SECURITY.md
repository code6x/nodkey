# Security policy

sealtap is a security tool. Security reports are important to us.

## Report a problem

Please do **not** open a public issue for a security problem.

Report it privately on GitHub: open the
[Security tab](https://github.com/code6x/sealtap/security) and choose
**Report a vulnerability**. Tell us what you found, how to repeat it, and
what an attacker could do with it.

We will answer within 7 days.

## What counts

Anything that breaks a promise in
[THREAT-MODEL.md section 4](THREAT-MODEL.md#4-what-sealtap-promises), or a
protection described in
[section 6](THREAT-MODEL.md#6-threats-and-answers), for example:

- the agent, or a command the agent runs, gets a secret, or the agent
  gets an SSH signature, without an approval;
- a secret value shows up in a log, an error, the audit log or a Telegram
  message;
- a tap approves a different request than the one shown;
- the broker signs data that is not an SSH login for the shown host.

The limits in
[THREAT-MODEL.md section 5](THREAT-MODEL.md#5-what-sealtap-does-not-promise)
are known and are not bugs, but ideas to make them smaller are welcome as
normal issues.

## Supported versions

Until 1.0, only the
[latest release](https://github.com/code6x/sealtap/releases/latest) gets
fixes. To get a fix, upgrade to the newest release
([docs/setup.md section 13](docs/setup.md#a-new-version-of-sealtap)).

sealtap had the name nodkey up to 0.15.x. nodkey gets no more fixes, and its
broker no longer tells you about a new release, not even one that fixes a
security problem. `nodkey update` cannot install sealtap. Move each machine to
sealtap ([docs/setup.md](docs/setup.md#from-nodkey-to-sealtap)).

A release that fixes a security problem has a `### Security` section first
in its notes and in CHANGELOG.md. A line there may name the advisory
(`GHSA-xxxx-xxxx-xxxx`). The pull request of the fix has the type
`security:` ([docs/releasing.md](docs/releasing.md#security-fixes)).
