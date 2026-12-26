"""rename.py does the mechanical part of the rename of nodkey to sealtap.

    python3 -I tools/rename/rename.py                   rename this checkout
    python3 -I tools/rename/rename.py --check           only the last check, on
                                                        a checkout that is renamed
    python3 -I tools/rename/rename.py --before-release  only to try it before
                                                        the release 0.15.0

It starts only with -I (isolated mode). Without it, Python would first look
for each module in this folder, and run a file that someone put here.

It runs at the root of a clean checkout, changes the files in place, and
gives the same result each time. It is Python with only the standard
library, not sh: the exceptions depend on the text around a name, sed
differs between machines, and the lists below stay readable. It needs git
and gofmt. README.md says how to review the result.

The old name becomes the new one everywhere, also inside a word, but for
the lists below. Each entry has its reason:

  KEEP      text that keeps the old name for good
  DECIDED   places that look like an exception, and are renamed
  PATCHES   the few changes that are more than the new name
  HANDWORK  places that a person must look at in a later pull request

It stops with an error, and says what to do, when an entry of a list finds
nothing any more, and when it finds a new place that looks like an
exception but is in no list (SUSPECT). It changes nothing then.
Exit codes: 0 done, 1 a person must decide, 64 wrong usage.
"""

import sys

if not sys.flags.isolated:
    print("rename.py: Python must run in isolated mode, so that it runs no other file of this folder; "
          "use: python3 -I tools/rename/rename.py (exit 64)", file=sys.stderr)
    sys.exit(64)

import hashlib
import json
import os
import re
import shutil
import subprocess

NAMES = {"nodkey": "sealtap", "Nodkey": "Sealtap", "NODKEY": "SEALTAP"}
OLD = re.compile("nodkey", re.I)
OLD_MODULE, NEW_MODULE = "github.com/code6x/nodkey", "sealtap.dev/sealtap"
SELF = "tools/rename/"
SELF_FILES = [SELF + "README.md", SELF + "rename.py"]
MANIFEST = ".release-please-manifest.json"
# The one place that has the new name before the rename: the title of #381 in
# the changelog of 0.15.1. The changelog stays as it is (KEEP).
ALREADY = ("CHANGELOG.md", "nodkey says that it has the new name sealtap when it meets the moved repository")

# The Go module path has the form of the address of the repository without
# https://. A package of the module comes after it, or the end of a string
# or of a word. The address gets the new name as any other text.
MODULE = re.compile(r"(?<![/\w.])github\.com/code6x/nodkey(?=/(?:internal|cmd|contrib)/|[\";)`\s]|\Z)")
ADDRESS = re.compile(r"(?<=https://)github\.com/code6x/nodkey|(?<![/\w.])github\.com/code6x/nodkey(?=/releases/)")

# A version that was released under the old name: 0.15.x is the last one.
OLD_VERSION = r"(?<![\w.])v?0\.(?:[0-9]|1[0-5])(?:\.(?:[0-9]+|x))?(?![\w]|\.[0-9])"


class Rule:
    """A text that a list knows. pattern is a regular expression, over the
    lines of a file. expect names the files that must have it. least is how
    many old names it must hold in all files together, so that none goes
    away silently. only limits it to files, as a regular expression over the
    whole path."""

    def __init__(self, reason, pattern, expect=(), least=1, only=None):
        self.reason = reason
        self.least = least
        self.pattern = re.compile(pattern, re.M)
        self.expect = [expect] if isinstance(expect, str) else list(expect)
        self.only = re.compile(only) if only else None
        self.hits = 0

    def spans(self, path, text):
        if self.only and not self.only.fullmatch(path):
            return []
        return [m.span() for m in self.pattern.finditer(text) if OLD.search(m.group())]


# --- KEEP: these keep the old name for good. ---------------------------------

ANYTHING = r"(?s:.+)"
KEEP = [
    # What the client and the broker of any two versions say to each other.
    *[Rule("HTTP header Nodkey-%s, which both sides of any version know (internal/api)" % name,
           r"(?<!X-)Nodkey-%s\b" % name, expect, least)
      for name, least, expect in [
          ("Short-Code", 5, ["internal/api/api.go", "DESIGN.md", "internal/broker/raw102_test.go"]),
          ("Version", 4, ["internal/api/api.go", "DESIGN.md", "THREAT-MODEL.md"]),
          ("Security-Update", 2, ["internal/api/api.go", "DESIGN.md"]),
          ("Window", 3, ["internal/api/api.go", "DESIGN.md", "THREAT-MODEL.md"]),
          ("Grant-Token", 4, ["internal/api/api.go", "DESIGN.md"]),
          ("No-Tap", 2, ["internal/api/api.go", "DESIGN.md"]),
      ]],
    Rule("tests of the header Nodkey-Version: another case, and a wrong name that is near it",
         r"\"(?:nodkey-version|Nodkey_version)\"", "internal/api/api_test.go",
         least=2, only=r"internal/api/api_test\.go"),
    Rule("text in the proof of a pairing, which both sides compute (internal/pair)",
         r"\"nodkey pair v1 (?:client|broker)\"", ["internal/pair/pair.go", "DESIGN.md"], least=4),
    Rule("namespace of the signatures of credentials that are in the owners' config repos",
         r"nodkey-credential(?![\w-])", ["contrib/pullgate/lib.sh", "contrib/pullgate/settings.default.toml",
                                         "contrib_pullgate_creds_linux_test.go", "DESIGN.md", "THREAT-MODEL.md",
                                         "docs/setup.md"], least=7),

    # Data of old releases, and history.
    Rule("changelog of the old releases", ANYTHING, "CHANGELOG.md", only=r"CHANGELOG\.md"),
    Rule("configs that the old releases accept or refuse", ANYTHING,
         ["test/compat/configs/ok-minimal.toml", "test/compat/configs/ok-setup-0.7.0.toml"],
         only=r"test/compat/configs/.+"),
    Rule("the units of the old releases", ANYTHING, "contrib/ansible/stock-units.txt",
         only=r"contrib/ansible/stock-units\.txt"),
    Rule("steps for an update from an old release",
         r"(?s:^## Updating from 0\.(?:[0-9]|1[0-4])\.[0-9]+\b.*?(?=^## |\Z))", "docs/updating.md",
         least=49, only=r"docs/updating\.md"),
    Rule("link to an old issue, pull request or commit",
         r"code6x/nodkey/(?:issues|pull|commit)/[0-9a-f]+\b",
         ["README.md", "docs/manual-telegram-test.md", "docs/manual-ntfy-test.md"]),

    # What a sentence says about a real old release, which had the old name.
    Rule("names the releases whose audit log misses what a restart needs",
         r"nodkey\s+(?:0\.14\.0|\$NKH_NO_START_ENTRY)[\s#]+(?:or|and)[\s#]+older",
         ["contrib/pullgate/health.sh", "contrib/pullgate/summary.sh", "contrib/pullgate/host-lib.sh",
          "contrib/ansible/roles/nodkey/handlers/main.yml", "DESIGN.md", "docs/setup.md",
          "contrib_pullgate_takeover_linux_test.go", "contrib_pullgate_approvers_linux_test.go"], least=24),
    Rule("names the first releases, which send no version and have no update command",
         r"nodkey\s+(?:before 0\.2 sends no version|0\.1\.x|0\.1\.0 does|"
         r"0\.1(?:\.0(?= has))?(?![\w.]*\d)(?:,? (?:which )?has no `?nodkey update`?)?)|"
         r"For 0\.1\.0, get nodkey",
         ["DESIGN.md", "README.md", "docs/setup.md", "docs/releasing.md", "internal/broker/security.go",
          "internal/broker/version.go", "internal/client/version.go", "cmd/nodkey/broker_linux_test.go"], least=18),
    Rule("says what an old release has or does not have",
         r"nodkey 0\.2\.0\s+(?:refuses|does not have it|has no)|skip it with nodkey 0\.2\.0|"
         r"[Ss]ince nodkey 0\.6\.0|nodkey 0\.5\.0 or older|runs nodkey 0\.8\.0 or newer",
         ["docs/setup.md", "docs/manual-telegram-test.md"], least=10),

    # The OLD side of the tests with real old releases.
    Rule("address, files and attestation identity of the real old release",
         r"^old_(?:repo|tarball|bundle|identity)=.*$", "contrib/pullgate/test/takeover.sh",
         least=4, only=r"contrib/pullgate/test/takeover\.sh"),
    Rule("a host that a real old release set up",
         r"(?s:^# --- A broker host set up by hand, with nodkey OLD\.$.*?(?=^tar -xzf \"\$dist/))|"
         r"(?<=/roles/nodkey/files/nodkey\.service )/etc/systemd/system/nodkey\.service$|"
         r"(?<=/roles/sealtap/files/sealtap\.service )/etc/systemd/system/nodkey\.service$|"
         r"(?s:^install -d -o root -g root -m 0700 /etc/nodkey/test$.*?"
         r"^ok \"a broker host set up by hand: [^\n]*$)|"
         r"\"\$\(nodkey version --offline\)\" = \"nodkey \$old\"",
         "contrib/pullgate/test/takeover.sh", least=40, only=r"contrib/pullgate/test/takeover\.sh"),
    Rule("the files of the tags of two real old releases",
         r"(?<=git archive \"v\$1\" install\.sh )contrib/systemd/nodkey\.service|"
         r"/tag-\$(?:old|next)/contrib/systemd/nodkey\.service|nodkey_\$\{next\}\.sigstore\.json|"
         r"nodkey \$(?:old|next)\b",
         "contrib/ansible/test/ci.sh", least=15, only=r"contrib/ansible/test/ci\.sh"),
]

# --- DECIDED: these look like an exception, and get the new name. ------------

DECIDED = [
    Rule("example of what the program prints, with made-up versions",
         r"^ *(?:ℹ️ nodkey: |⚠️ SECURITY UPDATE: |SECURITY UPDATE: |nodkey: |level=INFO |ok   version: ).*$",
         ["DESIGN.md", "docs/setup.md"], only=r"DESIGN\.md|docs/setup\.md"),
    Rule("example of what the program prints or reads, with a made-up version",
         r"placeholder: nodkey 0\.1\.0$|"
         r"as `nodkey version` prints it, such as `0\.2\.0`|^`nodkey 0\.2\.0`, and nothing else there.*$|"
         r"^Print the version of nodkey on stdout, such as \"nodkey 0\.2\.0\"|"
         r"\"nodkey 0\.3\.1 fixes a security problem\" or \"nodkey 0\.3\.1 and|"
         r"nodkey_version: \"0\.8\.0\"|`nodkey changes --since 0\.2\.0`|`nodkey update --version 0\.2\.0`.*$|"
         r"as `nodkey 0\.1\.0`\. On a terminal, a nodkey newer than",
         [".github/ISSUE_TEMPLATE/bug_report.yml", "DESIGN.md", "cmd/nodkey/version.go",
          "internal/release/release.go", "contrib/ansible/check-data", "contrib/ansible/README.md",
          "docs/setup.md", "docs/releasing.md"]),
    Rule("a file name, a path or a setting of today next to a version (HANDWORK has the version)",
         r"file `nodkey_<version>_ansible\.tar\.gz`\.$|^`nodkey_<version>_ansible\.tar\.gz` \(from 0\.8\.0 on\)|"
         r"^.*/opt/nodkey-ansible-0\.8\.0.*$|`nodkey_version` \| both|--installed 0\.8\.0 nodkey\.yml|"
         r"--repo code6x/nodkey -f version=0\.7\.0|\(`nodkey_stock_unit_sha256s`|"
         r"^`nodkey_<version>\.sigstore\.json`\. 0\.1\.0 has none|Then take the file `nodkey` out of the$",
         ["contrib/ansible/README.md", "docs/setup.md", "docs/releasing.md", "DESIGN.md"]),
    Rule("the project of today, in a sentence that also has a version",
         r"\(new in 0\.15\.0\)\. (?:Once nodkey is|`nodkey setup broker`)|of a host with an older nodkey \(from 0\.8\.0 on, never|"
         r"^older nodkey \(from 0\.8\.0 on\) can start|^instance installs nodkey\. It needs the recipe|"
         r"^takes an installed nodkey A that is older|^and the command `nodkey preapprove` are new in|"
         r"Since 0\.6\.0, `nodkey run`$|^   call, run `\./nodkey version --offline`\.|"
         r"PULLGATE_INSTANCE:-nodkey-host\} --resume|, and nodkey_restart is false: restart it as root",
         ["docs/setup.md", "docs/releasing.md", "THREAT-MODEL.md", "contrib/pullgate/health.sh"]),
    Rule("a header that no code reads", r"\"X-Nodkey-Client\"", "internal/transport/tls_test.go"),
    Rule("a made-up token that must be refused", r"\"nodkey-grant-v1-\"", "internal/broker/totp_test.go"),
    Rule("made-up changelog of a test", r"code6x/nodkey/compare/v0\.[0-9.]+v0\.[0-9.]+\)",
         "cmd/nodkey/changes_test.go", only=r"cmd/nodkey/changes_test\.go"),
    Rule("a digest of zeros", r"^.*nodkey_install_sh_sha256=0{64}.*$", "contrib/ansible/test/ci.sh"),
    Rule("test data that goes with the code of today",
         ANYTHING, ["internal/telegram/testdata/ask_ssh_grant.golden",
                    "internal/client/testdata/agent-browser-0.38.1/plugin-run-list.json",
                    "test/e2e/testdata/setup/test.sh", "test/e2e/testdata/sshd/Dockerfile"],
         only=r"internal/telegram/testdata/[^/]+\.golden|internal/client/testdata/agent-browser-0\.38\.1/.+|"
              r"test/e2e/testdata/(?:setup|sshd)/.+"),
]

# What looks like an exception. A hit of these needs an entry in KEEP or in
# DECIDED. Versions in the Go tests are made up, so they need none: a wrong
# choice there fails the test.
SUSPECT = [
    Rule("a release of the old name", r"^.*" + OLD_VERSION + r".*$|nodkey\s+" + OLD_VERSION,
         only=r"(?!.*_test\.go$).*"),
    Rule("a new section about an update", r"(?s:^## .*)", only=r"docs/updating\.md"),
    Rule("a name in the form of an HTTP header", r"(?:\w+-)?Nodkey[-_]\w+"),
    Rule("a text with a format version", r"(?i:nodkey[ :/_-](?:[a-z]+[ :/_-]){0,3}v[0-9]+(?![\w.]*\.))"),
    Rule("a field of a message or of a file", r"(?i:(?:json|toml):\\?\"[^\"\n]*nodkey[^\"\n]*)"),
    Rule("a text that goes into a digest", r"(?i:\b(?:mac|hmac\.\w+|hkdf\.\w+|sha\w+\.\w+)\(.*nodkey.*)"),
    Rule("a link to one thing of the past",
         r"code6x/nodkey(?:/(?:issues|pull|commit|compare|discussions)/|[#@])v?[0-9a-f]"),
    Rule("a digest", r"^.*(?<![\w])[0-9a-f]{40,}(?![\w]).*$"),
    Rule("test data that may come from outside", ANYTHING,
         only=r"(?:.*/)?testdata/.+|test/compat/configs/.+|.+\.(?:jsonl|golden)"),
]

# Files that no text search can look into.
BINARY = {"docs/diagrams/who-sees-the-secret.png"}

# The name in another form: in parts, as single characters, in base64 or in
# hexadecimal. Such a place needs an entry here, with what is done with it.
HIDDEN = re.compile(
    r"(?i:n(?:o(?:d(?:k(?:e\"[\s+]*\"|\"[\s+]*\"e)|\"[\s+]*\"ke)|\"[\s+]*\"dke)|\"[\s+]*\"odke)y)|"
    r"(?i:'n',\s*'o',\s*'d',\s*'k')|"
    r"(?i:(?:6e|4e)(?:6f|4f)(?:64|44)(?:6b|4b)(?:65|45)(?:79|59))|"
    r"bm9ka2V5|5vZGtle|ub2RrZX|Tm9ka2V5|Ob2RrZX|Tk9ES0VZ|5PREtFW|OT0RLRV")
MIXED = "WIRE_TESTS, but the file has other tests too"
HIDDEN_KNOWN = {
    "internal/api/wirenames_test.go": "WIRE_TESTS",
    "contrib_pullgate_creds_linux_test.go": MIXED,
    "internal/client/secretfile_linux.go": "PATCHES: the name of a file in memory",
}

# The tests that pin what old and new versions, or old data, share. They
# write the old name in two parts, or a digest, so that this script does not
# change them. They must be there.
WIRE_TESTS = [
    ("internal/api/wirenames_test.go", '"Nod" + "key-"'),
    ("internal/api/wirenames_test.go", '"NOD" + "KEY_CONFIG"'),
    ("internal/pair/wirenames_test.go", "func TestKnownProofs("),
    ("internal/grantkey/wirenames_test.go", '"nk" + "g_"'),
    ("internal/audit/oldlog_test.go", "func TestVerifyOldLog("),
    ("internal/approval/scopedigest_test.go", "func TestScopeDigestKnown("),
    ("contrib_pullgate_creds_linux_test.go", '"nod" + "key-credential:"'),
]

# --- PATCHES: more than the new name. ----------------------------------------


def replace_once(path, text, old, new):
    if text.count(old) != 1:
        stop("%s has %d times the text %r, want 1; correct PATCHES" % (path, text.count(old), old))
    return text.replace(old, new)


def patch(old, new):
    return lambda path, before, text, tree: replace_once(path, text, old, new)


def after(anchor, more):
    return patch(anchor, anchor + more)


def facts_row(path, before, text, tree):
    """The releases up to 0.15.x keep the row that they have."""
    pattern = "\t0.[1-9]*.* | [1-9]*.*.*) # 0.1.0, the first release, and newer\n"
    if before.count(pattern) != 1:
        stop("%s has no row %r; correct facts_row" % (path, pattern))
    row = before[before.index(pattern) + len(pattern):]
    row = row[:row.index("\t\t;;\n") + len("\t\t;;\n")]
    return replace_once(
        path, text, pattern,
        "\t0.[1-9].* | 0.1[0-5].*) # 0.1.0, the first release, to 0.15.x, the last ones with the name nodkey\n" +
        row + "\t0.[1-9]*.* | [1-9]*.*.*) # 0.16.0, the first release with the name sealtap, and newer\n")


def facts_test(path, before, text, tree):
    """The test knows the facts of the old releases, and asks for them."""
    head = "// codeFacts returns the facts about the release version of this code.\nfunc codeFacts("
    start = "\treturn releaseFacts{\n"
    if before.count(head) != 1:
        stop("%s has no function codeFacts; correct facts_test" % path)
    old = before[before.index(head):]
    old = old[old.index(start) + len(start):old.index("\n}\n")]
    text = replace_once(
        path, text, head,
        "// oldName matches the releases with the old name of the project, nodkey:\n"
        "// up to 0.15.x.\n"
        "var oldName = regexp.MustCompile(`^0\\.([0-9]|1[0-5])\\.`)\n\n"
        "// codeFacts returns the facts about the release version, as the code of\n"
        "// that release has them.\nfunc codeFacts(")
    head = "func codeFacts(version string) releaseFacts {\n"
    text = replace_once(path, text, head, head + "\tif oldName.MatchString(version) {\n\t" + start +
                        "".join("\t" + line + "\n" for line in old.split("\n")) + "\t}\n")
    case = '\t\t{".", codeFacts("0.14.0")},\n'
    return replace_once(path, text, case, case + "".join(
        '\t\t{".", codeFacts("%s")},\n' % v for v in ["0.15.0", "0.15.12", "0.16.0", "0.99.0", "0.150.0"]))


def old_vars_test(path, before, text, tree):
    """The test of the refused variables tries the old names too."""
    text = replace_once(
        path, text,
        "SEALTAP_ variable,\n// in any case: a sealtap call inside the command would read it as its\n"
        "// config or its reason, and print it.\n",
        "SEALTAP_ variable,\n// or into one of the old name, NODKEY_, in any case: a sealtap call inside\n"
        "// the command would read it as its config or its reason, and print it.\n")
    text = replace_once(
        path, text,
        '\tfor _, name := range []string{"SEALTAP_CONFIG", "SEALTAP_REASON", "sealtap_config", "SEALTAP_X"} {\n'
        '\t\tif prefix, denied := api.DeniedVar(name); !denied || prefix != "SEALTAP_" {\n',
        '\tfor name, want := range map[string]string{\n'
        '\t\t"SEALTAP_CONFIG": "SEALTAP_", "SEALTAP_REASON": "SEALTAP_", "sealtap_config": "SEALTAP_", "SEALTAP_X": "SEALTAP_",\n'
        '\t\t"NODKEY_CONFIG": "NODKEY_", "NODKEY_REASON": "NODKEY_", "nodkey_config": "NODKEY_", "NODKEY_X": "NODKEY_",\n'
        '\t} {\n'
        '\t\tif prefix, denied := api.DeniedVar(name); !denied || prefix != want {\n')
    return replace_once(
        path, text,
        '\tif _, denied := api.DeniedVar("SEALTAPCONFIG"); denied {\n'
        '\t\tt.Error("SEALTAPCONFIG is refused; only the prefix SEALTAP_ is")\n\t}\n',
        '\tfor _, name := range []string{"SEALTAPCONFIG", "NODKEYCONFIG"} {\n'
        '\t\tif _, denied := api.DeniedVar(name); denied {\n'
        '\t\t\tt.Errorf("%s is refused; only the prefixes SEALTAP_ and NODKEY_ are", name)\n\t\t}\n\t}\n')


def stock_unit(path, before, text, tree):
    """The role takes the new unit as a unit of a release."""
    digest = hashlib.sha256(tree["contrib/systemd/sealtap.service"].encode()).hexdigest()
    if not text.endswith("\n") or digest in text:
        stop("%s does not end with a line break, or has the new unit; correct stock_unit" % path)
    return text + "# From 0.16.0 on, the unit is contrib/systemd/sealtap.service.\n" + digest + " from 0.16.0\n"


# (path after the rename, function)
PATCHES = [
    ("scripts/release-check/facts.sh", facts_row),
    ("scripts_linux_test.go", facts_test),
    ("contrib/ansible/stock-units.txt", stock_unit),

    # The name in single characters, for memfd_create(2).
    ("internal/client/secretfile_linux.go", patch(
        "{'n', 'o', 'd', 'k', 'e', 'y', 0}", "{'s', 'e', 'a', 'l', 't', 'a', 'p', 0}")),

    # A variable of the old name stays refused as the name of a secret: an
    # older program reads it, and prints it.
    ("internal/api/api.go", after(
        '\t\t"NPM_CONFIG_",  // npm runs NPM_CONFIG_SCRIPT_SHELL, and makes or prints its other settings\n',
        '\t\t"NODKEY_",      // the old name of sealtap: up to 0.15.x it reads NODKEY_CONFIG and NODKEY_REASON\n')),
    ("internal/client/config_test.go", old_vars_test),
    ("DESIGN.md", patch(
        "| `SEALTAP_*` | sealtap itself.",
        "| `NODKEY_*` | The old name of sealtap. A nodkey up to 0.15.x inside the command reads and prints "
        "`NODKEY_CONFIG` and `NODKEY_REASON` in the same way as the next row says. |\n"
        "| `SEALTAP_*` | sealtap itself.")),
    ("THREAT-MODEL.md", patch(
        "- **No secret in a `SEALTAP_` variable.** `SEALTAP_*` is a refused VAR, on\n"
        "  the client and in `api.DeniedVar`. Else",
        "- **No secret in a `SEALTAP_` variable.** `SEALTAP_*` is a refused VAR, on\n"
        "  the client and in `api.DeniedVar`, and so is `NODKEY_*`, the old name.\n  Else")),

    # The new name is one letter longer: a line that is too long for
    # ansible-lint, and columns that must stay in line.
    ("contrib/ansible/roles/sealtap/tasks/main.yml", patch(
        "{0,31}\\\\Z') | list | length == sealtap_ssh_keys | length\n",
        "{0,31}\\\\Z') | list | length\n        == sealtap_ssh_keys | length\n")),
    ("DESIGN.md", patch("│ sealtap broker                │", "│ sealtap broker               │")),
    ("DESIGN.md", patch("├─ sealtap run ... -- cmd   │", "├─ sealtap run ... -- cmd  │")),
    ("DESIGN.md", patch("│  sealtap ssh-agent           │", "│  sealtap ssh-agent          │")),
    ("DESIGN.md", patch('           --reason "publish the release the user asked for" \\\n           -- gh release',
                        '            --reason "publish the release the user asked for" \\\n            -- gh release')),
    ("DESIGN.md", patch('\\\n                 --for 15m --reason "apply the nginx fix"',
                        '\\\n                  --for 15m --reason "apply the nginx fix"')),
    ("internal/client/abplugin.go", patch("  sealtap.list         agent-browser", "  sealtap.list        agent-browser")),
    ("internal/client/abplugin.go", patch("  sealtap.totp         agent-browser", "  sealtap.totp        agent-browser")),
    ("internal/client/preapprove.go", patch(
        "--host NAME...)\n                         --until TIME --uses N",
        "--host NAME...)\n                          --until TIME --uses N")),
    ("internal/client/preapprove.go", patch(
        "                         (--daily HH:MM-HH:MM | --weekly DAYS HH:MM-HH:MM)\n"
        "                         --until TIME [--from TIME] [--uses N]\n"
        "                         --grant-token FILE",
        "                          (--daily HH:MM-HH:MM | --weekly DAYS HH:MM-HH:MM)\n"
        "                          --until TIME [--from TIME] [--uses N]\n"
        "                          --grant-token FILE")),
]

# The old names that PATCHES add. Only the last check uses them.
ADDED = [
    Rule("PATCHES: the row of the releases up to 0.15.x",
         r"(?s:^\t0\.\[1-9\]\.\* \| 0\.1\[0-5\]\.\*\).*?^\t\t;;$)", "scripts/release-check/facts.sh",
         only=r"scripts/release-check/facts\.sh"),
    Rule("PATCHES: the test of the row of the releases up to 0.15.x",
         r"(?s:^// oldName matches .*?^\t\}$)", "scripts_linux_test.go", only=r"scripts_linux_test\.go"),
    Rule("PATCHES: the old variables stay refused as names of secrets",
         r"^\t\t\"NODKEY_\", .*$|^\| `NODKEY_\*` \| The old name.*$|"
         r"^  the client and in `api\.DeniedVar`, and so is `NODKEY_\*`, the old name\.$",
         ["internal/api/api.go", "DESIGN.md", "THREAT-MODEL.md"], least=8),
    Rule("PATCHES: the test tries to put a secret into the old variables",
         r"^// or into one of the old name, NODKEY_, .*$|^\t\t\"NODKEY_CONFIG\": .*$|"
         r"\"SEALTAPCONFIG\", \"NODKEYCONFIG\"|only the prefixes SEALTAP_ and NODKEY_ are",
         "internal/client/config_test.go", least=11, only=r"internal/client/config_test\.go"),
]

# --- HANDWORK: what a person must look at after this script. -----------------

# (what to do, path after the rename, how many places, regular expression
# over its lines). The script prints them with the lines where they are now.
HANDWORK = [
    ("Handwork 1: accept the old and the new name for a time (now only the new one works):", [
        ("config variable of the client", "internal/client/client.go", 1, r"^const ConfigVar ="),
        ("config variable in sealtap doctor", "internal/doctor/client.go", 1, r"^const configVar ="),
        ("reason variable", "internal/client/run.go", 1, r"^const reasonVar ="),
        ("reason variable that sealtap ssh-agent reads from ssh", "internal/client/sshagent_proc.go", 1, r"reasonVar"),
        ("the same for sealtap run, sealtap ssh-grant and sealtap preapprove", "internal/client/run.go", 1,
         r"lookupEnv\(env, reasonVar\)"),
        ("the same", "internal/client/sshgrant.go", 1, r"reasonVar"),
        ("the same", "internal/client/preapprove.go", 1, r"reasonVar"),
        ("sealtap doctor looks whether a config was chosen", "cmd/sealtap/doctor.go", 1, r"getenv\(client\.ConfigVar\)"),
        ("config variable of the approved command: set and remove both names", "internal/client/run.go", 2,
         r"envv = (?:dropEnv|setEnv)\(envv, ConfigVar"),
        ("config folder of the client", "internal/client/client.go", 1, r"^const ConfigFile ="),
        ("default socket of sealtap ssh-agent: listen on both", "internal/client/sshagent_socket.go", 2,
         r"^const socketDirName =|^func defaultSocket\("),
        ("default socket in sealtap doctor", "internal/doctor/client.go", 1, r"filepath\.Join\(dir, \"sealtap\", "),
        ("request types of the agent-browser plugin", "internal/client/abplugin.go", 2, r"^\tplugin(?:List|TOTP) +="),
        ("refused prefix: both are refused already; the comment changes when both are read",
         "internal/api/api.go", 2, r"^\t\t\"(?:NODKEY|SEALTAP)_\","),
        ("pullgate instance: a host keeps the old instance name", "cmd/sealtap/brokerpair.go", 1,
         r"^const pullgateBroker ="),
        ("default instance names of the recipe", "contrib/pullgate/lib.sh", 1, r"PULLGATE_INSTANCE:-sealtap-broker"),
        ("default instance names of the recipe", "contrib/pullgate/host-lib.sh", 1, r"PULLGATE_INSTANCE:-sealtap-host"),
        ("work folder of the host instance", "contrib/pullgate/host-lib.sh", 1, r"^NKH_WORK="),
        ("lock that both instances share: the name must change in both at once",
         "contrib/pullgate/sealtap-broker.toml.in", 1, r"/run/sealtap-broker-apply\.lock"),
        ("the same lock", "contrib/pullgate/sealtap-host.toml.in", 1, r"/run/sealtap-broker-apply\.lock"),
        ("a new host: it looks only for the new config, state, unit and program, so a host with a nodkey broker counts"
         " as new; it must refuse on /etc/nodkey, /var/lib/nodkey, the old unit and the old program too",
         "contrib/pullgate/setup.sh", 5,
         r"^\tfor f in \"\$NKP_ETC/broker\.toml\"|^\tstate=\$\(nkh_broker_state\) |^\tif nkh_absent && f=|"
         r"^if nkh_absent; then$|^\t\tif f=\$\(old_broker_file\)"),
        ("the same: a host without the new program", "contrib/pullgate/host-lib.sh", 1, r"^nkh_absent\(\) "),
        ("path rule for known_hosts: a moved broker.toml names the old folder", "contrib/pullgate/setup.sh", 1,
         r"\[ \"\$kh\" = \"\$NKP_ETC/known_hosts\" \]"),
        ("record of pullgate: the repository and the file name of the recipe", "contrib/pullgate/host-lib.sh", 1,
         r"r\.get\(\"repo\"\) == "),
        ("the journal has the lines of both units: the texts with journalctl -u sealtap", "cmd/sealtap/audit.go", 1,
         r"journalctl -u sealtap"),
        ("the same", "cmd/sealtap/setup.go", 1, r"journalctl -u sealtap -o cat"),
        ("the same: the error when the journal has no anchor", "internal/audit/verify.go", 1,
         r"the journal has no anchor of this log before"),
        ("program: install.sh next to an installed nodkey; versions before 0.16.0", "install.sh", 3,
         r"^\ttarget=\$bin_dir/sealtap$|^repo=|^cert_identity="),
        ("the update replaces only a file with the new name", "cmd/sealtap/update.go", 1, r"filepath\.Base\(path\) != "),
        ("program: the role finds only the new one", "contrib/ansible/roles/sealtap/tasks/installed.yml", 1,
         r"path: /usr/local/bin/sealtap$"),
        ("state folder of the role: a mark of the old role is not seen",
         "contrib/ansible/roles/sealtap/tasks/restart-due.yml", 1, r"path: /var/lib/sealtap-ansible$"),
        ("the old nodkey-ssh-agent.service: read, stopped and removed when the account changes or goes",
         "contrib/ansible/roles/sealtap/tasks/agent.yml", 3,
         r"src: /etc/systemd/user/sealtap-ssh-agent\.service$|systemctl --user stop sealtap-ssh-agent\.service$|"
         r"^- name: Remove the user unit$"),
        ("a loaded firewall table inet nodkey is not found", "internal/setup/firewall.go", 2, r"\"inet\", \"sealtap\""),
        ("the same", "internal/setup/firewall_linux.go", 1, r"\"inet\", \"sealtap\""),
        ("folders, unit and user of the broker host", "internal/setup/setup.go", 4,
         r"^\t(?:etcDir|stateDir|userName|binaryPath) +="),
        ("unit of the broker host", "internal/doctor/broker.go", 1, r"^const Unit ="),
        ("host.yml: an old key nodkey_* gets \"unknown key\"; the error must name the new key",
         "contrib/ansible/check-data", 1, r"^COMMON = "),
    ]),
    ("Handwork 2: texts for another version. A side up to 0.15.x has no sealtap update, only nodkey update,"
     " which cannot install 0.16.0:", [
        ("log and notice of the broker about a client", "internal/broker/version.go", 9, r"^\t\t(?:return|\t).*sealtap"),
        ("security notice of the broker about a client", "internal/broker/security.go", 2,
         r"claimed\.String\(\) \+$|run there as root: sealtap update"),
        ("warning of the client about the broker, or about itself", "internal/client/version.go", 4,
         r"run (?:sealtap update|\"sealtap update\") as root|runs an older sealtap that"),
        ("fix lines of sealtap doctor", "internal/doctor/client.go", 3, r"run sealtap update as root"),
        ("the broker is older than revoke --all", "cmd/sealtap/revokeall.go", 1, r"the broker is older than"),
        ("notice about a newer release: the clients may be older ones", "internal/release/check.go", 2,
         r"run sealtap update as root"),
        ("line of sealtap version about a newer release", "cmd/sealtap/version.go", 2, r"run sealtap update as root"),
        ("question of the host instance: the installed A may be a nodkey", "contrib/pullgate/host-summary.sh", 7,
         r"sealtap \$inst"),
        ("setup of the recipe: the installed one may be a nodkey, with files of the old name",
         "contrib/pullgate/setup.sh", 5, r"sealtap \$inst is installed"),
        ("the role on a broker that still runs the old program", "contrib/ansible/roles/sealtap/tasks/main.yml", 1,
         r"the broker does not run /usr/local/bin/sealtap"),
        ("copies of these texts", "DESIGN.md", 7, r"(?:older|newer) than sealtap 0\.|sends no version runs nodkey|"
                                               r"sends none runs nodkey"),
        ("copies of these texts", "docs/setup.md", 3, r"older than sealtap 0\.|^nodkey 0\.1 sends no version"),
        ("take over a host with an older one", "docs/setup.md", 1, r"^#### Take over a host with an older sealtap"),
    ]),
    ("Handwork 3: docs, checks and CI jobs:", [
        ("a hand-written section \"Updating from 0.15.0\"; the title of the pull request needs !",
         "docs/updating.md", 1, r"^Older releases listed it as a normal feature"),
        ("example versions that have only files of the old name", "docs/setup.md", 2, r"^ *VERSION=0\.2\.0$"),
        ("the same, and what is said about 0.1.0", "docs/releasing.md", 5,
         r"^VERSION=0\.1\.0$|version=0\.7\.0|facts\.sh 0\.14\.0|as `sealtap 0\.1\.0`"),
        ("the same", "contrib/ansible/README.md", 7, r"0\.8\.0"),
        ("the picture: draw the .svg and the .png again", "docs/diagrams/src/who-sees-the-secret.py", 2, r"sealtap"),
        ("two real old releases with the role of today (0.6.0, 0.7.0)", ".github/workflows/ci.yml", 2,
         r"^ +ANSIBLE_TEST_(?:OLD|NEXT):"),
        ("the test of these two releases", "contrib/ansible/test/ci.sh", 5,
         r"git archive \"v\$1\"|/tag-\$(?:old|next)/|next\.sigstore\.json\" \"\$rn_ct"),
        ("needs a published release with the new name", ".github/workflows/ci.yml", 4,
         r"^ +(?:TAKEOVER_NEW|NEW_HOST_VERSION):|^ +if: true$"),
        ("the old side is a nodkey: needs sealtap setup move", ".github/workflows/ci.yml", 2,
         r"^ +old: \[\"0|^ +mode: 0\.12\.0$"),
        ("the test of the takeover: the unit must come from the tag of OLD, then setup move",
         "contrib/pullgate/test/takeover.sh", 4,
         r"^tar -xzf \"\$dist/sealtap_\$\{new\}_ansible|^install .*/etc/systemd/system/nodkey\.service$|"
         r"= \"nodkey \$old\""),
        ("takes over a sealtap 0.8.0 to 0.14.0, which never existed", "contrib_pullgate_takeover_linux_test.go", 5,
         r"^const takeoverOldest =|\"0\.12\.0\"|\"0\.14\.0\"|^\t\t\{\"host\", \"0\.7\.0\""),
        ("the oldest version that the host instance takes over", "contrib/pullgate/host-lib.sh", 1, r"^NKH_OLDEST="),
        ("\"exact requests\" of agent-browser, but the two plugin-run files are changed now: the recorded ones come back"
         " when both plugin types are accepted", "internal/client/testdata/agent-browser-0.38.1/README.md", 1,
         r"exact requests"),
        ("the same", "internal/client/testdata/agent-browser-0.38.1/plugin-run-list.json", 1, r"sealtap\.list"),
        ("the same", "internal/client/testdata/agent-browser-0.38.1/plugin-run-totp.json", 1, r"sealtap\.totp"),
        ("weekly scan of the newest release", ".github/workflows/ci.yml", 2,
         r"--pattern 'sealtap_|tar -xzf \"\$tarball\" -C \"\$out\" sealtap"),
        ("mixed versions: an old binary reads NODKEY_CONFIG and prints \"nodkey X.Y.Z\"", "test/e2e/main_test.go", 1,
         r"^func binVersion\("),
        ("the line that the Release check looks for", ".github/workflows/release-check.yml", 1, r"next broker: "),
        ("the update from 0.15.x fails here on purpose: a person decides", "scripts/release-check/update-path.sh", 1,
         r"expects \$was"),
    ]),
]

# --- The program. ------------------------------------------------------------


def stop(*lines):
    print("rename.py: " + "\n".join(str(line) for line in lines) + "\n(exit 1)", file=sys.stderr)
    sys.exit(1)


def run(*args):
    done = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode != 0:
        stop("%s failed: %s" % (" ".join(args[:3]), done.stderr.decode(errors="replace").strip()))
    return done.stdout.decode()


def listed():
    """The files of the checkout, but not this folder."""
    names = [n for n in run("git", "ls-files", "-z").split("\0") if n and not n.startswith(SELF)]
    for name in names:
        if os.path.islink(name) or not os.path.isfile(name):
            stop("%s is not a plain file; teach this script what to do with it" % name)
    return names


def read(names):
    """The texts of the files, and the files that are not text."""
    texts, binary = {}, set()
    for name in names:
        with open(name, "rb") as f:
            data = f.read()
        try:
            if b"\0" in data:
                raise UnicodeDecodeError("utf-8", b"", 0, 1, "it has a zero byte")
            texts[name] = data.decode()
        except UnicodeDecodeError:
            binary.add(name)
    return texts, binary


def line_of(text, at):
    return text.count("\n", 0, at) + 1


def show(path, text, at):
    start = text.rfind("\n", 0, at) + 1
    end = text.find("\n", at)
    line = text[start:end if end >= 0 else len(text)].strip()
    return "  %s:%d: %s" % (path, line_of(text, at), line if len(line) <= 160 else line[:160] + "...")


def inside(spans, at):
    return any(a <= at < b for a, b in spans)


def explain(rules, texts, name):
    """For each file, the parts that the rules know. It stops when a rule
    does not find what it expects."""
    known, missing = {}, []
    for rule in rules:
        for path in rule.expect:
            if path not in texts:
                missing.append("  there is no file %s: %s" % (path, rule.reason))
            elif not rule.spans(path, texts[path]):
                missing.append("  not in %s: %s\n    %s" % (path, rule.reason, rule.pattern.pattern[:160]))
        held = sum(len(OLD.findall(text[a:b])) for path, text in texts.items() if OLD.search(text)
                   for a, b in rule.spans(path, text))
        if rule.expect and held < rule.least:
            missing.append("  only %d old names, want %d or more: %s" % (held, rule.least, rule.reason))
    if missing:
        stop("these entries of %s find less than before; look at what changed, and correct them:" % name, *missing)
    for path, text in texts.items():
        known[path] = [(rule, rule.spans(path, text)) for rule in rules] if OLD.search(text) else []
    return known


def rule_at(known, at):
    for rule, spans in known:
        if inside(spans, at):
            return rule
    return None


def rename_text(path, text, keep, decided, problems):
    """The text with the new names, but for what keep knows."""
    suspects = [(rule, rule.spans(path, text)) for rule in SUSPECT]
    name_at = len("github.com/code6x/")
    modules = {m.start() + name_at for m in MODULE.finditer(text)}
    addresses = {m.start() + name_at for m in ADDRESS.finditer(text)}
    out, last = [], 0
    for m in OLD.finditer(text):
        at = m.start()
        if rule_at(keep, at):
            continue
        rule, suspect = rule_at(decided, at), rule_at(suspects, at)
        if m.group() not in NAMES:
            problems.append((path, text, at, "the name in an unknown form"))
        elif suspect and not rule:
            problems.append((path, text, at, suspect.reason))
        elif text.endswith("github.com/code6x/", 0, at) and at not in modules | addresses:
            problems.append((path, text, at, "the Go module, or the address of the repository?"))
        if rule:
            rule.hits += 1
        start, new = (at - name_at, NEW_MODULE) if at in modules else (at, NAMES.get(m.group()) or "")
        out += [text[last:start], new]
        last = m.end()
    return "".join(out) + text[last:]


def new_path(path):
    return OLD.sub(lambda m: NAMES.get(m.group(), m.group()), path)


def last_check(texts, others=()):
    """Every old name that is left must be in KEEP or come from PATCHES. It
    returns the lines of the report."""
    rules = [Rule(rule.reason, "", [new_path(p) for p in rule.expect], rule.least) for rule in KEEP + ADDED]
    for new, rule in zip(rules, KEEP + ADDED):
        new.pattern, new.only = rule.pattern, rule.only
    known = explain(rules, texts, "KEEP or ADDED")
    unknown = ["  the path " + p for p in sorted([*texts, *others]) if OLD.search(p)]
    total = 0
    for path, text in texts.items():
        for m in OLD.finditer(text):
            total += 1
            rule = rule_at(known[path], m.start())
            if rule:
                rule.hits += 1
            else:
                unknown.append(show(path, text, m.start()))
    if unknown:
        stop("the last check found an old name that no list explains:", *unknown)
    return ["", "Left on purpose: %d times the old name, each one in a list:" % total,
            *["%6d  %s" % (rule.hits, rule.reason) for rule in rules]]


def handwork(texts):
    """The lines of the list of the handwork."""
    missing, out = [], []
    for title, entries in HANDWORK:
        out += ["", title]
        for note, path, count, pattern in entries:
            found = [str(line_of(texts[path], m.start())) for m in re.finditer(pattern, texts.get(path, ""), re.M)]
            if len(found) != count:
                missing.append("  %d places in %s, want %d: %s\n    %s" % (len(found), path, count, note, pattern))
            out.append("  %s:%s  %s" % (path, ",".join(found), note))
    if missing:
        stop("these entries of HANDWORK find other places than before; look at them, and correct the list:", *missing)
    return out


def check_release(before_release):
    """0.15.x must be the newest release: its row in facts.sh, its changelog
    and its sections in docs/updating.md keep the old name."""
    with open(MANIFEST) as f:
        version = json.load(f)["."]
    if re.fullmatch(r"0\.15\.[0-9]+", version):
        return
    if before_release and re.fullmatch(r"0\.(?:[0-9]|1[0-4])\.[0-9]+", version):
        print("rename.py: WARNING: a trial. %s says %s, so the release 0.15.0 is not out. Do not commit this result: "
              "a rename before that release puts the new name on 0.15.0." % (MANIFEST, version), file=sys.stderr)
        return
    stop("%s says %s, not 0.15.x. 0.15.x is the last release with the old name, and the lists of this script expect it."
         % (MANIFEST, version),
         "For an older version: merge the release pull request of 0.15.0 first, then start from the new main; "
         "--before-release is only for a trial.",
         "For a newer version: check the versions 0.15 and 0.16.0 in this script first.")


def main(args):
    if args not in ([], ["--check"], ["--before-release"]):
        print("rename.py: give no arguments, or only --check, or only --before-release (exit 64)", file=sys.stderr)
        sys.exit(64)
    top = run("git", "rev-parse", "--show-toplevel").strip()
    if not os.path.isfile("go.mod") or os.path.realpath(top) != os.getcwd():
        stop("run it at the root of the checkout: python3 -I tools/rename/rename.py")
    with open("go.mod") as f:
        module = f.readline().strip()
    if args == ["--check"]:
        if module != "module " + NEW_MODULE:
            stop("this checkout is not renamed; go.mod says: " + module)
        texts, binary = read(listed())
        print("\n".join(last_check(texts, binary) + handwork(texts)))
        return
    if module != "module " + OLD_MODULE:
        stop("this checkout is not one to rename; go.mod says: " + module)

    # 1. The checkout.
    # An ignored file with the old name, such as a build, would stay behind.
    # In the folder of this script, no other file may be there at all.
    status = run("git", "status", "--porcelain", "-z", "--ignored", "--untracked-files=all").split("\0")
    changed = [line for line in status if line and (line[:2] != "!!" or OLD.search(line[3:]) or SELF in line)]
    if changed:
        stop("the checkout is not clean; take a fresh clone of a commit that has this script", *changed)
    own = [name for name in run("git", "ls-files", "-z", SELF).split("\0") if name]
    if own != SELF_FILES:
        stop("%s must have only its two files; look at the others, and remove them:" % SELF,
             *["  " + name for name in sorted(set(own) ^ set(SELF_FILES))])
    check_release(args == ["--before-release"])
    gofmt = shutil.which("gofmt") or shutil.which(os.path.expanduser("~/.local/go/bin/gofmt"))
    if not gofmt:
        stop("there is no gofmt; add the bin folder of Go to PATH")
    names = listed()
    texts, binary = read(names)
    if binary != BINARY:
        stop("the files that are not text changed; look at them for the old name, and correct BINARY:",
             *["  " + path for path in sorted(binary ^ BINARY)])
    path, title = ALREADY
    if texts.get(path, "").count(title) != 1:
        stop("%s does not have this title once; correct ALREADY: %s" % ALREADY)
    already = [p for p, text in texts.items()
               if re.search("sealtap", p + (text.replace(title, "") if p == path else text), re.I)]
    if already:
        stop("these files have the new name already; decide what this script does with them:",
             *["  " + path for path in already])
    gofiles = [p for p in texts if p.endswith(".go")]
    if run(gofmt, "-l", *gofiles):
        stop("gofmt changes files of this commit; format them first")
    for path, part in WIRE_TESTS:
        if part not in texts.get(path, ""):
            stop("%s does not have %s: the test that pins an old name is gone, or writes it in one part" %
                 (path, part))
    hidden = {path for path, text in texts.items() if HIDDEN.search(text)}
    if hidden != set(HIDDEN_KNOWN):
        stop("the files with the name in another form changed; look at them, and correct HIDDEN_KNOWN and PATCHES:",
             *["  " + path for path in sorted(hidden ^ set(HIDDEN_KNOWN))])

    # 2. The new texts and paths, in memory.
    keep = explain(KEEP, texts, "KEEP")
    decided = explain(DECIDED, texts, "DECIDED")
    problems, tree = [], {}
    for path, text in texts.items():
        tree[new_path(path)] = rename_text(path, text, keep[path], decided[path], problems)
    if problems:
        stop("these places may be an exception; add each to KEEP or to DECIDED, with the reason:",
             *["%s\n      looks like: %s" % (show(p, t, at), what) for p, t, at, what in problems])
    if len(tree) != len(texts):
        stop("two files would have the same path after the rename")
    for path, _ in WIRE_TESTS:
        if HIDDEN_KNOWN.get(path) != MIXED and tree[path].replace(NEW_MODULE, OLD_MODULE) != texts[path]:
            stop("this script would change more than an import in %s; look at it" % path)
    before = {new_path(p): text for p, text in texts.items()}
    for path, function in PATCHES:
        if path not in tree:
            stop("there is no file %s; correct PATCHES" % path)
        tree[path] = function(path, before[path], tree[path], tree)

    last_check(tree)
    handwork(tree)

    # 3. The files. Nothing was changed up to here.
    for path in names:
        new = new_path(path)
        if new != path:
            os.makedirs(os.path.dirname(new) or ".", exist_ok=True)
            run("git", "mv", path, new)
        if path in texts and tree[new] != texts[path]:
            with open(new, "wb") as f:
                f.write(tree[new].encode())
    # git mv leaves the old folders behind, empty.
    for path in names:
        folder = os.path.dirname(path)
        while OLD.search(folder) and os.path.isdir(folder) and not os.listdir(folder):
            os.rmdir(folder)
            folder = os.path.dirname(folder)
    run(gofmt, "-w", *[new_path(p) for p in gofiles])

    # 4. The last check, over what is on the disk now.
    moved = sum(new_path(p) != p for p in names)
    print("Renamed: %d files changed, %d of them moved." % (sum(before[p] != tree[p] for p in tree), moved))
    print("\nLooked like an exception, and got the new name:")
    for rule in DECIDED:
        print("%6d  %s" % (rule.hits, rule.reason))
    texts, binary = read(listed())
    print("\n".join(last_check(texts, binary) + handwork(texts)))


if __name__ == "__main__":
    main(sys.argv[1:])
