"""Refresh the release PR from GitHub metadata and the release-check result."""
import io
import json
import os
import re
import subprocess
import sys
import zipfile
import zlib
from urllib.parse import urlencode

BRANCH = "release-please--branches--main"
BOT = "code6x-release[bot]"
START = "<!-- release-checklist:start -->"
END = "<!-- release-checklist:end -->"
OWNER = "Owner: release approved"
CHECKS = (
    ("Reproducible build", ("1 build",)),
    ("Previous releases (N-1 and N-2)", ("2 N-1 and N-2",)),
    ("Update path", ("3 update path",)),
    ("Config compatibility", ("4 configs",)),
    ("Audit log and state", ("5 audit log N-1 then candidate",)),
    ("Mixed versions", (
        "6 candidate broker, candidate client",
        "6 N-1 broker, candidate client",
        "6 candidate broker, N-1 client",
    )),
    ("Stress tests", ("7 stress",)),
    ("Changelog", ("8 changelog",)),
)
TIMING = "9 timing report"
MAX_RESULT = 1024 * 1024


class ChecklistError(ValueError):
    """An error with a message that this script wrote, safe to print."""


def gh_api(path, method="GET", data=None):
    args = ["gh", "api", "--method", method, path]
    if data is not None:
        args += ["--input", "-"]
    return subprocess.run(
        args, input=None if data is None else json.dumps(data).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=30,
    ).stdout


def api(path, method="GET", data=None):
    return json.loads(gh_api(path, method, data))


def read_result(archive):
    # Read a single bounded member in memory. Never unpack files to disk.
    if len(archive) > MAX_RESULT:
        raise ChecklistError("archive too large")
    with zipfile.ZipFile(io.BytesIO(archive)) as result_zip:
        entries = result_zip.infolist()
        if (len(entries) != 1 or entries[0].filename != "release-check.json"
                or entries[0].file_size > MAX_RESULT):
            raise ChecklistError("unexpected archive contents")
        return json.loads(result_zip.read(entries[0]))


def check_results(head, run_url, attempt, result):
    if (not isinstance(result, dict)
            or result.get("run") != run_url
            or result.get("attempt") != attempt
            or not isinstance(result.get("candidate"), dict)
            or result["candidate"].get("commit") != head
            or result["candidate"].get("branch") != BRANCH
            or not isinstance(result.get("checks"), list)):
        return {}
    checks = {}
    for item in result["checks"]:
        if not isinstance(item, dict):
            return {}
        name, state = item.get("check"), item.get("result")
        if not isinstance(name, str) or name in checks:
            return {}
        checks[name] = state
    return checks


def candidate_line(head, run_url, attempt):
    if not head:
        return "Candidate: awaiting results"
    if not run_url:
        return f"Candidate: `{head}`"
    return f"Candidate: `{head}`, [run]({run_url}) attempt {attempt}"


def render(head, checks, run_url, approved=False, attempt=None):
    lines = [START, "### Release checklist", "", candidate_line(head, run_url, attempt)]
    passed = []
    for number, (label, names) in enumerate(CHECKS, 1):
        passed.append(all(checks.get(name) == "pass" for name in names))
        mark = "x" if passed[-1] else " "
        line = f"- [{mark}] {number}. {label}"
        if run_url:
            line += f" ([run]({run_url}))"
        lines.append(line)
    timing = f"[view run]({run_url})" if checks.get(TIMING) == "report" else "awaiting results"
    lines += ["", f"Timing report: {timing}", "",
              "- [ ] Draft verification (after merge)",
              f"- [{'x' if approved else ' '}] {OWNER}", END]
    return "\n".join(lines), all(passed)


def update_body(body, head, run_url, attempt, result):
    if body.count(START) != 1 or body.count(END) != 1:
        raise ChecklistError("missing or duplicate checklist markers")
    start = body.index(START)
    end = body.index(END)
    if end < start:
        raise ChecklistError("checklist markers out of order")
    previous = body[start:end].splitlines()
    # The owner's approval holds only for the same commit, run and attempt.
    approved = (candidate_line(head, run_url, attempt) in previous
                and f"- [x] {OWNER}" in previous)
    checks = check_results(head, run_url, attempt, result)
    block, ready = render(head, checks, run_url, approved, attempt)
    return body[:start] + block + body[end + len(END):], ready


def candidate(pr, repo):
    return (
        pr["state"] == "open" and pr["user"]["login"] == BOT
        and pr["base"]["ref"] == "main" and pr["base"]["repo"]["full_name"] == repo
        and pr["head"]["ref"] == BRANCH and pr["head"]["repo"]["full_name"] == repo
    )


def evidence(repo, head):
    query = urlencode({"branch": BRANCH, "event": "workflow_dispatch",
                       "head_sha": head, "per_page": 1})
    runs = api(f"repos/{repo}/actions/workflows/release-check.yml/runs?{query}")["workflow_runs"]
    if not runs:
        return None, None, None, False
    run = runs[0]
    if (run["head_sha"] != head or run["head_branch"] != BRANCH
            or run["event"] != "workflow_dispatch" or run["head_repository"]["full_name"] != repo
            or run["status"] != "completed"):
        return None, None, None, False
    run_id, attempt = int(run["id"]), int(run["run_attempt"])
    run_url = f"{os.environ['GITHUB_SERVER_URL']}/{repo}/actions/runs/{run_id}"
    artifacts = api(
        f"repos/{repo}/actions/runs/{run_id}/artifacts?name=release-check-result"
    )["artifacts"]
    if len(artifacts) != 1 or artifacts[0]["expired"] or artifacts[0]["size_in_bytes"] > MAX_RESULT:
        return run_url, attempt, None, False
    artifact_id = int(artifacts[0]["id"])
    try:
        result = read_result(gh_api(f"repos/{repo}/actions/artifacts/{artifact_id}/zip"))
    except (ValueError, RuntimeError, zipfile.BadZipFile, zlib.error,
            subprocess.SubprocessError):
        return run_url, attempt, None, False
    # Failed runs can show individual passes, but cannot make release-ready green.
    return run_url, attempt, result, run["conclusion"] == "success"


def refresh(repo):
    owner = repo.split("/")[0]
    query = urlencode({"state": "open", "base": "main", "head": f"{owner}:{BRANCH}"})
    pulls = api(f"repos/{repo}/pulls?{query}")
    if not pulls:
        return
    if len(pulls) != 1 or not candidate(pulls[0], repo):
        raise ChecklistError("unexpected release pull request")
    path = f"repos/{repo}/pulls/{int(pulls[0]['number'])}"

    # Recompute if release-please moves the branch while we read evidence.
    for _ in range(3):
        pr = api(path)
        if not candidate(pr, repo):
            return
        head = pr["head"]["sha"]
        if not re.fullmatch(r"[a-f0-9]{40}", head):
            raise ChecklistError("invalid candidate SHA")

        body = pr["body"] or ""
        if START not in body and END not in body:
            # Release-please has not generated the footer for this PR yet.
            return

        files = api(f"{path}/files?per_page=3")
        expected = {"CHANGELOG.md", ".release-please-manifest.json"}
        if not files or any(f["filename"] not in expected or f["status"] != "modified" for f in files):
            raise ChecklistError("unexpected files in release pull request")
        run_url, attempt, result, succeeded = evidence(repo, head)
        latest = api(path)
        if not candidate(latest, repo):
            return
        if latest["head"]["sha"] != head:
            continue
        if START not in (latest["body"] or "") and END not in (latest["body"] or ""):
            return
        body, ready = update_body(latest["body"], head, run_url, attempt, result)
        ready = ready and succeeded
        if body != latest["body"]:
            api(path, "PATCH", {"body": body})
        confirmed = api(path)
        if not candidate(confirmed, repo):
            return
        if confirmed["head"]["sha"] != head or confirmed["body"] != body:
            continue

        status = {
            "context": "release-ready",
            "state": "success" if ready else "failure" if run_url else "pending",
            "description": ("All eight release checks passed" if ready
                            else "See the release checklist and run Release check for this commit"),
        }
        if run_url:
            status["target_url"] = run_url
        api(f"repos/{repo}/statuses/{head}", "POST", status)
        return
    raise ChecklistError("release pull request changed during the update")


if __name__ == "__main__":
    try:
        refresh(os.environ["GITHUB_REPOSITORY"])
    except Exception as exc:  # fail closed on any error, with one line
        # Only the type and our own message: no text from the API or the PR.
        reason = str(exc) if isinstance(exc, ChecklistError) else type(exc).__name__
        sys.exit(f"Release checklist could not be refreshed: {reason}. Check the release PR "
                 "footer and the Release check run, then rerun the Release checklist "
                 "workflow; see docs/releasing.md, \"Read the release PR checklist\".")
