import importlib.util
import io
import json
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("release-checklist.py")
SPEC = importlib.util.spec_from_file_location("checklist", SCRIPT)
checklist = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checklist)

OLD = "a" * 40
NEW = "b" * 40
URL = "https://github.com/example/project/actions/runs/123"
REPO = "example/project"
ATTEMPT = 2


def result_for(head):
    return {
        "candidate": {"commit": head, "branch": checklist.BRANCH},
        "run": URL,
        "attempt": ATTEMPT,
        "checks": [
            {"check": name, "result": "pass"}
            for _, names in checklist.CHECKS for name in names
        ] + [{"check": checklist.TIMING, "result": "report"}],
    }


class ChecklistTest(unittest.TestCase):
    def setUp(self):
        config = json.loads((SCRIPT.parents[1] / "release-please-config.json").read_text())
        self.footer = config["pull-request-footer"]

    def test_footer_matches_empty_checklist(self):
        self.assertEqual(self.footer, checklist.render(None, {}, None)[0])

    def test_new_candidate_clears_all_boxes_and_keeps_other_text(self):
        result = result_for(OLD)
        old, ready = checklist.update_body(self.footer, OLD, URL, ATTEMPT, result)
        self.assertTrue(ready)
        self.assertEqual(old.count("[x]"), 8)
        self.assertIn(f"Timing report: [view run]({URL})", old)
        old = old.replace("- [ ] Owner:", "- [x] Owner:").replace(
            "- [ ] Draft verification", "- [x] Draft verification"
        )
        same, ready = checklist.update_body(old, OLD, URL, ATTEMPT, result)
        self.assertTrue(ready)
        self.assertIn("- [x] Owner:", same)
        updated, ready = checklist.update_body(
            f"Changelog\r\n\r\n{old}\r\nOther notes", NEW, None, None, result
        )
        self.assertFalse(ready)
        self.assertEqual(updated, "Changelog\r\n\r\n" +
                         self.footer.replace("awaiting results", f"`{NEW}`", 1) +
                         "\r\nOther notes")

    def test_new_attempt_on_same_commit_clears_owner_approval(self):
        result = result_for(OLD)
        old, _ = checklist.update_body(self.footer, OLD, URL, ATTEMPT, result)
        old = old.replace("- [ ] Owner:", "- [x] Owner:")
        rerun = dict(result, attempt=ATTEMPT + 1)
        updated, ready = checklist.update_body(old, OLD, URL, ATTEMPT + 1, rerun)
        self.assertTrue(ready)
        self.assertIn(f"attempt {ATTEMPT + 1}", updated)
        self.assertIn("- [ ] Owner:", updated)

    def test_run_not_completed_gives_no_evidence(self):
        for status in ("queued", "in_progress"):
            with self.subTest(status=status):
                run = {"id": 123, "run_attempt": ATTEMPT, "head_sha": OLD,
                       "head_branch": checklist.BRANCH, "event": "workflow_dispatch",
                       "head_repository": {"full_name": REPO}, "status": status,
                       "conclusion": None}
                with patch.object(checklist, "api", return_value={"workflow_runs": [run]}):
                    self.assertEqual(checklist.evidence(REPO, OLD), (None, None, None, False))

    def test_candidate_rejects_other_pull_requests(self):
        def pr(**change):
            base = {"state": "open", "user": {"login": checklist.BOT},
                    "base": {"ref": "main", "repo": {"full_name": REPO}},
                    "head": {"ref": checklist.BRANCH, "repo": {"full_name": REPO}}}
            base.update(change)
            return base
        self.assertTrue(checklist.candidate(pr(), REPO))
        for change in ({"state": "closed"}, {"user": {"login": "someone"}},
                       {"head": {"ref": checklist.BRANCH, "repo": {"full_name": "fork/project"}}},
                       {"head": {"ref": "other", "repo": {"full_name": REPO}}},
                       {"base": {"ref": "dev", "repo": {"full_name": REPO}}}):
            with self.subTest(change=change):
                self.assertFalse(checklist.candidate(pr(**change), REPO))

    def test_failed_or_missing_mix_blocks_readiness(self):
        for state in ("fail", None):
            with self.subTest(state=state):
                result = result_for(OLD)
                mixes = checklist.CHECKS[5][1]
                item = next(item for item in result["checks"] if item["check"] == mixes[0])
                if state:
                    item["result"] = state
                else:
                    result["checks"].remove(item)
                updated, ready = checklist.update_body(self.footer, OLD, URL, ATTEMPT, result)
                self.assertFalse(ready)
                self.assertIn(f"- [ ] 6. Mixed versions ([run]({URL}))", updated)
                self.assertEqual(updated.count("[x]"), 7)

    def test_stale_attempt_wrong_head_and_duplicate_results_are_rejected(self):
        result = result_for(OLD)
        duplicate = result_for(NEW)
        duplicate["checks"].append(duplicate["checks"][0])
        for head, attempt, data in ((NEW, ATTEMPT, result), (OLD, ATTEMPT + 1, result),
                                    (NEW, ATTEMPT, duplicate)):
            updated, ready = checklist.update_body(self.footer, head, URL, attempt, data)
            self.assertFalse(ready)
            self.assertNotIn("[x]", updated)

    def test_bad_markers_are_rejected(self):
        for body in (self.footer + checklist.START, checklist.END + checklist.START):
            with self.assertRaises(ValueError):
                checklist.update_body(body, NEW, None, None, None)

    def test_zip_is_only_read_as_a_result_file(self):
        for name in ("release-check.json", "../release-check.json"):
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as zipped:
                zipped.writestr(name, json.dumps(result_for(NEW)))
            if name == "release-check.json":
                self.assertEqual(checklist.read_result(archive.getvalue()), result_for(NEW))
            else:
                with self.assertRaises(ValueError):
                    checklist.read_result(archive.getvalue())

    def test_refresh_rereads_body_and_sets_status_on_current_candidate(self):
        branch = {"repo": {"full_name": REPO}}
        pr = {"head": dict(branch, ref=checklist.BRANCH, sha=NEW),
              "base": dict(branch, ref="main"), "user": {"login": checklist.BOT},
              "number": 123, "state": "open", "body": "Original\n" + self.footer}
        edited = dict(pr, body="Edited\n" + self.footer)
        updated = dict(edited, body=checklist.update_body(
            edited["body"], NEW, URL, ATTEMPT, result_for(NEW)
        )[0])
        for succeeded, expected_status in ((True, "success"), (False, "failure")):
            with self.subTest(succeeded=succeeded), patch.object(
                checklist, "api", side_effect=[
                    [pr], pr, [{"filename": "CHANGELOG.md", "status": "modified"}],
                    edited, {}, updated, {},
                ],
            ) as api, patch.object(
                checklist, "evidence", return_value=(URL, ATTEMPT, result_for(NEW), succeeded)
            ):
                checklist.refresh(REPO)
                api.assert_any_call(f"repos/{REPO}/pulls/123", "PATCH", {"body": updated["body"]})
                path, method, status = api.call_args.args
                self.assertEqual((path, method), (f"repos/{REPO}/statuses/{NEW}", "POST"))
                self.assertEqual(status["state"], expected_status)


if __name__ == "__main__":
    unittest.main()
