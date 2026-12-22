import json
from pathlib import Path
import unittest

from reviewer import analyze_diff, main


FIXTURE_DIFF = Path(__file__).parent / "sample_staged.diff"


class PreCommitReviewerTest(unittest.TestCase):
    def test_detects_hardcoded_secret_and_debug_in_sample_diff(self) -> None:
        diff_text = FIXTURE_DIFF.read_text(encoding="utf-8")
        report = analyze_diff(diff_text)

        self.assertEqual(report.status, "BLOCKED")
        rules = {finding.rule for finding in report.findings}
        self.assertIn("hardcoded-secret", rules)
        self.assertIn("debug-statement", rules)
        self.assertIn("missing-tests", rules)

        secret_finding = next(f for f in report.findings if f.rule == "hardcoded-secret")
        self.assertEqual(secret_finding.file, "src/services/webhook_client.py")
        self.assertEqual(secret_finding.severity, "CRITICAL")

    def test_ignores_removed_lines_when_checking_secrets_or_debug(self) -> None:
        diff_text = "\n".join(
            [
                "diff --git a/src/config.py b/src/config.py",
                "--- a/src/config.py",
                "+++ b/src/config.py",
                "@@ -1,3 +1,3 @@",
                '-api_secret = "old_hardcoded_secret_value"',
                '-console.log("old debug")',
                "+api_secret = os.environ['API_SECRET']",
                "diff --git a/tests/test_config.py b/tests/test_config.py",
                "--- a/tests/test_config.py",
                "+++ b/tests/test_config.py",
                "@@ -1,1 +1,2 @@",
                "+def test_uses_env(): assert True",
            ]
        )
        report = analyze_diff(diff_text)
        self.assertEqual(report.status, "PASS")
        self.assertEqual(report.findings, [])

    def test_detects_runtime_constructed_token_prefix(self) -> None:
        fake_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        diff_text = "\n".join(
            [
                "diff --git a/src/sync.py b/src/sync.py",
                "--- a/src/sync.py",
                "+++ b/src/sync.py",
                "@@ -1,1 +1,2 @@",
                f'+TOKEN = "{fake_token}"',
            ]
        )
        report = analyze_diff(diff_text)
        self.assertEqual(report.status, "BLOCKED")
        self.assertTrue(any(f.rule == "hardcoded-secret" for f in report.findings))

    def test_warns_on_large_diff_above_threshold(self) -> None:
        added_rows = [f"+line_{i} = {i}" for i in range(12)]
        diff_text = "\n".join(
            [
                "diff --git a/src/mapper.py b/src/mapper.py",
                "--- a/src/mapper.py",
                "+++ b/src/mapper.py",
                "@@ -1,1 +1,12 @@",
                *added_rows,
                "diff --git a/tests/test_mapper.py b/tests/test_mapper.py",
                "--- a/tests/test_mapper.py",
                "+++ b/tests/test_mapper.py",
                "@@ -1,1 +1,2 @@",
                "+def test_ok(): pass",
            ]
        )
        report = analyze_diff(diff_text, large_file_threshold=10)
        self.assertEqual(report.status, "WARN")
        self.assertTrue(any(f.rule == "large-diff" for f in report.findings))

    def test_detects_merge_conflict_markers(self) -> None:
        diff_text = "\n".join(
            [
                "diff --git a/app.py b/app.py",
                "--- a/app.py",
                "+++ b/app.py",
                "@@ -1,1 +1,3 @@",
                "+<<<<<<< HEAD",
                "+value = 1",
                "+>>>>>>> main",
            ]
        )
        report = analyze_diff(diff_text)
        self.assertEqual(report.status, "BLOCKED")
        self.assertTrue(any(f.rule == "conflict-marker" for f in report.findings))

    def test_cli_json_output_and_exit_code(self) -> None:
        exit_code = main(["--diff", str(FIXTURE_DIFF), "--format", "json"])
        self.assertEqual(exit_code, 2)

        report = analyze_diff(FIXTURE_DIFF.read_text(encoding="utf-8"))
        payload = json.dumps([item["label"] for item in report.checklist], ensure_ascii=False)
        self.assertIn("credencial", payload)


if __name__ == "__main__":
    unittest.main()
