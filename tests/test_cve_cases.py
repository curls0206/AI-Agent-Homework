"""The real CVE cases under ``cases/``: they must load, commit cleanly and stay unleaked."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from vulnrepair.cve_cases import CASES_DIR, cve_case_names, write_cve_case
from vulnrepair.harness import compute_harness_digest

# Words that would turn a WHERE-level location into a HOW-level hint.
HOW_WORDS = ("should validate", "should reject", "fix should", "must be escaped", "use a parameter")


class CveCaseTests(unittest.TestCase):
    def test_there_are_real_cases_with_repo_harness_and_scenario(self) -> None:
        names = cve_case_names()
        self.assertGreaterEqual(len(names), 5)
        for name in names:
            with self.subTest(name):
                self.assertTrue((CASES_DIR / name / "repo").is_dir())
                self.assertTrue((CASES_DIR / name / "harness" / "poc.py").is_file())

    def test_stored_scenarios_hold_no_local_paths_and_no_fix_hints(self) -> None:
        for name in cve_case_names():
            raw = (CASES_DIR / name / "scenario.json").read_text(encoding="utf-8")
            payload = json.loads(raw)
            with self.subTest(name):
                self.assertNotIn("Users", raw)
                self.assertTrue(payload["task"]["cve_id"].startswith("CVE-"))
                self.assertEqual(len(payload["locations"]), 1)
                self.assertEqual(payload["candidates"], [])
                rationale = payload["locations"][0]["rationale"].lower()
                self.assertFalse([w for w in HOW_WORDS if w in rationale], rationale)

    def test_sources_use_lf_line_endings(self) -> None:
        """CRLF sources make every model diff fail with patch_check_failed (seen in a pilot)."""

        for name in cve_case_names():
            scenario = json.loads((CASES_DIR / name / "scenario.json").read_text(encoding="utf-8"))
            target = CASES_DIR / name / "repo" / scenario["locations"][0]["file_path"]
            with self.subTest(name):
                self.assertNotIn(b"\r\n", target.read_bytes())

    def test_write_case_commits_a_baseline_and_fixes_the_harness_digest(self) -> None:
        name = cve_case_names()[0]
        with tempfile.TemporaryDirectory() as tmp:
            scenario_path = write_cve_case(name, Path(tmp))
            payload = json.loads(scenario_path.read_text(encoding="utf-8"))
            repo = Path(payload["task"]["repo_path"])
            harness = Path(payload["plan"]["harness"]["root"])
            self.assertEqual(
                payload["plan"]["harness"]["digest_sha256"], compute_harness_digest(harness)
            )
            status = subprocess.run(
                ("git", "status", "--porcelain"), cwd=repo, capture_output=True, text=True, check=True
            )
            self.assertEqual(status.stdout.strip(), "")
            with self.assertRaises(ValueError):
                write_cve_case(name, Path(tmp))

    def test_unknown_case_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            write_cve_case("no-such-case", Path(tmp))


if __name__ == "__main__":
    unittest.main()
