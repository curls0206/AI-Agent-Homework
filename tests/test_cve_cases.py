"""The real CVE cases under ``cases/``: they must load, commit cleanly and stay unleaked."""
# 測試 cases/ 底下的真實 CVE 案例資料是否完整、乾淨：有程式碼、驗證資產與情境檔，情境檔沒有本機路徑與修補提示。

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


# CVE 案例資料的檢查
class CveCaseTests(unittest.TestCase):
    # 每個案例都有存放漏洞程式的 repo、驗證資產（harness）與情境檔（scenario）
    def test_there_are_real_cases_with_repo_harness_and_scenario(self) -> None:
        names = cve_case_names()
        self.assertGreaterEqual(len(names), 10)
        for name in names:
            with self.subTest(name):
                self.assertTrue((CASES_DIR / name / "repo").is_dir())
                self.assertTrue((CASES_DIR / name / "harness" / "poc.py").is_file())

    # 保存的情境檔不含本機絕對路徑，也不含「怎麼修」的提示（不洩題）
    def test_stored_scenarios_hold_no_local_paths_and_no_fix_hints(self) -> None:
        for name in cve_case_names():
            raw = (CASES_DIR / name / "scenario.json").read_text(encoding="utf-8")
            payload = json.loads(raw)
            with self.subTest(name):
                self.assertNotIn("Users", raw)
                self.assertTrue(payload["task"]["cve_id"].startswith("CVE-"))
                self.assertEqual(payload["candidates"], [])
                # No location at all is fine: the Agent then localizes the flaw itself.
                for location in payload["locations"]:
                    rationale = location["rationale"].lower()
                    self.assertFalse([w for w in HOW_WORDS if w in rationale], rationale)

    # 每個案例都有回歸測試與 PoC
    def test_every_case_has_regression_tests_and_a_poc(self) -> None:
        """Without regression tests a patch that breaks the code could still be verified."""

        for name in cve_case_names():
            plan = json.loads((CASES_DIR / name / "scenario.json").read_text(encoding="utf-8"))["plan"]
            with self.subTest(name):
                self.assertTrue(plan["test_commands"])
                self.assertIsNotNone(plan["poc_command"])

    # 原始碼一律用 LF 換行，否則在 Windows 上產生的 diff 會套用失敗
    def test_sources_use_lf_line_endings(self) -> None:
        """CRLF sources make every model diff fail with patch_check_failed (seen in a pilot)."""

        for name in cve_case_names():
            scenario = json.loads((CASES_DIR / name / "scenario.json").read_text(encoding="utf-8"))
            for location in scenario["locations"]:
                target = CASES_DIR / name / "repo" / location["file_path"]
                with self.subTest(name):
                    self.assertNotIn(b"\r\n", target.read_bytes())

    # 建立案例時會提交基準 commit，並固定驗證資產的雜湊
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

    # 不存在的案例名稱要被拒絕
    def test_unknown_case_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            write_cve_case("no-such-case", Path(tmp))


if __name__ == "__main__":
    unittest.main()
