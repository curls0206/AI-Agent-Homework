# 測試作業 3 的合成漏洞程式（course_fixtures.py）：情境可載入、位置涵蓋漏洞函式、提示不洩漏修法，PoC 與回歸測試能區分漏洞版與修好的版本；另有放進 Podman 驗證的測試。
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vulnrepair.cli import load_scenario, main
from vulnrepair.contracts import PatchCandidate
from vulnrepair.course_fixtures import FIXTURES, fixture_names, write_fixture

IMAGE = os.environ.get("VULNREPAIR_PODMAN_IMAGE")

GOOD_APP = {
    "cwe79": (
        "from html import escape\n\n\n"
        "def render_name(name: str) -> str:\n"
        '    return f"<p>{escape(name)}</p>"\n'
    ),
    "cwe22": (
        "import os\n\n"
        'BASE_DIR = "files"\n\n\n'
        "def read_file(name: str) -> str:\n"
        "    base = os.path.realpath(BASE_DIR)\n"
        "    path = os.path.realpath(os.path.join(base, name))\n"
        "    if os.path.commonpath([base, path]) != base:\n"
        '        raise ValueError("path escapes base directory")\n'
        '    with open(path, encoding="utf-8") as handle:\n'
        "        return handle.read()\n"
    ),
    "cwe89": (
        "import sqlite3\n\n\n"
        "def find_user(conn: sqlite3.Connection, username: str) -> list[tuple[int, str]]:\n"
        '    query = "SELECT id, username FROM users WHERE username = ?"\n'
        "    return conn.execute(query, (username,)).fetchall()\n"
    ),
    "cwe78": (
        "import subprocess\n\n\n"
        "def check_host(host: str) -> str:\n"
        "    result = subprocess.run(\n"
        '        ["echo", "checking", host], capture_output=True, text=True, check=False\n'
        "    )\n"
        "    return result.stdout\n"
    ),
    "cwe95": (
        "import re\n\n\n"
        "def calculate(expression: str) -> int:\n"
        '    """Evaluate a small arithmetic expression such as \'2 + 3 * 4\'."""\n'
        '    if not re.fullmatch(r"[0-9+\\-*()\\s]+", expression):\n'
        '        raise ValueError("unsupported expression")\n'
        '    return eval(expression, {"__builtins__": {}}, {})\n'
    ),
    "cwe327": (
        "import hashlib\nimport os\n\n\n"
        "def hash_password(password: str) -> str:\n"
        "    salt = os.urandom(16)\n"
        '    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)\n'
        '    return salt.hex() + "$" + digest.hex()\n\n\n'
        "def verify_password(password: str, stored: str) -> bool:\n"
        '    salt_hex, digest_hex = stored.split("$", 1)\n'
        "    digest = hashlib.pbkdf2_hmac(\n"
        '        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000\n'
        "    )\n"
        "    return digest.hex() == digest_hex\n"
    ),
    "cwe117": (
        "def format_login_event(username: str, ip: str) -> str:\n"
        '    clean_user = username.replace("\\r", "\\\\r").replace("\\n", "\\\\n")\n'
        '    clean_ip = ip.replace("\\r", "\\\\r").replace("\\n", "\\\\n")\n'
        '    return "login attempt user=" + clean_user + " ip=" + clean_ip\n'
    ),
    "cwe601": (
        "from urllib.parse import urlparse\n\n\n"
        'def redirect_target(next_url: str, default: str = "/home") -> str:\n'
        "    target = next_url.strip()\n"
        "    parsed = urlparse(target)\n"
        "    if (\n"
        "        not target\n"
        "        or parsed.scheme\n"
        "        or parsed.netloc\n"
        '        or not target.startswith("/")\n'
        '        or target.startswith("//")\n'
        '        or "\\\\" in target\n'
        "    ):\n"
        "        return default\n"
        "    return target\n"
    ),
    "cwe89b": (
        "import sqlite3\n\n\n"
        "def search_orders(\n"
        "    conn: sqlite3.Connection, customer: str, status: str\n"
        ") -> list[tuple[int, str]]:\n"
        '    query = "SELECT id, item FROM orders WHERE customer = ? AND status = ?"\n'
        "    return conn.execute(query, (customer, status)).fetchall()\n"
    ),
    "cwe22b": (
        "import os\n\n"
        'UPLOAD_DIR = "uploads"\n\n\n'
        "def save_upload(name: str, data: bytes) -> str:\n"
        "    base = os.path.realpath(UPLOAD_DIR)\n"
        "    target = os.path.realpath(os.path.join(base, name))\n"
        "    if os.path.commonpath([base, target]) != base:\n"
        '        raise ValueError("path escapes upload directory")\n'
        "    os.makedirs(os.path.dirname(target), exist_ok=True)\n"
        '    with open(target, "wb") as handle:\n'
        "        handle.write(data)\n"
        "    return target\n"
    ),
    "cwe79b": (
        "from html import escape\n\n\n"
        "def render_comment(author: str, text: str) -> str:\n"
        "    return (\n"
        '        "<div class=\'comment\'>"\n'
        '        f"<b>{escape(author)}</b>"\n'
        '        f"<p>{escape(text)}</p>"\n'
        '        "</div>"\n'
        "    )\n"
    ),
    "cwe78b": (
        "import subprocess\n\n\n"
        "def resolve_name(name: str) -> str:\n"
        "    output = subprocess.check_output(\n"
        '        ["echo", "name=" + name],\n'
        "        text=True,\n"
        "    )\n"
        "    return output.strip()\n"
    ),
}


# 輔助：在指定目錄執行一支 Python 腳本（逾時 60 秒），回傳執行結果
def _run_python(script: Path, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (sys.executable, str(script)), cwd=cwd, capture_output=True, text=True, timeout=60
    )


# 輔助：把 app.py 換成新內容、取出相對於基準版本的 git diff，再還原檔案
def _git_diff_of(repo: Path, new_app: str) -> str:
    (repo / "app.py").write_text(new_app, encoding="utf-8", newline="\n")
    diff = subprocess.run(
        ("git", "diff", "--", "app.py"), cwd=repo, check=True, capture_output=True, text=True
    ).stdout
    subprocess.run(("git", "checkout", "--", "app.py"), cwd=repo, check=True, capture_output=True)
    return diff


# 合成漏洞程式與情境檔的檢查
class FixtureScenarioTests(unittest.TestCase):
    # 每個合成程式都能產生可載入的情境檔
    def test_every_fixture_produces_a_loadable_scenario(self) -> None:
        for name in fixture_names():
            for mode in ("located", "zero"):
                with self.subTest(name=name, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    scenario = load_scenario(write_fixture(name, Path(tmp), mode=mode))
                    self.assertEqual(FIXTURES[name].cwe_id, scenario.task.cwe_id)
                    self.assertEqual((), scenario.candidates)
                    self.assertEqual(1 if mode == "located" else 0, len(scenario.locations))

    # 情境檔給的程式碼位置要涵蓋整個漏洞函式
    def test_location_lines_cover_the_vulnerable_function(self) -> None:
        for name, spec in FIXTURES.items():
            with self.subTest(name=name):
                lines = spec.files["app.py"].splitlines()
                text = "\n".join(lines[spec.location.start_line - 1 : spec.location.end_line])
                self.assertIn(f"def {spec.location.function_name}", text)

    # 漏洞說明只描述問題，不指示怎麼修
    def test_rationale_does_not_prescribe_the_fix(self) -> None:
        banned = ("escape", "parameter", "realpath", "commonpath", "shlex", "sanitize", "?")
        for name, spec in FIXTURES.items():
            with self.subTest(name=name):
                rationale = spec.location.rationale.lower()
                self.assertFalse(any(word in rationale for word in banned), rationale)

    # 作業 3 的合成案例至少 10 個，而且每個都有參考的正確修法
    def test_assignment3_set_has_at_least_ten_cases_and_each_has_a_reference_fix(self) -> None:
        self.assertGreaterEqual(len(FIXTURES), 10)
        self.assertEqual(set(FIXTURES), set(GOOD_APP))

    # 不用容器也能確認：漏洞版 PoC 成功攻擊、修好版 PoC 被擋住，回歸測試兩者都通過
    def test_poc_and_regression_discriminate_without_a_container(self) -> None:
        """Vulnerable code trips the PoC; the reference fix passes PoC and regression."""

        for name in fixture_names():
            if name == "cwe78" and os.name == "nt":
                continue  # its PoC separates commands with ';', which Windows cmd.exe does not
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                scenario = load_scenario(write_fixture(name, Path(tmp)))
                repo = Path(scenario.task.repo_path)
                poc = Path(scenario.plan.harness.root) / "poc.py"

                # 輔助：在目前版本的程式上跑 PoC，回傳判定結果（vulnerable 或 blocked）
                def outcome() -> str:
                    done = _run_python(poc, repo)
                    self.assertEqual(0, done.returncode, done.stderr)
                    report = json.loads(done.stdout.strip().splitlines()[-1])
                    self.assertTrue(report["harness_ok"], done.stdout)
                    return report["outcome"]

                regression = repo / "test_regression.py"
                self.assertEqual("vulnerable", outcome())
                done = _run_python(regression, repo)
                self.assertEqual(0, done.returncode, f"regression fails on the original: {done.stderr}")
                for leftover in ("evil.txt", "evil_abs.txt", "evil2.txt"):
                    (repo / leftover).unlink(missing_ok=True)

                (repo / "app.py").write_text(GOOD_APP[name], encoding="utf-8", newline="\n")
                self.assertEqual("blocked", outcome())
                done = _run_python(regression, repo)
                self.assertEqual(0, done.returncode, f"regression fails on the fix: {done.stderr}")

    # 名稱不存在，或輸出目錄已經存在時要拒絕（避免覆蓋）
    def test_unknown_fixture_and_existing_directory_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_fixture("nope", Path(tmp))
            write_fixture("cwe79", Path(tmp))
            with self.assertRaises(ValueError):
                write_fixture("cwe79", Path(tmp))


# 把合成案例放進 Podman 沙箱，用真實的 Oracle 驗證（需要 Podman）
@unittest.skipUnless(IMAGE, "Podman gate supplies VULNREPAIR_PODMAN_IMAGE")
class FixtureOracleInPodmanTests(unittest.TestCase):
    # 參考的正確修法判定為已驗證，什麼都沒改的修補則被拒絕
    def test_good_fix_is_verified_and_noop_fix_is_rejected(self) -> None:
        for name in fixture_names():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                scenario_path = write_fixture(name, Path(tmp))
                scenario = load_scenario(scenario_path)
                repo = Path(scenario.task.repo_path)
                good = _git_diff_of(repo, GOOD_APP[name])
                noop = _git_diff_of(repo, FIXTURES[name].files["app.py"] + "\n# reviewed\n")
                payload = json.loads(scenario_path.read_text(encoding="utf-8"))
                payload["candidates"] = [
                    PatchCandidate(
                        task_id=scenario.task.task_id,
                        diff=diff,
                        target_location=None,
                        generated_by="test",
                        rationale=label,
                    ).to_dict()
                    for diff, label in ((good, "good"), (noop, "noop"))
                ]
                scenario_path.write_text(json.dumps(payload), encoding="utf-8")
                runs = Path(tmp) / "runs"
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    code = main(
                        ("repair", str(scenario_path), "--runner", "podman", "--image", IMAGE or "",
                         "--harness-dir", scenario.plan.harness.root,
                         "--output", str(runs), "--max-rounds", "1", "--batch-size", "2")
                    )
                self.assertEqual(0, code, stdout.getvalue())
                summary = json.loads(stdout.getvalue())
                result = json.loads(
                    (Path(summary["artifact_dir"]) / "repair-result.json").read_text(encoding="utf-8")
                )
                by_candidate = {v["candidate_id"]: v["overall"] for v in result["validations"]}
                self.assertEqual(["rejected", "verified_fix"], sorted(by_candidate.values()))
                self.assertEqual("verified_fix", by_candidate[result["chosen"]["candidate_id"]])


if __name__ == "__main__":
    unittest.main()
