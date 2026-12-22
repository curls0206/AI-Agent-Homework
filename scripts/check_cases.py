"""Check that every case under cases/ is a usable test case, without calling any LLM.

For each case two things must hold:

1. baseline: on the unpatched code the regression tests pass and the PoC shows the flaw;
2. sabotage: a patch that breaks the target file with a syntax error must fail the
   regression tests. Otherwise the tests do not exercise the patched code and a broken
   patch could be reported as verified.

Run inside the Agent container: ``check-cases [case ...]``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import tempfile
from pathlib import Path

from vulnrepair.cli import load_scenario
from vulnrepair.contracts import PatchCandidate
from vulnrepair.cve_cases import case_image, cve_case_names, write_cve_case
from vulnrepair.oracle import VerificationOracle
from vulnrepair.runners import PodmanCommandRunner

# The file to break for cases whose scenario gives no location.
# 沒有給位置的案例，破壞測試時要弄壞哪個檔案
TARGETS = {
    "aiohttp-23334": "aiohttp/web_urldispatcher.py",
    "gitpython-22439": "git/repo/base.py",
    "h11-43859": "h11/_events.py",
    "jinja2-22195": "src/jinja2/filters.py",
    "jinja2-34064": "src/jinja2/filters.py",
    "setuptools-47273": "setuptools/package_index.py",
}


# 在案例的目標檔案最前面插入一行語法錯誤（C 檔用 #error），用 git diff 取出這個「故意搞壞」的修補，再把檔案還原
def sabotage_diff(repo: Path, target: str) -> str:
    path = repo / target
    original = path.read_bytes()
    broken = b"#error broken on purpose\n" if target.endswith(".c") else b"def (:\n"
    path.write_bytes(broken + original)
    try:
        done = subprocess.run(
            ("git", "diff", "--no-ext-diff", "--", target), cwd=repo, capture_output=True, check=True
        )
    finally:
        path.write_bytes(original)
    return done.stdout.decode("utf-8")


# 把沒通過的階段整理成一行說明，方便閱讀
def describe(stages) -> str:
    bad = [s for s in stages if s.verdict.value not in ("pass", "skipped")]
    return "; ".join(f"{s.stage}={s.verdict.value}/{s.reason_code}" for s in bad) or "-"


# 檢查單一案例：
#   1. 基準線可用嗎（回歸測試過、PoC 打得進去）？
#   2. 故意搞壞的修補會不會被回歸測試擋下？
#      擋不下代表測試沒碰到被修補的程式，壞掉的修補也可能被判成「已修復」，這個案例就不能用。
async def check(name: str, default_image: str) -> dict[str, object]:
    image = case_image(name, default_image)
    with tempfile.TemporaryDirectory() as tmp:
        scenario = load_scenario(write_cve_case(name, Path(tmp)))
        oracle = VerificationOracle(
            PodmanCommandRunner(image=image, harness_dir=Path(scenario.plan.harness.root))
        )
        baseline = await oracle.prepare_baseline(scenario.task, scenario.plan)
        row: dict[str, object] = {
            "case": name,
            "baseline_usable": baseline.usable,
            "baseline_note": f"{baseline.summary}: {describe(baseline.stages)}",
        }
        if not baseline.usable:
            row["details"] = [
                f"{s.stage}: {(s.message or repr(s.to_dict()))[-1500:]}" for s in baseline.stages
                if s.verdict.value in ("fail", "timeout", "infra_error")
            ]
            return row
        target = scenario.locations[0].file_path if scenario.locations else TARGETS[name]
        candidate = PatchCandidate(
            task_id=scenario.task.task_id,
            diff=sabotage_diff(Path(scenario.task.repo_path), target),
            generated_by="sabotage-check",
        )
        result = await oracle.validate(candidate, scenario.task, scenario.plan, baseline)
        failed_tests = any(
            s.stage.startswith(("candidate.test", "candidate.build"))
            and s.verdict.value == "fail"
            for s in result.stages
        )
        row["sabotage_caught"] = failed_tests
        row["sabotage_note"] = f"{result.overall.value}: {describe(result.stages)}"
        return row


# 命令列進入點：預設檢查所有案例，印出每個案例的結果與總計，全部可用才回傳 0
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--image", default=os.environ.get("VULNREPAIR_SANDBOX_IMAGE"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if not args.image:
        parser.error("--image or VULNREPAIR_SANDBOX_IMAGE is required")
    rows = []
    for name in args.cases or cve_case_names():
        try:
            row = asyncio.run(check(name, args.image))
        except Exception as exc:
            row = {"case": name, "baseline_usable": False, "baseline_note": f"{type(exc).__name__}: {exc}"}
        rows.append(row)
        ok = row["baseline_usable"] and row.get("sabotage_caught")
        print(("OK   " if ok else "FAIL ") + json.dumps(row, ensure_ascii=False), flush=True)
    good = sum(bool(r["baseline_usable"] and r.get("sabotage_caught")) for r in rows)
    print(f"\n{good}/{len(rows)} cases usable")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if good == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
