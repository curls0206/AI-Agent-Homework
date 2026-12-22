"""Re-run the Oracle on patches saved by an earlier experiment, without calling any LLM.

Used after a case's tests change: every candidate that had been chosen as verified is
validated again against the current case.

usage: revalidate.py <case> <result.json> [result.json ...]
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from vulnrepair.cli import load_scenario
from vulnrepair.contracts import PatchCandidate
from vulnrepair.cve_cases import case_image, write_cve_case
from vulnrepair.oracle import VerificationOracle
from vulnrepair.runners import PodmanCommandRunner


# 重新驗證舊的結果：先重建基準線，再把每個存檔裡被選定的修補重新跑一次 Oracle。
# 案例的測試內容更新之後，用它確認以前判定成功的修補現在是否仍然成功。
async def revalidate(case: str, files: list[Path]) -> int:
    image = case_image(case, os.environ["VULNREPAIR_SANDBOX_IMAGE"])
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        scenario = load_scenario(write_cve_case(case, Path(tmp)))
        oracle = VerificationOracle(
            PodmanCommandRunner(image=image, harness_dir=Path(scenario.plan.harness.root))
        )
        baseline = await oracle.prepare_baseline(scenario.task, scenario.plan)
        print(f"baseline usable={baseline.usable}: {baseline.summary}")
        if not baseline.usable:
            return 1
        for path in files:
            saved = json.loads(path.read_text(encoding="utf-8"))
            if not saved.get("chosen"):
                print(f"{path.parent.name}/{path.name}: no chosen patch, skipped")
                continue
            diff = saved["chosen"]["diff"]
            candidate = PatchCandidate(task_id=scenario.task.task_id, diff=diff, generated_by="revalidate")
            result = await oracle.validate(candidate, scenario.task, scenario.plan, baseline)
            stages = ", ".join(f"{s.stage}={s.verdict.value}" for s in result.stages if "candidate." in s.stage)
            print(f"{path.parent.name}/{path.name}: {result.overall.value} ({stages})")
            # 沒通過時把失敗階段的訊息與輸出印出來，方便查原因
            for stage in result.stages:
                if stage.verdict.value in ("fail", "timeout", "infra_error"):
                    print(f"  {stage.stage}: {(stage.message or '')[-400:]}")
                    shell = stage.command_result
                    if shell is not None:
                        print(f"  stdout: {(shell.stdout or '')[-600:]}")
                        print(f"  stderr: {(shell.stderr or '')[-600:]}")
            failed += result.overall.value != "verified_fix"
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(revalidate(sys.argv[1], [Path(p) for p in sys.argv[2:]])))
