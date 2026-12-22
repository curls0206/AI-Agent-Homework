"""Assignment 3 experiment: single-line replacement (Before) vs block edits (After).

Runs inside the Agent container (see README):
    podman run --rm --privileged --network=host -v vulnrepair-store:/var/lib/containers \
        -v "<host dir>:/out" vulnrepair-agent experiment --trials 3 \
        --ollama-host http://<address>:11434 --ollama-model llama3.3:70b

Both variants get the same cases, model, prompt context, budget and Oracle. The only
difference is the generator: ``ollama-replacement`` (Before) or ``ollama-block`` (After).
A run counts as a success only if the chosen candidate has a ``verified_fix`` verdict from the
Oracle; everything else, including crashes, is reported as a failure with its reason.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import json
import os
import re
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path
from statistics import mean
from typing import Any

from vulnrepair.cli import main
from vulnrepair.course_fixtures import fixture_names, write_fixture
from vulnrepair.cve_cases import case_image, cve_case_names, write_cve_case
from vulnrepair.store import JsonRunStore
from vulnrepair.trace_view import render_react_trace

# 兩組測試集：cve＝cases/ 底下的真實 CVE 案例（預設）；fixtures＝作業 3 的小型合成程式。每組是（案例名稱清單函式, 建立案例函式）
SUITES = {"cve": (cve_case_names, write_cve_case), "fixtures": (fixture_names, write_fixture)}
# 兩個比較的版本：Before＝單行取代工具（ollama-replacement），After＝區塊修改工具（ollama-block）
VARIANTS = {"before": "ollama-replacement", "after": "ollama-block"}
# 從 trace 的錯誤訊息中抓出「錯誤類型: 原因」的原因部分，用來統計格式失敗的原因
_ERROR_RE = re.compile(r"\b(?:Block\w*Error|ValueError|ConnectionError|TimeoutError|\w+Error): ([\w ]+?)(?::|$| \|)")


# 先送一個極短的請求把模型載入記憶體。共用的模型伺服器換模型可能要幾分鐘，
# 不先暖機的話，第一筆實驗會被載入時間拖累而逾時
def warm_up(host: str, model: str) -> None:
    body = json.dumps(
        {"model": model, "messages": [{"role": "user", "content": "hi"}], "stream": False,
         "options": {"num_predict": 1}}
    ).encode()
    request = urllib.request.Request(
        f"{host.rstrip('/')}/api/chat", data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=900) as response:
        response.read()


# 從 trace 的 provider_errors 事件整理出每次「LLM 回應無法轉成 diff」的原因
def format_reasons(trace: list[dict[str, Any]]) -> list[str]:
    """Reason of each failed LLM call (could not be turned into a diff), from the trace."""

    reasons: list[str] = []
    for event in trace:
        if event["event"] != "provider_errors":
            continue
        for part in event["message"].split(" | "):
            match = _ERROR_RE.search(part)
            reasons.append(match.group(1).strip() if match else part.strip()[-60:])
    return reasons


# 把一次執行的完整結果縮成實驗用的指標：
# 是否成功（選定的候選必須有 verified_fix 判定）、輪數、模型呼叫數、驗證數、格式失敗次數與原因、
# Oracle 拒絕的原因（第一個失敗的階段）、牆鐘時間。
def summarize(result: dict[str, Any], wall_seconds: float) -> dict[str, Any]:
    cost = result["cost"]
    trace = result["trace"]
    chosen = result.get("chosen")
    verified = False
    if chosen:
        verified = any(
            item["candidate_id"] == chosen["candidate_id"] and item["overall"] == "verified_fix"
            for item in result["validations"]
        )
    rejected: Counter[str] = Counter()
    for item in result["validations"]:
        if item["overall"] == "verified_fix":
            continue
        failing = next(
            (s for s in item["stages"] if s["verdict"] in ("fail", "timeout", "infra_error")), None
        )
        rejected[f"{failing['stage']}/{failing['reason_code']}" if failing else item["overall"]] += 1
    formats = Counter(format_reasons(trace))
    return {
        "verified": verified,
        "rounds": cost["rounds"],
        "model_calls": cost["model_calls"],
        "candidates_validated": cost["candidates_validated"],
        "format_failures": sum(formats.values()),
        "format_reasons": dict(formats),
        "oracle_rejections": dict(rejected),
        "wall_seconds": round(wall_seconds, 1),
    }


# 執行一次修補：在暫存目錄建立案例 → 呼叫 vulnrepair repair（用指定的版本與設定）→ 讀回結果並彙整。
# 回傳（指標, 可讀的 trace 文字, 原始 repair-result.json）。
def run_one(
    variant: str, case: str, image: str, llm: list[str], max_rounds: int, suite: str = "cve"
) -> tuple[dict[str, Any], str, str]:
    """Run one repair; return (metrics, rendered ReAct trace, raw repair-result.json)."""

    with tempfile.TemporaryDirectory() as tmp:
        scenario = SUITES[suite][1](case, Path(tmp))
        payload = json.loads(scenario.read_text(encoding="utf-8"))
        harness = payload["plan"]["harness"]["root"]
        if suite == "cve":
            # 有自己 Containerfile 的案例用專屬映像檔，其餘用預設的
            image = case_image(case, image)
        # No location in the scenario: the Agent has to localize the flaw itself.
        # scenario 沒有位置就代表「零提示」：改用 LLM 定位器讓 Agent 自己找；有位置則直接使用（定位輔助）
        located = bool(payload.get("locations"))
        localizer = [] if located else ["--localizer", "ollama"]
        runs = Path(tmp) / "runs"
        stdout = io.StringIO()
        started = time.monotonic()
        with contextlib.redirect_stdout(stdout):
            main(
                ("repair", str(scenario), "--runner", "podman", "--image", image,
                 "--harness-dir", harness, "--output", str(runs),
                 "--generator", VARIANTS[variant], "--max-rounds", str(max_rounds), *localizer, *llm)
            )
        wall = time.monotonic() - started
        run_dir = Path(json.loads(stdout.getvalue())["artifact_dir"])
        raw = (run_dir / "repair-result.json").read_text(encoding="utf-8")
        rendered = render_react_trace(asyncio.run(JsonRunStore(run_dir.parent).load(run_dir)))
        summary = summarize(json.loads(raw), wall)
        summary["localization"] = "given" if located else "agent"
        return summary, rendered, raw


# 把所有結果整理成 Markdown 表格：兩個版本的整體指標、每個案例的成功次數，以及失敗原因統計。
# 出錯（crash）的執行不納入計算，另外列出。
def table(rows: list[dict[str, Any]]) -> str:
    # 計算某個版本的各項指標：成功率、平均輪數、平均 LLM 呼叫數、工具成功率（呼叫能產生可用 diff 的比例）與平均耗時
    def stats(variant: str) -> dict[str, Any]:
        mine = [row for row in rows if row["variant"] == variant and not row.get("error")]
        wins = [row for row in mine if row["verified"]]
        calls = sum(row["model_calls"] for row in mine)
        failed_calls = sum(row["format_failures"] for row in mine)
        return {
            "runs": len(mine),
            "success": f"{len(wins)}/{len(mine)} ({100 * len(wins) / len(mine):.0f}%)" if mine else "-",
            "rounds": f"{mean(r['rounds'] for r in mine):.2f}" if mine else "-",
            "rounds_ok": f"{mean(r['rounds'] for r in wins):.2f}" if wins else "-",
            "calls": f"{mean(r['model_calls'] for r in mine):.2f}" if mine else "-",
            "tool_ok": f"{100 * (calls - failed_calls) / calls:.0f}%" if calls else "-",
            "latency": f"{mean(r['wall_seconds'] for r in mine):.0f}" if mine else "-",
            "latency_ok": f"{mean(r['wall_seconds'] for r in wins):.0f}" if wins else "-",
        }

    before, after = stats("before"), stats("after")
    lines = [
        "| Metric | Before (ollama-replacement) | After (ollama-block) |",
        "|---|---|---|",
        f"| Runs | {before['runs']} | {after['runs']} |",
        f"| Success rate (verified_fix) | {before['success']} | {after['success']} |",
        f"| Mean rounds, all runs | {before['rounds']} | {after['rounds']} |",
        f"| Mean rounds, successful runs | {before['rounds_ok']} | {after['rounds_ok']} |",
        f"| Mean LLM calls per run | {before['calls']} | {after['calls']} |",
        f"| Tool success rate (call produced a usable diff) | {before['tool_ok']} | {after['tool_ok']} |",
        f"| Mean wall time per run, s | {before['latency']} | {after['latency']} |",
        f"| Mean wall time, successful runs, s | {before['latency_ok']} | {after['latency_ok']} |",
        "",
        "| Case | Before | After |",
        "|---|---|---|",
    ]
    cases = sorted({row["case"] for row in rows})
    for case in cases:
        cells = []
        for variant in ("before", "after"):
            mine = [r for r in rows if r["case"] == case and r["variant"] == variant and not r.get("error")]
            cells.append(f"{sum(r['verified'] for r in mine)}/{len(mine)}")
        lines.append(f"| {case} | {cells[0]} | {cells[1]} |")
    for variant in ("before", "after"):
        reasons: Counter[str] = Counter()
        rejections: Counter[str] = Counter()
        for row in rows:
            if row["variant"] == variant and not row.get("error"):
                reasons.update(row["format_reasons"])
                rejections.update(row["oracle_rejections"])
        lines += ["", f"{variant}: failed LLM calls by reason: {dict(reasons) or 'none'}",
                  f"{variant}: Oracle rejections by first failing stage: {dict(rejections) or 'none'}"]
    errors = [row for row in rows if row.get("error")]
    if errors:
        lines += ["", f"Runs that crashed (excluded above): {len(errors)}"]
        lines += [f"- {r['variant']} {r['case']} t{r['trial']}: {r['error']}" for r in errors]
    return "\n".join(lines)


# 命令列進入點：依序跑所有（試驗 × 案例 × 版本）組合，每完成一筆就立刻寫進 results.jsonl
def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=os.environ.get("VULNREPAIR_SANDBOX_IMAGE"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--ollama-host", default="http://localhost:11434")
    parser.add_argument("--ollama-model", required=True)
    parser.add_argument("--ollama-timeout-seconds", default="300")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--max-rounds", type=int, default=3)
    # A shared model server can take minutes to reload the model; a short wall-clock budget
    # would then count a slow server as a failed repair. Same limit for both variants.
    # 單次執行的牆鐘上限（預設 5400 秒）；兩個版本相同。見上方說明
    parser.add_argument("--max-elapsed-seconds", default="5400")
    parser.add_argument("--suite", choices=sorted(SUITES), default="cve",
                        help="cve: real CVE cases under cases/ (default); fixtures: synthetic apps")
    parser.add_argument("--cases", nargs="*")
    args = parser.parse_args()
    if not args.image:
        parser.error("--image or VULNREPAIR_SANDBOX_IMAGE is required")
    cases = args.cases or list(SUITES[args.suite][0]())
    args.out.mkdir(parents=True, exist_ok=True)
    results = args.out / "results.jsonl"
    # 續跑機制：已經記錄在 results.jsonl 的組合就跳過，所以中斷後重跑同一個指令即可接續
    rows = [json.loads(line) for line in results.read_text(encoding="utf-8").splitlines()] if results.exists() else []
    done = {(r["variant"], r["case"], r["trial"]) for r in rows}
    # 傳給 repair 的模型連線參數
    llm = ["--ollama-host", args.ollama_host, "--ollama-model", args.ollama_model,
           "--ollama-timeout-seconds", args.ollama_timeout_seconds,
           "--max-elapsed-seconds", args.max_elapsed_seconds]

    # 先暖機再開始
    print("warming up the model ...", flush=True)
    warm_up(args.ollama_host, args.ollama_model)
    for trial in range(1, args.trials + 1):
        for index, case in enumerate(cases):
            # 每個案例輪流先跑 Before 或 After，避免固定的順序造成偏差（例如伺服器越跑越熱或越忙）
            order = ("before", "after") if (index + trial) % 2 == 0 else ("after", "before")
            for variant in order:
                if (variant, case, trial) in done:
                    continue
                label = f"{variant}/{case}-t{trial}"
                # 一筆結果的基本欄位；出錯時只記錄錯誤、一律算失敗，不會被當成成功
                row: dict[str, Any] = {"variant": variant, "case": case, "trial": trial}
                try:
                    summary, trace_text, raw = run_one(variant, case, args.image, llm, args.max_rounds, args.suite)
                    row.update(summary)
                    folder = args.out / "runs" / variant
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / f"{case}-t{trial}.trace.txt").write_text(trace_text + "\n", encoding="utf-8")
                    (folder / f"{case}-t{trial}.result.json").write_text(raw, encoding="utf-8")
                except Exception as exc:  # recorded, never counted as a success
                    row.update({"error": f"{type(exc).__name__}: {exc}"[:200], "verified": False})
                rows.append(row)
                with results.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(row, ensure_ascii=False) + "\n")
                print(f"{label}: " + ("ERROR " + row["error"] if row.get("error") else
                      f"verified={row['verified']} rounds={row['rounds']} calls={row['model_calls']} "
                      f"format_failures={row['format_failures']} {row['wall_seconds']}s"), flush=True)
    # 全部跑完後輸出彙總報告
    report = table(rows)
    (args.out / "summary.md").write_text(report + "\n", encoding="utf-8")
    print("\n" + report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
