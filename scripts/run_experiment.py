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
from vulnrepair.cve_cases import cve_case_names, write_cve_case
from vulnrepair.store import JsonRunStore
from vulnrepair.trace_view import render_react_trace

SUITES = {"cve": (cve_case_names, write_cve_case), "fixtures": (fixture_names, write_fixture)}
VARIANTS = {"before": "ollama-replacement", "after": "ollama-block"}
_ERROR_RE = re.compile(r"\b(?:Block\w*Error|ValueError|ConnectionError|TimeoutError|\w+Error): ([\w ]+?)(?::|$| \|)")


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


def run_one(
    variant: str, case: str, image: str, llm: list[str], max_rounds: int, suite: str = "cve"
) -> tuple[dict[str, Any], str, str]:
    """Run one repair; return (metrics, rendered ReAct trace, raw repair-result.json)."""

    with tempfile.TemporaryDirectory() as tmp:
        scenario = SUITES[suite][1](case, Path(tmp))
        harness = json.loads(scenario.read_text(encoding="utf-8"))["plan"]["harness"]["root"]
        runs = Path(tmp) / "runs"
        stdout = io.StringIO()
        started = time.monotonic()
        with contextlib.redirect_stdout(stdout):
            main(
                ("repair", str(scenario), "--runner", "podman", "--image", image,
                 "--harness-dir", harness, "--output", str(runs),
                 "--generator", VARIANTS[variant], "--max-rounds", str(max_rounds), *llm)
            )
        wall = time.monotonic() - started
        run_dir = Path(json.loads(stdout.getvalue())["artifact_dir"])
        raw = (run_dir / "repair-result.json").read_text(encoding="utf-8")
        rendered = render_react_trace(asyncio.run(JsonRunStore(run_dir.parent).load(run_dir)))
        return summarize(json.loads(raw), wall), rendered, raw


def table(rows: list[dict[str, Any]]) -> str:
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


def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=os.environ.get("VULNREPAIR_SANDBOX_IMAGE"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--ollama-host", default="http://localhost:11434")
    parser.add_argument("--ollama-model", required=True)
    parser.add_argument("--ollama-timeout-seconds", default="300")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--suite", choices=sorted(SUITES), default="cve",
                        help="cve: real CVE cases under cases/ (default); fixtures: synthetic apps")
    parser.add_argument("--cases", nargs="*")
    args = parser.parse_args()
    if not args.image:
        parser.error("--image or VULNREPAIR_SANDBOX_IMAGE is required")
    cases = args.cases or list(SUITES[args.suite][0]())
    args.out.mkdir(parents=True, exist_ok=True)
    results = args.out / "results.jsonl"
    rows = [json.loads(line) for line in results.read_text(encoding="utf-8").splitlines()] if results.exists() else []
    done = {(r["variant"], r["case"], r["trial"]) for r in rows}
    llm = ["--ollama-host", args.ollama_host, "--ollama-model", args.ollama_model,
           "--ollama-timeout-seconds", args.ollama_timeout_seconds]

    print("warming up the model ...", flush=True)
    warm_up(args.ollama_host, args.ollama_model)
    for trial in range(1, args.trials + 1):
        for index, case in enumerate(cases):
            order = ("before", "after") if (index + trial) % 2 == 0 else ("after", "before")
            for variant in order:
                if (variant, case, trial) in done:
                    continue
                label = f"{variant}/{case}-t{trial}"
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
    report = table(rows)
    (args.out / "summary.md").write_text(report + "\n", encoding="utf-8")
    print("\n" + report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
