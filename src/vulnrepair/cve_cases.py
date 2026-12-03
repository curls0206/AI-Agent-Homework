"""Real CVE cases (Python projects) copied into ``cases/`` for the assignment 3 experiment.

Each case directory holds the vulnerable repository (``repo``), the trusted harness
(``harness``: PoC + regression test, mounted read-only) and the original scenario JSON.
The scenario keeps the CVE description and a WHERE-level location; the absolute paths and the
harness digest are filled in when the case is materialized.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from .contracts import Budget
from .demo import _initialize_git
from .harness import compute_harness_digest

CASES_DIR = Path(__file__).resolve().parents[2] / "cases"


def cve_case_names(cases_dir: Path = CASES_DIR) -> tuple[str, ...]:
    return tuple(sorted(p.name for p in cases_dir.iterdir() if (p / "scenario.json").is_file()))


def write_cve_case(name: str, out_dir: Path, *, cases_dir: Path = CASES_DIR) -> Path:
    """Copy one case below ``out_dir``, commit it as a Git baseline, return the scenario path."""

    source = cases_dir / name
    if not (source / "scenario.json").is_file():
        raise ValueError(f"unknown CVE case {name!r}; choose from {', '.join(cve_case_names(cases_dir))}")
    root = Path(out_dir).resolve() / name
    if root.exists():
        raise ValueError(f"case directory already exists: {root}")
    shutil.copytree(source / "repo", root / "repo")
    shutil.copytree(source / "harness", root / "harness")
    _initialize_git(root / "repo", paths=(".",))

    payload = json.loads((source / "scenario.json").read_text(encoding="utf-8"))
    payload["task"]["repo_path"] = str(root / "repo")
    payload["plan"]["harness"]["root"] = str(root / "harness")
    payload["plan"]["harness"]["digest_sha256"] = compute_harness_digest(root / "harness")
    # Same small budget as the course fixtures, so the cases are comparable and a run is bounded.
    payload["budget"] = Budget(
        max_rounds=3, max_candidates=6, max_validations=6, max_model_calls=20,
        max_cost_usd=5.0, max_elapsed_seconds=1800, batch_size=2,
    ).to_dict()
    scenario_path = root / "scenario.json"
    scenario_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return scenario_path


__all__ = ["CASES_DIR", "cve_case_names", "write_cve_case"]
