"""Real CVE cases (13 Python, 2 C) under ``cases/``, used for the experiments and evaluation.

Each case directory holds the vulnerable repository (``repo``), the trusted harness
(``harness``: PoC + regression test, mounted read-only) and the original scenario JSON.
The scenario keeps the CVE description and a WHERE-level location; the absolute paths and the
harness digest are filled in when the case is materialized.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from .contracts import Budget
from .demo import _initialize_git
from .harness import compute_harness_digest

# 案例資料夾（專案根目錄下的 cases/）
CASES_DIR = Path(__file__).resolve().parents[2] / "cases"


# 列出所有案例名稱（有 scenario.json 的子資料夾）
def cve_case_names(cases_dir: Path = CASES_DIR) -> tuple[str, ...]:
    return tuple(sorted(p.name for p in cases_dir.iterdir() if (p / "scenario.json").is_file()))


def case_image(name: str, default_image: str, *, cases_dir: Path = CASES_DIR) -> str:
    """Sandbox image ID for a case: its own ``Containerfile`` if it has one, else the default.

    Cases that need a particular library version (or git, or a compiler) bring their own
    Containerfile. The build needs network access once; validation runs never have any.
    """

    # 沒有自己的 Containerfile 就用預設沙箱映像檔
    containerfile = cases_dir / name / "Containerfile"
    if not containerfile.is_file():
        return default_image
    # 每個案例固定的本機映像標籤；已建過就直接重用
    tag = f"localhost/vulnrepair-case-{name}:local"
    # 第一次才需要建置映像（建置時允許網路以安裝依賴；之後驗證執行完全無網路）
    if subprocess.run(("podman", "image", "exists", tag)).returncode != 0:
        print(f"building sandbox image for {name} (first run only; needs network access)", flush=True)
        subprocess.run(
            ("podman", "build", "--isolation=oci", "--network=host", "-t", tag,
             "-f", str(containerfile), str(containerfile.parent)),
            check=True, stdout=sys.stderr,
        )
    # 取出映像檔的 sha256 ID：沙箱只接受用內容雜湊指定的映像
    inspected = subprocess.run(
        ("podman", "image", "inspect", tag, "--format", "{{.Id}}"),
        check=True, capture_output=True, text=True,
    )
    return "sha256:" + inspected.stdout.strip().removeprefix("sha256:")


# 把一個案例複製到 out_dir 下、提交成 git 基準線，並產生可直接執行的 scenario.json（回傳其路徑）
def write_cve_case(name: str, out_dir: Path, *, cases_dir: Path = CASES_DIR) -> Path:
    """Copy one case below ``out_dir``, commit it as a Git baseline, return the scenario path."""

    source = cases_dir / name
    if not (source / "scenario.json").is_file():
        raise ValueError(f"unknown CVE case {name!r}; choose from {', '.join(cve_case_names(cases_dir))}")
    root = Path(out_dir).resolve() / name
    if root.exists():
        raise ValueError(f"case directory already exists: {root}")
    # 複製有漏洞的專案與受信任資產（PoC、回歸測試）
    shutil.copytree(source / "repo", root / "repo")
    shutil.copytree(source / "harness", root / "harness")
    _initialize_git(root / "repo", paths=(".",))

    # 把原始 scenario 裡的路徑與資產雜湊改成實際位置；預算統一成相同的小預算，各案例才能公平比較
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
