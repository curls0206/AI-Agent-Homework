"""Async component boundaries for the generate-and-verify framework."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from .contracts import (
    BaselineResult,
    CodeLocation,
    CommandResult,
    CommandSpec,
    CritiqueResult,
    FailureRecord,
    LocalizationResult,
    PatchCandidate,
    RepairResult,
    ValidationPlan,
    ValidationResult,
    VulnTask,
)


# 以下都是「元件介面」（Protocol）：只規定方法長什麼樣子，不管實作。
# 正式環境用真實元件，測試時換成假元件，協調器兩者都不用改。
# @runtime_checkable 讓 isinstance() 也能檢查某個物件有沒有實作這些方法。
@runtime_checkable
class LocalizerProtocol(Protocol):
    # 定位器：根據漏洞描述找出可疑的程式碼位置；failure_context 是上一輪 PoC 失敗的輸出，用來重新定位
    async def localize(self, task: VulnTask, *, failure_context: str | None = None) -> LocalizationResult: ...


# 產生器介面
@runtime_checkable
class GeneratorProtocol(Protocol):
    # 產生器：根據位置與先前的失敗紀錄，產生最多 limit 個候選修補，總花費不得超過 max_cost_usd
    async def generate(
        self,
        task: VulnTask,
        locations: tuple[CodeLocation, ...],
        failures: tuple[FailureRecord, ...],
        limit: int,
        max_cost_usd: float,
    ) -> tuple[PatchCandidate, ...]: ...


# 審查者介面
@runtime_checkable
class CriticProtocol(Protocol):
    # 審查者：對候選修補做靜態檢查（不執行程式碼），決定是否值得送去驗證
    async def critique(self, candidate: PatchCandidate, task: VulnTask) -> CritiqueResult: ...


# 驗證 Oracle 介面
@runtime_checkable
class OracleProtocol(Protocol):
    # 先在未修補的原始碼上建立基準線：確認漏洞可重現、既有測試通過
    async def prepare_baseline(self, task: VulnTask, plan: ValidationPlan) -> BaselineResult: ...

    # 在隔離的沙箱中驗證一個候選修補，並與基準線比較
    async def validate(
        self,
        candidate: PatchCandidate,
        task: VulnTask,
        plan: ValidationPlan,
        baseline: BaselineResult,
    ) -> ValidationResult: ...


# 記憶介面
@runtime_checkable
class MemoryProtocol(Protocol):
    # 取出某個任務累積的失敗紀錄（只在任務執行期間存在，不跨任務保留）
    async def failures(self, task_id: str) -> tuple[FailureRecord, ...]: ...

    # 把一次驗證結果記進記憶；通過的不需要記，失敗的才會餵給下一輪
    async def remember(
        self,
        task: VulnTask,
        candidate: PatchCandidate,
        validation: ValidationResult,
    ) -> None: ...


# 指令執行器介面
@runtime_checkable
class CommandRunnerProtocol(Protocol):
    # 在指定的工作目錄執行一條指令並回傳結果（真實實作會放進 Podman 容器）
    async def run(self, spec: CommandSpec, workspace: Path) -> CommandResult: ...


# 結果儲存介面
@runtime_checkable
class RunStoreProtocol(Protocol):
    # 把修補結果寫成檔案（含雜湊），deadline 是最晚完成時間
    async def save(
        self,
        result: RepairResult,
        *,
        deadline: float | None = None,
    ) -> RepairResult: ...

    # 從先前存檔的目錄讀回結果，並檢查雜湊是否一致
    async def load(self, run_dir: Path) -> RepairResult: ...
