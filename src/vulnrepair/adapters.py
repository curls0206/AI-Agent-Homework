"""Deterministic adapters used by offline runs and tests."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from .contracts import (
    CodeLocation,
    CritiqueResult,
    CritiqueVerdict,
    FailureRecord,
    LocalizationResult,
    OverallVerdict,
    PatchCandidate,
    ValidationResult,
    VulnTask,
)
from .patches import PatchPolicy, PatchPolicyError


# 靜態定位器：直接回傳呼叫端給的位置（定位輔助模式），不問模型
@dataclass(frozen=True, slots=True)
class StaticLocalizer:
    """Return caller-provided locations without consulting a model."""

    locations: tuple[CodeLocation, ...]

    # 依信心由高到低排序後回傳；failure_context 在靜態定位下用不到
    async def localize(self, task: VulnTask, *, failure_context: str | None = None) -> LocalizationResult:
        ordered = tuple(
            sorted(
                self.locations,
                key=lambda item: (-item.confidence, item.file_path, item.start_line, item.end_line),
            )
        )
        return LocalizationResult(task_id=task.task_id, candidates=ordered)


# 靜態產生器：把事先備好的候選透過產生器介面提供（離線展示與測試用）
@dataclass(frozen=True, slots=True)
class StaticGenerator:
    """Expose a fixed candidate set through the generator port."""

    candidates: tuple[PatchCandidate, ...]

    # 只回傳屬於這個任務的候選，依 ID 排序並取前 limit 個；位置、失敗紀錄與費用都不需要
    async def generate(
        self,
        task: VulnTask,
        locations: tuple[CodeLocation, ...],
        failures: tuple[FailureRecord, ...],
        limit: int,
        max_cost_usd: float,
    ) -> tuple[PatchCandidate, ...]:
        del locations, failures, max_cost_usd
        if limit <= 0:
            return ()
        return tuple(
            sorted(
                (candidate for candidate in self.candidates if candidate.task_id == task.task_id),
                key=lambda candidate: candidate.candidate_id,
            )[:limit]
        )


# 靜態審查者：只擋下不安全或格式錯誤的 diff（用修補政策檢查）。
# 它不判斷修補有沒有修好漏洞，拿不準的一律交給 Oracle 實際驗證。
@dataclass(frozen=True, slots=True)
class PolicyCritic:
    """A fail-fast deterministic critic for unsafe or malformed diffs.

    This adapter deliberately makes no semantic claim about whether the patch
    fixes the vulnerability.  Uncertain candidates pass to the Oracle.
    """

    policy: PatchPolicy = PatchPolicy()

    # 政策檢查不過就拒絕並附上原因代碼；通過就放行
    async def critique(self, candidate: PatchCandidate, task: VulnTask) -> CritiqueResult:
        try:
            self.policy.inspect(candidate, task.task_id)
        except PatchPolicyError as exc:
            return CritiqueResult(
                candidate_id=candidate.candidate_id,
                verdict=CritiqueVerdict.REJECT,
                issues=(f"{exc.reason_code}: {exc}",),
            )
        return CritiqueResult(
            candidate_id=candidate.candidate_id,
            verdict=CritiqueVerdict.PASS,
        )


# 記憶：只存在記憶體內、以任務編號分開，保持寫入順序。
# 任務結束就消失，不會把某個任務的失敗帶到別的任務（避免洩漏）。
@dataclass(slots=True)
class InMemoryRepairMemory:
    """Task-local failure memory with stable insertion order."""

    _records: dict[str, list[FailureRecord]] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    # 取出這個任務目前累積的失敗紀錄
    async def failures(self, task_id: str) -> tuple[FailureRecord, ...]:
        async with self._lock:
            return tuple(self._records.get(task_id, ()))

    # 記錄一次驗證結果：通過的不記；失敗的記下判定、原因與 PoC 輸出前 400 字，
    # 讓產生器下一輪看得到「攻擊為什麼還成功」。同一個候選不重複記。
    async def remember(
        self,
        task: VulnTask,
        candidate: PatchCandidate,
        validation: ValidationResult,
    ) -> None:
        if validation.overall is OverallVerdict.VERIFIED_FIX:
            return
        # Extract PoC stdout so the generator can see why the exploit still fired.
        poc_stage = next(
            (s for s in validation.stages if s.stage.endswith(".poc")), None
        )
        poc_detail: str | None = None
        if poc_stage and poc_stage.command_result and poc_stage.command_result.stdout:
            poc_detail = poc_stage.command_result.stdout.strip()[:400]
        record = FailureRecord(
            task_id=task.task_id,
            candidate_id=candidate.candidate_id,
            overall=validation.overall,
            reason=validation.summary or validation.overall.value,
            poc_detail=poc_detail,
        )
        async with self._lock:
            records = self._records.setdefault(task.task_id, [])
            if all(existing.candidate_id != candidate.candidate_id for existing in records):
                records.append(record)


__all__ = [
    "InMemoryRepairMemory",
    "PolicyCritic",
    "StaticGenerator",
    "StaticLocalizer",
]
