"""Deterministic, budget-aware generate-and-verify orchestration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import partial
from typing import TypeVar

from .contracts import (
    BaselineResult,
    Budget,
    CodeLocation,
    CostSummary,
    CritiqueVerdict,
    OverallVerdict,
    PatchCandidate,
    RepairResult,
    TraceEvent,
    ValidationPlan,
    ValidationResult,
    VulnTask,
)
from .patches import PatchPolicy, PatchPolicyError
from .ports import (
    CriticProtocol,
    GeneratorProtocol,
    LocalizerProtocol,
    MemoryProtocol,
    OracleProtocol,
    RunStoreProtocol,
)

# 泛型型別變數：讓 _before_deadline 可以回傳任意型別的結果
T = TypeVar("T")


# 牆鐘時間預算用完時丟出的例外，繼承 TimeoutError 方便上層一併處理
class BudgetDeadlineExceeded(TimeoutError):
    """The orchestration wall-clock deadline was reached."""


# 在剩餘時間內執行一個非同步工作；已超過截止時間就直接丟 BudgetDeadlineExceeded。
# 用 factory（無參數的 callable）而不是 coroutine，是因為要等確定還有時間才建立協程，
# 避免建了協程卻沒 await 而產生警告。
async def _before_deadline(factory: Callable[[], Awaitable[T]], deadline: float) -> T:
    # 距離截止時間還剩多少秒（用 monotonic 時鐘，不受系統時間調整影響）
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise BudgetDeadlineExceeded("wall-time budget reached")
    # asyncio.timeout 會在時間到時取消內部工作；用 expired() 區分「我們設的逾時」與「內部自己丟的 TimeoutError」
    timeout_context = asyncio.timeout(remaining)
    try:
        async with timeout_context:
            return await factory()
    except TimeoutError as exc:
        if timeout_context.expired():
            raise BudgetDeadlineExceeded("wall-time budget reached") from exc
        raise


# 協調器：把 Localizer、Generator、Critic、Oracle、Memory 串成「定位→產生→審查→驗證」的迴圈。
# 它只負責流程與預算控管，不含任何 LLM 或沙箱細節（都透過 ports 介面注入）。
@dataclass(slots=True)
class RepairOrchestrator:
    # 五個元件都以 Protocol 注入，測試時可以換成假的實作
    localizer: LocalizerProtocol
    generator: GeneratorProtocol
    critic: CriticProtocol
    oracle: OracleProtocol
    memory: MemoryProtocol
    # 預算：最大輪數、候選數、驗證次數、模型呼叫數、費用與牆鐘時間
    budget: Budget
    # 選用的結果儲存；有給的話會預留一小段時間確保結果能寫入
    store: RunStoreProtocol | None = None
    # 用來估算候選修補的大小，在多個都通過驗證時挑最小的
    patch_policy: PatchPolicy = PatchPolicy()

    # 執行一次完整的修補流程，回傳 RepairResult（包含所有候選、驗證結果、成本與追蹤紀錄）。
    async def repair(self, task: VulnTask, plan: ValidationPlan) -> RepairResult:
        # --- 初始化：計時、截止時間、計數器 ---
        started = time.monotonic()
        # final_deadline 是整體上限；deadline 再扣掉一小段「存檔保留時間」，
        # 避免流程用滿時間後來不及把結果寫進 store。
        final_deadline = started + self.budget.max_elapsed_seconds
        persistence_reserve = (
            min(1.0, self.budget.max_elapsed_seconds * 0.1) if self.store is not None else 0.0
        )
        deadline = final_deadline - persistence_reserve
        # 每次執行的唯一編號，也會出現在 trace 與儲存的結果裡
        run_id = uuid.uuid4().hex
        trace: list[TraceEvent] = []
        # candidates：所有產生過的候選（以 id 去重）；validations：已完成的驗證結果
        candidates: dict[str, PatchCandidate] = {}
        validations: list[ValidationResult] = []
        # chosen：最後選定的修補；沒有通過驗證的就維持 None
        chosen: PatchCandidate | None = None
        baseline: BaselineResult | None = None
        locations: tuple[CodeLocation, ...] = ()
        # rounds：實際跑了幾輪（結果報告用）
        rounds = 0
        # 任何一步撞到牆鐘時間就設為 True，後面的流程看到就不再往下做
        deadline_hit = False
        # 記下 Generator 開始前的用量快照；Generator 可能被多次 repair 共用，
        # 所以統計時要用「結束值 − 起始值」才是這次執行的實際花費。
        usage_at_start = getattr(self.generator, "usage", None)
        initial_model_calls = int(getattr(usage_at_start, "calls", 0))
        initial_prompt_tokens = int(getattr(usage_at_start, "prompt_tokens", 0))
        initial_completion_tokens = int(getattr(usage_at_start, "completion_tokens", 0))
        initial_cost_usd = float(getattr(usage_at_start, "cost_usd", 0.0))
        initial_budget_violations = int(getattr(usage_at_start, "budget_violations", 0))

        # 把一個事件記進 trace（稽核用的事件時間軸）；attributes 排序後存成 tuple，確保結果可重現
        def emit(
            event: str, message: str = "", candidate_id: str | None = None, **attributes: str
        ) -> None:
            trace.append(
                TraceEvent(
                    sequence=len(trace),
                    event=event,
                    task_id=task.task_id,
                    candidate_id=candidate_id,
                    message=message,
                    attributes=tuple(
                        sorted((key, str(value)) for key, value in attributes.items())
                    ),
                )
            )

        # --- 第 0 步：基準線 ---
        # 先在乾淨原始碼上確認漏洞可重現、既有測試能通過；基準線不可用就不浪費 LLM 呼叫
        emit("run_started", run_id=run_id)
        try:
            baseline = await _before_deadline(
                lambda: self.oracle.prepare_baseline(task, plan), deadline
            )
        except BudgetDeadlineExceeded:
            deadline_hit = True
            emit("budget_exhausted", "wall-time budget reached during baseline")
        if baseline is not None:
            emit("baseline_ready" if baseline.usable else "baseline_unusable", baseline.summary)

        # --- 第 1 步：定位。基準線可用才繼續 ---
        if baseline is not None and baseline.usable and not deadline_hit:
            try:
                localization = await _before_deadline(
                    lambda: self.localizer.localize(task), deadline
                )
            except BudgetDeadlineExceeded:
                deadline_hit = True
                emit("budget_exhausted", "wall-time budget reached during localization")
            else:
                # 防呆：Localizer 回傳的必須是同一個任務的結果
                if localization.task_id != task.task_id:
                    raise ValueError("localizer returned a result for a different task")
                # 依信心由高到低排序（同分時用檔案、行號排序，讓結果有確定性）
                locations = tuple(
                    sorted(
                        localization.candidates,
                        key=lambda item: (
                            -item.confidence,
                            item.file_path,
                            item.start_line,
                            item.end_line,
                        ),
                    )
                )
                emit("localized", locations=str(len(locations)))

            # --- 第 2 步：多輪「產生→審查→驗證」迴圈 ---
            # 每輪開始前先檢查各項預算（時間、候選數、驗證數），任何一項用完就結束。
            for round_number in range(1, self.budget.max_rounds + 1) if not deadline_hit else ():
                if time.monotonic() >= deadline:
                    emit("budget_exhausted", "wall-time budget reached")
                    break
                if len(candidates) >= self.budget.max_candidates:
                    emit("budget_exhausted", "candidate budget reached")
                    break
                if len(validations) >= self.budget.max_validations:
                    emit("budget_exhausted", "validation budget reached")
                    break

                # 記錄目前輪數
                rounds = round_number
                # 計算各項剩餘預算，決定這一輪最多能再產生幾個候選
                remaining_candidates = self.budget.max_candidates - len(candidates)
                usage = getattr(self.generator, "usage", None)
                used_calls = int(getattr(usage, "calls", 0)) - initial_model_calls
                used_cost = float(getattr(usage, "cost_usd", 0.0)) - initial_cost_usd
                remaining_calls = self.budget.max_model_calls - used_calls
                remaining_cost = self.budget.max_cost_usd - used_cost
                if usage is not None and remaining_calls <= 0:
                    emit("budget_exhausted", "model-call budget reached")
                    break
                if usage is not None and remaining_cost <= 0:
                    emit("budget_exhausted", "model-cost budget reached")
                    break
                # 實際能產生的上限 = min(剩餘候選數, 剩餘模型呼叫數)；沒有用量統計時只看候選數
                generation_limit = (
                    min(remaining_candidates, remaining_calls)
                    if usage is not None
                    else remaining_candidates
                )
                try:
                    # 從記憶取出這個任務先前失敗的紀錄，讓 Generator 避免重複同樣的錯
                    failures = await _before_deadline(
                        lambda: self.memory.failures(task.task_id), deadline
                    )
                except BudgetDeadlineExceeded:
                    deadline_hit = True
                    emit("budget_exhausted", "wall-time budget reached during generation")
                    break

                # PoC-feedback-driven re-localization: on every round after the
                # first, pass the latest PoC failure output back to the Localizer
                # so it can revise its location hypothesis.  This handles both
                # localization failures (wrong file) and generation failures
                # (right file, wrong fix) without CWE-specific rules.
                # 第二輪起，把上一次 PoC 的失敗輸出交回 Localizer 重新定位（下方原有英文註解有詳細說明）。
                if round_number > 1 and failures:
                    poc_context = next(
                        (f.poc_detail for f in reversed(failures) if f.poc_detail),
                        None,
                    )
                    if poc_context:
                        # 先存到區域變數，避免 lambda 之後讀到被改過的值
                        _ctx = poc_context  # capture for lambda
                        try:
                            # 重新定位的結果；task_id 對得上且有候選位置才採用
                            relock = await _before_deadline(
                                lambda: self.localizer.localize(task, failure_context=_ctx),
                                deadline,
                            )
                        except BudgetDeadlineExceeded:
                            deadline_hit = True
                            emit("budget_exhausted", "wall-time budget reached during re-localization")
                            break
                        if relock.task_id == task.task_id and relock.candidates:
                            locations = tuple(
                                sorted(
                                    relock.candidates,
                                    key=lambda item: (
                                        -item.confidence,
                                        item.file_path,
                                        item.start_line,
                                        item.end_line,
                                    ),
                                )
                            )
                            emit("relocalized", round=str(round_number), locations=str(len(locations)))

                try:
                    # --- 第 3 步：產生候選修補（LLM 呼叫，最耗時的一步）---
                    generated = await _before_deadline(
                        partial(
                            self.generator.generate,
                            task,
                            locations,
                            failures,
                            generation_limit,
                            max(0.0, remaining_cost),
                        ),
                        deadline,
                    )
                except BudgetDeadlineExceeded:
                    deadline_hit = True
                    emit("budget_exhausted", "wall-time budget reached during generation")
                    break
                # 收集模型端的錯誤（連線失敗、JSON 格式錯誤等），寫進 trace 方便事後排查
                provider_errors = tuple(getattr(self.generator, "last_errors", ()))
                if provider_errors:
                    emit(
                        "provider_errors",
                        " | ".join(provider_errors[:3]),
                        count=str(len(provider_errors)),
                    )
                usage = getattr(self.generator, "usage", None)
                # 安全檢查：Generator 若超出被分配的模型預算，這一輪產生的候選全部丟棄
                if usage is not None and (
                    int(getattr(usage, "calls", 0)) - initial_model_calls
                    > self.budget.max_model_calls
                    or float(getattr(usage, "cost_usd", 0.0)) - initial_cost_usd
                    > self.budget.max_cost_usd + 1e-12
                    or int(getattr(usage, "budget_violations", 0)) > initial_budget_violations
                ):
                    emit(
                        "budget_violation",
                        "generator exceeded its reserved model budget; generated candidates discarded",
                    )
                    break
                # 只保留這個任務、而且沒出現過的候選，依 id 排序讓流程確定可重現
                ordered_new = [
                    candidate
                    for candidate in sorted(generated, key=lambda item: item.candidate_id)
                    if candidate.task_id == task.task_id
                    and candidate.candidate_id not in candidates
                ]
                ordered_new = ordered_new[:remaining_candidates]
                # 這一輪沒有新候選
                if not ordered_new:
                    emit("round_empty", round=str(round_number))
                    if provider_errors:
                        # A transient provider failure (bad JSON, timeout) must not end the run
                        # while rounds and model-call budget remain; the round limit bounds retries.
                        continue
                    break
                for candidate in ordered_new:
                    candidates[candidate.candidate_id] = candidate
                emit("candidates_generated", round=str(round_number), count=str(len(ordered_new)))

                # --- 第 4 步：Critic 審查（靜態規則，例如不得改測試檔、不得過大）---
                accepted: list[PatchCandidate] = []
                for candidate in ordered_new:
                    try:
                        # 每個候選都先過 Critic，不合格的不送去昂貴的沙箱驗證
                        critique = await _before_deadline(
                            partial(self.critic.critique, candidate, task),
                            deadline,
                        )
                    except BudgetDeadlineExceeded:
                        deadline_hit = True
                        emit("budget_exhausted", "wall-time budget reached during critique")
                        break
                    if critique.candidate_id != candidate.candidate_id:
                        raise ValueError("critic returned a result for a different candidate")
                    if critique.verdict is CritiqueVerdict.PASS:
                        accepted.append(candidate)
                        emit("critic_pass", candidate_id=candidate.candidate_id)
                    else:
                        emit(
                            "critic_reject",
                            "; ".join(critique.issues),
                            candidate_id=candidate.candidate_id,
                        )
                if deadline_hit:
                    break

                # --- 第 5 步：Oracle 驗證（在沙箱中建置、跑測試與 PoC）---
                # 依驗證次數預算截斷，再以 batch_size 分批處理
                remaining_validations = self.budget.max_validations - len(validations)
                accepted = accepted[:remaining_validations]
                for offset in range(0, len(accepted), self.budget.batch_size):
                    batch = accepted[offset : offset + self.budget.batch_size]
                    batch_results: list[tuple[PatchCandidate, ValidationResult]] = []
                    for candidate in batch:
                        try:
                            validation = await _before_deadline(
                                partial(self.oracle.validate, candidate, task, plan, baseline),
                                deadline,
                            )
                        except BudgetDeadlineExceeded:
                            deadline_hit = True
                            emit(
                                "budget_exhausted",
                                "wall-time budget reached during validation",
                                candidate_id=candidate.candidate_id,
                            )
                            break
                        if validation.candidate_id != candidate.candidate_id:
                            raise ValueError("Oracle returned a result for a different candidate")
                        validations.append(validation)
                        batch_results.append((candidate, validation))
                        emit(
                            "candidate_validated",
                            validation.summary,
                            candidate_id=candidate.candidate_id,
                            verdict=validation.overall.value,
                        )

                    # 這一批中通過全部驗證（verified_fix）的候選
                    verified = [
                        candidate
                        for candidate, result in batch_results
                        if result.overall is OverallVerdict.VERIFIED_FIX
                    ]
                    if verified:
                        # 有多個都通過時，挑改動檔案數與行數最少的（最小修補原則），同分用 id 決定
                        chosen = min(
                            verified, key=lambda item: self._candidate_rank(item, task.task_id)
                        )
                        emit("verified_fix_selected", candidate_id=chosen.candidate_id)
                        break
                    if deadline_hit:
                        break
                    # 沒有候選通過：把這批的驗證結果寫進記憶，下一輪的 Generator 會看到
                    for candidate, validation in batch_results:
                        try:
                            await _before_deadline(
                                partial(self.memory.remember, task, candidate, validation),
                                deadline,
                            )
                        except BudgetDeadlineExceeded:
                            deadline_hit = True
                            emit(
                                "budget_exhausted",
                                "wall-time budget reached while recording memory",
                                candidate_id=candidate.candidate_id,
                            )
                            break
                    if deadline_hit:
                        break
                if chosen is not None or deadline_hit:
                    break

        # --- 收尾：彙整成本、計算輸入指紋、組成結果 ---
        elapsed = time.monotonic() - started
        usage = getattr(self.generator, "usage", None)
        # 存檔所花的時間也算進總耗時，但不超過預算上限
        persistence_charge = 0.0
        if self.store is not None:
            persistence_charge = min(
                persistence_reserve,
                max(1e-12, self.budget.max_elapsed_seconds - elapsed),
            )
        # 成本摘要：用「結束值 − 起始值」算出這次執行真正用掉的模型呼叫、token 與費用
        cost = CostSummary(
            rounds=rounds,
            candidates_seen=len(candidates),
            candidates_validated=len(validations),
            elapsed_seconds=elapsed + persistence_charge,
            persistence_seconds=persistence_charge,
            model_calls=int(getattr(usage, "calls", 0)) - initial_model_calls,
            prompt_tokens=int(getattr(usage, "prompt_tokens", 0)) - initial_prompt_tokens,
            completion_tokens=int(getattr(usage, "completion_tokens", 0))
            - initial_completion_tokens,
            cost_usd=float(getattr(usage, "cost_usd", 0.0)) - initial_cost_usd,
        )
        # 輸入指紋：任務、驗證計畫、預算、位置、候選與基準快照的雜湊，用來證明結果對應哪一組輸入
        input_fingerprint = _derive_input_fingerprint(
            task,
            plan,
            self.budget,
            locations,
            tuple(candidates[key] for key in sorted(candidates)),
            baseline,
        )
        emit(
            "run_finished",
            chosen=candidate_or_none(chosen),
            elapsed=f"{elapsed:.6f}",
            input_fingerprint=input_fingerprint,
        )
        # 組成最終結果；all_candidates 依 id 排序以保持確定性
        repair_result = RepairResult(
            run_id=run_id,
            input_fingerprint=input_fingerprint,
            task_id=task.task_id,
            baseline=baseline,
            chosen=chosen,
            all_candidates=tuple(candidates[key] for key in sorted(candidates)),
            validations=tuple(validations),
            attempts=rounds,
            cost=cost,
            trace=tuple(trace),
            budget=self.budget,
        )
        if self.store is not None:
            # 最後把結果存檔（如果有設定 store）
            repair_result = await _before_deadline(
                partial(self.store.save, repair_result, deadline=final_deadline),
                final_deadline,
            )
        return repair_result

    # 候選的排序鍵：(改動檔案數, 改動行數, id)，越小越優先。
    # 政策檢查失敗的給最大值，排到最後。
    def _candidate_rank(self, candidate: PatchCandidate, task_id: str) -> tuple[int, int, str]:
        try:
            inspection = self.patch_policy.inspect(candidate, task_id)
        except PatchPolicyError:
            return (2**31 - 1, 2**31 - 1, candidate.candidate_id)
        return (
            inspection.changed_file_count,
            inspection.changed_lines,
            candidate.candidate_id,
        )


# trace 裡用字串表示「沒有選定任何候選」
def candidate_or_none(candidate: PatchCandidate | None) -> str:
    return candidate.candidate_id if candidate is not None else "none"


# 把所有輸入序列化成固定格式的 JSON（鍵排序、無多餘空白）再取 SHA-256，
# 同樣的輸入一定得到同樣的指紋。
def _derive_input_fingerprint(
    task: VulnTask,
    plan: ValidationPlan,
    budget: Budget,
    locations: tuple[CodeLocation, ...],
    candidates: tuple[PatchCandidate, ...],
    baseline: BaselineResult | None,
) -> str:
    payload = {
        "task": task.to_dict(),
        "plan": plan.to_dict(),
        "budget": budget.to_dict(),
        "locations": [location.to_dict() for location in locations],
        "candidates": [candidate.to_dict() for candidate in candidates],
        "snapshot": baseline.snapshot.to_dict()
        if baseline is not None and baseline.snapshot is not None
        else None,
    }
    # ensure_ascii=False 保留中文；sort_keys + 緊湊分隔符號，確保序列化結果唯一
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = ["BudgetDeadlineExceeded", "RepairOrchestrator"]
