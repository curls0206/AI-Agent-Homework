# 驗證 Oracle：決定一個候選修補「真的修好了沒有」的核心。
#
# 流程（每個候選都在兩個全新的工作區各跑一次）：
#   1. 基準線：在未修補的程式碼上，建置與測試要通過，PoC 要能打成功（漏洞確實存在）。
#   2. 候選：套用修補 → 建置 → 回歸測試 → PoC 必須被擋下。
#   3. 比對基準線與候選的 PoC 結果（差異驗證），才能判定 verified_fix。
#
# 設計原則是「失敗即關閉」：任何一步不確定（環境壞掉、證據缺失、格式不對），
# 結果就是 inconclusive 或 infra_error，絕不會被當成成功。
from __future__ import annotations

import hashlib
import json
from enum import IntEnum
from pathlib import Path
from typing import Any, Sequence

from .contracts import (
    BaselineResult,
    CommandResult,
    CommandSpec,
    OverallVerdict,
    PatchCandidate,
    SecurityOutcome,
    SnapshotMetadata,
    StageResult,
    StageVerdict,
    ValidationPlan,
    ValidationResult,
    VulnTask,
)
from .harness import HarnessError, verify_harness_binding
from .patches import PatchApplyError, PatchPolicy, PatchPolicyError
from .ports import CommandRunnerProtocol
from .snapshot import SnapshotMaterializer

# PoC／掃描器回報的證據 JSON 的版本號，不符就視為證據無效
EVIDENCE_SCHEMA_VERSION = "1.0"


# 建置與測試階段的「關卡」結果，數字越大越嚴重；用 max() 就能取多個階段中最嚴重的那個
class _Gate(IntEnum):
    OK = 0
    INCONCLUSIVE = 1
    REJECTED = 2
    INFRA_ERROR = 3


# 把任何值安全轉成字串（bytes 用 replace 模式解碼，避免亂碼造成例外）
def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


# 把值轉成指定的 Enum；轉不了就用備用值（例如執行器回傳了未知的判定 → 當作 infra_error）
def _enum_value(enum_type: type[Any], value: Any, fallback: Any) -> Any:
    if isinstance(value, enum_type):
        return value
    try:
        return enum_type(value)
    except (TypeError, ValueError):
        return fallback


# 建立一個階段結果（StageResult）的簡寫
def _stage(
    name: str,
    verdict: StageVerdict,
    reason_code: str,
    *,
    security_outcome: SecurityOutcome | None = None,
    message: str = "",
    command_result: CommandResult | None = None,
    artifacts: tuple[str, ...] = (),
) -> StageResult:
    return StageResult(
        stage=name,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        command_result=command_result,
        security_outcome=security_outcome,
        artifacts=artifacts,
    )


# 建立「略過」的階段結果；安全結果標記為不可用，避免被誤認為通過
def _skipped(name: str, reason_code: str) -> StageResult:
    return _stage(
        name,
        StageVerdict.SKIPPED,
        reason_code,
        security_outcome=SecurityOutcome.NOT_AVAILABLE,
    )


# 階段失敗是不是環境問題（逾時或基礎設施錯誤），而不是修補本身的問題
def _is_infrastructure(stage: StageResult) -> bool:
    return stage.verdict in (StageVerdict.INFRA_ERROR, StageVerdict.TIMEOUT)


# 取出階段的標準輸出（PoC 的證據 JSON 就在這裡）
def _stdout(stage: StageResult) -> str:
    if stage.command_result is None:
        return ""
    return stage.command_result.stdout


# 取出階段的結束碼
def _returncode(stage: StageResult) -> int | None:
    if stage.command_result is None:
        return None
    return stage.command_result.returncode


# 指令是否必須成功（預設是）
def _command_required(spec: CommandSpec | None) -> bool:
    return bool(spec is not None and getattr(spec, "required", True))


# 兩次取得的快照指紋必須相同且不為空，證明驗證期間原始碼沒有被換掉
def _snapshot_matches(left: Any, right: Any) -> bool:
    return left is not None and right is not None and left == right


# 驗證計畫的 SHA-256 標記，寫進基準線；候選驗證時用它確認「基準線與候選用的是同一份計畫」
def _plan_marker(plan: ValidationPlan) -> str:
    digest = hashlib.sha256(plan.to_json(indent=None).encode("utf-8")).hexdigest()
    return f"validation-plan-sha256:{digest}"


# 失敗即關閉的驗證管線。
# 指令執行器由外部注入：正式環境是加固的 Podman 容器，測試時可以是離線的假執行器。
# 快照取得與套用修補交給安全層；Oracle 負責順序、證據解析、差異比對與最終判定。
class VerificationOracle:
    """Fail-closed verification pipeline.

    The runner is injected so production can use a hardened container while
    tests can remain completely offline.  Repository materialization and patch
    application are delegated to the safety layer; the Oracle owns ordering,
    evidence parsing, differential comparison, and final verdict semantics.
    """

    # 初始化：保存設定並檢查參數
    def __init__(
        self,
        runner: CommandRunnerProtocol,
        *,
        snapshot_materializer: SnapshotMaterializer | None = None,
        patch_policy: PatchPolicy | None = None,
    ) -> None:
        # 執行器、快照產生器、修補政策都可注入，方便測試
        self._runner = runner
        self._snapshots = snapshot_materializer or SnapshotMaterializer()
        self._patches = patch_policy or PatchPolicy()

    # 建立基準線：在乾淨的原始碼上確認
    #   (1) 受信任的 PoC 資產沒被動過，(2) 建置與回歸測試能通過，(3) PoC 真的能打成功。
    # 三者都成立基準線才算 usable；否則後面的候選驗證一律不執行。
    async def prepare_baseline(self, task: VulnTask, plan: ValidationPlan) -> BaselineResult:
        stages: list[StageResult] = []
        snapshot = None

        # 第一步：檢查 PoC 資產的完整性（指紋要和計畫一致）。壞了就整個基準線作廢
        harness_stage = self._check_harness("baseline.harness.initial", task, plan)
        stages.append(harness_stage)
        if harness_stage.verdict is StageVerdict.INFRA_ERROR:
            stages.extend(
                self._skip_sequence("baseline.build", plan.build_commands, "harness_failed")
            )
            stages.extend(
                self._skip_sequence("baseline.test", plan.test_commands, "harness_failed")
            )
            stages.extend(self._skip_security("baseline", plan, "harness_failed"))
            return BaselineResult(
                task_id=task.task_id,
                snapshot=None,
                stages=tuple(stages),
                usable=False,
                summary="trusted validation harness failed integrity checks",
            )

        try:
            # 第一個工作區：只用來建置與跑回歸測試
            with self._snapshots.materialize(Path(task.repo_path), task.base_ref) as materialized:
                snapshot = materialized.metadata
                stages.append(
                    _stage(
                        "baseline.snapshot.build",
                        StageVerdict.PASS,
                        "snapshot_materialized",
                        artifacts=(_plan_marker(plan),),
                    )
                )
                # 建置（任一必要指令失敗就停止，測試會被標記為 blocked_by_build）
                build_stages, build_gate = await self._run_sequence(
                    "baseline.build", plan.build_commands, materialized.root
                )
                stages.extend(build_stages)
                if build_gate is _Gate.OK:
                    test_stages, test_gate = await self._run_sequence(
                        "baseline.test", plan.test_commands, materialized.root
                    )
                    stages.extend(test_stages)
                else:
                    test_gate = build_gate
                    stages.extend(
                        self._skip_sequence(
                            "baseline.test",
                            plan.test_commands,
                            "blocked_by_build",
                        )
                    )
        # 取得快照失敗屬於環境問題，記為 infra_error 而不是修補失敗
        except Exception as exc:
            stages.append(
                _stage(
                    "baseline.snapshot.build",
                    StageVerdict.INFRA_ERROR,
                    "snapshot_materialization_failed",
                    message=_text(exc),
                )
            )
            stages.extend(self._skip_security("baseline", plan, "snapshot_failed"))
            return BaselineResult(
                task_id=task.task_id,
                snapshot=None,
                stages=tuple(stages),
                usable=False,
                summary="baseline snapshot could not be materialized",
            )

        # 建置或測試沒過：基準線不可用，不去跑 PoC
        build_test_gate = max(build_gate, test_gate)
        if build_test_gate is not _Gate.OK:
            stages.extend(self._skip_security("baseline", plan, "build_or_tests_failed"))
            return BaselineResult(
                task_id=task.task_id,
                snapshot=snapshot,
                stages=tuple(stages),
                usable=False,
                summary="baseline build or regression tests did not pass",
            )

        try:
            # 第二個全新的工作區：只跑 PoC。與建置分開，PoC 與測試才不會互相污染
            with self._snapshots.materialize(Path(task.repo_path), task.base_ref) as materialized:
                # 兩個工作區必須來自同一個快照，否則基準線的證據不能互相對照
                if not _snapshot_matches(snapshot, materialized.metadata):
                    stages.append(
                        _stage(
                            "baseline.snapshot.security",
                            StageVerdict.INFRA_ERROR,
                            "snapshot_changed_during_baseline",
                        )
                    )
                    stages.extend(
                        self._skip_security("baseline", plan, "snapshot_identity_mismatch")
                    )
                    return BaselineResult(
                        task_id=task.task_id,
                        snapshot=snapshot,
                        stages=tuple(stages),
                        usable=False,
                        summary="baseline snapshot identity changed",
                    )
                stages.append(
                    _stage(
                        "baseline.snapshot.security",
                        StageVerdict.PASS,
                        "snapshot_materialized",
                    )
                )
                # 跑 PoC 前再檢查一次資產完整性，防止兩步之間被改動
                harness_stage = self._check_harness("baseline.harness.security", task, plan)
                stages.append(harness_stage)
                if harness_stage.verdict is StageVerdict.INFRA_ERROR:
                    stages.extend(self._skip_security("baseline", plan, "harness_failed"))
                    return BaselineResult(
                        task_id=task.task_id,
                        snapshot=snapshot,
                        stages=tuple(stages),
                        usable=False,
                        summary="trusted validation harness changed before security validation",
                    )
                # 在未修補的程式碼上跑 PoC（預期要成功打到漏洞）
                security_stages = await self._run_security("baseline", plan, materialized.root)
                stages.extend(security_stages)
        except Exception as exc:
            stages.append(
                _stage(
                    "baseline.snapshot.security",
                    StageVerdict.INFRA_ERROR,
                    "snapshot_materialization_failed",
                    message=_text(exc),
                )
            )
            stages.extend(self._skip_security("baseline", plan, "snapshot_failed"))
            return BaselineResult(
                task_id=task.task_id,
                snapshot=snapshot,
                stages=tuple(stages),
                usable=False,
                summary="baseline security workspace could not be materialized",
            )

        # PoC 能重現漏洞才算基準線可用
        usable, summary = self._baseline_security_usable(plan, security_stages)
        return BaselineResult(
            task_id=task.task_id,
            snapshot=snapshot,
            stages=tuple(stages),
            usable=usable,
            summary=summary,
        )

    # 驗證一個候選修補，回傳 ValidationResult。
    # 順序：檢查基準線 → 新工作區套用修補並建置、跑測試 → 另一個新工作區套用修補並跑 PoC → 與基準線比對。
    async def validate(
        self,
        candidate: PatchCandidate,
        task: VulnTask,
        plan: ValidationPlan,
        baseline: BaselineResult,
    ) -> ValidationResult:
        stages: list[StageResult] = []
        if baseline.task_id != task.task_id:
            stages.append(
                _stage(
                    "candidate.baseline",
                    StageVerdict.INFRA_ERROR,
                    "baseline_task_mismatch",
                )
            )
            return self._validation(
                candidate,
                stages,
                OverallVerdict.INFRA_ERROR,
                "baseline belongs to another task",
            )

        # 基準線與這次驗證必須使用同一份驗證計畫，否則比較沒有意義
        expected_plan_marker = _plan_marker(plan)
        if not any(expected_plan_marker in stage.artifacts for stage in baseline.stages):
            stages.append(
                _stage(
                    "candidate.baseline",
                    StageVerdict.INFRA_ERROR,
                    "baseline_plan_mismatch",
                )
            )
            return self._validation(
                candidate,
                stages,
                OverallVerdict.INFRA_ERROR,
                "baseline was prepared with a different validation plan",
                snapshot=baseline.snapshot,
            )

        # 基準線不可用就不執行候選（沒有「修補前確實有漏洞」的證據，就無從說修補有效）
        if not baseline.usable:
            baseline_infra = any(_is_infrastructure(item) for item in baseline.stages)
            verdict = OverallVerdict.INFRA_ERROR if baseline_infra else OverallVerdict.INCONCLUSIVE
            stages.append(
                _stage(
                    "candidate.baseline",
                    StageVerdict.INFRA_ERROR if baseline_infra else StageVerdict.SKIPPED,
                    "baseline_unusable",
                )
            )
            return self._validation(
                candidate,
                stages,
                verdict,
                "candidate not run: baseline unusable",
                snapshot=baseline.snapshot,
            )

        stages.append(_stage("candidate.baseline", StageVerdict.PASS, "baseline_usable"))
        # 候選驗證前再檢查一次 PoC 資產
        harness_stage = self._check_harness("candidate.harness.initial", task, plan)
        stages.append(harness_stage)
        if harness_stage.verdict is StageVerdict.INFRA_ERROR:
            stages.extend(
                self._skip_sequence("candidate.build", plan.build_commands, "harness_failed")
            )
            stages.extend(
                self._skip_sequence("candidate.test", plan.test_commands, "harness_failed")
            )
            stages.extend(self._skip_security("candidate", plan, "harness_failed"))
            return self._validation(
                candidate,
                stages,
                OverallVerdict.INFRA_ERROR,
                "trusted validation harness failed integrity checks",
                snapshot=baseline.snapshot,
            )

        try:
            # 候選的建置工作區：全新的快照，套用修補後建置並跑回歸測試
            with self._snapshots.materialize(Path(task.repo_path), task.base_ref) as materialized:
                if not _snapshot_matches(baseline.snapshot, materialized.metadata):
                    stages.append(
                        _stage(
                            "candidate.snapshot.build",
                            StageVerdict.INFRA_ERROR,
                            "snapshot_differs_from_baseline",
                        )
                    )
                    return self._validation(
                        candidate,
                        stages,
                        OverallVerdict.INFRA_ERROR,
                        "candidate snapshot differs from baseline",
                        snapshot=baseline.snapshot,
                    )
                stages.append(
                    _stage(
                        "candidate.snapshot.build",
                        StageVerdict.PASS,
                        "snapshot_materialized",
                    )
                )
                # 套用修補：違反政策（改測試檔、路徑不安全）或套不上都算 rejected；環境問題才算 infra_error
                apply_stage = self._apply_patch(
                    "candidate.patch.build", candidate, task, materialized.root
                )
                stages.append(apply_stage)
                if apply_stage.verdict is not StageVerdict.PASS:
                    return self._validation(
                        candidate,
                        stages,
                        OverallVerdict.INFRA_ERROR
                        if _is_infrastructure(apply_stage)
                        else OverallVerdict.REJECTED,
                        "candidate patch could not be applied",
                        snapshot=baseline.snapshot,
                    )

                build_stages, build_gate = await self._run_sequence(
                    "candidate.build", plan.build_commands, materialized.root
                )
                stages.extend(build_stages)
                if build_gate is _Gate.OK:
                    test_stages, test_gate = await self._run_sequence(
                        "candidate.test", plan.test_commands, materialized.root
                    )
                    stages.extend(test_stages)
                else:
                    test_gate = build_gate
                    stages.extend(
                        self._skip_sequence(
                            "candidate.test",
                            plan.test_commands,
                            "blocked_by_build",
                        )
                    )
        except Exception as exc:
            stages.append(
                _stage(
                    "candidate.snapshot.build",
                    StageVerdict.INFRA_ERROR,
                    "workspace_preparation_failed",
                    message=_text(exc),
                )
            )
            return self._validation(
                candidate,
                stages,
                OverallVerdict.INFRA_ERROR,
                "candidate build workspace failed",
                snapshot=baseline.snapshot,
            )

        # 建置或回歸測試沒過：候選被拒絕，不必再跑 PoC（省時間）
        build_test_gate = max(build_gate, test_gate)
        if build_test_gate is not _Gate.OK:
            verdict = self._overall_for_gate(build_test_gate)
            return self._validation(
                candidate,
                stages,
                verdict,
                "candidate build or regression tests did not pass",
                snapshot=baseline.snapshot,
            )

        try:
            # 候選的安全工作區：另一個全新快照，修補後只跑 PoC
            with self._snapshots.materialize(Path(task.repo_path), task.base_ref) as materialized:
                if not _snapshot_matches(baseline.snapshot, materialized.metadata):
                    stages.append(
                        _stage(
                            "candidate.snapshot.security",
                            StageVerdict.INFRA_ERROR,
                            "snapshot_differs_from_baseline",
                        )
                    )
                    return self._validation(
                        candidate,
                        stages,
                        OverallVerdict.INFRA_ERROR,
                        "candidate security snapshot differs from baseline",
                        snapshot=baseline.snapshot,
                    )
                stages.append(
                    _stage(
                        "candidate.snapshot.security",
                        StageVerdict.PASS,
                        "snapshot_materialized",
                    )
                )
                apply_stage = self._apply_patch(
                    "candidate.patch.security", candidate, task, materialized.root
                )
                stages.append(apply_stage)
                if apply_stage.verdict is not StageVerdict.PASS:
                    return self._validation(
                        candidate,
                        stages,
                        OverallVerdict.INFRA_ERROR
                        if _is_infrastructure(apply_stage)
                        else OverallVerdict.REJECTED,
                        "candidate patch could not be applied to security workspace",
                        snapshot=baseline.snapshot,
                    )
                harness_stage = self._check_harness("candidate.harness.security", task, plan)
                stages.append(harness_stage)
                if harness_stage.verdict is StageVerdict.INFRA_ERROR:
                    stages.extend(self._skip_security("candidate", plan, "harness_failed"))
                    return self._validation(
                        candidate,
                        stages,
                        OverallVerdict.INFRA_ERROR,
                        "trusted validation harness changed before security validation",
                        snapshot=baseline.snapshot,
                    )
                # 在修補後的程式碼上跑 PoC（預期要被擋下）
                security_stages = await self._run_security("candidate", plan, materialized.root)
                stages.extend(security_stages)
        except Exception as exc:
            stages.append(
                _stage(
                    "candidate.snapshot.security",
                    StageVerdict.INFRA_ERROR,
                    "workspace_preparation_failed",
                    message=_text(exc),
                )
            )
            return self._validation(
                candidate,
                stages,
                OverallVerdict.INFRA_ERROR,
                "candidate security workspace failed",
                snapshot=baseline.snapshot,
            )

        # 差異驗證：比對基準線與修補後的 PoC 結果，決定最終判定
        overall, summary = self._candidate_security_verdict(plan, baseline.stages, security_stages)
        return self._validation(
            candidate,
            stages,
            overall,
            summary,
            snapshot=baseline.snapshot,
        )

    # 依序執行一組指令；遇到必要指令失敗就停止，後面的標記為略過。
    # 回傳各階段結果，以及這一組中最嚴重的關卡。
    async def _run_sequence(
        self,
        prefix: str,
        specs: Sequence[CommandSpec],
        workspace: Path,
    ) -> tuple[list[StageResult], _Gate]:
        if not specs:
            return [_skipped(prefix, "no_commands_configured")], _Gate.OK

        stages: list[StageResult] = []
        gate = _Gate.OK
        halted = False
        for index, spec in enumerate(specs):
            name = f"{prefix}.{index}"
            if halted:
                stages.append(_skipped(name, "blocked_by_previous_required_stage"))
                continue
            result = await self._execute(name, spec, workspace)
            stages.append(result)
            if not _command_required(spec) or result.verdict is StageVerdict.PASS:
                continue
            stage_gate = self._gate_for_stage(result)
            gate = max(gate, stage_gate)
            halted = True
        return stages, gate

    # 確認 PoC／掃描器資產沒有被改過（指紋比對）。沒設定資產就略過，不算錯誤
    def _check_harness(
        self,
        stage_name: str,
        task: VulnTask,
        plan: ValidationPlan,
    ) -> StageResult:
        """Bind configured security evidence to an immutable external harness."""

        runner_exposes_harness = hasattr(self._runner, "harness_dir")
        try:
            observed = verify_harness_binding(
                repo_path=task.repo_path,
                plan=plan,
                runner_harness_dir=getattr(self._runner, "harness_dir", None),
                runner_exposes_harness=runner_exposes_harness,
            )
        except HarnessError as exc:
            return _stage(
                stage_name,
                StageVerdict.INFRA_ERROR,
                exc.reason_code,
                security_outcome=SecurityOutcome.HARNESS_ERROR,
                message=_text(exc),
            )
        if observed is None:
            return _skipped(stage_name, "security_harness_not_configured")
        return _stage(
            stage_name,
            StageVerdict.PASS,
            "trusted_harness_verified",
            artifacts=(f"harness-sha256:{observed}",),
        )

    # 執行單一指令並把各種失敗歸類：
    # 逾時 → timeout；找不到執行檔或例外 → infra_error；回傳型別不對 → infra_error。
    # 另有一道保險：宣稱 PASS 卻帶非零結束碼的結果視為不一致，一律當作 infra_error。
    async def _execute(self, name: str, spec: CommandSpec, workspace: Path) -> StageResult:
        try:
            runner_result: object = await self._runner.run(spec, workspace)
        except TimeoutError as exc:
            return _stage(
                name,
                StageVerdict.TIMEOUT,
                "runner_timeout",
                message=_text(exc),
            )
        except (FileNotFoundError, OSError) as exc:
            return _stage(
                name,
                StageVerdict.INFRA_ERROR,
                "runner_executable_missing",
                message=_text(exc),
            )
        except Exception as exc:
            return _stage(
                name,
                StageVerdict.INFRA_ERROR,
                "runner_exception",
                message=_text(exc),
            )

        if not isinstance(runner_result, CommandResult):
            return _stage(
                name,
                StageVerdict.INFRA_ERROR,
                "invalid_runner_result",
                message=(f"runner returned {type(runner_result).__name__}, expected CommandResult"),
            )
        result = runner_result
        verdict = _enum_value(
            StageVerdict,
            getattr(result, "verdict", None),
            StageVerdict.INFRA_ERROR,
        )
        returncode = getattr(result, "returncode", None)
        if verdict is StageVerdict.PASS and returncode not in (None, 0):
            verdict = StageVerdict.INFRA_ERROR
            reason = "inconsistent_runner_result"
        else:
            reason = _text(getattr(result, "reason_code", "")) or (
                "command_passed" if verdict is StageVerdict.PASS else "command_failed"
            )
        return _stage(
            name,
            verdict,
            reason,
            command_result=result,
        )

    # 跑安全驗證：PoC 與掃描器，沒設定的就略過
    async def _run_security(
        self, phase: str, plan: ValidationPlan, workspace: Path
    ) -> list[StageResult]:
        stages: list[StageResult] = []
        if plan.poc_command is None:
            stages.append(_skipped(f"{phase}.poc", "poc_not_configured"))
        else:
            stages.append(await self._run_poc(f"{phase}.poc", plan.poc_command, workspace, phase))

        if plan.scanner_command is None:
            stages.append(_skipped(f"{phase}.scanner", "scanner_not_configured"))
        else:
            stages.append(
                await self._run_scanner(
                    f"{phase}.scanner",
                    plan.scanner_command,
                    workspace,
                    phase,
                    plan.target_finding,
                )
            )
        return stages

    # 執行 PoC 並解讀它輸出的證據 JSON。
    # 基準線階段：結果要是 vulnerable（漏洞可重現）才算通過；
    # 候選階段：結果要是 blocked 或 clean（攻擊被擋下）才算通過。
    # 證據格式錯誤或回報 harness_error 一律視為環境問題。
    async def _run_poc(
        self,
        name: str,
        spec: CommandSpec,
        workspace: Path,
        phase: str,
    ) -> StageResult:
        process = await self._execute(name, spec, workspace)
        process = self._security_process_stage(process)
        if process.verdict is not StageVerdict.PASS:
            return process

        try:
            evidence = self._parse_evidence(_stdout(process))
            outcome = SecurityOutcome(evidence["outcome"])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            return self._replace_stage(
                process,
                verdict=StageVerdict.INFRA_ERROR,
                reason_code="malformed_poc_evidence",
                security_outcome=SecurityOutcome.HARNESS_ERROR,
                message=self._join_error(process.message, exc),
            )

        if outcome is SecurityOutcome.NOT_AVAILABLE:
            return self._replace_stage(
                process,
                verdict=StageVerdict.SKIPPED,
                reason_code="poc_evidence_not_available",
                security_outcome=outcome,
            )
        if outcome is SecurityOutcome.HARNESS_ERROR:
            return self._replace_stage(
                process,
                verdict=StageVerdict.INFRA_ERROR,
                reason_code="poc_harness_error",
                security_outcome=outcome,
            )

        if phase == "baseline":
            passed = outcome is SecurityOutcome.VULNERABLE
            reason = "baseline_vulnerability_reproduced" if passed else "baseline_not_vulnerable"
        else:
            passed = outcome in (SecurityOutcome.BLOCKED, SecurityOutcome.CLEAN)
            reason = "patched_exploit_blocked" if passed else "patched_exploit_persists"
        return self._replace_stage(
            process,
            verdict=StageVerdict.PASS if passed else StageVerdict.FAIL,
            reason_code=reason,
            security_outcome=outcome,
        )

    # 執行掃描器並檢查目標發現（finding）是否還存在：
    # 基準線要看得到，修補後要消失才算通過。
    async def _run_scanner(
        self,
        name: str,
        spec: CommandSpec,
        workspace: Path,
        phase: str,
        target_finding: str | None,
    ) -> StageResult:
        process = await self._execute(name, spec, workspace)
        process = self._security_process_stage(process)
        if process.verdict is not StageVerdict.PASS:
            return process
        if not target_finding:
            return self._replace_stage(
                process,
                verdict=StageVerdict.INFRA_ERROR,
                reason_code="scanner_target_finding_missing",
                security_outcome=SecurityOutcome.HARNESS_ERROR,
            )

        try:
            evidence = self._parse_evidence(_stdout(process))
            raw_findings = evidence["findings"]
            if not isinstance(raw_findings, list):
                raise TypeError("findings must be a list")
            findings: set[str] = set()
            for item in raw_findings:
                if isinstance(item, str):
                    findings.add(item)
                elif isinstance(item, dict) and isinstance(item.get("fingerprint"), str):
                    findings.add(item["fingerprint"])
                else:
                    raise TypeError("each finding must expose a fingerprint")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            return self._replace_stage(
                process,
                verdict=StageVerdict.INFRA_ERROR,
                reason_code="malformed_scanner_evidence",
                security_outcome=SecurityOutcome.HARNESS_ERROR,
                message=self._join_error(process.message, exc),
            )

        present = target_finding in findings
        outcome = SecurityOutcome.FINDING_PRESENT if present else SecurityOutcome.CLEAN
        passed = present if phase == "baseline" else not present
        if phase == "baseline":
            reason = (
                "baseline_target_finding_present" if passed else "baseline_target_finding_absent"
            )
        else:
            reason = (
                "patched_target_finding_absent" if passed else "patched_target_finding_persists"
            )
        return self._replace_stage(
            process,
            verdict=StageVerdict.PASS if passed else StageVerdict.FAIL,
            reason_code=reason,
            security_outcome=outcome,
        )

    # 解析 PoC／掃描器的 JSON 證據，並檢查版本號與 harness_ok 旗標（證據產生者自己要回報運作正常）
    @staticmethod
    def _parse_evidence(stdout: str) -> dict[str, Any]:
        value = json.loads(stdout)
        if not isinstance(value, dict):
            raise TypeError("evidence must be a JSON object")
        if value.get("schema_version") != EVIDENCE_SCHEMA_VERSION:
            raise ValueError("unsupported evidence schema")
        if value.get("harness_ok") is not True:
            raise ValueError("harness did not report healthy execution")
        return value

    # PoC 行程本身必須正常結束（結束碼 0），否則就是資產出問題，不是漏洞有沒有被修掉
    @staticmethod
    def _security_process_stage(process: StageResult) -> StageResult:
        if process.verdict is StageVerdict.PASS and _returncode(process) in (None, 0):
            return process
        verdict = (
            StageVerdict.TIMEOUT
            if process.verdict is StageVerdict.TIMEOUT
            else StageVerdict.INFRA_ERROR
        )
        return VerificationOracle._replace_stage(
            process,
            verdict=verdict,
            reason_code="security_harness_process_failed",
            security_outcome=SecurityOutcome.HARNESS_ERROR,
        )

    # 套用候選修補並把錯誤分類：政策違規與套用失敗是候選的問題（fail）；
    # git 不存在、工作區無效、逾時屬於環境問題（infra_error）。
    def _apply_patch(
        self,
        name: str,
        candidate: PatchCandidate,
        task: VulnTask,
        workspace: Path,
    ) -> StageResult:
        try:
            self._patches.apply(candidate, task.task_id, workspace)
            return _stage(name, StageVerdict.PASS, "patch_applied")
        except PatchPolicyError as exc:
            return _stage(
                name,
                StageVerdict.FAIL,
                exc.reason_code,
                message=_text(exc),
            )
        except PatchApplyError as exc:
            infrastructure_codes = {
                "git_missing",
                "git_spawn_error",
                "invalid_workspace",
                "patch_apply_timeout",
            }
            return _stage(
                name,
                StageVerdict.INFRA_ERROR
                if exc.reason_code in infrastructure_codes
                else StageVerdict.FAIL,
                exc.reason_code,
                message=_text(exc),
            )
        except Exception as exc:
            return _stage(
                name,
                StageVerdict.INFRA_ERROR,
                "patch_application_error",
                message=_text(exc),
            )

    # 判斷基準線的安全訊號是否成立：每個必要的安全指令（PoC／掃描器）都必須通過，
    # 至少要有一個必要訊號，否則不可用。
    @staticmethod
    def _baseline_security_usable(
        plan: ValidationPlan, stages: Sequence[StageResult]
    ) -> tuple[bool, str]:
        by_name = {item.stage.rsplit(".", 1)[-1]: item for item in stages}
        required = {
            "poc": plan.poc_command,
            "scanner": plan.scanner_command,
        }
        required_count = 0
        for name, spec in required.items():
            if not _command_required(spec):
                continue
            required_count += 1
            result = by_name.get(name)
            if result is None or result.verdict is not StageVerdict.PASS:
                if result is not None and _is_infrastructure(result):
                    return False, "baseline security harness failed"
                return False, "baseline vulnerability evidence was not established"
        if required_count == 0:
            return False, "no required baseline security signal is configured"
        return True, "baseline vulnerability evidence established"

    # 差異驗證的最終判定。規則（由嚴到寬）：
    #   - 修補後攻擊或發現仍然存在 → rejected。
    #   - 缺基準線或缺修補後的證據、證據不明 → inconclusive。
    #   - 安全資產失效 → infra_error。
    #   - 所有必要訊號都從「有漏洞」變成「沒有漏洞」→ verified_fix。
    # 沒有任何必要訊號時一律 inconclusive，不會預設成功。
    @staticmethod
    def _candidate_security_verdict(
        plan: ValidationPlan,
        baseline_stages: Sequence[StageResult],
        candidate_stages: Sequence[StageResult],
    ) -> tuple[OverallVerdict, str]:
        baseline = {item.stage.rsplit(".", 1)[-1]: item for item in baseline_stages}
        candidate = {item.stage.rsplit(".", 1)[-1]: item for item in candidate_stages}
        specifications = {
            "poc": plan.poc_command,
            "scanner": plan.scanner_command,
        }

        passed_required = 0
        required_total = 0
        for name, spec in specifications.items():
            if spec is None:
                continue
            before = baseline.get(name)
            after = candidate.get(name)

            if after is not None and (
                after.security_outcome is SecurityOutcome.VULNERABLE
                or after.security_outcome is SecurityOutcome.FINDING_PRESENT
            ):
                return OverallVerdict.REJECTED, "security signal persists after patch"

            if not _command_required(spec):
                continue
            required_total += 1
            if before is None or before.verdict is not StageVerdict.PASS:
                return OverallVerdict.INCONCLUSIVE, "baseline evidence is missing"
            if after is None:
                return OverallVerdict.INCONCLUSIVE, "patched evidence is missing"
            if _is_infrastructure(after):
                return OverallVerdict.INFRA_ERROR, "security harness failed"
            if after.verdict is not StageVerdict.PASS:
                return OverallVerdict.INCONCLUSIVE, "patched evidence is inconclusive"
            passed_required += 1

        if required_total == 0 or passed_required == 0:
            return OverallVerdict.INCONCLUSIVE, "no required differential security signal passed"
        if passed_required != required_total:
            return OverallVerdict.INCONCLUSIVE, "not every required security signal passed"
        return OverallVerdict.VERIFIED_FIX, "required differential security evidence passed"

    # 把一組指令全部標為略過（例如建置失敗後，測試就不跑了）
    @staticmethod
    def _skip_sequence(prefix: str, specs: Sequence[CommandSpec], reason: str) -> list[StageResult]:
        if not specs:
            return [_skipped(prefix, reason)]
        return [_skipped(f"{prefix}.{index}", reason) for index, _ in enumerate(specs)]

    # 把 PoC 與掃描器標為略過
    @staticmethod
    def _skip_security(phase: str, plan: ValidationPlan, reason: str) -> list[StageResult]:
        return [
            _skipped(f"{phase}.poc", reason),
            _skipped(f"{phase}.scanner", reason),
        ]

    # 把單一階段的結果對應成關卡等級
    @staticmethod
    def _gate_for_stage(stage: StageResult) -> _Gate:
        if stage.verdict is StageVerdict.PASS:
            return _Gate.OK
        if _is_infrastructure(stage):
            return _Gate.INFRA_ERROR
        if stage.verdict is StageVerdict.SKIPPED:
            return _Gate.INCONCLUSIVE
        return _Gate.REJECTED

    # 把關卡等級對應成最終判定
    @staticmethod
    def _overall_for_gate(gate: _Gate) -> OverallVerdict:
        if gate is _Gate.INFRA_ERROR:
            return OverallVerdict.INFRA_ERROR
        if gate is _Gate.REJECTED:
            return OverallVerdict.REJECTED
        return OverallVerdict.INCONCLUSIVE

    # 複製一個階段結果並換掉判定、原因與安全結果（資料契約不可變，只能建立新物件）
    @staticmethod
    def _replace_stage(
        original: StageResult,
        *,
        verdict: StageVerdict,
        reason_code: str,
        security_outcome: SecurityOutcome,
        message: str | None = None,
    ) -> StageResult:
        return _stage(
            original.stage,
            verdict,
            reason_code,
            security_outcome=security_outcome,
            message=original.message if message is None else message,
            command_result=original.command_result,
            artifacts=original.artifacts,
        )

    # 把新的錯誤訊息接在既有訊息後面
    @staticmethod
    def _join_error(existing: str, error: Exception) -> str:
        detail = _text(error)
        return f"{existing}\n{detail}".strip()

    # 組成 ValidationResult 的簡寫
    @staticmethod
    def _validation(
        candidate: PatchCandidate,
        stages: Sequence[StageResult],
        overall: OverallVerdict,
        summary: str,
        *,
        snapshot: SnapshotMetadata | None = None,
    ) -> ValidationResult:
        return ValidationResult(
            candidate_id=candidate.candidate_id,
            stages=tuple(stages),
            overall=overall,
            summary=summary,
            snapshot=snapshot,
        )


__all__ = ["EVIDENCE_SCHEMA_VERSION", "VerificationOracle"]
