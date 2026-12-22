# 測試介面（ports.py）：各 Protocol 可以在執行期檢查，而且宣告的方法都是非同步的。
from __future__ import annotations

import inspect
import unittest
from pathlib import Path

from vulnrepair.contracts import (
    BaselineResult,
    CodeLocation,
    CommandResult,
    CommandSpec,
    FailureRecord,
    PatchCandidate,
    RepairResult,
    ValidationPlan,
    ValidationResult,
    VulnTask,
)
from vulnrepair.ports import (
    CommandRunnerProtocol,
    CriticProtocol,
    GeneratorProtocol,
    LocalizerProtocol,
    MemoryProtocol,
    OracleProtocol,
    RunStoreProtocol,
)


# 一個實作所有介面的假物件，用來確認 isinstance 檢查通得過
class CompleteAdapter:
    # （假）定位
    async def localize(self, task: VulnTask): ...
    # （假）產生候選
    async def generate(
        self,
        task: VulnTask,
        locations: tuple[CodeLocation, ...],
        failures: tuple[FailureRecord, ...],
        limit: int,
        max_cost_usd: float,
    ): ...
    # （假）審查
    async def critique(self, candidate: PatchCandidate, task: VulnTask): ...
    # （假）建立基準線
    async def prepare_baseline(self, task: VulnTask, plan: ValidationPlan): ...
    # （假）驗證
    async def validate(
        self,
        candidate: PatchCandidate,
        task: VulnTask,
        plan: ValidationPlan,
        baseline: BaselineResult,
    ): ...
    # （假）取得失敗記錄
    async def failures(self, task_id: str): ...
    # （假）記住失敗
    async def remember(
        self, task: VulnTask, candidate: PatchCandidate, validation: ValidationResult
    ): ...
    # （假）執行指令
    async def run(self, spec: CommandSpec, workspace: Path) -> CommandResult: ...
    # （假）儲存結果
    async def save(self, result: RepairResult) -> RepairResult: ...
    # （假）讀取結果
    async def load(self, run_dir: Path) -> RepairResult: ...


# 介面定義測試
class ProtocolTests(unittest.TestCase):
    # 每個介面都能用 isinstance 在執行期檢查
    def test_protocols_are_runtime_checkable(self) -> None:
        adapter = CompleteAdapter()
        protocols = (
            LocalizerProtocol,
            GeneratorProtocol,
            CriticProtocol,
            OracleProtocol,
            MemoryProtocol,
            CommandRunnerProtocol,
            RunStoreProtocol,
        )
        for protocol in protocols:
            with self.subTest(protocol=protocol.__name__):
                self.assertIsInstance(adapter, protocol)

    # 介面宣告的方法都是 async，避免有人實作成同步而卡住事件迴圈
    def test_declared_port_methods_are_async(self) -> None:
        methods = (
            CompleteAdapter.localize,
            CompleteAdapter.generate,
            CompleteAdapter.critique,
            CompleteAdapter.prepare_baseline,
            CompleteAdapter.validate,
            CompleteAdapter.failures,
            CompleteAdapter.remember,
            CompleteAdapter.run,
            CompleteAdapter.save,
            CompleteAdapter.load,
        )
        self.assertTrue(all(inspect.iscoroutinefunction(method) for method in methods))


if __name__ == "__main__":
    unittest.main()
