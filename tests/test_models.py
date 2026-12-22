# 測試模型相關元件（models.py）：從 Git 快照讀程式碼、模型池去重與計費、單一供應者失敗不影響其他、各種預算上限，以及提示內容不含標準答案。
from __future__ import annotations

import unittest
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from vulnrepair.contracts import CodeLocation, FailureRecord, OverallVerdict, VulnTask
from vulnrepair.demo import demo_scenario
from vulnrepair.models import (
    GitSnapshotContextProvider,
    MappingContextProvider,
    ModelPoolGenerator,
    ModelResponse,
    build_patch_prompt,
)

DIFF = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-return value
+return escape(value)
"""


# 建立測試用的漏洞任務（描述為 HTML 注入）
def task() -> VulnTask:
    return VulnTask(
        task_id="task-model",
        cve_id="CVE-2099-1",
        cwe_id="CWE-79",
        description="HTML injection",
        repo_path="repo",
        language="python",
        affected_versions="< 2",
    )


# 建立測試用的程式碼位置
def location() -> CodeLocation:
    return CodeLocation(
        file_path="app.py",
        function_name="render",
        start_line=1,
        end_line=1,
        confidence=1.0,
        rationale="known fixture",
    )


# 假的模型客戶端：回傳固定的回應與用量
@dataclass
class FakeClient:
    model_id: str
    text: str
    cost_usd: float = 0.01

    # 回傳預先設定的回應
    async def complete(
        self,
        prompt: str,
        *,
        temperature: float,
        max_tokens: int,
        max_cost_usd: float,
    ) -> ModelResponse:
        self.last_prompt = prompt
        self.last_cost_limit = max_cost_usd
        return ModelResponse(
            text=self.text,
            model_id=self.model_id,
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=self.cost_usd,
        )


# 模型元件測試
class ModelTests(unittest.IsolatedAsyncioTestCase):
    # 提供給模型的程式碼來自已提交的快照，不是工作目錄裡未提交的修改
    async def test_git_context_uses_committed_snapshot_not_dirty_worktree(self) -> None:
        with TemporaryDirectory() as temporary, demo_scenario(Path(temporary)) as demo:
            (demo.repo / "app.py").write_text("DIRTY SECRET\n", encoding="utf-8")
            context = await GitSnapshotContextProvider().context(demo.task, demo.location)

        self.assertIn('return f"<p>{name}</p>"', context)
        self.assertNotIn("DIRTY SECRET", context)

    # 位置的路徑想跳出工作區（例如 ../）要被拒絕
    async def test_git_context_rejects_workspace_escape(self) -> None:
        provider = GitSnapshotContextProvider()
        unsafe = CodeLocation(
            file_path="../secret.txt",
            function_name=None,
            start_line=1,
            end_line=1,
            confidence=1.0,
            rationale="fixture",
        )
        with self.assertRaises(ValueError):
            await provider.context(task(), unsafe)

    # 模型池會合併重複的候選，並正確累計用量
    async def test_pool_deduplicates_and_accounts_usage(self) -> None:
        first = FakeClient("model-a", DIFF)
        second = FakeClient("model-b", f"```diff\n{DIFF}```")
        provider = MappingContextProvider({("app.py", 1, 1): "return value"})
        generator = ModelPoolGenerator((second, first), provider)
        candidates = await generator.generate(task(), (location(),), (), 2, 0.02)
        self.assertEqual(1, len(candidates))
        self.assertEqual(2, generator.usage.calls)
        self.assertEqual(20, generator.usage.prompt_tokens)
        self.assertEqual(0.02, generator.usage.cost_usd)

    # 某一個供應者失敗，不會取消其他供應者的結果
    async def test_provider_failure_does_not_cancel_pool(self) -> None:
        # 一個一定會失敗的客戶端
        @dataclass
        class BrokenClient:
            model_id: str = "broken"

            # 一律丟出錯誤，模擬供應者離線
            async def complete(
                self,
                prompt: str,
                *,
                temperature: float,
                max_tokens: int,
                max_cost_usd: float,
            ) -> ModelResponse:
                raise RuntimeError("offline")

        good = FakeClient("good", DIFF)
        provider = MappingContextProvider({("app.py", 1, 1): "return value"})
        generator = ModelPoolGenerator((BrokenClient(), good), provider)
        self.assertEqual(1, len(await generator.generate(task(), (location(),), (), 2, 0.02)))
        self.assertEqual(2, generator.usage.calls)
        self.assertEqual(1, len(generator.last_errors))
        self.assertIn("broken sample 1: RuntimeError", generator.last_errors[0])

    # 模型呼叫次數的上限在排程前就生效，不會先呼叫再檢查
    async def test_generation_limit_caps_model_calls_before_scheduling(self) -> None:
        first = FakeClient("model-a", DIFF)
        second = FakeClient("model-b", DIFF)
        provider = MappingContextProvider({("app.py", 1, 1): "return value"})
        generator = ModelPoolGenerator((first, second), provider, samples_per_model=3)
        candidates = await generator.generate(task(), (location(),), (), 1, 0.01)
        self.assertEqual(1, len(candidates))
        self.assertEqual(1, generator.usage.calls)

    # 平行呼叫前就先預留費用額度，避免同時超支
    async def test_cost_budget_is_reserved_before_concurrent_calls(self) -> None:
        first = FakeClient("model-a", DIFF)
        second = FakeClient("model-b", DIFF)
        provider = MappingContextProvider({("app.py", 1, 1): "return value"})
        generator = ModelPoolGenerator((first, second), provider)

        await generator.generate(task(), (location(),), (), 2, 0.02)

        self.assertAlmostEqual(0.01, first.last_cost_limit)
        self.assertAlmostEqual(0.01, second.last_cost_limit)
        self.assertLessEqual(generator.usage.cost_usd, 0.02)

    # 供應者回報的費用違反約定時，丟棄它的候選
    async def test_provider_cost_contract_violation_discards_candidates(self) -> None:
        client = FakeClient("over-budget", DIFF, cost_usd=0.02)
        provider = MappingContextProvider({("app.py", 1, 1): "return value"})
        generator = ModelPoolGenerator((client,), provider)

        candidates = await generator.generate(task(), (location(),), (), 1, 0.01)

        self.assertEqual((), candidates)
        self.assertEqual(1, generator.usage.calls)
        self.assertEqual(1, generator.usage.budget_violations)
        self.assertEqual(0.02, generator.usage.cost_usd)

    # 提示包含上一輪失敗的回饋，但絕不能含有標準答案欄位
    def test_prompt_contains_failure_feedback_but_no_ground_truth_field(self) -> None:
        failure = FailureRecord(
            task_id="task-model",
            candidate_id="a" * 64,
            overall=OverallVerdict.REJECTED,
            reason="exploit persisted",
        )
        prompt = build_patch_prompt(task(), location(), "return value", (failure,))
        self.assertIn("exploit persisted", prompt)
        self.assertNotIn("fixing_commit", prompt)


if __name__ == "__main__":
    unittest.main()
