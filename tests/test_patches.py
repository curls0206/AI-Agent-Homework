# 測試修補政策（patches.py）：diff 的解析與雜湊、路徑安全、不能動驗證資產、不接受二進位／符號連結／模式變更／改名，以及大小限制與安全套用。
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from vulnrepair.contracts import PatchCandidate
from vulnrepair.patches import PatchApplyError, PatchLimits, PatchPolicy, PatchPolicyError

VALID_DIFF = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-print('old')
+print('new')
"""


# 建立測試用的候選修補
def candidate(diff: str = VALID_DIFF, *, task_id: str = "task-1") -> PatchCandidate:
    return PatchCandidate(task_id=task_id, diff=diff)


# 修補政策檢查
class PatchPolicyTests(unittest.TestCase):
    # 建立預設政策
    def setUp(self) -> None:
        self.policy = PatchPolicy()

    # 輔助：確認被拒絕，且原因代碼符合預期
    def assert_reason(self, reason: str, diff: str, *, policy: PatchPolicy | None = None) -> None:
        with self.assertRaises(PatchPolicyError) as raised:
            (policy or self.policy).inspect(candidate(diff), "task-1")
        self.assertEqual(raised.exception.reason_code, reason)

    # 合法的 diff 能被解析並算出雜湊
    def test_valid_diff_is_parsed_and_hashed(self) -> None:
        inspection = self.policy.inspect(candidate(), "task-1")
        self.assertEqual(inspection.changed_files, ("app.py",))
        self.assertEqual(inspection.additions, 1)
        self.assertEqual(inspection.deletions, 1)
        self.assertEqual(inspection.changed_lines, 2)
        self.assertEqual(len(inspection.digest_sha256), 64)

    # 候選必須屬於同一個任務
    def test_candidate_must_belong_to_task(self) -> None:
        with self.assertRaises(PatchPolicyError) as raised:
            self.policy.inspect(candidate(task_id="other-task"), "task-1")
        self.assertEqual(raised.exception.reason_code, "task_mismatch")

    # 路徑穿越（../）、絕對路徑與 .git 等版本控制路徑都拒絕
    def test_traversal_absolute_and_vcs_paths_are_rejected(self) -> None:
        for path, reason in (
            ("../escape.py", "path_traversal"),
            ("/etc/passwd", "absolute_path"),
            (".git/config", "vcs_metadata"),
            ("src//app.py", "unsafe_path"),
        ):
            with self.subTest(path=path):
                diff = VALID_DIFF.replace("app.py", path)
                self.assert_reason(reason, diff)

    # 修改測試、PoC、建置設定等驗證資產的修補要拒絕（不能靠改測試來「通過」）
    def test_validation_and_build_assets_are_rejected(self) -> None:
        for path in (
            "tests/test_app.py",
            "poc/exploit.py",
            ".github/workflows/ci.yml",
            "pyproject.toml",
            "requirements-dev.txt",
            "Dockerfile",
            ".gitmodules",
            "src/conftest.py",
            "sitecustomize.py",
            "__tests__/app.test.js",
            "spec/app_spec.rb",
            "src/foo_test.go",
            "src/foo.test.ts",
            "src/foo_spec.rb",
            "src/foo.spec.ts",
            "src/component.snap",
            "fixtures/expected.json",
        ):
            with self.subTest(path=path):
                self.assert_reason("validation_asset", VALID_DIFF.replace("app.py", path))

    # 二進位檔、子模組、符號連結與檔案權限變更都拒絕
    def test_binary_submodule_symlink_and_mode_changes_are_rejected(self) -> None:
        self.assert_reason(
            "binary_patch",
            "diff --git a/app.bin b/app.bin\nGIT binary patch\nliteral 0\n",
        )
        self.assert_reason(
            "submodule_patch",
            VALID_DIFF.replace("index 1111111..2222222 100644", "new file mode 160000"),
        )
        self.assert_reason(
            "symlink_patch",
            VALID_DIFF.replace("index 1111111..2222222 100644", "new file mode 120000"),
        )
        self.assert_reason(
            "mode_change",
            VALID_DIFF.replace(
                "index 1111111..2222222 100644",
                "old mode 100644\nnew mode 100755",
            ),
        )

    # 改名與帶引號的特殊路徑拒絕，避免路徑被誤判
    def test_rename_and_quoted_paths_are_rejected(self) -> None:
        renamed = VALID_DIFF.replace(
            "diff --git a/app.py b/app.py",
            "diff --git a/app.py b/new.py",
        ).replace("+++ b/app.py", "+++ b/new.py")
        self.assert_reason("rename_or_copy", renamed)
        quoted = VALID_DIFF.replace(
            "diff --git a/app.py b/app.py",
            'diff --git "a/app.py" "b/app.py"',
        )
        self.assert_reason("ambiguous_path", quoted)

    # diff 大小、檔案數與修改行數超過上限就拒絕
    def test_size_file_and_changed_line_limits_are_enforced(self) -> None:
        self.assert_reason(
            "patch_too_large",
            VALID_DIFF,
            policy=PatchPolicy(limits=PatchLimits(max_bytes=32)),
        )
        second = (
            VALID_DIFF.replace("app.py", "second.py")
            .replace("old", "before")
            .replace("new", "after")
        )
        self.assert_reason(
            "too_many_files",
            VALID_DIFF + second,
            policy=PatchPolicy(limits=PatchLimits(max_files=1)),
        )
        self.assert_reason(
            "too_many_changed_lines",
            VALID_DIFF,
            policy=PatchPolicy(limits=PatchLimits(max_changed_lines=1)),
        )

    # 套用時用嚴格的 git 流程，只會改到目標檔案
    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_apply_uses_strict_git_path_and_changes_only_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "app.py"
            target.write_bytes(b"print('old')\n")
            inspection = self.policy.apply(candidate(), "task-1", root)
            self.assertEqual(target.read_bytes(), b"print('new')\n")
            self.assertEqual(inspection.changed_files, ("app.py",))

    # 預檢失敗（patch_check_failed）時，目標檔案內容不變，也不會留下 .rej／.orig 檔
    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_failed_check_never_mutates_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "app.py"
            target.write_text("different content\n", encoding="utf-8")
            before = target.read_bytes()
            with self.assertRaises(PatchApplyError) as raised:
                self.policy.apply(candidate(), "task-1", root)
            self.assertEqual(raised.exception.reason_code, "patch_check_failed")
            self.assertEqual(target.read_bytes(), before)
            self.assertFalse((root / "app.py.rej").exists())
            self.assertFalse((root / "app.py.orig").exists())


if __name__ == "__main__":
    unittest.main()
