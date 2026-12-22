"""Strict inspection and application of model-generated Git patches.

The parser intentionally supports a conservative subset of Git's unified-diff
format.  Ambiguous or uncommon constructs are rejected rather than delegated
to a more permissive patch implementation.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .contracts import PatchCandidate


# 候選修補違反「執行前政策」（例如改了測試檔、路徑不安全、太大），reason_code 說明是哪一條
class PatchPolicyError(ValueError):
    """A candidate patch violates the pre-execution policy."""

    # 初始化：保存設定並檢查參數
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


# 修補通過政策檢查，但實際套用到工作目錄時失敗（例如 git apply 不過）
class PatchApplyError(RuntimeError):
    """A policy-approved patch could not be applied exactly."""

    # 初始化：保存設定並檢查參數
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


# 修補大小的上限：位元組數、檔案數、改動行數與套用逾時，防止模型丟出巨大的 diff
@dataclass(frozen=True, slots=True)
class PatchLimits:
    max_bytes: int = 256 * 1024
    max_files: int = 20
    max_changed_lines: int = 1_000
    apply_timeout_seconds: float = 30.0

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        if self.max_bytes <= 0 or self.max_files <= 0 or self.max_changed_lines <= 0:
            raise ValueError("patch limits must be positive")
        if not 0 < self.apply_timeout_seconds <= 300:
            raise ValueError("apply_timeout_seconds must be in (0, 300]")


# diff 裡單一檔案的摘要：舊路徑、新路徑、新增與刪除的行數
@dataclass(frozen=True, slots=True)
class FilePatch:
    old_path: str | None
    new_path: str | None
    additions: int
    deletions: int

    # 取這個檔案的路徑（新路徑優先，刪除檔案時用舊路徑）
    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""


# 整份 diff 檢查後的摘要（雜湊、各檔案改動、總行數）；協調器用它比較哪個修補比較小
@dataclass(frozen=True, slots=True)
class PatchInspection:
    digest_sha256: str
    file_patches: tuple[FilePatch, ...]
    additions: int
    deletions: int

    # 所有被修改的檔案路徑
    @property
    def changed_files(self) -> tuple[str, ...]:
        return tuple(item.path for item in self.file_patches)

    # 被修改的檔案數
    @property
    def changed_file_count(self) -> int:
        return len(self.file_patches)

    # 被修改的總行數（新增＋刪除）
    @property
    def changed_lines(self) -> int:
        return self.additions + self.deletions


# 修補政策：在動到磁碟之前先解析並檢查 diff，通過了才用 git apply 套用。
# 只支援保守的 Git unified diff 子集，遇到模糊或少見的寫法一律拒絕，不交給寬鬆的 patch 工具。
@dataclass(frozen=True, slots=True)
class PatchPolicy:
    limits: PatchLimits = PatchLimits()
    # 可選：只允許修改這些路徑底下的檔案；以及額外禁止的路徑
    allowed_path_prefixes: tuple[str, ...] = ()
    extra_forbidden_paths: tuple[str, ...] = ()
    git_executable: str | None = None

    # 檢查候選：任務編號要對得上，再解析 diff（完全不寫入磁碟）
    def inspect(self, candidate: PatchCandidate, expected_task_id: str) -> PatchInspection:
        """Validate candidate identity and parse its diff without changing disk."""

        if not expected_task_id or candidate.task_id != expected_task_id:
            raise PatchPolicyError(
                "task_mismatch",
                f"candidate task {candidate.task_id!r} does not match {expected_task_id!r}",
            )
        return self.inspect_diff(candidate.diff)

    # 只解析 diff 字串，不管候選身分
    def inspect_diff(self, diff: str) -> PatchInspection:
        parser = _GitDiffParser(self)
        return parser.parse(diff)

    # 把候選套用到工作目錄：先過政策、確認路徑沒有逃出工作目錄，
    # 再用 git apply --check 預檢，最後才真正套用。失敗就失敗，不做任何備援。
    def apply(
        self,
        candidate: PatchCandidate,
        expected_task_id: str,
        workspace: Path,
    ) -> PatchInspection:
        """Inspect, check, and apply a candidate with Git and no fallback."""

        inspection = self.inspect(candidate, expected_task_id)
        root = Path(workspace).resolve(strict=True)
        if not root.is_dir():
            raise PatchApplyError("invalid_workspace", f"workspace is not a directory: {root}")
        # 逐一確認每個檔案的路徑不會透過符號連結逃出工作目錄
        for file_patch in inspection.file_patches:
            for relative in (file_patch.old_path, file_patch.new_path):
                if relative is not None:
                    _assert_workspace_path(root, relative)

        git = self.git_executable or shutil.which("git")
        if not git:
            raise PatchApplyError("git_missing", "git executable is not available")
        git_path = str(Path(git).resolve())
        payload = candidate.diff.encode("utf-8")
        # --whitespace=error-all：有任何空白錯誤也拒絕，避免悄悄改變行尾
        common = [git_path, "apply", "--whitespace=error-all"]
        self._invoke_git(common + ["--check", "-"], root, payload, "patch_check_failed")
        self._invoke_git(common + ["-"], root, payload, "patch_apply_failed")
        return inspection

    # 執行 git apply；把逾時、找不到 git、非零結束碼都轉成帶原因代碼的 PatchApplyError
    def _invoke_git(
        self,
        argv: list[str],
        workspace: Path,
        payload: bytes,
        reason_code: str,
    ) -> None:
        env = _git_environment()
        try:
            completed = subprocess.run(
                argv,
                cwd=workspace,
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.limits.apply_timeout_seconds,
                check=False,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise PatchApplyError("patch_apply_timeout", "git apply timed out") from exc
        except OSError as exc:
            raise PatchApplyError("git_spawn_error", f"could not execute git: {exc}") from exc
        if completed.returncode != 0:
            detail = completed.stderr[:16_384].decode("utf-8", errors="replace").strip()
            raise PatchApplyError(reason_code, detail or f"git apply exited {completed.returncode}")


# 比對 hunk 標頭「@@ -a,b +c,d @@」，抓出舊、新行數用於後面核對
_HUNK_RE = re.compile(
    r"^@@ -(?:0|[1-9][0-9]*)(?:,([0-9]+))? \+(?:0|[1-9][0-9]*)(?:,([0-9]+))? @@(?: .*)?$"
)
# 偵測 Windows 磁碟機代號開頭的路徑（如 C:）
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
# 比對 diff 中的檔案模式行（new file mode、index …），抓出六位數的模式碼
_MODE_RE = re.compile(r"^(?:new file mode|deleted file mode|old mode|new mode|index .+?) (\d{6})$")

# 以下是「驗證資產」的黑名單：路徑中只要出現這些目錄名，就視為在動測試、PoC、CI 或掃描器，
# 一律拒絕。這是防止模型靠改測試或關掉檢查來「通過」驗證。
_FORBIDDEN_SEGMENTS = frozenset(
    {
        ".git",
        ".github",
        ".circleci",
        ".azure",
        ".buildkite",
        ".mvn",
        "__snapshots__",
        "__tests__",
        "buildsrc",
        "ci",
        "gradle",
        "test",
        "tests",
        "poc",
        "pocs",
        "harness",
        "harnesses",
        "fixtures",
        "golden",
        "goldens",
        "scanner",
        "scanners",
        "snapshots",
        "spec",
        "specs",
        "test-data",
        "test-fixtures",
        "testdata",
        "test_fixtures",
    }
)
# 檔名含 test／spec 的（如 foo_test.py、test-foo.js）也視為測試檔
_TEST_BASENAME_RE = re.compile(
    r"(?:^|[._-])(?:test|tests|spec|specs)(?:[._-]|$)",
    re.IGNORECASE,
)
# 建置設定與依賴鎖定檔的黑名單（setup.py、pyproject.toml、Makefile 等），
# 改這些檔案可能讓建置或測試的行為改變，不屬於修補程式本身
_FORBIDDEN_BASENAMES = frozenset(
    {
        ".gitlab-ci.yml",
        ".gitmodules",
        ".pre-commit-config.yaml",
        ".semgrep.yml",
        ".semgrep.yaml",
        "bandit.yaml",
        "bandit.yml",
        "build.gradle",
        "build.gradle.kts",
        "build.xml",
        "cargo.lock",
        "cargo.toml",
        "composer.json",
        "composer.lock",
        "compose.yaml",
        "compose.yml",
        "conftest.py",
        "docker-compose.yaml",
        "docker-compose.yml",
        "gradlew",
        "gradlew.bat",
        "gradle.properties",
        "go.mod",
        "go.sum",
        "jenkinsfile",
        "justfile",
        "makefile",
        "mvnw",
        "mvnw.cmd",
        "noxfile.py",
        "package-lock.json",
        "package.json",
        "pipfile",
        "pipfile.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pom.xml",
        "pyproject.toml",
        "pytest.ini",
        "requirements.txt",
        "setup.cfg",
        "setup.py",
        "settings.gradle",
        "settings.gradle.kts",
        "sitecustomize.py",
        "tox.ini",
        "usercustomize.py",
        "uv.lock",
        "yarn.lock",
    }
)


# 解析過程中暫存「目前這個檔案」的狀態：標頭是否出現過、目前是否在 hunk 內、行數統計
@dataclass(slots=True)
class _MutableFilePatch:
    header_old: str
    header_new: str
    old_path: str | None = None
    new_path: str | None = None
    additions: int = 0
    deletions: int = 0
    saw_old_header: bool = False
    saw_new_header: bool = False
    saw_hunk: bool = False
    expected_old: int = 0
    expected_new: int = 0
    actual_old: int = 0
    actual_new: int = 0
    in_hunk: bool = False


# 逐行解析 git diff 的狀態機。每一行都必須符合預期的位置，不符合就丟 PatchPolicyError。
class _GitDiffParser:
    # 初始化：保存設定並檢查參數
    def __init__(self, policy: PatchPolicy) -> None:
        self.policy = policy
        self.files: list[FilePatch] = []
        self.current: _MutableFilePatch | None = None
        self.seen_paths: set[str] = set()

    # 解析整份 diff：先檢查編碼、大小、二進位內容，再逐行處理，最後彙總
    def parse(self, diff: str) -> PatchInspection:
        if not isinstance(diff, str):
            raise PatchPolicyError("diff_type", "diff must be text")
        try:
            payload = diff.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PatchPolicyError("diff_encoding", "diff must be valid UTF-8") from exc
        if not payload:
            raise PatchPolicyError("empty_diff", "diff is empty")
        if len(payload) > self.policy.limits.max_bytes:
            raise PatchPolicyError("patch_too_large", "diff exceeds max_bytes")
        if "\x00" in diff:
            raise PatchPolicyError("binary_patch", "NUL bytes are not allowed")

        # 逐行處理；遇到 diff --git 就結束上一個檔案、開始下一個
        for line_number, line in enumerate(diff.splitlines(), start=1):
            if line == "GIT binary patch" or line.startswith("Binary files "):
                raise PatchPolicyError("binary_patch", f"binary patch at line {line_number}")
            if line.startswith("Submodule "):
                raise PatchPolicyError("submodule_patch", f"submodule patch at line {line_number}")
            if line.startswith("diff --git "):
                self._finish_file(line_number)
                self.current = self._start_file(line, line_number)
                if len(self.files) + 1 > self.policy.limits.max_files:
                    raise PatchPolicyError("too_many_files", "diff exceeds max_files")
                continue
            if self.current is None:
                if line.strip():
                    raise PatchPolicyError(
                        "invalid_diff", f"content before first file at line {line_number}"
                    )
                continue
            self._consume_file_line(line, line_number)

        self._finish_file(len(diff.splitlines()) + 1)
        if not self.files:
            raise PatchPolicyError("empty_diff", "diff contains no file patches")
        additions = sum(item.additions for item in self.files)
        deletions = sum(item.deletions for item in self.files)
        return PatchInspection(
            digest_sha256=hashlib.sha256(payload).hexdigest(),
            file_patches=tuple(self.files),
            additions=additions,
            deletions=deletions,
        )

    # 處理「diff --git a/x b/x」標頭：拒絕有引號或反斜線的路徑（難以判斷），並確認沒有改名或複製
    def _start_file(self, line: str, line_number: int) -> _MutableFilePatch:
        payload = line[len("diff --git ") :]
        if payload.startswith('"') or "\\" in payload or payload.count(" b/") != 1:
            raise PatchPolicyError(
                "ambiguous_path", f"unsupported Git path quoting at line {line_number}"
            )
        old_token, new_suffix = payload.split(" b/", 1)
        if not old_token.startswith("a/") or not new_suffix:
            raise PatchPolicyError("invalid_diff", f"malformed file header at line {line_number}")
        old_path = old_token[2:]
        new_path = new_suffix
        _validate_path(old_path, self.policy)
        _validate_path(new_path, self.policy)
        if old_path != new_path:
            raise PatchPolicyError("rename_or_copy", "renames and copies are not allowed")
        return _MutableFilePatch(header_old=old_path, header_new=new_path)

    # 處理檔案內的一行：改名／模式變更／符號連結一律拒絕；其餘依序是 ---、+++、@@、hunk 內容
    def _consume_file_line(self, line: str, line_number: int) -> None:
        assert self.current is not None
        current = self.current
        if line.startswith(
            ("rename from ", "rename to ", "copy from ", "copy to ", "similarity index ")
        ):
            raise PatchPolicyError("rename_or_copy", f"rename/copy metadata at line {line_number}")

        # 檔案模式檢查：120000 是符號連結、160000 是子模組，都不允許；新檔只能是 100644
        mode_match = _MODE_RE.match(line)
        if mode_match:
            mode = mode_match.group(1)
            if line.startswith(("old mode ", "new mode ")):
                raise PatchPolicyError("mode_change", f"mode change at line {line_number}")
            if mode in {"120000", "160000"}:
                reason = "symlink_patch" if mode == "120000" else "submodule_patch"
                raise PatchPolicyError(reason, f"unsafe Git mode {mode} at line {line_number}")
            if line.startswith("new file mode ") and mode != "100644":
                raise PatchPolicyError("mode_change", f"new file mode {mode} is not allowed")
            if mode not in {"100644", "100755"}:
                raise PatchPolicyError("mode_change", f"unsupported Git mode {mode}")
            return

        if line.startswith("--- "):
            if current.saw_old_header or current.in_hunk:
                raise PatchPolicyError("invalid_diff", f"duplicate old path at line {line_number}")
            value = line[4:]
            current.old_path = self._parse_marker_path(value, "a/", current.header_old, line_number)
            current.saw_old_header = True
            return
        if line.startswith("+++ "):
            if not current.saw_old_header or current.saw_new_header or current.in_hunk:
                raise PatchPolicyError("invalid_diff", f"misplaced new path at line {line_number}")
            value = line[4:]
            current.new_path = self._parse_marker_path(value, "b/", current.header_new, line_number)
            current.saw_new_header = True
            return
        if line.startswith("@@ "):
            if not current.saw_old_header or not current.saw_new_header:
                raise PatchPolicyError(
                    "invalid_diff", f"hunk precedes path headers at line {line_number}"
                )
            self._finish_hunk(line_number)
            match = _HUNK_RE.match(line)
            if not match:
                raise PatchPolicyError(
                    "invalid_hunk", f"malformed hunk header at line {line_number}"
                )
            current.expected_old = int(match.group(1) or "1")
            current.expected_new = int(match.group(2) or "1")
            current.actual_old = current.actual_new = 0
            current.in_hunk = current.saw_hunk = True
            return
        # hunk 內：每行必須以空白、+、- 開頭，並即時累計新舊行數；改動總量與行數都不能超過上限或標頭宣告的數量
        if current.in_hunk:
            if line.startswith("\\ No newline at end of file"):
                return
            if not line:
                raise PatchPolicyError(
                    "invalid_hunk", f"unprefixed empty hunk line at {line_number}"
                )
            prefix = line[0]
            if prefix == " ":
                current.actual_old += 1
                current.actual_new += 1
            elif prefix == "+":
                current.actual_new += 1
                current.additions += 1
            elif prefix == "-":
                current.actual_old += 1
                current.deletions += 1
            else:
                raise PatchPolicyError("invalid_hunk", f"invalid hunk line at {line_number}")
            if (
                current.additions
                + current.deletions
                + sum(item.additions + item.deletions for item in self.files)
                > self.policy.limits.max_changed_lines
            ):
                raise PatchPolicyError("too_many_changed_lines", "diff exceeds max_changed_lines")
            if (
                current.actual_old > current.expected_old
                or current.actual_new > current.expected_new
            ):
                raise PatchPolicyError("invalid_hunk", f"hunk line count exceeded at {line_number}")
            return
        if line.startswith("index "):
            if line.endswith(" 120000"):
                raise PatchPolicyError("symlink_patch", f"symlink index at line {line_number}")
            if line.endswith(" 160000"):
                raise PatchPolicyError("submodule_patch", f"submodule index at line {line_number}")
            return
        if line.strip():
            raise PatchPolicyError("invalid_diff", f"unexpected metadata at line {line_number}")

    # 核對 ---／+++ 行的路徑與 diff --git 標頭一致；/dev/null 代表新增或刪除檔案
    def _parse_marker_path(
        self, value: str, prefix: str, expected: str, line_number: int
    ) -> str | None:
        if value == "/dev/null":
            return None
        if not value.startswith(prefix) or value[len(prefix) :] != expected:
            raise PatchPolicyError("path_mismatch", f"path marker mismatch at line {line_number}")
        return expected

    # hunk 結束時，實際計到的行數必須與標頭宣告的相符，否則 diff 是壞的
    def _finish_hunk(self, line_number: int) -> None:
        if self.current is None or not self.current.in_hunk:
            return
        current = self.current
        if current.actual_old != current.expected_old or current.actual_new != current.expected_new:
            raise PatchPolicyError(
                "invalid_hunk", f"hunk line count mismatch before line {line_number}"
            )
        current.in_hunk = False

    # 檔案結束時的完整性檢查：兩個標頭與至少一個 hunk 都要有，同一個檔案不可重複出現
    def _finish_file(self, line_number: int) -> None:
        if self.current is None:
            return
        self._finish_hunk(line_number)
        current = self.current
        if not current.saw_old_header or not current.saw_new_header or not current.saw_hunk:
            raise PatchPolicyError(
                "invalid_diff", f"incomplete file patch before line {line_number}"
            )
        if current.old_path is None and current.new_path is None:
            raise PatchPolicyError("invalid_diff", "both file paths cannot be /dev/null")
        path = current.new_path or current.old_path
        assert path is not None
        if path in self.seen_paths:
            raise PatchPolicyError("duplicate_path", f"file appears more than once: {path}")
        self.seen_paths.add(path)
        self.files.append(
            FilePatch(
                old_path=current.old_path,
                new_path=current.new_path,
                additions=current.additions,
                deletions=current.deletions,
            )
        )
        self.current = None


# 路徑安全檢查，由嚴到寬依序：絕對路徑、特殊字元、..、不可攜的名稱、.git、
# 驗證資產黑名單、額外的禁止與允許清單。
def _validate_path(path: str, policy: PatchPolicy) -> None:
    if not path or path.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(path):
        raise PatchPolicyError("absolute_path", f"absolute path is not allowed: {path!r}")
    if "\\" in path or "//" in path or any(ord(char) < 32 for char in path):
        raise PatchPolicyError("unsafe_path", f"unsafe path characters: {path!r}")
    parts = PurePosixPath(path).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise PatchPolicyError("path_traversal", f"non-normal path is not allowed: {path!r}")
    if any(part.endswith((" ", ".")) or ":" in part for part in parts):
        raise PatchPolicyError("unsafe_path", f"non-portable path is not allowed: {path!r}")
    # 轉成小寫比對，避免用大小寫差異繞過黑名單（如 Tests/）
    lower_parts = tuple(part.casefold() for part in parts)
    if ".git" in lower_parts:
        raise PatchPolicyError("vcs_metadata", f"VCS metadata cannot be patched: {path}")
    if any(part in _FORBIDDEN_SEGMENTS for part in lower_parts):
        raise PatchPolicyError("validation_asset", f"validation asset cannot be patched: {path}")
    basename = lower_parts[-1]
    if (
        basename in _FORBIDDEN_BASENAMES
        or basename.startswith("requirements")
        and basename.endswith(".txt")
        or basename.startswith("dockerfile")
        or basename.endswith(".gemspec")
        or basename.endswith(".snap")
        or _TEST_BASENAME_RE.search(basename)
        or basename.startswith(("poc_", "scanner_"))
    ):
        raise PatchPolicyError(
            "validation_asset", f"build or validation asset cannot be patched: {path}"
        )

    for forbidden in policy.extra_forbidden_paths:
        normalized = forbidden.strip("/").casefold()
        lower_path = path.casefold()
        if normalized and (lower_path == normalized or lower_path.startswith(normalized + "/")):
            raise PatchPolicyError("validation_asset", f"policy-forbidden path: {path}")
    if policy.allowed_path_prefixes:
        allowed = tuple(item.strip("/").casefold() for item in policy.allowed_path_prefixes)
        lower_path = path.casefold()
        if not any(lower_path == item or lower_path.startswith(item + "/") for item in allowed):
            raise PatchPolicyError("path_not_allowed", f"path is outside allowed prefixes: {path}")


# 確認 diff 要改的檔案真的落在工作目錄內，沿途沒有符號連結或 Windows reparse point，
# 防止透過連結把修補寫到沙箱外面。
def _assert_workspace_path(root: Path, relative: str) -> None:
    candidate = root.joinpath(*PurePosixPath(relative).parts)
    resolved = candidate.resolve(strict=False)
    try:
        common = Path(os.path.commonpath((str(root), str(resolved))))
    except ValueError as exc:
        raise PatchApplyError("workspace_escape", f"path escapes workspace: {relative}") from exc
    if common != root:
        raise PatchApplyError("workspace_escape", f"path escapes workspace: {relative}")

    current = root
    for part in PurePosixPath(relative).parts[:-1]:
        current /= part
        if not current.exists():
            break
        metadata = current.lstat()
        is_reparse = bool(
            getattr(metadata, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
        if stat.S_ISLNK(metadata.st_mode) or is_reparse:
            raise PatchApplyError(
                "workspace_symlink", f"workspace path traverses a link: {relative}"
            )
    if candidate.exists() or candidate.is_symlink():
        metadata = candidate.lstat()
        is_reparse = bool(
            getattr(metadata, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )
        if stat.S_ISLNK(metadata.st_mode) or is_reparse:
            raise PatchApplyError("workspace_symlink", f"target is a link: {relative}")


# 執行 git 時用乾淨的環境：不讀系統與使用者的 git 設定、不取鎖、語系固定為 C，
# 只保留必要的環境變數，讓行為與機器無關。
def _git_environment() -> dict[str, str]:
    env: dict[str, str] = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
        "LANG": "C",
    }
    for name in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


__all__ = [
    "FilePatch",
    "PatchApplyError",
    "PatchInspection",
    "PatchLimits",
    "PatchPolicy",
    "PatchPolicyError",
]
