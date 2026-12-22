"""Codex CLI adapter for the model-client boundary.

The adapter invokes an already-authenticated local ``codex`` executable.  It
passes prompts through stdin, runs in an empty temporary workspace, and reads
only Codex's ``--output-last-message`` file as the model response.  The CLI
does not expose a stable billable-dollar value, so callers may assign a
conservative per-invocation accounting cost for framework budget enforcement.
"""

from __future__ import annotations

import asyncio
import math
import os
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .models import ModelResponse
from .runners import _terminate_process_tree

# Codex 允許的推理強度
_REASONING_EFFORTS = frozenset({"low", "medium", "high", "xhigh"})
# 只把這些環境變數傳給 codex 子行程，其餘（可能含憑證的）一律不傳
_SAFE_ENVIRONMENT_NAMES = (
    "APPDATA",
    "CODEX_HOME",
    "COMSPEC",
    "HOME",
    "LANG",
    "LC_ALL",
    "LOCALAPPDATA",
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "WINDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
)


# Codex 沒能產生可用的回應（啟動失敗、非零結束碼、輸出空白等）
class CodexCliError(RuntimeError):
    """Codex could not produce a usable model response."""


# 設定的「記帳費用」超過這次呼叫分到的預算
class CodexBudgetExceeded(ValueError):
    """The configured accounting cost cannot fit in the call budget."""


# Codex 執行超過設定的牆鐘時間
class CodexTimeoutError(TimeoutError):
    """Codex exceeded its configured wall-clock timeout."""


# 一次 codex 行程的完整請求（指令列、工作目錄、環境、輸出檔、逾時），全部事先展開，不經過 shell
@dataclass(frozen=True, slots=True)
class CodexInvocation:
    """Fully materialized, shell-free Codex process request."""

    argv: tuple[str, ...]
    cwd: Path
    environment: Mapping[str, str]
    output_path: Path
    timeout_seconds: float
    max_stderr_bytes: int
    termination_grace_seconds: float = 1.0


# codex 行程的結果：結束碼與（可能被截斷的）stderr
@dataclass(frozen=True, slots=True)
class CodexProcessResult:
    returncode: int
    stderr: str = ""
    stderr_truncated: bool = False


# 執行器型別：可以注入假的實作，測試時就不必真的啟動 codex
CodexRunner = Callable[[CodexInvocation, str], Awaitable[CodexProcessResult]]


# 預設使用真正啟動行程的實作
def _default_runner() -> CodexRunner:
    return _run_codex_process


# 組出固定的 codex exec 指令列：唯讀沙箱、不保存對話、不讀使用者設定、
# 只把最後一則訊息寫到指定檔案，提示詞從 stdin（-）讀入。
def build_codex_argv(
    executable: str,
    *,
    model_id: str,
    reasoning_effort: str,
    output_path: Path,
) -> tuple[str, ...]:
    """Build the fixed, non-shell ``codex exec`` argv."""

    _validate_text(executable, "executable")
    _validate_text(model_id, "model_id")
    if reasoning_effort not in _REASONING_EFFORTS:
        choices = ", ".join(sorted(_REASONING_EFFORTS))
        raise ValueError(f"reasoning_effort must be one of: {choices}")
    if not output_path.is_absolute():
        raise ValueError("output_path must be absolute")
    return (
        executable,
        "exec",
        "--model",
        model_id,
        "--sandbox",
        "read-only",
        "--ephemeral",
        "--ignore-user-config",
        "--skip-git-repo-check",
        "--color",
        "never",
        "--output-last-message",
        str(output_path),
        "-c",
        f'model_reasoning_effort="{reasoning_effort}"',
        "-",
    )


# 以 codex exec 實作模型客戶端介面。
# temperature 與 max_tokens 只做合法性檢查（codex 沒有對應的穩定參數），不會傳過去。
@dataclass(slots=True)
class CodexCliClient:
    """A :class:`ModelClientProtocol` implementation backed by ``codex exec``.

    ``temperature`` and ``max_tokens`` are validated for protocol compatibility,
    but are not forwarded because ``codex exec`` has no matching stable flags.
    """

    # accounting_cost_usd：codex 不回報實際費用，所以由呼叫端指定每次呼叫要記多少錢，用來套用預算上限
    model_id: str = "gpt-5.5"
    reasoning_effort: str = "high"
    executable: str | None = None
    timeout_seconds: float = 120.0
    accounting_cost_usd: float = 0.0
    max_output_bytes: int = 4 * 1024 * 1024
    max_stderr_bytes: int = 32 * 1024
    termination_grace_seconds: float = 1.0
    runner: CodexRunner = field(default_factory=_default_runner, repr=False)

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        _validate_text(self.model_id, "model_id")
        if self.reasoning_effort not in _REASONING_EFFORTS:
            choices = ", ".join(sorted(_REASONING_EFFORTS))
            raise ValueError(f"reasoning_effort must be one of: {choices}")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a finite positive number")
        if not math.isfinite(self.accounting_cost_usd) or self.accounting_cost_usd < 0:
            raise ValueError("accounting_cost_usd must be finite and non-negative")
        if self.max_output_bytes <= 0 or self.max_stderr_bytes <= 0:
            raise ValueError("output limits must be positive")
        if (
            not math.isfinite(self.termination_grace_seconds)
            or not 0 <= self.termination_grace_seconds <= 30
        ):
            raise ValueError("termination_grace_seconds must be in [0, 30]")
        if self.executable is not None:
            _validate_text(self.executable, "executable")

    # 呼叫 codex 並回傳模型回應：驗證參數 → 在空的暫存目錄執行（看不到任何專案檔案）→ 讀取最後一則訊息檔
    async def complete(
        self,
        prompt: str,
        *,
        temperature: float,
        max_tokens: int,
        max_cost_usd: float,
    ) -> ModelResponse:
        _validate_text(prompt, "prompt", allow_line_breaks=True)
        if not math.isfinite(temperature) or not 0 <= temperature <= 2:
            raise ValueError("temperature must be a finite number in [0, 2]")
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise ValueError("max_tokens must be a positive integer")
        if not math.isfinite(max_cost_usd) or max_cost_usd < 0:
            raise ValueError("max_cost_usd must be finite and non-negative")
        # 記帳費用超過本次預算就不呼叫
        if self.accounting_cost_usd > max_cost_usd:
            raise CodexBudgetExceeded("Codex accounting cost exceeds the remaining per-call budget")

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="vulnrepair-codex-") as temporary:
            workspace = Path(temporary).resolve()
            output_path = workspace / "last-message.txt"
            executable = _resolve_executable(self.executable)
            invocation = CodexInvocation(
                argv=build_codex_argv(
                    executable,
                    model_id=self.model_id,
                    reasoning_effort=self.reasoning_effort,
                    output_path=output_path,
                ),
                cwd=workspace,
                environment=_codex_environment(),
                output_path=output_path,
                timeout_seconds=self.timeout_seconds,
                max_stderr_bytes=self.max_stderr_bytes,
                termination_grace_seconds=self.termination_grace_seconds,
            )
            result = await self.runner(invocation, prompt)
            if result.returncode != 0:
                detail = f": {result.stderr}" if result.stderr else ""
                raise CodexCliError(f"codex exec exited with status {result.returncode}{detail}")
            text = _read_last_message(output_path, self.max_output_bytes)

        return ModelResponse(
            text=text,
            model_id=self.model_id,
            cost_usd=self.accounting_cost_usd,
            latency_seconds=time.monotonic() - started,
        )


# 實際啟動 codex 行程。同時進行三件事：把提示詞寫進 stdin、讀 stderr、等待行程結束；
# 整體受逾時限制，逾時、取消或出錯時都會終止整個行程樹。
async def _run_codex_process(invocation: CodexInvocation, prompt: str) -> CodexProcessResult:
    """Default process seam; tests may inject a runner without starting Codex."""

    try:
        if os.name == "nt":
            process = await asyncio.create_subprocess_exec(
                *invocation.argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(invocation.cwd),
                env=dict(invocation.environment),
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200),
            )
        else:
            process = await asyncio.create_subprocess_exec(
                *invocation.argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(invocation.cwd),
                env=dict(invocation.environment),
                start_new_session=True,
            )
    except OSError as exc:
        raise CodexCliError(f"could not start codex exec: {exc}") from exc

    if process.stdin is None or process.stderr is None:
        await _finish_process_cleanup(process, (), invocation.termination_grace_seconds)
        raise CodexCliError("codex process pipes were not created")

    feed_task = asyncio.create_task(_feed_stdin(process.stdin, prompt))
    stderr_task = asyncio.create_task(_drain_stderr(process.stderr, invocation.max_stderr_bytes))
    wait_task = asyncio.create_task(process.wait())
    tasks: tuple[asyncio.Task[object], ...] = (feed_task, stderr_task, wait_task)
    try:
        async with asyncio.timeout(invocation.timeout_seconds):
            returncode = await wait_task
            await feed_task
            stderr_bytes, truncated = await stderr_task
    except TimeoutError as exc:
        await _finish_process_cleanup(process, tasks, invocation.termination_grace_seconds)
        raise CodexTimeoutError(
            f"codex exec exceeded {invocation.timeout_seconds:g} seconds"
        ) from exc
    except asyncio.CancelledError:
        await _finish_process_cleanup(process, tasks, invocation.termination_grace_seconds)
        raise
    except Exception as exc:
        await _finish_process_cleanup(process, tasks, invocation.termination_grace_seconds)
        raise CodexCliError(f"codex process I/O failed: {exc}") from exc

    return CodexProcessResult(
        returncode=returncode,
        stderr=_clean_stderr(stderr_bytes),
        stderr_truncated=truncated,
    )


# 把提示詞寫進行程的 stdin 並關閉；對方提早關閉管道也不算錯
async def _feed_stdin(writer: asyncio.StreamWriter, prompt: str) -> None:
    try:
        writer.write(prompt.encode("utf-8"))
        await writer.drain()
    except (BrokenPipeError, ConnectionResetError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (BrokenPipeError, ConnectionResetError):
            pass


# 讀 stderr 但只保留前 limit 個位元組，超過就標記為已截斷
async def _drain_stderr(stream: asyncio.StreamReader, limit: int) -> tuple[bytes, bool]:
    retained = bytearray()
    truncated = False
    while True:
        chunk = await stream.read(64 * 1024)
        if not chunk:
            return bytes(retained), truncated
        remaining = limit - len(retained)
        if remaining > 0:
            retained.extend(chunk[:remaining])
        if len(chunk) > max(remaining, 0):
            truncated = True


# 收尾：終止行程樹並取消尚未完成的工作；清理期間被取消也要做完
async def _finish_process_cleanup(
    process: asyncio.subprocess.Process,
    tasks: tuple[asyncio.Task[object], ...],
    grace_seconds: float,
) -> None:
    cleanup = asyncio.create_task(_terminate_process_tree(process, grace_seconds))
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            continue
    try:
        cleanup.result()
    except Exception:
        pass
    for task in tasks:
        if not task.done():
            task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


# 找出 codex 執行檔的絕對路徑（PATH 上找，或接受明確指定的絕對路徑）
def _resolve_executable(configured: str | None) -> str:
    selected = configured or "codex"
    found = shutil.which(selected)
    if found is None:
        candidate = Path(selected).expanduser()
        if not candidate.is_absolute():
            raise CodexCliError("codex executable was not found on PATH")
        try:
            candidate = candidate.resolve(strict=True)
        except OSError as exc:
            raise CodexCliError(f"codex executable is unavailable: {exc}") from exc
        if not candidate.is_file():
            raise CodexCliError("codex executable is not a file")
        found = str(candidate)
    return str(Path(found).resolve())


# 只放行安全的環境變數，並關閉顏色與終端特性
def _codex_environment() -> dict[str, str]:
    environment = {
        name: value for name in _SAFE_ENVIRONMENT_NAMES if (value := os.environ.get(name))
    }
    environment.setdefault("LANG", "C.UTF-8" if os.name != "nt" else "C")
    environment["NO_COLOR"] = "1"
    environment["TERM"] = "dumb"
    return environment


# 讀取 codex 寫出的回應檔：必須是一般檔案（不是連結）、不能是空的、不能超過大小上限、必須是 UTF-8
def _read_last_message(path: Path, limit: int) -> str:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise CodexCliError("codex did not write its last-message file") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise CodexCliError("codex last-message output is not a regular file")
    if metadata.st_size <= 0:
        raise CodexCliError("codex returned an empty response")
    if metadata.st_size > limit:
        raise CodexCliError("codex response exceeded the configured output limit")
    try:
        value = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise CodexCliError("codex response is not valid UTF-8 text") from exc
    if not value.strip():
        raise CodexCliError("codex returned an empty response")
    return value


# 清理 stderr：去掉控制字元
def _clean_stderr(value: bytes) -> str:
    decoded = value.decode("utf-8", errors="replace")
    return "".join(
        character for character in decoded if character in "\n\r\t" or ord(character) >= 32
    ).strip()


# 檢查文字參數：必須是非空字串、不含 NUL；除非允許，否則不得含換行
def _validate_text(value: object, name: str, *, allow_line_breaks: bool = False) -> None:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{name} must be non-empty text without NUL bytes")
    if not allow_line_breaks and any(character in value for character in "\r\n"):
        raise ValueError(f"{name} must not contain line breaks")


__all__ = [
    "CodexBudgetExceeded",
    "CodexCliClient",
    "CodexCliError",
    "CodexInvocation",
    "CodexProcessResult",
    "CodexRunner",
    "CodexTimeoutError",
    "build_codex_argv",
]
