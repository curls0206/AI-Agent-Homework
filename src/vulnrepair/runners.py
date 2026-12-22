"""Bounded command runners for trusted local fixtures and Docker sandboxes."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Awaitable, Iterable, Mapping, Sequence, TypeVar

from .contracts import CommandResult, CommandSpec, StageVerdict

# Windows 才需要的工作物件（Job Object），用來在逾時時把整個行程樹一起殺掉
if os.name == "nt":
    from ._windows_job import WindowsJob
else:
    WindowsJob = None  # type: ignore[assignment,misc]

# 環境變數名稱含這些字（TOKEN、SECRET、PASSWORD…）就拒絕傳進沙箱，避免憑證外洩
_SENSITIVE_ENV_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|AUTH|BEARER|COOKIE|SESSION|CERT)",
    re.I,
)
# 終端機色彩／控制碼，輸出時要去掉
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")
# 容器映像檔必須用 sha256 內容雜湊指定，不接受 latest 這類可變標籤（避免映像被偷換）
_IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_DIGEST_REFERENCE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:+-]*@sha256:[0-9a-f]{64}$")
# 合法的環境變數名稱格式
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# 指令輸出大小、輸出收尾等待與終止寬限時間的上限
@dataclass(frozen=True, slots=True)
class RunnerLimits:
    max_output_bytes: int = 1_048_576
    drain_timeout_seconds: float = 2.0
    termination_grace_seconds: float = 1.0

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        if self.max_output_bytes <= 0:
            raise ValueError("max_output_bytes must be positive")
        if not 0 < self.drain_timeout_seconds <= 30:
            raise ValueError("drain_timeout_seconds must be in (0, 30]")
        if not 0 <= self.termination_grace_seconds <= 30:
            raise ValueError("termination_grace_seconds must be in [0, 30]")


# 容器資源限制：非 root 使用者、行程數、記憶體、CPU 與暫存空間。預設每個容器 512MB、64 個行程、1 顆 CPU
@dataclass(frozen=True, slots=True)
class DockerLimits:
    user: str = field(default_factory=lambda: _default_docker_user())
    pids_limit: int = 64
    memory_bytes: int = 512 * 1024 * 1024
    cpus: float = 1.0
    tmpfs_bytes: int = 64 * 1024 * 1024
    cleanup_timeout_seconds: float = 15.0

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        match = re.fullmatch(r"([1-9][0-9]*):([1-9][0-9]*)", self.user)
        if not match:
            raise ValueError("Docker user must be a non-root numeric uid:gid")
        if self.pids_limit <= 0 or self.memory_bytes <= 0 or self.tmpfs_bytes <= 0:
            raise ValueError("Docker resource limits must be positive")
        if not 0 < self.cpus <= 64:
            raise ValueError("cpus must be in (0, 64]")
        if not 0 < self.cleanup_timeout_seconds <= 120:
            raise ValueError("cleanup_timeout_seconds must be in (0, 120]")


# 在本機直接執行指令，只給受信任的測試資料用。
# 不是沙箱：預設拒絕執行，必須明確傳 allow_unsafe=True 才會跑。
class LocalCommandRunner:
    """Local execution for trusted fixtures only.

    This runner deliberately refuses to execute unless the caller supplies the
    explicit ``allow_unsafe=True`` opt-in.  It is not a security sandbox.
    """

    # 初始化：保存設定並檢查參數
    def __init__(
        self,
        *,
        allow_unsafe: bool = False,
        limits: RunnerLimits | None = None,
        environment: Mapping[str, str] | None = None,
        redact_values: Iterable[str] = (),
    ) -> None:
        self.allow_unsafe = allow_unsafe
        self.limits = limits or RunnerLimits()
        self.environment = _sanitized_environment(environment)
        self.redact_values = _redaction_values(redact_values, environment)

    # 在本機執行指令（需要 allow_unsafe）：驗證指令與工作目錄後交給 _execute_process
    async def run(self, spec: CommandSpec, workspace: Path) -> CommandResult:
        if not self.allow_unsafe:
            return _result(
                spec,
                StageVerdict.INFRA_ERROR,
                reason_code="local_execution_disabled",
                stderr="Local execution requires allow_unsafe=True and is only for trusted fixtures.",
            )
        try:
            argv = _validate_argv(spec.argv)
            cwd = _resolve_cwd(workspace, spec.cwd)
        except ValueError as exc:
            return _result(
                spec,
                StageVerdict.INFRA_ERROR,
                reason_code="invalid_command",
                stderr=str(exc),
            )
        return await _execute_process(
            spec,
            argv,
            cwd=cwd,
            env=self.environment,
            limits=self.limits,
            redact_values=self.redact_values,
        )


# 在一次性、加固的容器中執行指令（Docker 語法；Podman 版本繼承它）。
# 每個指令一個新容器：無網路、唯讀根目錄、拔掉所有 Linux 權限、不得提權、非 root。
class DockerCommandRunner:
    """Execute commands in an ephemeral, hardened OCI container (Docker CLI syntax)."""

    # 容器引擎的名稱與需要傳給引擎 CLI 的環境變數（子類別可覆寫）
    engine_name = "docker"
    engine_env_passthrough: tuple[str, ...] = ()

    # 初始化：保存設定並檢查參數
    def __init__(
        self,
        *,
        image: str,
        docker_executable: str | None = None,
        harness_dir: Path | None = None,
        limits: RunnerLimits | None = None,
        docker_limits: DockerLimits | None = None,
        container_environment: Mapping[str, str] | None = None,
        redact_values: Iterable[str] = (),
    ) -> None:
        # 映像檔必須以不可變的 ID 指定；找不到容器引擎也在這裡就報錯
        _validate_immutable_image(image)
        docker = docker_executable or shutil.which(self.engine_name)
        if not docker:
            raise ValueError(f"{self.engine_name} executable is not available")
        docker_path = Path(docker).resolve()
        if not docker_path.is_file():
            raise ValueError(f"{self.engine_name} executable is not a file: {docker_path}")
        self.image = image
        self.docker_executable = str(docker_path)
        self.harness_dir = Path(harness_dir).resolve(strict=True) if harness_dir else None
        if self.harness_dir is not None and not self.harness_dir.is_dir():
            raise ValueError("harness_dir must be a directory")
        self.limits = limits or RunnerLimits()
        self.docker_limits = docker_limits or DockerLimits()
        # 容器內固定的環境：HOME 與暫存目錄指到 /tmp（唯讀根目錄只有 /tmp 可寫）
        fixed_environment = {
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
        }
        fixed_environment.update(_validated_explicit_environment(container_environment))
        self.container_environment = fixed_environment
        # 執行容器引擎 CLI 本身所用的環境（不是容器內的環境）
        self.host_environment = _sanitized_environment(None)
        for name in self.engine_env_passthrough:
            value = os.environ.get(name)
            if value:
                self.host_environment[name] = value
        self.redact_values = _redaction_values(redact_values, container_environment)

    # 執行一條指令：先驗證指令與工作目錄，再組出 docker/podman run 參數並執行；
    # 逾時或環境錯誤時強制移除容器，避免殘留。
    async def run(self, spec: CommandSpec, workspace: Path) -> CommandResult:
        try:
            _validate_argv(spec.argv)
            root = Path(workspace).resolve(strict=True)
            if not root.is_dir():
                raise ValueError("workspace must be a directory")
            # 掛進容器前先處理工作區的擁有者與安全檢查（符號連結、硬連結、巢狀掛載一律拒絕）
            _prepare_workspace_for_container(root, self.docker_limits.user)
            relative_cwd = _validate_relative_cwd(spec.cwd)
            _resolve_cwd(root, spec.cwd)
            if "," in str(root) or self.harness_dir is not None and "," in str(self.harness_dir):
                raise ValueError("Docker bind source paths containing commas are not supported")
        except (OSError, ValueError) as exc:
            return _result(
                spec,
                StageVerdict.INFRA_ERROR,
                reason_code="invalid_command",
                stderr=str(exc),
            )

        # 給每個容器唯一名稱，之後才能在逾時時精準地強制移除它
        container_name = f"vulnrepair-{os.getpid()}-{uuid.uuid4().hex[:16]}"
        argv = self._build_docker_argv(spec, root, relative_cwd, container_name)
        try:
            result = await _execute_process(
                spec,
                argv,
                cwd=Path(self.docker_executable).parent,
                env=self.host_environment,
                limits=self.limits,
                redact_values=self.redact_values,
            )
        # 被取消時也要把容器清掉，再把取消往上傳
        except asyncio.CancelledError:
            try:
                await _await_cleanup(self._force_remove(container_name))
            except Exception:
                # Cancellation must propagate even if best-effort Docker cleanup fails.
                pass
            raise
        # 引擎自己的特殊結束碼不是「指令失敗」而是環境問題：
        # 125 引擎錯誤、126／127 指令不能執行或不存在、137 被殺（記憶體不足）、143 被終止
        if result.verdict is StageVerdict.FAIL and result.returncode in {125, 126, 127, 137, 143}:
            reasons = {
                125: f"{self.engine_name}_run_error",
                126: "container_command_not_executable",
                127: "container_command_missing",
                137: "container_resource_termination",
                143: "container_termination",
            }
            result = _result(
                spec,
                StageVerdict.INFRA_ERROR,
                returncode=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                duration_seconds=result.duration_seconds,
                truncated=result.truncated,
                reason_code=reasons[result.returncode],
            )
        # 逾時或環境錯誤時強制移除容器；移除失敗的訊息要附在結果裡
        if result.verdict in {StageVerdict.TIMEOUT, StageVerdict.INFRA_ERROR}:
            cleanup = await _await_cleanup(self._force_remove(container_name))
            if cleanup is not None:
                suffix = f"\nDocker forced cleanup failed: {cleanup}".strip()
                return _result(
                    spec,
                    result.verdict,
                    returncode=result.returncode,
                    stdout=result.stdout,
                    stderr=(result.stderr + "\n" + suffix).strip(),
                    duration_seconds=result.duration_seconds,
                    truncated=result.truncated,
                    reason_code=f"{self.engine_name}_cleanup_failed",
                )
        return result

    # 組出完整的 run 指令。每一個安全參數都有目的：
    # --network none 斷網；--read-only 唯讀根目錄；--cap-drop ALL 拔掉權限；no-new-privileges 禁止提權；
    # --pids-limit／--memory／--cpus 限制資源；/tmp 設為 noexec 不能執行；--user 使用非 root。
    def _build_docker_argv(
        self,
        spec: CommandSpec,
        workspace: Path,
        relative_cwd: PurePosixPath,
        container_name: str,
    ) -> tuple[str, ...]:
        # 專案掛載在 /workspace；受信任的 PoC 資產（若有）以唯讀方式掛載在 /harness
        workdir = "/workspace"
        if str(relative_cwd) != ".":
            workdir += "/" + relative_cwd.as_posix()
        arguments: list[str] = [
            self.docker_executable,
            "run",
            "--rm",
            "--pull=never",
            "--name",
            container_name,
            "--init",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.docker_limits.pids_limit),
            "--memory",
            str(self.docker_limits.memory_bytes),
            "--cpus",
            str(self.docker_limits.cpus),
            "--user",
            self.docker_limits.user,
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={self.docker_limits.tmpfs_bytes}",
            "--workdir",
            workdir,
            "--mount",
            f"type=bind,src={workspace},dst=/workspace",
        ]
        if self.harness_dir is not None:
            arguments.extend(
                (
                    "--mount",
                    f"type=bind,src={self.harness_dir},dst=/harness,readonly",
                )
            )
        for name, value in sorted(self.container_environment.items()):
            arguments.extend(("--env", f"{name}={value}"))
        arguments.append(self.image)
        arguments.extend(spec.argv)
        return tuple(arguments)

    # 強制移除容器（docker rm -f）；成功回傳 None，失敗回傳錯誤訊息
    async def _force_remove(self, container_name: str) -> str | None:
        cleanup_spec = CommandSpec(
            name=f"{self.engine_name}-cleanup",
            argv=(self.docker_executable, "rm", "-f", container_name),
            timeout_seconds=self.docker_limits.cleanup_timeout_seconds,
            required=True,
        )
        cleanup_limits = RunnerLimits(
            max_output_bytes=min(self.limits.max_output_bytes, 16_384),
            drain_timeout_seconds=self.limits.drain_timeout_seconds,
            termination_grace_seconds=self.limits.termination_grace_seconds,
        )
        result = await _execute_process(
            cleanup_spec,
            cleanup_spec.argv,
            cwd=Path(self.docker_executable).parent,
            env=self.host_environment,
            limits=cleanup_limits,
            redact_values=(),
        )
        if result.verdict is StageVerdict.PASS:
            return None
        return result.stderr or result.stdout or result.reason_code


# 與 Docker 版完全相同的沙箱，只是改用 Podman（本專案實際使用的引擎，規定要用 Podman）
class PodmanCommandRunner(DockerCommandRunner):
    """Same hardened sandbox as DockerCommandRunner, executed with the Podman CLI."""

    engine_name = "podman"
    # Podman 在 Windows／WSL 上需要這些環境變數才找得到連線，所以放行
    engine_env_passthrough = (
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "CONTAINER_HOST",
        "CONTAINER_CONNECTION",
    )


# 輸出預算：stdout 與 stderr 共用一個上限，超過的部分丟棄並標記 truncated
@dataclass(slots=True)
class _OutputBudget:
    limit: int
    used: int = 0
    truncated: bool = False

    # 保留這一塊輸出裡還在預算內的部分，超出就丟棄並標記截斷
    def retain(self, chunk: bytes) -> bytes:
        remaining = max(0, self.limit - self.used)
        retained = chunk[:remaining]
        self.used += len(retained)
        if len(retained) != len(chunk):
            self.truncated = True
        return retained


# 執行一個子程序，並處理所有收尾工作：
# 計時、限制輸出、逾時就終止整個行程樹、處理被取消、把輸出清理乾淨並判定結果。
# Windows 與 POSIX 的啟動方式不同：Windows 經由包裝腳本加上 Job Object，POSIX 則開新的 session。
async def _execute_process(
    spec: CommandSpec,
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    limits: RunnerLimits,
    redact_values: Iterable[str],
) -> CommandResult:
    started = time.monotonic()
    windows_job: WindowsJob | None = None
    try:
        if os.name == "nt":
            # Windows：先啟動包裝腳本，等行程被放進 Job Object 之後才放行（寫入 \x00），避免子行程在被管控前就跑出去
            barrier = Path(__file__).with_name("_windows_job.py").resolve(strict=True)
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                str(barrier),
                *argv,
                cwd=str(cwd),
                env=dict(env),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
            )
            assert WindowsJob is not None and process.stdin is not None
            try:
                windows_job = WindowsJob()
                windows_job.assign_pid(process.pid)
                process.stdin.write(b"\x00")
                await process.stdin.drain()
                process.stdin.close()
                await process.stdin.wait_closed()
            except asyncio.CancelledError:
                try:
                    await _await_cleanup(
                        _terminate_process_tree(
                            process,
                            limits.termination_grace_seconds,
                            windows_job=windows_job,
                        )
                    )
                finally:
                    raise
            except (OSError, RuntimeError) as exc:
                if windows_job is not None:
                    windows_job.close()
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                await process.wait()
                return _result(
                    spec,
                    StageVerdict.INFRA_ERROR,
                    reason_code="windows_job_setup_error",
                    stderr=_clean_output(str(exc), redact_values),
                    duration_seconds=time.monotonic() - started,
                )
        else:
            process = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(cwd),
                env=dict(env),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                # POSIX：開新的 session，之後才能用行程群組一次殺掉所有子孫行程
                start_new_session=True,
            )
    except (OSError, ValueError) as exc:
        return _result(
            spec,
            StageVerdict.INFRA_ERROR,
            reason_code="spawn_error",
            stderr=_clean_output(str(exc), redact_values),
            duration_seconds=time.monotonic() - started,
        )

    assert process.stdout is not None and process.stderr is not None
    budget = _OutputBudget(limits.max_output_bytes)
    # 同時讀取 stdout 與 stderr，避免輸出塞滿管道把子程序卡住
    stdout_task = asyncio.create_task(_drain_stream(process.stdout, budget))
    stderr_task = asyncio.create_task(_drain_stream(process.stderr, budget))
    # timed_out：指令逾時；descendant_leak：指令結束後仍有子孫行程握著輸出管道不放
    timed_out = False
    descendant_leak = False
    try:
        try:
            if windows_job is not None:
                await _wait_for_windows_process(windows_job, spec.timeout_seconds)
            else:
                # 等指令結束，最多等 spec.timeout_seconds 秒
                await asyncio.wait_for(process.wait(), timeout=spec.timeout_seconds)
        # 逾時：終止整個行程樹
        except asyncio.TimeoutError:
            timed_out = True
            await _terminate_process_tree(
                process, limits.termination_grace_seconds, windows_job=windows_job
            )
        else:
            if windows_job is not None:
                windows_job.close()
                await asyncio.wait_for(
                    process.wait(), timeout=max(1.0, limits.termination_grace_seconds + 1.0)
                )

        try:
            # 指令結束後再給一小段時間把剩餘輸出讀完；讀不完代表有子孫行程洩漏
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                asyncio.gather(stdout_task, stderr_task),
                timeout=limits.drain_timeout_seconds,
            )
        except asyncio.TimeoutError:
            descendant_leak = True
            await _terminate_process_tree(process, 0, windows_job=windows_job)
            for task in (stdout_task, stderr_task):
                task.cancel()
            gathered = await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
            stdout_bytes = gathered[0] if isinstance(gathered[0], bytes) else b""
            stderr_bytes = gathered[1] if isinstance(gathered[1], bytes) else b""
    except asyncio.CancelledError:
        try:
            await _await_cleanup(
                _cleanup_cancelled_process(
                    process,
                    (stdout_task, stderr_task),
                    limits.termination_grace_seconds,
                    windows_job=windows_job,
                )
            )
        finally:
            raise

    # 收尾：清理輸出（去色彩碼、遮蔽機密、截斷到上限），再依情況判定結果
    duration = time.monotonic() - started
    redactions = tuple(redact_values)
    stdout = _clean_output(
        stdout_bytes.decode("utf-8", errors="replace"),
        redactions,
        truncated=budget.truncated,
    )
    stderr = _clean_output(
        stderr_bytes.decode("utf-8", errors="replace"),
        redactions,
        truncated=budget.truncated,
    )
    stdout, stdout_cut = _cap_utf8(stdout, limits.max_output_bytes)
    remaining = max(0, limits.max_output_bytes - len(stdout.encode("utf-8")))
    stderr, stderr_cut = _cap_utf8(stderr, remaining)
    budget.truncated = budget.truncated or stdout_cut or stderr_cut
    # 判定順序：逾時 → 子孫行程洩漏 → Windows 包裝腳本啟動失敗 → 非零結束碼（fail）→ 成功（pass）
    if timed_out:
        return _result(
            spec,
            StageVerdict.TIMEOUT,
            returncode=process.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=duration,
            truncated=budget.truncated,
            reason_code="timeout",
        )
    if descendant_leak:
        return _result(
            spec,
            StageVerdict.INFRA_ERROR,
            returncode=process.returncode,
            stdout=stdout,
            stderr=(
                stderr + "\nA descendant retained an output pipe after the command exited."
            ).strip(),
            duration_seconds=duration,
            truncated=budget.truncated,
            reason_code="descendant_process_leak",
        )
    if (
        os.name == "nt"
        and process.returncode == 255
        and stderr.startswith("VULNREPAIR_WINDOWS_WRAPPER_SPAWN_ERROR:")
    ):
        return _result(
            spec,
            StageVerdict.INFRA_ERROR,
            returncode=process.returncode,
            stdout=stdout,
            stderr=stderr.removeprefix("VULNREPAIR_WINDOWS_WRAPPER_SPAWN_ERROR:").strip(),
            duration_seconds=duration,
            truncated=budget.truncated,
            reason_code="spawn_error",
        )
    if process.returncode != 0:
        return _result(
            spec,
            StageVerdict.FAIL,
            returncode=process.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=duration,
            truncated=budget.truncated,
            reason_code="nonzero_exit",
        )
    return _result(
        spec,
        StageVerdict.PASS,
        returncode=process.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=duration,
        truncated=budget.truncated,
        reason_code="output_truncated" if budget.truncated else "ok",
    )


# 分塊讀完一個輸出串流，超過預算的部分直接丟棄
async def _drain_stream(stream: asyncio.StreamReader, budget: _OutputBudget) -> bytes:
    chunks: list[bytes] = []
    while True:
        chunk = await stream.read(64 * 1024)
        if not chunk:
            return b"".join(chunks)
        retained = budget.retain(chunk)
        if retained:
            chunks.append(retained)


# Windows：靠行程控制代碼判斷是否結束，不受子孫行程握著管道影響
async def _wait_for_windows_process(job: WindowsJob, timeout_seconds: float) -> None:
    """Wait for the wrapper handle, independent of descendant-held stdio pipes."""

    deadline = time.monotonic() + timeout_seconds
    while not job.process_exited():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError
        # Keep this above Windows' coarse monotonic-clock resolution.  A 10 ms
        # poll can otherwise make two concurrent timer loops repeatedly wake
        # each other early and spin without giving the child time to start.
        await asyncio.sleep(min(0.05, remaining))


# 被取消時的收尾：終止行程樹並取消讀取任務
async def _cleanup_cancelled_process(
    process: asyncio.subprocess.Process,
    stream_tasks: tuple[asyncio.Task[bytes], asyncio.Task[bytes]],
    grace_seconds: float,
    *,
    windows_job: WindowsJob | None = None,
) -> None:
    try:
        await _terminate_process_tree(process, grace_seconds, windows_job=windows_job)
    finally:
        for task in stream_tasks:
            task.cancel()
        await asyncio.gather(*stream_tasks, return_exceptions=True)


# 讓 _await_cleanup 能回傳任意型別的結果
_CleanupResult = TypeVar("_CleanupResult")


# 確保清理工作做完才傳遞取消：清理期間再被取消也不中斷，做完後才補上 CancelledError。
# 否則可能留下沒關掉的容器。
async def _await_cleanup(awaitable: Awaitable[_CleanupResult]) -> _CleanupResult:
    """Finish cleanup before propagating any cancellation to the caller."""

    cleanup = asyncio.ensure_future(awaitable)
    cancelled = False
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            cancelled = True
    result = cleanup.result()
    if cancelled:
        raise asyncio.CancelledError
    return result


# 終止整個行程樹：POSIX 先 SIGTERM、等寬限時間、再 SIGKILL 整個行程群組；
# Windows 用 taskkill /T 或關閉 Job Object。
async def _terminate_process_tree(
    process: asyncio.subprocess.Process,
    grace_seconds: float,
    *,
    windows_job: WindowsJob | None = None,
) -> None:
    if windows_job is not None:
        windows_job.close()
        if process.returncode is None:
            try:
                await asyncio.wait_for(process.wait(), timeout=max(1.0, grace_seconds + 1.0))
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
        return
    if process.returncode is not None:
        if os.name != "nt":
            _signal_process_group(process.pid, signal.SIGKILL)
        return
    if os.name == "nt":
        killed_tree = await _taskkill_windows_tree(process.pid, grace_seconds)
        if not killed_tree and process.returncode is None:
            process.kill()
    else:
        _signal_process_group(process.pid, signal.SIGTERM)
        if grace_seconds:
            try:
                await asyncio.wait_for(process.wait(), timeout=grace_seconds)
            except asyncio.TimeoutError:
                pass
        _signal_process_group(process.pid, signal.SIGKILL)
    if process.returncode is None:
        try:
            await asyncio.wait_for(process.wait(), timeout=max(1.0, grace_seconds + 1.0))
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()


# Windows：用 taskkill 殺整個樹，失敗最多重試三次
async def _taskkill_windows_tree(pid: int, grace_seconds: float) -> bool:
    """Retry Windows' identity-aware tree kill without retaining stale child PIDs."""

    timeout = max(1.0, grace_seconds + 1.0)
    for attempt in range(3):
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill",
                "/PID",
                str(pid),
                "/T",
                "/F",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(killer.wait(), timeout=timeout)
        except (OSError, asyncio.TimeoutError):
            pass
        else:
            if killer.returncode == 0:
                return True
        if attempt < 2:
            await asyncio.sleep(0.05)
    return False


# 對行程群組送訊號；行程已不存在就忽略，沒權限就退而對單一行程送
def _signal_process_group(pid: int, selected_signal: signal.Signals) -> None:
    try:
        os.killpg(pid, selected_signal)
    except ProcessLookupError:
        return
    except PermissionError:
        try:
            os.kill(pid, selected_signal)
        except ProcessLookupError:
            pass


# 指令必須是非空的 tuple（不接受 shell 字串，避免注入），每個參數不得為空、含 NUL 或換行
def _validate_argv(argv: object) -> tuple[str, ...]:
    if not isinstance(argv, tuple) or not argv:
        raise ValueError("command argv must be a non-empty tuple; shell strings are forbidden")
    for argument in argv:
        if not isinstance(argument, str) or not argument or "\x00" in argument:
            raise ValueError("command argv contains an invalid argument")
        if any(character in argument for character in ("\r", "\n")):
            raise ValueError("command argv cannot contain line breaks")
    return argv


# 工作目錄必須是可攜的相對路徑，不能含 .. 或絕對路徑
def _validate_relative_cwd(value: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise ValueError("command cwd must be a portable relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".."} for part in path.parts):
        raise ValueError("command cwd must stay within the workspace")
    return path


# 解析出實際工作目錄，並確認它存在、是資料夾、而且沒有跑出工作區外
def _resolve_cwd(workspace: Path, value: str) -> Path:
    root = Path(workspace).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("workspace must be a directory")
    relative = _validate_relative_cwd(value)
    target = root.joinpath(*relative.parts).resolve(strict=True)
    if not target.is_dir() or Path(os.path.commonpath((str(root), str(target)))) != root:
        raise ValueError("command cwd escapes the workspace or is not a directory")
    return target


# 建立乾淨的環境變數：只保留必要的系統變數，加上明確指定且通過檢查的
def _sanitized_environment(explicit: Mapping[str, str] | None) -> dict[str, str]:
    environment: dict[str, str] = {
        "LANG": "C.UTF-8" if os.name != "nt" else "C",
        "LC_ALL": "C.UTF-8" if os.name != "nt" else "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    for name in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            environment[name] = value
    environment.update(_validated_explicit_environment(explicit))
    return environment


# 檢查明確指定的環境變數：名稱格式合法、不含機密關鍵字、值不含 NUL
def _validated_explicit_environment(explicit: Mapping[str, str] | None) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, value in (explicit or {}).items():
        if not isinstance(name, str) or not _ENV_NAME_RE.fullmatch(name):
            raise ValueError(f"invalid environment variable name: {name!r}")
        if _SENSITIVE_ENV_RE.search(name):
            raise ValueError(f"sensitive environment variables are forbidden: {name}")
        if not isinstance(value, str) or "\x00" in value:
            raise ValueError(f"invalid environment value for {name}")
        values[name] = value
    return values


# 收集需要在輸出中遮蔽的字串（長度至少 4，避免誤遮短字串），長的優先
def _redaction_values(
    supplied: Iterable[str],
    environment: Mapping[str, str] | None,
) -> tuple[str, ...]:
    values = {value for value in supplied if isinstance(value, str) and len(value) >= 4}
    values.update(value for value in (environment or {}).values() if len(value) >= 4)
    return tuple(sorted(values, key=len, reverse=True))


# 清理輸出：去掉終端控制碼與不可見字元，把機密值換成 [REDACTED]。
# 輸出若被截斷，結尾可能留著半截機密，也一併遮蔽。
def _clean_output(value: str, redact_values: Iterable[str], *, truncated: bool = False) -> str:
    clean = _ANSI_ESCAPE_RE.sub("", value)
    clean = "".join(
        character for character in clean if character in "\n\r\t" or ord(character) >= 32
    )
    for secret in redact_values:
        clean = clean.replace(secret, "[REDACTED]")
        if truncated:
            for length in range(min(len(secret) - 1, len(clean)), 3, -1):
                prefix = secret[:length]
                if clean.endswith(prefix):
                    clean = clean[: -len(prefix)] + "[REDACTED]"
                    break
    return clean


# 把字串截到指定的位元組數，且不切壞多位元組字元
def _cap_utf8(value: str, limit: int) -> tuple[str, bool]:
    encoded = value.encode("utf-8")
    if len(encoded) <= limit:
        return value, False
    return encoded[:limit].decode("utf-8", errors="ignore"), True


# 映像檔只接受 sha256 映像 ID 或帶摘要的完整參照
def _validate_immutable_image(image: str) -> None:
    if not isinstance(image, str) or not (
        _IMAGE_ID_RE.fullmatch(image) or _DIGEST_REFERENCE_RE.fullmatch(image)
    ):
        raise ValueError("Docker image must be a sha256 image ID or digest-pinned reference")


# 決定容器內使用哪個非 root 使用者
def _default_docker_user() -> str:
    """Use the owning host identity when it is safely non-root.

    Bind-mounted snapshots are owned by the coordinator.  Matching that numeric
    identity lets the non-root container write build artifacts without opening
    the snapshot to every host user.  A root coordinator falls back to an
    unprivileged container identity and ownership is staged immediately before
    mounting.
    """

    if os.name == "posix" and hasattr(os, "getuid") and os.getuid() != 0:
        return f"{os.getuid()}:{os.getgid()}"
    return "65532:65532"


# 掛載前的工作區檢查與權限整理。
# 非 root：確認自己對工作區有讀寫權限即可。
# root：逐一檢查沒有符號連結、巢狀掛載與硬連結（可能指向工作區外的檔案），再把擁有者改成容器使用者。
def _prepare_workspace_for_container(root: Path, user: str) -> None:
    if os.name != "posix" or not hasattr(os, "getuid"):
        return
    uid_text, gid_text = user.split(":", 1)
    uid, gid = int(uid_text), int(gid_text)
    current_uid = os.getuid()
    if current_uid != 0:
        if uid != current_uid:
            raise ValueError("Docker user must match the non-root workspace owner")
        if not os.access(root, os.R_OK | os.W_OK | os.X_OK):
            raise ValueError("workspace is not writable by the configured Docker user")
        return

    paths = [root]
    for current, directories, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in (*directories, *filenames):
            path = current_path / name
            if path.is_symlink():
                raise ValueError(f"workspace contains a symlink: {path.relative_to(root)}")
            if path != root and os.path.ismount(path):
                raise ValueError(f"workspace contains a nested mount: {path.relative_to(root)}")
            metadata = path.lstat()
            if stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1:
                raise ValueError(f"workspace contains a hard-linked file: {path.relative_to(root)}")
            paths.append(path)
    for path in paths:
        os.chown(path, uid, gid, follow_symlinks=False)


# 建立 CommandResult 的簡寫（耗時不得為負）
def _result(
    spec: CommandSpec,
    verdict: StageVerdict,
    *,
    returncode: int | None = None,
    stdout: str = "",
    stderr: str = "",
    duration_seconds: float = 0.0,
    truncated: bool = False,
    reason_code: str,
) -> CommandResult:
    return CommandResult(
        command=spec,
        verdict=verdict,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=max(0.0, duration_seconds),
        truncated=truncated,
        reason_code=reason_code,
    )


__all__ = [
    "DockerCommandRunner",
    "DockerLimits",
    "PodmanCommandRunner",
    "LocalCommandRunner",
    "RunnerLimits",
]
