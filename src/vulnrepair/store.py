"""Atomic, redacted JSON persistence for repair runs."""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable

from .contracts import ContractError, RepairResult

# 執行編號只能是安全的路徑片段（英數字、. _ -），避免被拿來寫到其他目錄
_SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
# 以下幾個正規表示式用來在輸出中找出「像憑證的字串」：
# key=value 形式的指派、Authorization 標頭、--token／--password 這類命令列參數
_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<quote>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_-]*)(?P=quote)"
    r"(?P<separator>\s*[:=]\s*)"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;{}\[\]]+)"
)
_AUTHORIZATION = re.compile(
    r"(?i)([\"']?authorization[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|(?:bearer\s+)?[^\s,;}\]]+)"
)
_SECRET_ARGUMENT = re.compile(
    r"(?i)(--(?:api[_-]?key|access[_-]?token|token|password|secret)\s+)[^\s]+"
)
# 欄位名稱含 token、password、secret、cookie 等字樣就視為敏感
_SENSITIVE_FIELD = re.compile(
    r"(?i)(?:^|[_-])(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|"
    r"secret|authorization|bearer|cookie|session|credential|private[_-]?key)(?:$|[_-])"
)
_SENSITIVE_FLAG = re.compile(
    r"(?i)^--(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|secret|"
    r"authorization|cookie|session|credential|private[_-]?key)$"
)


# 遮蔽器：把明確指定的機密值與常見憑證格式替換成 [REDACTED]，寫入檔案前一律先過這一關
class Redactor:
    """Redact explicit values and common credential-shaped strings."""

    # 初始化：保存設定並檢查參數
    def __init__(self, sensitive_values: Iterable[str] = ()) -> None:
        self._sensitive_values = tuple(
            sorted((value for value in sensitive_values if value), key=len, reverse=True)
        )

    # 遮蔽一段文字。若它本身是 JSON，就依欄位名稱遮蔽後重新序列化；否則用字串比對與正規表示式處理
    def text(self, value: str) -> str:
        try:
            structured = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            structured = None
        if isinstance(structured, (dict, list)):
            return json.dumps(
                self.value(structured),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        redacted = value
        for secret in self._sensitive_values:
            redacted = redacted.replace(secret, "[REDACTED]")
        redacted = _AUTHORIZATION.sub(r"\1[REDACTED]", redacted)
        redacted = _ASSIGNMENT.sub(_redact_assignment, redacted)
        redacted = _SECRET_ARGUMENT.sub(r"\1[REDACTED]", redacted)
        return redacted

    # 遞迴遮蔽任意結構。唯一的例外是 diff 欄位：它的內容要與 candidate_id（雜湊）逐位元組一致，不能動
    def value(self, value: Any, *, key: str | None = None) -> Any:
        # Diffs are content-addressed and must remain byte-for-byte consistent
        # with candidate_id. Command output, trace text, and metadata are redacted.
        if key != "diff" and key is not None and _is_sensitive_name(key):
            return "[REDACTED]"
        if isinstance(value, str):
            return value if key == "diff" else self.text(value)
        if isinstance(value, list):
            return self._sequence(value)
        if isinstance(value, dict):
            return {item_key: self.value(item, key=item_key) for item_key, item in value.items()}
        return value

    # 遮蔽 list：若某個元素是 --token 這類敏感旗標，則下一個元素（它的值）也要遮蔽
    def _sequence(self, values: list[Any]) -> list[Any]:
        redacted: list[Any] = []
        redact_next = False
        for item in values:
            if redact_next:
                redacted.append("[REDACTED]")
                redact_next = False
                continue
            redacted.append(self.value(item))
            if isinstance(item, str) and _SENSITIVE_FLAG.fullmatch(item):
                redact_next = True
        return redacted


# 判斷欄位名稱是否敏感（駝峰式先拆開，如 apiKey → api_Key）
def _is_sensitive_name(name: str) -> bool:
    normalized = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.strip("\"'"))
    return bool(_SENSITIVE_FIELD.search(normalized))


# 只有 key 是敏感名稱時才遮蔽 value，其餘原樣保留
def _redact_assignment(match: re.Match[str]) -> str:
    if not _is_sensitive_name(match.group("key")):
        return match.group(0)
    quote = match.group("quote")
    return f"{quote}{match.group('key')}{quote}{match.group('separator')}[REDACTED]"


# 原子寫檔：先寫到同目錄的暫存檔、flush 並 fsync，再 os.replace 換上正式檔名。
# 這樣就算中途當機或被中斷，也不會留下寫到一半的檔案。
def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


# 結果儲存：先把所有檔案放進隱藏的暫存目錄，全部寫好再一次改名成正式目錄。
# 讀的人只會看到完整的結果，看不到半成品。
class JsonRunStore:
    """Stage every artifact privately, then atomically publish one run directory."""

    # 初始化：保存設定並檢查參數
    def __init__(
        self,
        root: Path,
        *,
        sensitive_values: Iterable[str] = (),
        allow_overwrite: bool = False,
        persistence_reserve_seconds: float = 1.0,
    ) -> None:
        if not math.isfinite(persistence_reserve_seconds) or persistence_reserve_seconds <= 0:
            raise ValueError("persistence_reserve_seconds must be finite and positive")
        self.root = Path(root)
        self.redactor = Redactor(sensitive_values)
        self.allow_overwrite = allow_overwrite
        self.persistence_reserve_seconds = persistence_reserve_seconds

    # 由執行編號得到結果目錄；編號不安全就拒絕
    def _run_dir(self, run_id: str) -> Path:
        if not _SAFE_RUN_ID.fullmatch(run_id) or run_id in {".", ".."}:
            raise ContractError("run_id must be a safe path component")
        return self.root / run_id

    # 儲存結果（非同步）。實際寫檔在背景執行緒進行；逾時或被取消時，
    # 如果已經進入「提交」階段就等它完成，否則放棄，絕不留下半個目錄。
    async def save(
        self,
        result: RepairResult,
        *,
        deadline: float | None = None,
    ) -> RepairResult:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("run persistence deadline reached")
        state = _PersistenceState()
        worker = asyncio.create_task(asyncio.to_thread(self._save_sync, result, state, deadline))
        try:
            if deadline is None:
                return await asyncio.shield(worker)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("run persistence deadline reached")
            async with asyncio.timeout(remaining):
                return await asyncio.shield(worker)
        except TimeoutError:
            if state.cancel():
                return await _await_persistence_worker(worker)
            worker.add_done_callback(_consume_persistence_worker)
            raise
        except asyncio.CancelledError:
            committing = state.cancel()
            if committing:
                committed = await _await_persistence_worker(worker)
                if deadline is not None and time.monotonic() >= deadline:
                    return committed
            worker.add_done_callback(_consume_persistence_worker)
            raise

    # 同步寫檔：建立暫存目錄 → 遮蔽後寫 trace.jsonl、chosen.diff、repair-result.json → 發佈。
    # 清單檔（repair-result.json）最後寫，有它就代表其他檔案都已齊全。
    def _save_sync(
        self,
        result: RepairResult,
        state: _PersistenceState | None = None,
        deadline: float | None = None,
    ) -> RepairResult:
        state = state or _PersistenceState()
        updated = self._charge_persistence_reserve(result)
        run_dir = self._run_dir(result.run_id)
        self.root.mkdir(parents=True, exist_ok=True)
        if run_dir.exists() and not self.allow_overwrite:
            raise ContractError(f"run already exists: {result.run_id}")
        if run_dir.exists() and not run_dir.is_dir():
            raise ContractError(f"run path is not a directory: {result.run_id}")
        staging = self.root / f".{result.run_id}.{uuid.uuid4().hex}.staging"
        staging.mkdir()
        # 事件軌跡一行一個 JSON（JSONL），便於逐行處理
        trace_lines = [
            json.dumps(
                self.redactor.value(event.to_dict()),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            for event in updated.trace
        ]
        trace_jsonl = "\n".join(trace_lines) + ("\n" if trace_lines else "")
        chosen_diff = updated.chosen.diff if updated.chosen is not None else ""
        payload = self.redactor.value(updated.to_dict())
        result_json = (
            json.dumps(
                payload,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
            + "\n"
        )
        # published 旗標：沒成功發佈就把暫存目錄清掉
        published = False
        try:
            # 每寫一個檔案前都檢查是否已被取消或超時
            state.ensure_active(deadline)
            _atomic_write_text(staging / "trace.jsonl", trace_jsonl)
            state.ensure_active(deadline)
            _atomic_write_text(staging / "chosen.diff", chosen_diff)
            state.ensure_active(deadline)
            # The manifest is deliberately last inside the hidden staging tree.
            _atomic_write_text(staging / "repair-result.json", result_json)
            state.ensure_active(deadline)
            self._publish(staging, run_dir, state, deadline)
            published = True
            return updated
        finally:
            if not published:
                shutil.rmtree(staging, ignore_errors=True)

    # 把「存檔預留時間」計入耗時；已經計過就不重複
    def _charge_persistence_reserve(self, result: RepairResult) -> RepairResult:
        if result.cost.persistence_seconds > 0:
            return result
        return replace(
            result,
            cost=replace(
                result.cost,
                elapsed_seconds=result.cost.elapsed_seconds + self.persistence_reserve_seconds,
                persistence_seconds=self.persistence_reserve_seconds,
            ),
        )

    # 發佈：把暫存目錄改名成正式目錄。若允許覆寫，先把舊的備份、換上新的，失敗就還原舊的。
    def _publish(
        self,
        staging: Path,
        run_dir: Path,
        state: _PersistenceState,
        deadline: float | None,
    ) -> None:
        # ``begin_commit`` and ``cancel`` serialize through one lock.  If commit
        # wins, the async caller waits for this non-cancellable atomic publish;
        # if cancellation wins, no public run directory can appear later.
        state.begin_commit(deadline)
        if not run_dir.exists():
            os.replace(staging, run_dir)
            return
        if not self.allow_overwrite:
            raise ContractError(f"run already exists: {run_dir.name}")

        backup = self.root / f".{run_dir.name}.{uuid.uuid4().hex}.backup"
        os.replace(run_dir, backup)
        try:
            os.replace(staging, run_dir)
        except BaseException:
            os.replace(backup, run_dir)
            raise
        else:
            shutil.rmtree(backup)

    # 讀回結果（非同步，實際讀檔在執行緒中）
    async def load(self, run_dir: Path) -> RepairResult:
        return await asyncio.to_thread(self._load_sync, Path(run_dir))

    # 讀 repair-result.json 並依資料契約嚴格解析
    def _load_sync(self, run_dir: Path) -> RepairResult:
        path = run_dir / "repair-result.json"
        try:
            payload = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ContractError(f"unable to read repair result: {exc}") from exc
        return RepairResult.from_json(payload)


# 存檔工作的狀態（取消／提交），用鎖保護：取消與提交只有一個能贏，
# 贏的是提交就必須完成，贏的是取消就保證不會冒出公開目錄。
class _PersistenceState:
    # 初始化：保存設定並檢查參數
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancelled = False
        self._committing = False

    # 標記為已取消；回傳目前是否已在提交中
    def cancel(self) -> bool:
        with self._lock:
            self._cancelled = True
            return self._committing

    # 確認還沒被取消、也沒超時
    def ensure_active(self, deadline: float | None) -> None:
        with self._lock:
            self._raise_if_inactive(deadline)

    # 進入提交階段（之後不可取消）
    def begin_commit(self, deadline: float | None) -> None:
        with self._lock:
            self._raise_if_inactive(deadline)
            self._committing = True

    # 已取消或已超過期限就丟 TimeoutError
    def _raise_if_inactive(self, deadline: float | None) -> None:
        if self._cancelled:
            raise TimeoutError("run persistence was cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("run persistence deadline reached")


# 等背景存檔工作完成；等待期間被取消也不中斷，直到它做完
async def _await_persistence_worker(
    worker: asyncio.Task[RepairResult],
) -> RepairResult:
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError:
            continue
    return worker.result()


# 取走背景工作的例外，避免 asyncio 印出「例外從未被取用」的警告
def _consume_persistence_worker(worker: asyncio.Task[RepairResult]) -> None:
    if not worker.cancelled():
        worker.exception()


__all__ = ["JsonRunStore", "Redactor"]
