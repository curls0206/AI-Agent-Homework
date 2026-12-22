"""Model-provider boundary for diverse best-of-N patch generation.

The core package ships no network client and requires no API key.  Provider
adapters implement :class:`ModelClientProtocol`; tests and offline demos can
use deterministic clients.
"""

from __future__ import annotations

import asyncio
import math
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Protocol, runtime_checkable

from .contracts import CodeLocation, FailureRecord, PatchCandidate, VulnTask
from .snapshot import SnapshotMaterializer


# 一次模型呼叫的回應：文字、模型名稱，以及 token、費用與延遲的統計
@dataclass(frozen=True, slots=True)
class ModelResponse:
    text: str
    model_id: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    latency_seconds: float = 0.0

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        if not self.model_id:
            raise ValueError("model_id must not be empty")
        if min(self.prompt_tokens, self.completion_tokens) < 0:
            raise ValueError("token counts cannot be negative")
        if (
            not math.isfinite(self.cost_usd)
            or not math.isfinite(self.latency_seconds)
            or self.cost_usd < 0
            or self.latency_seconds < 0
        ):
            raise ValueError("cost and latency must be finite and non-negative")


# 累計模型用量；協調器靠它判斷模型呼叫與費用預算是否用完
@dataclass(slots=True)
class ModelUsage:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    budget_violations: int = 0

    # 在實際呼叫前先預扣呼叫次數，這樣即使平行呼叫也不會超過預算
    def reserve_calls(self, count: int) -> None:
        if count < 0:
            raise ValueError("reserved call count cannot be negative")
        self.calls += count

    # 回應回來後再累計 token 與費用
    def add_response(self, response: ModelResponse) -> None:
        self.prompt_tokens += response.prompt_tokens
        self.completion_tokens += response.completion_tokens
        self.cost_usd += response.cost_usd


# 模型客戶端介面：任何能「給 prompt 回傳文字」的後端都可以接上（本專案接 Ollama）
@runtime_checkable
class ModelClientProtocol(Protocol):
    model_id: str

    # 模型客戶端介面：給 prompt，回傳 ModelResponse（子類別實作）
    async def complete(
        self,
        prompt: str,
        *,
        temperature: float,
        max_tokens: int,
        max_cost_usd: float,
    ) -> ModelResponse: ...


# 提供某個位置周圍的原始碼，作為 prompt 的內容
@runtime_checkable
class CodeContextProviderProtocol(Protocol):
    # （介面）取得某位置的原始碼內容
    async def context(self, task: VulnTask, location: CodeLocation) -> str: ...


# 測試用：直接從事先備好的對照表取得程式碼內容，不碰檔案系統
@dataclass(frozen=True, slots=True)
class MappingContextProvider:
    contexts: dict[tuple[str, int, int], str]

    # 對照表版本：依（檔案, 起始行, 結束行）查表，查不到就丟 KeyError
    async def context(self, task: VulnTask, location: CodeLocation) -> str:
        del task
        key = (location.file_path, location.start_line, location.end_line)
        try:
            return self.contexts[key]
        except KeyError as exc:
            raise KeyError(f"no source context registered for {key!r}") from exc


# 正式用：從 Git 快照讀程式碼，而不是工作目錄，避免 LLM 看到未提交或被改過的檔案
@dataclass(frozen=True, slots=True)
class GitSnapshotContextProvider:
    """Read bounded source context from the task's immutable Git snapshot.

    Model prompts must not observe dirty or untracked working-tree content.  The
    snapshot materializer resolves ``base_ref`` to a commit and validates every
    extracted byte before this provider reads the requested location.
    """

    # 以下是讀取範圍的限制：前後各取幾行、單檔大小上限、最多回傳多少字元
    materializer: SnapshotMaterializer = field(default_factory=SnapshotMaterializer)
    surrounding_lines: int = 80
    max_file_bytes: int = 512 * 1024
    max_context_chars: int = 32_000

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        if self.surrounding_lines < 0:
            raise ValueError("surrounding_lines cannot be negative")
        if self.max_file_bytes <= 0 or self.max_context_chars <= 0:
            raise ValueError("context limits must be positive")

    # Git 快照版本：實際讀檔在執行緒中進行，不阻塞事件迴圈
    async def context(self, task: VulnTask, location: CodeLocation) -> str:
        return await asyncio.to_thread(self._read_context, task, location)

    # 實際讀檔（同步，會被丟到執行緒裡執行，不阻塞事件迴圈）
    def _read_context(self, task: VulnTask, location: CodeLocation) -> str:
        # 先檢查路徑安全（不可跳出專案目錄、不可碰 .git）
        relative = _safe_source_path(location.file_path)
        with self.materializer.materialize(Path(task.repo_path), task.base_ref) as snapshot:
            source_path = snapshot.root.joinpath(*relative.parts)
            try:
                size = source_path.stat().st_size
            except FileNotFoundError as exc:
                raise FileNotFoundError(
                    f"localized source file is absent from {snapshot.metadata.commit}: "
                    f"{location.file_path}"
                ) from exc
            if not source_path.is_file():
                raise ValueError(
                    f"localized source path is not a regular file: {location.file_path}"
                )
            if size > self.max_file_bytes:
                raise ValueError(
                    f"localized source file exceeds context limit: {location.file_path}"
                )
            source = source_path.read_text(encoding="utf-8", errors="strict")

        # 把原始碼轉成「行號: 內容」的格式，行號讓 LLM 能對照位置
        lines = source.splitlines()
        if location.start_line > len(lines):
            raise ValueError(
                f"localized line {location.start_line} exceeds {location.file_path} length"
            )
        first = max(1, location.start_line - self.surrounding_lines)
        last = min(len(lines), location.end_line + self.surrounding_lines)
        rendered = "\n".join(
            f"{line_number:>6}: {lines[line_number - 1]}" for line_number in range(first, last + 1)
        )
        if len(rendered) > self.max_context_chars:
            rendered = rendered[: self.max_context_chars]
            rendered += "\n[context truncated at configured character limit]"
        return rendered


# 驗證 LLM／定位器給的檔案路徑：必須是相對的 POSIX 路徑，不能含 .. 或 .git。
# 防止路徑被用來讀取專案以外的檔案。
def _safe_source_path(value: str) -> PurePosixPath:
    if value.startswith(("/", "\\")) or "\\" in value:
        raise ValueError(f"localized source path must be relative POSIX form: {value!r}")
    path = PurePosixPath(value)
    if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError(f"localized source path is not normalized: {value!r}")
    if any(part.casefold() == ".git" for part in path.parts):
        raise ValueError("localized source path cannot address Git metadata")
    return path


# 候選產生器：同時呼叫多個模型（每個可取多個樣本），把回應轉成標準化的修補。
# 單一模型失敗不會中斷其他模型。
@dataclass(slots=True)
class ModelPoolGenerator:
    """Call different model clients concurrently and return canonical patches."""

    # temperature 0.7 讓每次取樣有變化；max_tokens 限制單次輸出長度；
    # max_failure_context 只把最近 6 筆失敗紀錄放進 prompt，避免 prompt 越滾越長
    clients: tuple[ModelClientProtocol, ...]
    context_provider: CodeContextProviderProtocol
    samples_per_model: int = 1
    temperature: float = 0.7
    max_tokens: int = 2_048
    max_failure_context: int = 6
    usage: ModelUsage = field(default_factory=ModelUsage, init=False)
    last_errors: tuple[str, ...] = field(default=(), init=False)

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        if not self.clients:
            raise ValueError("at least one model client is required")
        if self.samples_per_model <= 0 or self.max_tokens <= 0:
            raise ValueError("samples_per_model and max_tokens must be positive")
        if not 0 <= self.temperature <= 2:
            raise ValueError("temperature must be between 0 and 2")
        ids = [client.model_id for client in self.clients]
        if any(not model_id for model_id in ids) or len(ids) != len(set(ids)):
            raise ValueError("model IDs must be non-empty and unique")

    # 產生候選修補：先為每個位置組出 prompt，再平行呼叫所有模型，最後把回應轉成標準化的修補
    async def generate(
        self,
        task: VulnTask,
        locations: tuple[CodeLocation, ...],
        failures: tuple[FailureRecord, ...],
        limit: int,
        max_cost_usd: float,
    ) -> tuple[PatchCandidate, ...]:
        self.last_errors = ()
        if not math.isfinite(max_cost_usd) or max_cost_usd < 0:
            raise ValueError("max_cost_usd must be a finite non-negative number")
        if limit <= 0 or max_cost_usd <= 0:
            return ()
        # Each job carries (model_id, sample_index, location, prompt, source_context)
        # so the response handler can convert SEARCH/REPLACE → diff without extra I/O.
        # 先把所有要呼叫的工作列出來（模型 × 樣本 × 位置），受 limit 限制
        jobs: list[tuple[str, int, CodeLocation, str, str]] = []
        for location in locations:
            if len(jobs) >= limit:
                break
            source = await self.context_provider.context(task, location)
            prompt = build_patch_prompt(
                task, location, source, failures[-self.max_failure_context :]
            )
            for client in sorted(self.clients, key=lambda item: item.model_id):
                if len(jobs) >= limit:
                    break
                for sample in range(self.samples_per_model):
                    if len(jobs) >= limit:
                        break
                    jobs.append((client.model_id, sample, location, prompt, source))

        clients = {client.model_id: client for client in self.clients}
        if not jobs:
            return ()
        # 把剩餘費用平均分給每個呼叫，每次呼叫都有自己的上限
        per_call_cost_limit = max_cost_usd / len(jobs)
        self.usage.reserve_calls(len(jobs))

        # 執行單一模型呼叫；失敗時回傳例外物件而不是丟出，讓 gather 不會因為一個失敗就全部取消
        async def invoke(
            job: tuple[str, int, CodeLocation, str, str],
        ) -> tuple[tuple[str, int, CodeLocation, str], ModelResponse | Exception]:
            model_id, sample, location, prompt, source = job
            try:
                response = await clients[model_id].complete(
                    prompt,
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    max_cost_usd=per_call_cost_limit,
                )
                return (model_id, sample, location, source), response
            except Exception as exc:  # A failed provider must not cancel the pool.
                return (model_id, sample, location, source), exc

        # 平行呼叫所有模型
        responses = await asyncio.gather(*(invoke(job) for job in jobs))
        candidates: dict[str, PatchCandidate] = {}
        provider_errors: list[str] = []
        # 除錯開關：設環境變數 VULNREPAIR_DEBUG_RESPONSE 後，會把模型回應印到 stderr（預設關閉）
        import sys as _sys, os as _os
        _debug = _os.environ.get("VULNREPAIR_DEBUG_RESPONSE")
        for (model_id, sample, location, source), response in responses:
            if isinstance(response, Exception):
                detail = " ".join(str(response).split())[:240]
                provider_errors.append(
                    f"{model_id} sample {sample + 1}: {type(response).__name__}"
                    + (f": {detail}" if detail else "")
                )
                if _debug:
                    _sys.stderr.write(f"\n[DEBUG] provider exception {model_id} s{sample}: {type(response).__name__}: {detail}\n")
                    _sys.stderr.flush()
                continue
            self.usage.add_response(response)
            # 單次呼叫超過分配的費用上限：記為預算違規並丟棄這個回應
            if response.cost_usd > per_call_cost_limit + 1e-12:
                self.usage.budget_violations += 1
                continue
            if _debug:
                _sys.stderr.write(f"\n[DEBUG] LLM responded {len(response.text)} chars for {model_id}\n")
                _sys.stderr.write(f"[DEBUG] response preview: {response.text[:500]!r}\n")
                _sys.stderr.flush()
            try:
                # 把模型回應轉成 diff；格式不合就略過這個樣本，不算錯誤
                diff = _response_to_diff(response.text, location.file_path, source)
                candidate = PatchCandidate(
                    task_id=task.task_id,
                    diff=diff,
                    target_location=location,
                    generated_by=model_id,
                    rationale=f"model pool sample {sample + 1}",
                )
            except (TypeError, ValueError) as _parse_exc:
                if _debug:
                    _sys.stderr.write(f"\n[DEBUG] parse failed ({type(_parse_exc).__name__}): {_parse_exc}\n")
                    _sys.stderr.write(f"[DEBUG] full response ({len(response.text)} chars):\n")
                    _sys.stderr.write(response.text[:3000])
                    _sys.stderr.write("\n[DEBUG] ---END---\n")
                    _sys.stderr.flush()
                continue
            # 不同樣本若產生完全相同的修補，因 ID 相同只保留一份
            candidates.setdefault(candidate.candidate_id, candidate)
        # 把這一輪的提供者錯誤記下來，協調器會寫進 trace
        self.last_errors = tuple(provider_errors)
        return tuple(candidates[key] for key in sorted(candidates))


# 從已解析的行號表取出漏洞行（前後多取 pad 行）的原文。
# 內容來自真實快照，不是 LLM 的記憶。
def _extract_vulnerable_lines(
    source_context: str,
    start_line: int,
    end_line: int,
    pad: int = 2,
) -> str:
    """Return the verbatim source lines spanning start_line..end_line (± pad lines).

    Uses the parsed source dict so the result is guaranteed to come from the
    actual snapshot, not from the LLM's memory.  Returns an empty string when
    the requested lines are absent from the context window.
    """
    source_dict = _parse_source_lines(source_context)
    if not source_dict:
        return ""
    lo = max(min(source_dict), start_line - pad)
    hi = min(max(source_dict), end_line + pad)
    lines = []
    for ln in range(lo, hi + 1):
        if ln in source_dict:
            lines.append(source_dict[ln])
    return "\n".join(lines)


# 組出給 LLM 的 prompt。關鍵設計：SEARCH 區塊預先填好真實的漏洞行，
# 只讓模型寫 REPLACE，避免模型憑印象亂寫原始碼導致補丁套不上。
def build_patch_prompt(
    task: VulnTask,
    location: CodeLocation,
    source_context: str,
    failures: tuple[FailureRecord, ...],
) -> str:
    """Build a prompt with a pre-filled SEARCH block and ask only for the REPLACE.

    Pre-populating the SEARCH block with the actual vulnerable lines eliminates
    the most common failure mode: the LLM hallucinating the SEARCH content from
    its training memory instead of copying it verbatim from the source.
    The LLM still decides *how* to fix the code (the REPLACE block).
    """
    # 把先前被拒絕的修補整理成清單，prompt 裡要求模型不要重複
    failure_lines: list[str] = []
    for record in failures:
        line = f"- {record.candidate_id[:12]}: {record.overall.value}: {record.reason}"
        if record.poc_detail:
            line += f"\n  PoC stdout: {record.poc_detail}"
        failure_lines.append(line)
    failure_text = "\n".join(failure_lines) or "- none"
    # 以下組合 prompt 的各個部分：CVE 前綴、預填的 SEARCH 區塊、格式說明、規則與原始碼
    cve_prefix = f"CVE: {task.cve_id}  " if task.cve_id else ""

    # Pre-fill the SEARCH block with the actual source lines so the LLM cannot
    # hallucinate them.  Fall back to asking the LLM to fill it when the lines
    # are outside the context window (should be rare given surrounding_lines=80).
    vulnerable_lines = _extract_vulnerable_lines(
        source_context, location.start_line, location.end_line
    )
    if vulnerable_lines:
        search_block = (
            f"SEARCH_FILE: {location.file_path}\n"
            "<<<<<<< SEARCH\n"
            f"{vulnerable_lines}\n"
            "=======\n"
            "<write the FIXED replacement here>\n"
            ">>>>>>> REPLACE"
        )
        format_instruction = (
            "The SEARCH block has been pre-filled with the exact vulnerable lines.\n"
            "Complete the REPLACE block with your security fix.\n"
            "Your ENTIRE response must be this completed block — no prose, no fences:\n\n"
            f"{search_block}"
        )
    else:
        search_block = (
            f"SEARCH_FILE: {location.file_path}\n"
            "<<<<<<< SEARCH\n"
            "<copy the vulnerable lines verbatim from the source below>\n"
            "=======\n"
            "<write the FIXED replacement here>\n"
            ">>>>>>> REPLACE"
        )
        format_instruction = (
            "Output a SEARCH/REPLACE block. Your ENTIRE response must be:\n\n"
            f"{search_block}\n\n"
            "The SEARCH block MUST be an exact verbatim copy of consecutive lines "
            "from the source — do NOT paraphrase or change a single character."
        )

    return (
        "You are a security engineer fixing a real vulnerability.\n"
        "Study the source code below, identify the root cause, then complete the fix.\n"
        "\n"
        f"{format_instruction}\n"
        "\n"
        "Hard rules — violations cause automatic rejection:\n"
        "1. Preserve indentation exactly in the REPLACE section.\n"
        "2. Do not touch tests, build config, CI, PoCs, scanners, or unrelated files.\n"
        "3. Keep changes minimal — only the lines needed to close the gap.\n"
        "\n"
        f"{cve_prefix}CWE: {task.cwe_id}\n"
        f"Vulnerability: {task.description}\n"
        f"Affected versions: {task.affected_versions}\n"
        f"Vulnerable file: {location.file_path}\n"
        f"Vulnerable lines: {location.start_line}–{location.end_line}\n"
        f"Vulnerable function: {location.function_name or 'unknown'}\n"
        "\n"
        "Source code (line numbers for reference — do NOT copy them into the block):\n"
        f"{source_context}\n"
        "\n"
        "Silently reason before writing:\n"
        "  Q1: What security property SHOULD this code enforce?\n"
        "  Q2: What specific value, pattern, or condition is missing or too permissive?\n"
        "  Q3: What is the minimal change that closes the gap without altering other behaviour?\n"
        "\n"
        f"Previously rejected patches — do NOT repeat these:\n{failure_text}\n"
        "\n"
        "Now complete the SEARCH/REPLACE block above (output it in full, with your REPLACE filled in):"
    )


# 把模型回應轉成 unified diff：優先解析 SEARCH/REPLACE，否則退而求其次找回應裡的 diff
def _response_to_diff(response_text: str, file_path: str, source_context: str) -> str:
    """Convert a model response to a valid unified diff.

    Strategy (in order):
    1. SEARCH/REPLACE block — the primary format the prompt now requests.
       Context lines are taken from the *actual* source, so the diff is correct
       by construction.
    2. Unified diff extracted anywhere in the response — covers the case where
       the model ignored the new prompt format and produced a raw diff (possibly
       prefixed with explanation text).

    Raises ``ValueError`` (or ``TypeError``) if neither format is usable.
    """
    source_lines = _parse_source_lines(source_context)

    # --- 1. SEARCH/REPLACE ---
    sr = extract_search_replace(response_text)
    if sr is not None:
        sr_file, search, replace = sr
        fp = sr_file if sr_file else file_path
        return search_replace_to_diff(fp, search, replace, source_lines)

    # --- 2. Unified diff (permissive: scan for 'diff --git' anywhere) ---
    return _extract_unified_diff_permissive(response_text)


# 寬鬆版 diff 擷取：允許前後有說明文字或 Markdown 圍欄
def _extract_unified_diff_permissive(text: str) -> str:
    """Extract a unified diff from a response that may have prose before or after.

    Unlike :func:`extract_unified_diff`, this function scans for the
    ``diff --git`` marker anywhere in the text rather than requiring it at
    position 0.  It handles Markdown code fences and leading/trailing prose.
    """
    if not isinstance(text, str):
        raise TypeError("model response must be text")
    # A bare diff (the block-edit and replacement tools build one themselves) must keep its
    # trailing blank context lines (" "): strip() would eat them and break the hunk counts.
    if text.startswith("diff --git ") and "\n@@ " in text:
        return text.rstrip("\n")
    cleaned = text.strip()

    # Strip a single Markdown code fence that wraps the whole response.
    if cleaned.startswith("```"):
        first_newline = cleaned.find("\n")
        if first_newline >= 0 and cleaned.endswith("```"):
            cleaned = cleaned[first_newline + 1 : -3].strip()

    # Find 'diff --git' anywhere in the (possibly prose-prefixed) response.
    marker = cleaned.find("diff --git ")
    if marker < 0:
        raise ValueError("response contains no Git unified diff")
    cleaned = cleaned[marker:]

    # Truncate at any trailing prose after the last hunk.
    if "@@ " not in cleaned:
        raise ValueError("response does not contain a diff hunk")
    return cleaned


# 嚴格版：整個回應只能是一份 diff
def extract_unified_diff(text: str) -> str:
    if not isinstance(text, str):
        raise TypeError("model response must be text")
    cleaned = text.strip()
    if cleaned.startswith("```"):
        first_newline = cleaned.find("\n")
        if first_newline < 0 or not cleaned.endswith("```"):
            raise ValueError("malformed Markdown code fence")
        cleaned = cleaned[first_newline + 1 : -3].strip()
    marker = cleaned.find("diff --git ")
    if marker != 0:
        raise ValueError("response must contain only a Git unified diff")
    if "\ndiff --git " not in cleaned and "@@ " not in cleaned:
        raise ValueError("response does not contain a diff hunk")
    return cleaned


# ---------------------------------------------------------------------------
# SEARCH/REPLACE → unified diff conversion
# ---------------------------------------------------------------------------

# 比對 SEARCH/REPLACE 區塊的正規表示式（容許 6–9 個分隔符號，因為模型常打錯數量）
_SR_RE = re.compile(
    r"SEARCH_FILE:\s*(\S[^\n]*?)\s*\n"
    r"<{6,9}\s*SEARCH\s*\n"
    r"(.*?)"
    r"={6,9}\s*\n"
    r"(.*?)"
    r">{6,9}\s*REPLACE",
    re.DOTALL,
)


# 解析出 (檔案, 要搜尋的原文, 替換文字)；格式不對回傳 None
def extract_search_replace(text: str) -> tuple[str, str, str] | None:
    """Parse a SEARCH/REPLACE block from model output.

    Returns ``(file_path, search_text, replace_text)`` or ``None`` if the
    response does not contain a recognisable SEARCH/REPLACE block.
    """
    if not isinstance(text, str):
        return None
    m = _SR_RE.search(text)
    if m is None:
        return None
    file_path = m.group(1).strip()
    search = m.group(2).rstrip("\n")
    replace = m.group(3).rstrip("\n")
    if not search.strip():
        return None
    return file_path, search, replace


# 把「  62: 程式碼」格式的內容轉回 {行號: 程式碼}
def _parse_source_lines(source_context: str) -> dict[int, str]:
    """Parse the ``'  62: code line'`` formatted context into ``{62: 'code line'}``."""
    lines: dict[int, str] = {}
    for raw in source_context.splitlines():
        m = re.match(r"^\s*(\d+):\s?(.*)$", raw)
        if m:
            lines[int(m.group(1))] = m.group(2)
    return lines


# 在原始碼裡找到 search 的位置：先精確比對，再容忍行尾空白差異
def _find_in_source(search_lines: list[str], source_dict: dict[int, str]) -> int | None:
    """Return the first line number where *search_lines* appears in *source_dict*.

    Tries exact match first, then a trailing-whitespace-normalised match.
    Returns ``None`` if not found.
    """
    sorted_items = sorted(source_dict.items())
    n = len(search_lines)
    if n == 0 or n > len(sorted_items):
        return None

    for i in range(len(sorted_items) - n + 1):
        window = [content for _, content in sorted_items[i : i + n]]
        if window == search_lines:
            return sorted_items[i][0]

    norm = [s.rstrip() for s in search_lines]
    for i in range(len(sorted_items) - n + 1):
        window = [content.rstrip() for _, content in sorted_items[i : i + n]]
        if window == norm:
            return sorted_items[i][0]

    return None


# 把 SEARCH/REPLACE 轉成 unified diff。context 行取自真實原始碼，所以 diff 一定套得上。
def search_replace_to_diff(
    file_path: str,
    search: str,
    replace: str,
    source_lines: dict[int, str],
) -> str:
    """Convert a SEARCH/REPLACE pair to a valid unified diff.

    The context lines in the hunk are read from *source_lines* (the actual
    source code), so the resulting diff is guaranteed to apply cleanly.

    Raises ``ValueError`` if the search text cannot be found in *source_lines*.
    """
    search_split = search.splitlines()
    replace_split = replace.splitlines()
    if not search_split:
        raise ValueError("SEARCH block is empty")

    start_line = _find_in_source(search_split, source_lines)
    if start_line is None:
        raise ValueError("SEARCH text not found in the source context window")

    source_dict = dict(source_lines)
    end_line = start_line + len(search_split) - 1

    # 取修改處前後各 3 行當 context（與 git 預設一致）
    ctx_before: list[tuple[int, str]] = []
    for delta in range(3, 0, -1):
        ln = start_line - delta
        if ln in source_dict:
            ctx_before.append((ln, source_dict[ln]))

    ctx_after: list[tuple[int, str]] = []
    for delta in range(1, 4):
        ln = end_line + delta
        if ln in source_dict:
            ctx_after.append((ln, source_dict[ln]))

    # 計算 hunk 標頭的起始行與行數
    old_start = ctx_before[0][0] if ctx_before else start_line
    old_count = len(ctx_before) + len(search_split) + len(ctx_after)
    new_count = len(ctx_before) + len(replace_split) + len(ctx_after)

    # 依序輸出 context、被刪除行（-）、新增行（+）、後續 context
    hunk_lines: list[str] = []
    for _, content in ctx_before:
        hunk_lines.append(f" {content}")
    for line in search_split:
        hunk_lines.append(f"-{line}")
    for line in replace_split:
        hunk_lines.append(f"+{line}")
    for _, content in ctx_after:
        hunk_lines.append(f" {content}")

    return (
        f"diff --git a/{file_path} b/{file_path}\n"
        f"--- a/{file_path}\n"
        f"+++ b/{file_path}\n"
        f"@@ -{old_start},{old_count} +{old_start},{new_count} @@\n"
        + "\n".join(hunk_lines)
    )


__all__ = [
    "CodeContextProviderProtocol",
    "GitSnapshotContextProvider",
    "MappingContextProvider",
    "ModelClientProtocol",
    "ModelPoolGenerator",
    "ModelResponse",
    "ModelUsage",
    "build_patch_prompt",
    "extract_search_replace",
    "extract_unified_diff",
    "search_replace_to_diff",
]
