"""Block-level edits: the model replaces a whole range of source lines in one step.

The older ``ollama-replacement`` client matches one physical source line per change, so a
statement that Black or a human split over several lines can never be matched, and a fix
that needs an extra ``if`` block cannot be re-indented. This client lets the model name a
line range from the numbered listing, check it with the first line's text, and give the
complete replacement lines. The diff is computed here with difflib.

Nothing in this module decides whether a patch is correct. A bad range, a wrong anchor or an
overlapping edit raises ``BlockEditError`` with a reason code, which the model pool records as
a provider error; every patch that does come out still goes through the Critic and the
containerised Oracle like any other candidate.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from .models import ModelResponse
from .ollama_client import (
    _extract_file_path_from_prompt,
    _extract_func_range_from_prompt,
    _normalize_quotes,
    _parse_source_context,
)

# 去掉模型可能包在 JSON 外面的 Markdown 程式碼圍欄（```json … ```）
_FENCE_RE = re.compile(r"^```(?:json)?[ \t]*\n?|\n?```[ \t]*$")
# 比對 difflib 產生的 hunk 標頭，後面要把行號加上偏移量
_HUNK_RE = re.compile(r"^@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@")

# 給模型的系統提示：要求只回一個 JSON，用「行範圍 + 首行文字當錨點 + 完整新行」描述修改。
# 兩個工具（Before／After）給模型看的程式碼範圍相同，差別只在輸出格式。
SYSTEM_PROMPT = (
    "You are a security engineer fixing a real security vulnerability.\n"
    "Reply with ONE JSON object and nothing else:\n"
    '{"edits": [{"start_line": <int>, "end_line": <int>, '
    '"old_first_line": "<text of line start_line>", '
    '"new_lines": ["<line>", "<line>"]}]}\n'
    "Rules:\n"
    "- start_line and end_line are line numbers from the numbered listing (inclusive). "
    "All lines in that range are replaced by new_lines.\n"
    "- A statement that spans several lines must be replaced as one range "
    "(for example a call written over three lines is start_line..end_line).\n"
    "- new_lines are complete source lines. Only their indentation relative to your FIRST "
    "line is used: the first line is placed at the indentation of line start_line, and "
    "deeper lines keep their extra indentation. You may return more or fewer lines than "
    "the range. An empty list deletes the range.\n"
    "- To add code without changing a line, replace that line with itself followed by the "
    "new lines.\n"
    "- old_first_line is the text of line start_line, copied from the listing.\n"
    "- Edits must not overlap. Change only what is needed.\n"
    "- Use valid JSON string escapes (\\\" for a double quote, \\\\ for a backslash)."
)


# 模型給的修改無法安全轉成 diff；code 是原因代碼（anchor_mismatch、overlapping_edits 等），
# 會被當作提供者錯誤記錄，不會讓整個流程中斷
class BlockEditError(ValueError):
    """The model's edit could not be turned into a safe diff. ``code`` says why."""

    # 初始化：保存設定並檢查參數
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# 一個區塊修改：要取代的行範圍、用來驗證的首行錨點、與新的內容行
@dataclass(frozen=True, slots=True)
class BlockEdit:
    start_line: int
    end_line: int
    anchor: str
    new_lines: tuple[str, ...]


# 去掉所有空白並統一引號，用來比對錨點時忽略縮排與引號差異
def _squash(text: str) -> str:
    return re.sub(r"\s+", "", _normalize_quotes(text))


# 一行開頭的空白數
def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


# 把模型回的行號轉成整數；接受數字或純數字字串，布林值不算（True 不是行號）
def _line_number(value: object, index: int, name: str) -> int:
    if isinstance(value, bool):
        raise BlockEditError("bad_edit", f"edit {index}: {name} must be a number")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    raise BlockEditError("bad_edit", f"edit {index}: {name} must be a number")


# 解析模型回的 JSON，只做格式檢查（行號與內容對不對留給 build_block_diff）
def parse_block_edits(raw: str) -> list[BlockEdit]:
    """Parse the model's JSON into ``BlockEdit`` objects (shape checks only)."""

    text = _FENCE_RE.sub("", raw.strip()).strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BlockEditError("invalid_json", str(exc)) from exc
    entries = data.get("edits") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise BlockEditError("no_edits", "the JSON has no non-empty 'edits' array")

    edits: list[BlockEdit] = []
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise BlockEditError("bad_edit", f"edit {index} is not an object")
        # end_line 沒給時視為只改單行
        start = _line_number(entry.get("start_line"), index, "start_line")
        end = _line_number(entry.get("end_line", start), index, "end_line")
        anchor = entry.get("old_first_line")
        if not isinstance(anchor, str) or not anchor.strip():
            raise BlockEditError("missing_anchor", f"edit {index} has no old_first_line")
        new_lines = entry.get("new_lines")
        # 容錯：模型有時把 new_lines 寫成一整段字串而不是陣列
        if isinstance(new_lines, str):
            new_lines = new_lines.split("\n")
        if not isinstance(new_lines, list) or any(not isinstance(item, str) for item in new_lines):
            raise BlockEditError("bad_edit", f"edit {index}: new_lines must be a list of strings")
        edits.append(
            BlockEdit(start, end, anchor, tuple(item.rstrip("\r\n").rstrip() for item in new_lines))
        )
    return edits


# 把新內容放到正確縮排：只採用「相對於第一行」的巢狀層級，
# 第一行對齊被取代範圍的縮排。模型複製行號清單時常整體多縮排固定幾格，所以不信任絕對縮排。
def _place(new_lines: tuple[str, ...], base_indent: int) -> list[str]:
    """Put the replacement at ``base_indent``, keeping only its nesting relative to line one.

    The model usually gets the nesting right but is often off by a constant when it copies
    absolute indentation out of a numbered listing (observed: every line 4 columns too deep),
    so absolute indentation is not trusted.
    """

    filled = [line for line in new_lines if line.strip()]
    if not filled:
        return ["" for _ in new_lines]
    first = _indent(filled[0])
    return [
        " " * max(0, base_indent + _indent(line) - first) + line.lstrip() if line.strip() else ""
        for line in new_lines
    ]


# 驗證修改並產生 unified diff。依序檢查：有程式碼清單、行範圍合法、錨點與原文相符、修改彼此不重疊；
# 通過後在記憶體中套用，再用 difflib 算出 diff。
def build_block_diff(
    file_path: str, source_lines: dict[int, str], edits: list[BlockEdit]
) -> str:
    """Validate the edits against the listing and return a unified diff for ``file_path``."""

    if not source_lines:
        raise BlockEditError("no_context", "the prompt carries no numbered source listing")
    # 清單必須是連續的行號，有缺行就無法安全定位
    low, high = min(source_lines), max(source_lines)
    if set(source_lines) != set(range(low, high + 1)):
        raise BlockEditError("no_context", "the numbered source listing has gaps")

    # 依行號排序，方便檢查重疊
    ordered = sorted(edits, key=lambda edit: (edit.start_line, edit.end_line))
    for edit in ordered:
        if edit.end_line < edit.start_line:
            raise BlockEditError(
                "bad_range", f"end_line {edit.end_line} is before start_line {edit.start_line}"
            )
        if edit.start_line < low or edit.end_line > high:
            raise BlockEditError(
                "out_of_context",
                f"lines {edit.start_line}-{edit.end_line} are outside the listing {low}-{high}",
            )
        # 錨點檢查：模型抄的首行必須與真實原文一致，防止行號對錯位置
        first = source_lines[edit.start_line]
        if _squash(first) != _squash(edit.anchor):
            raise BlockEditError(
                "anchor_mismatch",
                f"line {edit.start_line} is {first.strip()!r}, not {edit.anchor.strip()!r}",
            )
    # 相鄰兩個修改不可重疊
    for before, after in zip(ordered, ordered[1:]):
        if after.start_line <= before.end_line:
            raise BlockEditError(
                "overlapping_edits",
                f"lines {before.start_line}-{before.end_line} and "
                f"{after.start_line}-{after.end_line} overlap",
            )

    # 在清單範圍內套用修改；從後往前改，這樣前面的行號不會因為後面的增減行而位移
    old_window = [source_lines[number] for number in range(low, high + 1)]
    new_window = list(old_window)
    for edit in reversed(ordered):
        first, last = edit.start_line - low, edit.end_line - low + 1
        replaced = [line for line in old_window[first:last] if line.strip()]
        base_indent = _indent(replaced[0]) if replaced else 0
        new_window[first:last] = _place(edit.new_lines, base_indent)
    # 改完與原本相同＝沒有修改，視為錯誤
    if new_window == old_window:
        raise BlockEditError("no_change", "the edits leave the source unchanged")

    # difflib 的行號從 1 開始算視窗內第一行，要加上偏移量換回檔案中的真實行號
    offset = low - 1
    # n=3：前後各保留 3 行 context；[2:] 跳過 difflib 自己產生的 ---/+++ 標頭
    body = list(difflib.unified_diff(old_window, new_window, n=3, lineterm=""))[2:]
    lines: list[str] = []
    for line in body:
        match = _HUNK_RE.match(line)
        if match:
            old_start, old_len, new_start, new_len = match.groups()
            line = (
                f"@@ -{int(old_start) + offset}{old_len or ''} "
                f"+{int(new_start) + offset}{new_len or ''} @@"
            )
        lines.append(line + "\n")
    return (
        f"diff --git a/{file_path} b/{file_path}\n"
        f"--- a/{file_path}\n"
        f"+++ b/{file_path}\n" + "".join(lines)
    )


# 從共用 prompt 中只挑出 CVE／CWE／描述三行，其餘的 SEARCH/REPLACE 指示對這個格式沒用
def _description_lines(full_prompt: str) -> str:
    return "\n".join(
        line
        for line in full_prompt.splitlines()
        if line.startswith(("CVE:", "CWE:", "Vulnerability:"))
    )


# 產生「行號: 內容」清單給模型看
def _listing(source_lines: dict[int, str], low: int, high: int) -> str:
    return "\n".join(f"{n:>6}: {source_lines[n]}" for n in range(low, high + 1) if n in source_lines)


# 擷取共用 prompt 中「先前被拒絕的修補」那一段；沒有失敗紀錄（只有 - none）就不放，避免干擾
def _rejections(full_prompt: str) -> str:
    """The failure-feedback block of the shared prompt, without its surrounding instructions.

    The shared prompt ends with instructions written for the SEARCH/REPLACE format; they
    would only confuse a model that is asked for JSON edits, and a "- none" placeholder is
    not feedback.
    """

    lines = full_prompt.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("Previously rejected patches"):
            continue
        body: list[str] = []
        for text in lines[index + 1 :]:
            if text.startswith("Now "):
                break
            body.append(text)
        feedback = "\n".join(body).strip()
        if feedback and feedback != "- none":
            return f"Previously rejected patches (do not repeat these):\n{feedback}"
    return ""


# 組出給模型的使用者提示：描述、程式碼清單、修補要求與（如果有）先前失敗的回饋
def build_user_prompt(full_prompt: str, listing: str, file_path: str) -> str:
    rejections = _rejections(full_prompt)
    return (
        f"{_description_lines(full_prompt)}\n\n"
        f"Vulnerable code in {file_path} (the number before ':' is the line number and is not "
        f"part of the code):\n{listing}\n\n"
        "Fix the security vulnerability described above. Keep the function's normal, "
        "legitimate behavior working: only change what is needed to remove the vulnerability."
        + (f"\n\n{rejections}" if rejections else "")
        + "\n\nReply with the JSON object described in the system message."
    )


# Ollama 客戶端（After 版）：要求模型回區塊修改的 JSON，再由本程式自己算出 diff
@dataclass(slots=True)
class OllamaBlockClient:
    """Ollama client that asks for block edits and builds the unified diff itself."""

    # context_padding：在函式範圍前後各多給 3 行，與 Before 工具看到的範圍一致
    model_id: str
    base_url: str = "http://localhost:11434"
    timeout_seconds: float = 600.0
    api_key: str = ""
    context_padding: int = 3

    # 建立物件後立即檢查欄位值是否合法，不合法就丟出錯誤
    def __post_init__(self) -> None:
        if not self.model_id:
            raise ValueError("model_id must not be empty")
        self.base_url = self.base_url.rstrip("/")

    # （Ollama 區塊客戶端的）complete：把同步的 HTTP 呼叫丟到執行緒執行，不卡住事件迴圈
    async def complete(
        self,
        prompt: str,
        *,
        temperature: float,
        max_tokens: int,
        max_cost_usd: float,
    ) -> ModelResponse:
        # 本地模型沒有費用，忽略費用上限
        del max_cost_usd
        # 實際的 HTTP 呼叫是同步的，丟到執行緒裡避免卡住事件迴圈
        return await asyncio.to_thread(self._call_api, prompt, temperature, max_tokens)

    # 呼叫 Ollama /api/chat 並把回應轉成 diff
    def _call_api(self, prompt: str, temperature: float, max_tokens: int) -> ModelResponse:
        # 從 prompt 取回檔案路徑與函式範圍，只留下函式（±padding）的行
        source_lines = _parse_source_context(prompt)
        file_path = _extract_file_path_from_prompt(prompt)
        start, end = _extract_func_range_from_prompt(prompt)
        low = max(1, start - self.context_padding)
        high = end + self.context_padding
        window = {n: text for n, text in source_lines.items() if low <= n <= high}

        # 請求內容：format=json 強制輸出 JSON；think=False 關閉思考模式；
        # num_predict 限制輸出長度；temperature 由產生器傳入
        payload = {
            "model": self.model_id,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(
                    prompt, _listing(window, low, high), file_path
                )},
            ],
            "stream": False,
            "think": False,
            "format": "json",
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=json.dumps(payload).encode(),
            headers=headers,
            method="POST",
        )
        # 計時：記錄模型延遲，之後寫進實驗結果
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
        # 連不上 Ollama：轉成 ConnectionError，協調器會當作提供者錯誤處理
        except urllib.error.URLError as exc:
            raise ConnectionError(f"Ollama at {self.base_url} unreachable: {exc.reason}") from exc
        latency = time.monotonic() - started

        data = json.loads(raw)
        # 模型回的修改在這裡驗證並轉成 diff；失敗會丟 BlockEditError
        diff = build_block_diff(file_path, window, parse_block_edits(data["message"]["content"]))
        return ModelResponse(
            text=diff,
            model_id=self.model_id,
            prompt_tokens=data.get("prompt_eval_count", 0),
            completion_tokens=data.get("eval_count", 0),
            cost_usd=0.0,
            latency_seconds=latency,
        )


__all__ = [
    "BlockEdit",
    "BlockEditError",
    "OllamaBlockClient",
    "build_block_diff",
    "parse_block_edits",
]
