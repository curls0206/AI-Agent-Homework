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

_FENCE_RE = re.compile(r"^```(?:json)?[ \t]*\n?|\n?```[ \t]*$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(,\d+)? \+(\d+)(,\d+)? @@")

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


class BlockEditError(ValueError):
    """The model's edit could not be turned into a safe diff. ``code`` says why."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class BlockEdit:
    start_line: int
    end_line: int
    anchor: str
    new_lines: tuple[str, ...]


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", _normalize_quotes(text))


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _line_number(value: object, index: int, name: str) -> int:
    if isinstance(value, bool):
        raise BlockEditError("bad_edit", f"edit {index}: {name} must be a number")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    raise BlockEditError("bad_edit", f"edit {index}: {name} must be a number")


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
        start = _line_number(entry.get("start_line"), index, "start_line")
        end = _line_number(entry.get("end_line", start), index, "end_line")
        anchor = entry.get("old_first_line")
        if not isinstance(anchor, str) or not anchor.strip():
            raise BlockEditError("missing_anchor", f"edit {index} has no old_first_line")
        new_lines = entry.get("new_lines")
        if isinstance(new_lines, str):
            new_lines = new_lines.split("\n")
        if not isinstance(new_lines, list) or any(not isinstance(item, str) for item in new_lines):
            raise BlockEditError("bad_edit", f"edit {index}: new_lines must be a list of strings")
        edits.append(
            BlockEdit(start, end, anchor, tuple(item.rstrip("\r\n").rstrip() for item in new_lines))
        )
    return edits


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


def build_block_diff(
    file_path: str, source_lines: dict[int, str], edits: list[BlockEdit]
) -> str:
    """Validate the edits against the listing and return a unified diff for ``file_path``."""

    if not source_lines:
        raise BlockEditError("no_context", "the prompt carries no numbered source listing")
    low, high = min(source_lines), max(source_lines)
    if set(source_lines) != set(range(low, high + 1)):
        raise BlockEditError("no_context", "the numbered source listing has gaps")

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
        first = source_lines[edit.start_line]
        if _squash(first) != _squash(edit.anchor):
            raise BlockEditError(
                "anchor_mismatch",
                f"line {edit.start_line} is {first.strip()!r}, not {edit.anchor.strip()!r}",
            )
    for before, after in zip(ordered, ordered[1:]):
        if after.start_line <= before.end_line:
            raise BlockEditError(
                "overlapping_edits",
                f"lines {before.start_line}-{before.end_line} and "
                f"{after.start_line}-{after.end_line} overlap",
            )

    old_window = [source_lines[number] for number in range(low, high + 1)]
    new_window = list(old_window)
    for edit in reversed(ordered):
        first, last = edit.start_line - low, edit.end_line - low + 1
        replaced = [line for line in old_window[first:last] if line.strip()]
        base_indent = _indent(replaced[0]) if replaced else 0
        new_window[first:last] = _place(edit.new_lines, base_indent)
    if new_window == old_window:
        raise BlockEditError("no_change", "the edits leave the source unchanged")

    offset = low - 1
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
    _drop_trailing_blank_context(lines)
    return (
        f"diff --git a/{file_path} b/{file_path}\n"
        f"--- a/{file_path}\n"
        f"+++ b/{file_path}\n" + "".join(lines)
    )


def _drop_trailing_blank_context(lines: list[str]) -> None:
    """Remove blank context lines at the very end of the diff and fix the last hunk header.

    A blank context line is just ``" "``. Trailing whitespace at the end of a diff is lost
    on its way to the patch policy, which then reports a hunk line count mismatch
    (seen on deepdiff-58367, where two blank lines follow the function). Dropping them is safe:
    they carry no change, and git applies a hunk with fewer trailing context lines.
    """

    dropped = 0
    while lines and lines[-1] == " \n":
        lines.pop()
        dropped += 1
    if not dropped:
        return
    for index in range(len(lines) - 1, -1, -1):
        match = _HUNK_RE.match(lines[index].rstrip("\n"))
        if match:
            old_start, old_len, new_start, new_len = match.groups()
            old_count = int(old_len[1:]) if old_len else 1
            new_count = int(new_len[1:]) if new_len else 1
            lines[index] = (
                f"@@ -{old_start},{old_count - dropped} "
                f"+{new_start},{new_count - dropped} @@\n"
            )
            return


def _description_lines(full_prompt: str) -> str:
    return "\n".join(
        line
        for line in full_prompt.splitlines()
        if line.startswith(("CVE:", "CWE:", "Vulnerability:"))
    )


def _listing(source_lines: dict[int, str], low: int, high: int) -> str:
    return "\n".join(f"{n:>6}: {source_lines[n]}" for n in range(low, high + 1) if n in source_lines)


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


@dataclass(slots=True)
class OllamaBlockClient:
    """Ollama client that asks for block edits and builds the unified diff itself."""

    model_id: str
    base_url: str = "http://localhost:11434"
    timeout_seconds: float = 600.0
    api_key: str = ""
    context_padding: int = 3

    def __post_init__(self) -> None:
        if not self.model_id:
            raise ValueError("model_id must not be empty")
        self.base_url = self.base_url.rstrip("/")

    async def complete(
        self,
        prompt: str,
        *,
        temperature: float,
        max_tokens: int,
        max_cost_usd: float,
    ) -> ModelResponse:
        del max_cost_usd
        return await asyncio.to_thread(self._call_api, prompt, temperature, max_tokens)

    def _call_api(self, prompt: str, temperature: float, max_tokens: int) -> ModelResponse:
        source_lines = _parse_source_context(prompt)
        file_path = _extract_file_path_from_prompt(prompt)
        start, end = _extract_func_range_from_prompt(prompt)
        low = max(1, start - self.context_padding)
        high = end + self.context_padding
        window = {n: text for n, text in source_lines.items() if low <= n <= high}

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
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
        except urllib.error.URLError as exc:
            raise ConnectionError(f"Ollama at {self.base_url} unreachable: {exc.reason}") from exc
        latency = time.monotonic() - started

        data = json.loads(raw)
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
