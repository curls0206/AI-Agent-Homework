from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from vulnrepair.block_edit import (
    BlockEdit,
    BlockEditError,
    OllamaBlockClient,
    build_block_diff,
    parse_block_edits,
)
from vulnrepair.course_fixtures import FIXTURES
from vulnrepair.ollama_client import _construct_diff_from_changes_json

HAS_GIT = shutil.which("git") is not None

# What llama3.3:70b actually answered for cwe78 in assignment 2 (old single-line format).
RECORDED_CWE78_ANSWER = (
    '{"changes": [{"old_stripped": "result = subprocess.run(f\\"echo checking {host}\\", '
    'shell=True, capture_output=True, text=True, check=False)", "new_stripped": '
    '"result = subprocess.run([\\"echo\\", \\"checking\\", host], capture_output=True, '
    'text=True, check=False)"}, {"old_stripped": "shell=True", "new_stripped": null}]}'
)


def numbered(text: str) -> dict[int, str]:
    return {number: line for number, line in enumerate(text.splitlines(), start=1)}


def git_apply(original: str, diff: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "app.py"
        target.write_text(original, encoding="utf-8", newline="\n")
        subprocess.run(
            ("git", "apply", "--whitespace=nowarn", "-"),
            cwd=tmp, input=diff.encode("utf-8"), check=True, capture_output=True,
        )
        return target.read_text(encoding="utf-8")


def edit(start: int, end: int, anchor: str, *new_lines: str) -> BlockEdit:
    return BlockEdit(start, end, anchor, tuple(new_lines))


CWE78 = FIXTURES["cwe78"].files["app.py"]
CWE22 = FIXTURES["cwe22"].files["app.py"]


class OldFormatLimitTests(unittest.TestCase):
    def test_single_line_format_cannot_match_a_multiline_statement(self) -> None:
        with self.assertRaisesRegex(ValueError, "no valid changes"):
            _construct_diff_from_changes_json(
                RECORDED_CWE78_ANSWER, "app.py", numbered(CWE78), (4, 8)
            )


@unittest.skipUnless(HAS_GIT, "git is needed to check that the diff applies")
class BlockDiffTests(unittest.TestCase):
    def test_three_line_statement_is_replaced_as_one_block(self) -> None:
        diff = build_block_diff(
            "app.py",
            numbered(CWE78),
            [edit(5, 7, "result = subprocess.run(",
                  "    result = subprocess.run(",
                  '        ["echo", "checking", host], capture_output=True, text=True, check=False',
                  "    )")],
        )
        patched = git_apply(CWE78, diff)
        self.assertIn('["echo", "checking", host]', patched)
        self.assertNotIn("shell=True", patched)
        compile(patched, "app.py", "exec")

    def test_block_can_be_wrapped_in_a_new_indented_block(self) -> None:
        diff = build_block_diff(
            "app.py",
            numbered(CWE22),
            [edit(7, 9, "path = os.path.join(BASE_DIR, name)",
                  "    base = os.path.realpath(BASE_DIR)",
                  "    path = os.path.realpath(os.path.join(base, name))",
                  "    if os.path.commonpath([base, path]) != base:",
                  '        raise ValueError("path escapes base directory")',
                  '    with open(path, encoding="utf-8") as handle:',
                  "        return handle.read()")],
        )
        patched = git_apply(CWE22, diff)
        compile(patched, "app.py", "exec")
        self.assertIn("raise ValueError", patched)

    def test_two_separate_edits_produce_two_correct_hunks(self) -> None:
        source = "\n".join(f"line{n}" for n in range(1, 31)) + "\n"
        diff = build_block_diff(
            "app.py",
            numbered(source),
            [edit(3, 3, "line3", "LINE3a", "LINE3b"), edit(25, 26, "line25", "LINE25")],
        )
        self.assertEqual(2, diff.count("@@ -"))
        patched = git_apply(source, diff).splitlines()
        self.assertEqual(["LINE3a", "LINE3b"], patched[2:4])
        self.assertIn("LINE25", patched)
        self.assertNotIn("line26", patched)

    def test_replacement_written_without_indentation_is_shifted_into_place(self) -> None:
        diff = build_block_diff(
            "app.py",
            numbered(CWE22),
            [edit(7, 7, "path = os.path.join(BASE_DIR, name)",
                  "path = os.path.join(BASE_DIR, os.path.basename(name))")],
        )
        self.assertIn("+    path = os.path.join(BASE_DIR, os.path.basename(name))", diff)
        compile(git_apply(CWE22, diff), "app.py", "exec")

    def test_constant_indentation_error_from_the_model_is_corrected(self) -> None:
        """llama3.3:70b answered with every line 4 columns too deep for cwe78."""

        diff = build_block_diff(
            "app.py",
            numbered(CWE78),
            [edit(5, 7, "    result = subprocess.run(",
                  "        result = subprocess.run(",
                  '            ["echo", "checking", host],',
                  "            capture_output=True, text=True, check=False",
                  "        )")],
        )
        patched = git_apply(CWE78, diff)
        compile(patched, "app.py", "exec")
        self.assertIn('    result = subprocess.run(\n        ["echo", "checking", host],\n', patched)

    def test_nesting_inside_the_replacement_is_kept(self) -> None:
        diff = build_block_diff(
            "app.py",
            numbered(CWE22),
            [edit(7, 9, "path = os.path.join(BASE_DIR, name)",
                  "path = os.path.join(BASE_DIR, name)",
                  "if not os.path.abspath(path).startswith(os.path.abspath(BASE_DIR)):",
                  '    raise ValueError("outside")',
                  'with open(path, encoding="utf-8") as handle:',
                  "    return handle.read()")],
        )
        patched = git_apply(CWE22, diff)
        compile(patched, "app.py", "exec")
        self.assertIn('        raise ValueError("outside")\n', patched)

    def test_empty_new_lines_delete_the_range(self) -> None:
        diff = build_block_diff(
            "app.py", numbered(CWE22), [edit(8, 9, 'with open(path, encoding="utf-8") as handle:')]
        )
        patched = git_apply(CWE22, diff)
        self.assertNotIn("handle.read()", patched)

    def test_anchor_matches_despite_whitespace_and_escaped_quotes(self) -> None:
        build_block_diff(
            "app.py", numbered(CWE78),
            [edit(6, 6, "f\\\"echo checking {host}\\\",shell=True, capture_output=True, "
                  "text=True, check=False", "        host")],
        )


@unittest.skipUnless(HAS_GIT, "git is needed to check that the diff applies")
class TrailingBlankContextTests(unittest.TestCase):
    """deepdiff-58367: blank lines after the function used to leave a hunk header too long."""

    SOURCE = "def f(obj, elem):\n    obj = getattr(obj, elem)\n    return obj\n\n\ndef g():\n    pass\n"

    def test_diff_does_not_end_in_blank_context_and_header_counts_match(self) -> None:
        diff = build_block_diff(
            "app.py", numbered(self.SOURCE),
            [edit(2, 2, "obj = getattr(obj, elem)",
                  "    if not elem.startswith('__'):", "        obj = getattr(obj, elem)")],
        )
        self.assertFalse(diff.endswith(" \n"))
        header = next(line for line in diff.splitlines() if line.startswith("@@"))
        body = diff.splitlines()[4:]
        old = sum(1 for line in body if line[:1] in (" ", "-"))
        new = sum(1 for line in body if line[:1] in (" ", "+"))
        self.assertIn(f",{old} ", header)
        self.assertTrue(header.endswith(f",{new} @@"))
        self.assertIn("startswith('__')", git_apply(self.SOURCE, diff))


class BlockEditErrorTests(unittest.TestCase):
    def code_of(self, *edits: BlockEdit, source: str = CWE78) -> str:
        with self.assertRaises(BlockEditError) as caught:
            build_block_diff("app.py", numbered(source), list(edits))
        return caught.exception.code

    def test_wrong_anchor_is_reported_instead_of_guessing(self) -> None:
        self.assertEqual("anchor_mismatch", self.code_of(edit(5, 7, "return result.stdout", "x")))

    def test_range_outside_the_listing(self) -> None:
        self.assertEqual("out_of_context", self.code_of(edit(40, 41, "x", "y")))

    def test_reversed_range(self) -> None:
        self.assertEqual("bad_range", self.code_of(edit(7, 5, "x", "y")))

    def test_overlapping_edits(self) -> None:
        self.assertEqual(
            "overlapping_edits",
            self.code_of(edit(5, 7, "result = subprocess.run(", "a"), edit(7, 8, ")", "b")),
        )

    def test_edit_that_changes_nothing(self) -> None:
        self.assertEqual("no_change", self.code_of(edit(8, 8, "return result.stdout", "    return result.stdout")))

    def test_parse_errors_have_codes(self) -> None:
        cases = {
            "not json": "invalid_json",
            '{"edits": []}': "no_edits",
            '{"edits": [{"start_line": 1, "new_lines": ["x"]}]}': "missing_anchor",
            '{"edits": [{"start_line": "a", "old_first_line": "x", "new_lines": []}]}': "bad_edit",
            '{"edits": [{"start_line": 1, "old_first_line": "x", "new_lines": [1]}]}': "bad_edit",
        }
        for raw, code in cases.items():
            with self.subTest(raw=raw), self.assertRaises(BlockEditError) as caught:
                parse_block_edits(raw)
            self.assertEqual(code, caught.exception.code)

    def test_markdown_fence_and_string_line_numbers_are_tolerated(self) -> None:
        parsed = parse_block_edits(
            '```json\n{"edits": [{"start_line": "5", "end_line": "7", '
            '"old_first_line": "x", "new_lines": "a\\nb"}]}\n```'
        )
        self.assertEqual((5, 7, ("a", "b")), (parsed[0].start_line, parsed[0].end_line, parsed[0].new_lines))


class _FakeOllama(BaseHTTPRequestHandler):
    reply = ""
    seen: list[dict[str, object]] = []

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers["Content-Length"])
        type(self).seen.append(json.loads(self.rfile.read(length)))
        body = json.dumps(
            {"message": {"content": type(self).reply}, "prompt_eval_count": 11, "eval_count": 7}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


PROMPT = (
    "CWE: CWE-78\nVulnerability: A host-check helper runs a shell command.\n"
    "Vulnerable file: app.py\nVulnerable lines: 4–8\n\n"
    "Source code (line numbers for reference):\n"
    + "\n".join(f"{n:>5}: {line}" for n, line in numbered(CWE78).items())
    + "\n\nPreviously rejected patches — do NOT repeat these:\n- abc: rejected: build\n\n"
    "Now complete the SEARCH/REPLACE block above"
)


class ClientTests(unittest.TestCase):
    def setUp(self) -> None:
        _FakeOllama.seen = []
        self.server = HTTPServer(("127.0.0.1", 0), _FakeOllama)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = OllamaBlockClient(
            model_id="fake", base_url=f"http://127.0.0.1:{self.server.server_port}", timeout_seconds=10
        )

    def complete(self) -> object:
        return asyncio.run(
            self.client.complete(PROMPT, temperature=0.0, max_tokens=256, max_cost_usd=0.0)
        )

    @unittest.skipUnless(HAS_GIT, "git is needed to check that the diff applies")
    def test_client_turns_a_block_answer_into_an_applicable_diff(self) -> None:
        _FakeOllama.reply = json.dumps({"edits": [{
            "start_line": 5, "end_line": 7, "old_first_line": "result = subprocess.run(",
            "new_lines": ["    result = subprocess.run(", '        ["echo", "checking", host]', "    )"],
        }]})
        response = self.complete()
        self.assertEqual(11, response.prompt_tokens)
        self.assertIn('["echo", "checking", host]', git_apply(CWE78, response.text))
        request = _FakeOllama.seen[0]
        user = request["messages"][1]["content"]
        self.assertIn("     5:     result = subprocess.run(", user)
        self.assertIn("Previously rejected patches", user)
        self.assertEqual("json", request["format"])

    def test_prompt_has_clean_feedback_and_no_search_replace_leftovers(self) -> None:
        _FakeOllama.reply = "{}"
        with self.assertRaises(BlockEditError):
            self.complete()
        user = _FakeOllama.seen[0]["messages"][1]["content"]
        self.assertIn("Previously rejected patches (do not repeat these):\n- abc: rejected: build", user)
        self.assertNotIn("SEARCH/REPLACE", user)
        self.assertNotIn("Now complete", user)
        none_prompt = PROMPT.replace("- abc: rejected: build", "- none")
        from vulnrepair.block_edit import build_user_prompt

        self.assertNotIn("Previously rejected", build_user_prompt(none_prompt, "", "app.py"))

    def test_client_error_carries_the_reason_code(self) -> None:
        _FakeOllama.reply = json.dumps({"edits": [{
            "start_line": 5, "end_line": 7, "old_first_line": "return nothing", "new_lines": ["x"],
        }]})
        with self.assertRaisesRegex(BlockEditError, "anchor_mismatch"):
            self.complete()


if __name__ == "__main__":
    unittest.main()
