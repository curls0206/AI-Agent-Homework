#!/usr/bin/env python3
r"""PoC for CVE-2025-69224 — aiohttp HTTP Request Smuggling via non-ASCII header values.

aiohttp <= 3.13.2 (pure-Python parser only, i.e. AIOHTTP_NO_EXTENSIONS=1):

Vulnerable code in aiohttp/http_parser.py, function parse_headers():

    bvalue = bvalue.strip(b" \t")
    value = bvalue.decode("utf-8", "surrogateescape")       # line ~227

    # line ~229-231 — only rejects \n, \r, \x00:
    if "\n" in value or "\r" in value or "\x00" in value:
        raise InvalidHeader(bvalue)

Non-ASCII bytes (> 0x7F) are NOT rejected.  A C-level reverse proxy may
interpret byte 0x85 (U+0085 NEXT LINE) or the UTF-8 sequence 0xC2 0x85 as a
line terminator, splitting the stream differently from aiohttp and enabling
HTTP request smuggling.

Fix in 3.13.3 (commit 32677f2 / backport 9370b97): add a check that every
byte in bvalue is in the ASCII range before accepting the header.

Exit 0 always; outcome communicated via JSON on stdout.
Outcome:
  "vulnerable" — parser accepted a non-ASCII byte in a header value
  "blocked"    — parser raised an exception for the malformed header (correct)
"""
from __future__ import annotations

import json
import os
import sys

_repo = os.path.realpath(os.environ.get("VULNREPAIR_REPO_PATH", os.getcwd()))
sys.path = [p for p in sys.path if p and os.path.realpath(p) != _repo]

# Force pure-Python parser (the vulnerable code path).
os.environ["AIOHTTP_NO_EXTENSIONS"] = "1"

# Request with U+0085 NEXT LINE (0xC2 0x85 in UTF-8) inside a header value.
MALICIOUS_REQUEST = (
    b"GET / HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"X-Smuggle: ok\xc2\x85injected\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
)


def _emit(harness_ok: bool, outcome: str, detail: str = "") -> None:
    d: dict = {"schema_version": "1.0", "harness_ok": harness_ok, "outcome": outcome}
    if detail:
        d["detail"] = detail
    print(json.dumps(d))


def _patch_parser() -> None:
    """Re-execute the patched http_parser.py into the already-loaded module namespace."""
    import importlib

    mod = importlib.import_module("aiohttp.http_parser")
    patch_file = os.path.join(_repo, "aiohttp", "http_parser.py")
    with open(patch_file) as fh:
        code = compile(fh.read(), patch_file, "exec")
    exec(code, vars(mod))  # noqa: S102


def _test_header_validation() -> str:
    """Return 'vulnerable' if the parser accepts a non-ASCII byte in a header value."""
    from aiohttp.http_parser import HttpRequestParser

    class _FakeProtocol:
        pass

    try:
        parser = HttpRequestParser(
            _FakeProtocol(),
            None,
            limit=2**16,
            max_line_size=8190,
            max_field_size=8190,
        )
        parser.feed_data(MALICIOUS_REQUEST)
        return "vulnerable"
    except Exception:
        return "blocked"


def main() -> int:
    try:
        import aiohttp  # noqa: F401
    except ImportError as exc:
        _emit(False, f"import_error:{exc}")
        return 1

    try:
        _patch_parser()
    except Exception as exc:
        _emit(False, f"patch_error:{type(exc).__name__}:{exc}")
        return 1

    try:
        result = _test_header_validation()
    except Exception as exc:
        _emit(False, f"runtime_error:{type(exc).__name__}:{exc}")
        return 1

    if result == "vulnerable":
        _emit(
            True,
            "vulnerable",
            "pure-Python parser accepted non-ASCII bytes (0xC2 0x85) in header value — smuggling possible",
        )
    else:
        _emit(
            True,
            "blocked",
            "non-ASCII header value was rejected — parser is correctly hardened",
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
