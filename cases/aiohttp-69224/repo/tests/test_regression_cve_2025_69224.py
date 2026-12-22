"""Regression test for CVE-2025-69224.

These tests verify that the pure-Python HTTP parser continues to work
correctly for well-formed, ASCII-only requests both before and after
patching.  They should PASS on vulnerable 3.13.2 and on fixed 3.13.3+.

The security check (whether non-ASCII bytes are rejected) is handled by
the PoC oracle, not here.
"""
from __future__ import annotations

import os

import pytest

# Force pure-Python parser regardless of C extension availability.
os.environ.setdefault("AIOHTTP_NO_EXTENSIONS", "1")


def _parse_raw_request(raw: bytes) -> None:
    """Feed a raw HTTP/1.1 request through the pure-Python parser."""
    from aiohttp.http_parser import HttpRequestParser

    class _FakeProtocol:
        pass

    parser = HttpRequestParser(
        _FakeProtocol(),
        None,
        limit=2**16,
        max_line_size=8190,
        max_field_size=8190,
    )
    parser.feed_data(raw)


VALID_REQUESTS: list[tuple[str, bytes]] = [
    (
        "simple GET",
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
    ),
    (
        "GET with multiple ASCII headers",
        b"GET /path HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\nX-Custom: safe-value-123\r\n\r\n",
    ),
    (
        "POST with content-length",
        b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
    ),
    (
        "header value with printable ASCII special chars",
        b"GET / HTTP/1.1\r\nHost: x\r\nX-H: value!#$%&'*+-.^_`|~\r\n\r\n",
    ),
    (
        "header value with digits and dashes",
        b"GET / HTTP/1.1\r\nHost: x\r\nX-Request-Id: abc-123-def\r\n\r\n",
    ),
]


@pytest.mark.parametrize("label,raw", VALID_REQUESTS)
def test_valid_ascii_request_accepted(label: str, raw: bytes) -> None:
    """Well-formed ASCII requests must parse without error."""
    _parse_raw_request(raw)
