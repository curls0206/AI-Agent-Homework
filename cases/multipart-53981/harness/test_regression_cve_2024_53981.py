"""Regression tests for CVE-2024-53981 — normal multipart parsing behaviour."""
import sys

import pytest

sys.path.insert(0, "/workspace")
from python_multipart.multipart import MultipartParser, MultipartParseError


def _parse(boundary: bytes, body: bytes) -> list[bytes]:
    """Parse multipart body, collecting part data chunks."""
    parts: list[bytes] = []
    current: list[bytes] = []

    def on_part_begin() -> None:
        current.clear()

    def on_part_data(data: bytes, start: int, end: int) -> None:
        current.append(data[start:end])

    def on_part_end() -> None:
        parts.append(b"".join(current))

    parser = MultipartParser(
        boundary,
        callbacks={
            "on_part_begin": on_part_begin,
            "on_part_data": on_part_data,
            "on_part_end": on_part_end,
        },
        max_size=float("inf"),
    )
    parser.write(body)
    return parts


# ── Normal parsing ────────────────────────────────────────────────────────────

def test_single_part_no_headers():
    body = b"--b\r\n\r\nhello\r\n--b--\r\n"
    parts = _parse(b"b", body)
    assert parts == [b"hello"]


def test_single_part_with_one_header():
    body = b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b--\r\n"
    parts = _parse(b"b", body)
    assert parts == [b"hello"]


def test_two_parts():
    body = b"--b\r\n\r\nfoo\r\n--b\r\n\r\nbar\r\n--b--\r\n"
    parts = _parse(b"b", body)
    assert parts == [b"foo", b"bar"]


def test_binary_data_in_part():
    data = bytes(range(256))
    body = b"--b\r\n\r\n" + data + b"\r\n--b--\r\n"
    parts = _parse(b"b", body)
    assert parts == [data]


def test_empty_part_data():
    body = b"--b\r\n\r\n\r\n--b--\r\n"
    parts = _parse(b"b", body)
    assert parts == [b""]


def test_part_with_content_disposition():
    body = (
        b"--b\r\n"
        b'Content-Disposition: form-data; name="field"\r\n'
        b"\r\n"
        b"value\r\n"
        b"--b--\r\n"
    )
    parts = _parse(b"b", body)
    assert parts == [b"value"]


def test_max_size_param_accepted():
    # max_size parameter must be accepted without error
    parser = MultipartParser(b"b", max_size=1024)
    assert parser.max_size == 1024


def test_multiline_part_data():
    data = b"line1\nline2\nline3"
    body = b"--b\r\n\r\n" + data + b"\r\n--b--\r\n"
    parts = _parse(b"b", body)
    assert parts == [data]
