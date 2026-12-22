"""Regression tests for CVE-2025-43859 — verifies normal h11 behaviour is preserved."""
import sys

import pytest

sys.path.insert(0, "/workspace")
import h11


def _send_response(reason=b"OK", status_code=200, headers=None):
    conn = h11.Connection(our_role=h11.SERVER)
    if headers is None:
        headers = [("Content-Type", "text/plain"), ("Content-Length", "2")]
    resp = h11.Response(status_code=status_code, reason=reason, headers=headers)
    return conn.send(resp)


# ── Normal response construction ──────────────────────────────────────────────

def test_basic_200_ok():
    data = _send_response(b"OK")
    assert b"HTTP/1.1 200" in data
    assert b"\r\n\r\n" in data


def test_status_404():
    data = _send_response(b"Not Found", status_code=404)
    assert b"HTTP/1.1 404" in data


def test_reason_preserved_in_output():
    data = _send_response(b"All Good")
    assert b"All Good" in data


def test_empty_reason():
    data = _send_response(b"", status_code=200)
    assert b"HTTP/1.1 200 " in data


def test_headers_written():
    data = _send_response(b"OK")
    assert b"Content-Type: text/plain\r\n" in data
    assert b"Content-Length: 2\r\n" in data


def test_response_ends_with_double_crlf():
    data = _send_response(b"OK")
    assert data.endswith(b"\r\n\r\n")


# ── Header validation for standard bad values (unrelated to CVE) ─────────────

def test_header_name_rejects_space():
    with pytest.raises(Exception):
        conn = h11.Connection(our_role=h11.SERVER)
        conn.send(
            h11.Response(
                status_code=200,
                headers=[("Bad Name", "value")],
            )
        )


def test_header_value_rejects_crlf():
    with pytest.raises(Exception):
        conn = h11.Connection(our_role=h11.SERVER)
        conn.send(
            h11.Response(
                status_code=200,
                headers=[("X-Test", "evil\r\nInjected: yes")],
            )
        )


# ── Body framing ──────────────────────────────────────────────────────────────

def test_send_data_and_eom():
    conn = h11.Connection(our_role=h11.SERVER)
    resp = h11.Response(
        status_code=200,
        reason=b"OK",
        headers=[("Content-Length", "5")],
    )
    header_bytes = conn.send(resp)
    body_bytes = conn.send(h11.Data(data=b"hello"))
    eom_bytes = conn.send(h11.EndOfMessage())
    assert b"hello" in body_bytes
    assert eom_bytes == b""
