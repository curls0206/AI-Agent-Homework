"""Regression tests for the urllib3 case (CVE-2024-37891): redirect and retry behaviour.

Written for this course project: the original case had a PoC but no regression tests.
They must pass both before and after the fix, so they never look at Proxy-Authorization
(that is the PoC's job) and never assert the exact default header set.
"""
from __future__ import annotations

import sys
from io import BytesIO

import pytest

sys.path.insert(0, "/workspace/src")
for _name in [m for m in sys.modules if m == "urllib3" or m.startswith("urllib3.")]:
    del sys.modules[_name]

import urllib3.connectionpool as connectionpool  # noqa: E402
from urllib3 import PoolManager  # noqa: E402
from urllib3.exceptions import MaxRetryError  # noqa: E402
from urllib3.response import HTTPResponse  # noqa: E402
from urllib3.util.retry import Retry  # noqa: E402

HEADERS = {"Authorization": "Basic abc", "Cookie": "a=1", "X-Test": "1"}


def _follow_redirect(monkeypatch, location: str, **options) -> dict[str, str]:
    """Send one request that gets a 301 to ``location``; return the second request's headers."""
    sent: list[dict[str, str]] = []

    def fake_urlopen(self, method, url, body=None, headers=None, **kwargs):
        sent.append(dict(headers or {}))
        first = len(sent) == 1
        return HTTPResponse(
            body=BytesIO(b""),
            headers={"Location": location} if first else {},
            status=301 if first else 200,
            preload_content=True,
        )

    monkeypatch.setattr(connectionpool.HTTPConnectionPool, "urlopen", fake_urlopen)
    response = PoolManager().request(
        "GET", "http://legitimate.example.com/start", headers=dict(HEADERS), **options
    )
    assert response.status == 200
    assert len(sent) == 2
    return sent[1]


def test_cross_host_redirect_drops_credentials_and_keeps_other_headers(monkeypatch):
    headers = _follow_redirect(monkeypatch, "http://other.example.org/next")
    assert "Authorization" not in headers
    assert "Cookie" not in headers
    assert headers["X-Test"] == "1"


def test_same_host_redirect_keeps_credentials(monkeypatch):
    headers = _follow_redirect(monkeypatch, "http://legitimate.example.com/next")
    assert headers["Authorization"] == "Basic abc"
    assert headers["Cookie"] == "a=1"


def test_caller_can_choose_the_removed_headers(monkeypatch):
    headers = _follow_redirect(
        monkeypatch,
        "http://other.example.org/next",
        retries=Retry(remove_headers_on_redirect=["X-Test"]),
    )
    assert "X-Test" not in headers
    assert headers["Authorization"] == "Basic abc"


def test_retry_counter_runs_out():
    retry = Retry(total=1).increment(method="GET", url="/")
    assert retry.total == 0
    with pytest.raises(MaxRetryError):
        retry.increment(method="GET", url="/")
