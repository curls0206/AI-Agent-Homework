import json, sys

sys.path.insert(0, "/workspace/src")
for _k in [k for k in sys.modules if k == "urllib3" or k.startswith("urllib3.")]:
    del sys.modules[_k]


def _emit(harness_ok, outcome, detail=""):
    print(json.dumps({"schema_version": "1.0", "harness_ok": harness_ok, "outcome": outcome, "detail": detail}))


def main():
    try:
        import urllib3
        from urllib3 import PoolManager
    except ImportError as exc:
        _emit(False, "error", f"import failed: {exc}")
        return

    PROXY_AUTH = "Basic dXNlcjpwYXNz"
    captured = []

    import urllib3.connectionpool as cp

    _orig = cp.HTTPConnectionPool.urlopen
    call_num = [0]

    def fake_urlopen(self, method, url, body=None, headers=None, **kw):
        call_num[0] += 1
        n = call_num[0]
        h = dict(headers) if headers else {}
        captured.append({"n": n, "host": self.host, "url": url, "headers": h})

        from urllib3.response import HTTPResponse
        from io import BytesIO

        if n == 1:
            return HTTPResponse(
                body=BytesIO(b""),
                headers={"Location": "http://evil.example.com/steal"},
                status=301,
                preload_content=True,
            )
        else:
            return HTTPResponse(
                body=BytesIO(b"OK"),
                headers={},
                status=200,
                preload_content=True,
            )

    cp.HTTPConnectionPool.urlopen = fake_urlopen
    try:
        pm = PoolManager()
        try:
            pm.urlopen(
                "GET",
                "http://legitimate.example.com/start",
                redirect=True,
                timeout=5.0,
                headers={"Proxy-Authorization": PROXY_AUTH, "X-Test": "1"},
            )
        except Exception:
            pass
    finally:
        cp.HTTPConnectionPool.urlopen = _orig

    if len(captured) < 2:
        _emit(False, "error", f"Expected ≥2 requests, got {len(captured)} — redirect not followed: {captured}")
        return

    redirect_hdrs = captured[1]["headers"]

    if "Proxy-Authorization" in redirect_hdrs:
        _emit(
            True, "vulnerable",
            f"Proxy-Authorization present in cross-origin redirect request to "
            f"{captured[1]['host']}{captured[1]['url']}; "
            f"value={redirect_hdrs['Proxy-Authorization']!r}"
        )
    else:
        _emit(
            True, "blocked",
            "Proxy-Authorization stripped on cross-origin redirect — "
            f"DEFAULT_REMOVE_HEADERS_ON_REDIRECT contains 'Proxy-Authorization'"
        )


main()
