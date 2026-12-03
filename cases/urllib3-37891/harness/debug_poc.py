import sys
sys.path.insert(0, "/workspace/src")
for _k in [k for k in sys.modules if k == "urllib3" or k.startswith("urllib3.")]:
    del sys.modules[_k]

import urllib3.connectionpool as cp
_orig = cp.HTTPConnectionPool.urlopen
call_num = [0]
captured = []

def fake_urlopen(self, method, url, body=None, headers=None, **kw):
    call_num[0] += 1
    n = call_num[0]
    h = dict(headers) if headers else {}
    captured.append({"n": n, "host": self.host, "url": url, "PA": "Proxy-Authorization" in h})
    print(f"CALL {n}: host={self.host} url={url} has_PA={h.get('Proxy-Authorization')!r}", flush=True)

    from urllib3.response import HTTPResponse
    from io import BytesIO
    if n == 1:
        resp = HTTPResponse(
            body=BytesIO(b""), headers={"Location": "http://evil.example.com/steal"},
            status=301, preload_content=True,
        )
        print(f"  redirect_loc={resp.get_redirect_location()!r}", flush=True)
        return resp
    else:
        return HTTPResponse(body=BytesIO(b"OK"), headers={}, status=200, preload_content=True)

cp.HTTPConnectionPool.urlopen = fake_urlopen
from urllib3 import ProxyManager
pm = ProxyManager("http://proxy.example.com:8080", proxy_headers={"Proxy-Authorization": "Basic dXNlcjpwYXNz"})
try:
    pm.urlopen("GET", "http://legitimate.example.com/start", redirect=True, timeout=5.0)
except Exception as e:
    print(f"Exception: {type(e).__name__}: {e}")
finally:
    cp.HTTPConnectionPool.urlopen = _orig

print(f"Total calls: {call_num[0]}")
print(f"Captured: {captured}")
