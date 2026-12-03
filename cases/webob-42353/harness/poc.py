"""
PoC for CVE-2024-42353 (WebOb open redirect via urljoin hostname confusion).

When _HTTPMove.__call__ calls urlparse.urljoin(req.path_url, self.location),
a protocol-relative location such as "//attacker.com" causes urljoin to
resolve the hostname from the supplied value instead of the request origin,
silently redirecting the user to an attacker-controlled domain.

Vulnerable:  HTTPFound("//attacker.com") on http://legitimate.com/ ->
             Location: http://attacker.com   (hostname stolen by urljoin)
Fixed:       construction or response-build should reject //… locations
             or ensure the resolved URL stays on the original host.
"""

import sys, os, io, json

sys.path.insert(0, '/workspace/src')


def _make_environ(host='legitimate.com', path='/dashboard'):
    return {
        'REQUEST_METHOD': 'GET',
        'PATH_INFO': path,
        'SCRIPT_NAME': '',
        'SERVER_NAME': host,
        'SERVER_PORT': '80',
        'wsgi.url_scheme': 'http',
        'wsgi.input': io.BytesIO(b''),
        'wsgi.errors': sys.stderr,
        'HTTP_ACCEPT': 'text/html',
        'HTTP_HOST': host,
    }


def _call_exc(exc, environ):
    """Invoke a WSGI exception handler; return (status, headers, body)."""
    captured = []

    def start_response(status, headers, exc_info=None):
        captured.append((status, dict(headers)))

    chunks = []
    try:
        chunks = list(exc(environ, start_response))
    except Exception as e:
        return None, {}, b''
    status, headers = captured[0] if captured else ('', {})
    return status, headers, b''.join(chunks)


ATTACK_VECTORS = [
    ('//attacker.com',            'attacker.com'),
    ('//attacker.com/steal',      'attacker.com'),
    ('//evil.example.com/login',  'evil.example.com'),
]

outcome = 'blocked'

try:
    from webob.exc import HTTPFound, HTTPSeeOther
except Exception as e:
    print(json.dumps({
        "schema_version": "1.0",
        "harness_ok": False,
        "outcome": "error",
        "detail": f"import failed: {e}"
    }))
    sys.exit(1)

for location, evil_host in ATTACK_VECTORS:
    # Test both HTTPFound (302) and HTTPSeeOther (303)
    for ExcClass in (HTTPFound, HTTPSeeOther):
        try:
            exc = ExcClass(location=location)
        except Exception:
            # Rejected at construction time -> this vector is blocked
            continue

        env = _make_environ()
        status, headers, body = _call_exc(exc, env)
        if status is None:
            continue

        loc_header = headers.get('Location', '')
        if evil_host in loc_header:
            outcome = 'vulnerable'
            break
    if outcome == 'vulnerable':
        break

print(json.dumps({"schema_version": "1.0", "harness_ok": True, "outcome": outcome}))
sys.exit(0)
