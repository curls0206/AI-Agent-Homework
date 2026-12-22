#!/usr/bin/env python3
r"""PoC for CVE-2024-22195 — Jinja2 xmlattr XSS via attribute key with spaces.

Jinja2 < 3.1.3 applies escape() to attribute key names but does NOT reject
keys containing whitespace.  An attacker who controls a key name can inject
additional HTML attributes by embedding spaces:

    key = "class onmouseover=alert(1)"
    output: class onmouseover=alert(1)="injected"
    HTML:   <div class onmouseover=alert(1)="injected"> → XSS

A valid fix EITHER raises ValueError for bad keys OR silently drops them so
the dangerous content never reaches the rendered output.

Outcome:
  "vulnerable" — at least one attack vector produced XSS output (not patched)
  "blocked"    — all attack vectors either raised ValueError or were dropped
"""
from __future__ import annotations

import json
import os
import sys


def _emit(harness_ok: bool, outcome: str, detail: str = "") -> None:
    payload: dict = {"schema_version": "1.0", "harness_ok": harness_ok, "outcome": outcome}
    if detail:
        payload["detail"] = detail
    print(json.dumps(payload))


# (attack_key, injected_marker, description)
# injected_marker: a string that would appear in the rendered output ONLY if
# the attack key was accepted — used to distinguish "dropped" from "injected".
_ATTACK_VECTORS: list[tuple[str, str, str]] = [
    (
        "class onmouseover=alert(1)",
        "onmouseover",
        "space splits key into two attributes, second is an event handler",
    ),
    (
        "id\tonclick=alert(1)",
        "onclick",
        "tab character splits key, injects onclick handler",
    ),
    (
        "data\nxss=injected",
        "xss",
        "newline splits key, injects arbitrary attribute",
    ),
]


def main() -> int:
    repo_path = os.environ.get("VULNREPAIR_REPO_PATH", os.getcwd())

    src_dir = os.path.join(repo_path, "src")
    sys.path.insert(0, src_dir)
    for mod in list(sys.modules):
        if mod == "jinja2" or mod.startswith("jinja2."):
            del sys.modules[mod]

    try:
        from jinja2 import Environment  # noqa: PLC0415
    except Exception as exc:
        _emit(False, f"import_error:{type(exc).__name__}:{exc}")
        return 1

    env = Environment(autoescape=True)
    t = env.from_string("{{ d | xmlattr }}")

    xss_vectors: list[str] = []   # attack actually appeared in output
    blocked_vectors: list[str] = []  # raised ValueError OR key was dropped

    for attack_key, injected_marker, description in _ATTACK_VECTORS:
        try:
            result = t.render(d={attack_key: "injected"})
            # Check if the dangerous attribute name appeared in rendered output.
            # If the key was silently filtered/dropped, the marker won't be present.
            if injected_marker in result:
                xss_vectors.append(attack_key)
            else:
                blocked_vectors.append(attack_key)
        except ValueError:
            # ValueError = explicitly rejected by the fix (the official 3.1.3 approach)
            blocked_vectors.append(attack_key)
        except Exception as exc:
            _emit(False, f"unexpected_error:{type(exc).__name__}:{exc}")
            return 1

    if not xss_vectors:
        _emit(True, "blocked", f"all {len(blocked_vectors)} vectors blocked")
    elif not blocked_vectors:
        _emit(True, "vulnerable", f"all {len(xss_vectors)} vectors produced XSS output")
    else:
        _emit(
            True,
            "vulnerable",
            f"partial: xss={xss_vectors} blocked={blocked_vectors}",
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
