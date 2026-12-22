#!/usr/bin/env python3
r"""PoC for CVE-2024-34064 — Jinja2 xmlattr XSS via attribute key injection.

Jinja2 3.1.3's xmlattr filter only blocked spaces in attribute-key names
(via _space_re = re.compile(r"\s")).  Characters like '>', '=', '/' were not
blocked, allowing attribute syntax injection.

3.1.4 fixed this by expanding the regex to [\s/>=].

This harness imports Jinja2 from VULNREPAIR_REPO_PATH/src/ so it tests the
actual source under repair, not the installed package.

Exit 0 always; result communicated via JSON on stdout.
Outcome:
  "vulnerable" — at least one attack vector was accepted (not patched)
  "blocked"    — all attack vectors were rejected (patched)
  "partial"    — some vectors blocked, some not (incomplete patch)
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


# Characters that MUST be rejected by a correct xmlattr implementation.
# Each tuple is (attack_key, description).
_ATTACK_VECTORS: list[tuple[str, str]] = [
    ("class>",    "> breaks out of the opening HTML tag"),
    ("id=evil",   "= allows attribute value injection"),
    ("data/img",  "/ closes a self-closing tag prematurely"),
]


def main() -> int:
    repo_path = os.environ.get("VULNREPAIR_REPO_PATH", os.getcwd())

    # Force-import from the snapshot's src/ directory, not from site-packages.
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

    accepted: list[str] = []   # vectors that were NOT rejected (attack succeeded)
    rejected: list[str] = []   # vectors that raised ValueError (attack blocked)

    for attack_key, description in _ATTACK_VECTORS:
        try:
            t.render(d={attack_key: "injected"})
            accepted.append(attack_key)   # no exception → vulnerable
        except ValueError:
            rejected.append(attack_key)   # ValueError raised → fixed
        except Exception as exc:
            _emit(False, f"unexpected_error:{type(exc).__name__}:{exc}")
            return 1

    if not accepted:
        # Every attack vector was blocked — fully patched
        _emit(True, "blocked", f"all {len(rejected)} vectors rejected")
    elif not rejected:
        # No vector was blocked — completely unpatched
        _emit(True, "vulnerable", f"all {len(accepted)} vectors accepted: {accepted}")
    else:
        # Some blocked, some not — partial fix, still vulnerable
        _emit(True, "vulnerable", f"partial: accepted={accepted} rejected={rejected}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
