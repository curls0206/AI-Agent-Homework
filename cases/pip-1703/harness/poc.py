#!/usr/bin/env python3
"""
PoC for CVE-2026-1703: pip path traversal via os.path.commonprefix()
in is_within_directory() (src/pip/_internal/utils/unpacking.py L86).

Attack scenario:
  Install directory: /tmp/pip-install-dir
  Crafted path:      /tmp/pip-install-dir-evil/payload.txt

  os.path.commonprefix(["/tmp/pip-install-dir", "/tmp/pip-install-dir-evil/payload.txt"])
  => "/tmp/pip-install-dir"  (character-by-character match)
  => prefix == abs_directory  => True  (incorrectly allows the path)

  os.path.commonpath(["/tmp/pip-install-dir", "/tmp/pip-install-dir-evil/payload.txt"])
  => "/tmp"  (path-segment aware)
  => prefix != abs_directory  => False  (correctly rejects)

Exit 0 always; outcome is encoded in the JSON.
"""
import json
import os
import sys
import tempfile

repo_path = os.environ.get("VULNREPAIR_REPO_PATH", ".")
sys.path.insert(0, repo_path)
sys.path.insert(0, os.path.join(repo_path, "src"))


def main() -> None:
    try:
        from pip._internal.utils.unpacking import is_within_directory
    except ImportError as exc:
        print(
            json.dumps(
                {"schema_version": "1.0", "harness_ok": False, "error": str(exc)}
            )
        )
        sys.exit(0)

    with tempfile.TemporaryDirectory() as tmpdir:
        install_dir = os.path.join(tmpdir, "pip-install-dir")
        os.makedirs(install_dir)

        # A sibling directory whose name *starts with* the install dir name.
        # commonprefix() (char-by-char) returns abs_directory as the prefix
        # and incorrectly approves this path.
        evil_target = os.path.join(tmpdir, "pip-install-dir-evil", "payload.txt")

        allowed = is_within_directory(install_dir, evil_target)

    if allowed:
        # Vulnerable: commonprefix gave a false positive
        outcome = "vulnerable"
    else:
        # Fixed: commonpath correctly identified different path segments
        outcome = "blocked"

    print(
        json.dumps(
            {"schema_version": "1.0", "harness_ok": True, "outcome": outcome}
        )
    )
    sys.exit(0)


if __name__ == "__main__":
    main()
