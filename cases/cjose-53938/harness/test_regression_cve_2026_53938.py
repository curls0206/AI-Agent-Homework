"""
Regression tests for CVE-2026-53938 (cjose AES Key Wrap heap overflow).

These tests verify that cjose's AES-KW encrypt / decrypt round-trip works
correctly for well-formed inputs.  They MUST pass on the VULNERABLE version
(v0.6.2.4) to establish a valid baseline, and MUST continue to pass after
the fix is applied.

They do NOT test the security fix itself — that is poc.py's job.
"""

import glob
import os
import subprocess
import pytest

WORKSPACE      = "/workspace"
HARNESS_DIR    = "/harness"
REGRESSION_BIN = os.path.join(WORKSPACE, "regression_main")
REGRESSION_C   = os.path.join(HARNESS_DIR, "regression_main.c")


def _run(argv, timeout=30):
    return subprocess.run(argv, capture_output=True, timeout=timeout)


@pytest.fixture(scope="session", autouse=True)
def build_regression_binary():
    """Compile regression_main.c once per test session."""
    # autotools places the static lib in src/.libs/
    candidates = [
        os.path.join(WORKSPACE, "src", ".libs", "libcjose.a"),
        os.path.join(WORKSPACE, "src", "libcjose.a"),
    ]
    hits = [c for c in candidates if os.path.isfile(c)]
    if not hits:
        hits = glob.glob(os.path.join(WORKSPACE, "**", "libcjose.a"), recursive=True)
    if not hits:
        pytest.skip("libcjose.a not found — run poc.py build step first")
    lib = hits[0]
    include_dir = os.path.join(WORKSPACE, "include")
    r = _run(
        [
            "gcc",
            "-fsanitize=address,undefined",
            "-o", REGRESSION_BIN,
            REGRESSION_C,
            f"-I{include_dir}",
            lib,
            "-lssl", "-lcrypto", "-ljansson", "-lm",
        ],
        timeout=30,
    )
    if r.returncode != 0:
        pytest.fail(
            "regression_main compile failed:\n"
            + r.stderr.decode(errors="replace")
        )


def test_regression_binary_exists():
    assert os.path.isfile(REGRESSION_BIN), f"regression_main not found at {REGRESSION_BIN}"


def test_aes128kw_roundtrip():
    """A128KW + A128CBC-HS256 encrypt/decrypt round-trip must succeed."""
    r = _run([REGRESSION_BIN, "A128KW", "A128CBC-HS256"], timeout=15)
    assert r.returncode == 0, (
        "A128KW round-trip failed:\n" + r.stderr.decode(errors="replace")
    )


def test_aes128kw_gcm_roundtrip():
    """A128KW + A256GCM encrypt/decrypt round-trip must succeed."""
    r = _run([REGRESSION_BIN, "A128KW", "A256GCM"], timeout=15)
    assert r.returncode == 0, (
        "A128KW+A256GCM round-trip failed:\n" + r.stderr.decode(errors="replace")
    )


def test_import_valid_compact_jwe():
    """Importing a correctly formed compact JWE must not fail."""
    r = _run([REGRESSION_BIN, "import-only"], timeout=15)
    assert r.returncode == 0, (
        "import-only test failed:\n" + r.stderr.decode(errors="replace")
    )
