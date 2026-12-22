"""
Regression tests for CVE-2026-44673 (libyang lyb_read_string).

These tests verify that the built yanglint handles NORMAL, valid LYB data
correctly.  They must PASS on the VULNERABLE version (before any patch) to
establish a valid baseline, and must continue to pass after the fix.

They do NOT test the security fix itself — that is poc.py's job.
"""

import os
import subprocess
import sys
import pytest

WORKSPACE = "/workspace"
BUILD_DIR = os.path.join(WORKSPACE, "build")
YANGLINT = os.path.join(BUILD_DIR, "yanglint")
YANG_MODULE = os.path.join(WORKSPACE, "tests", "yanglint", "modules", "modconfig.yang")
XML_DATA = os.path.join(WORKSPACE, "tests", "yanglint", "data", "modconfig.xml")


def _run(argv, timeout=30):
    return subprocess.run(argv, capture_output=True, timeout=timeout)


@pytest.fixture(scope="session")
def valid_lyb(tmp_path_factory):
    """Generate a valid LYB file once for the whole test session."""
    out = str(tmp_path_factory.mktemp("data") / "modconfig.lyb")
    r = _run([YANGLINT, "-f", "lyb", "-o", out, YANG_MODULE, XML_DATA])
    assert r.returncode == 0, (
        f"yanglint failed to generate LYB:\n{r.stderr.decode(errors='replace')}"
    )
    return out


def test_yanglint_binary_exists():
    assert os.path.isfile(YANGLINT), f"yanglint not found at {YANGLINT}"


def test_yang_module_exists():
    assert os.path.isfile(YANG_MODULE), f"YANG module not found: {YANG_MODULE}"


def test_xml_data_exists():
    assert os.path.isfile(XML_DATA), f"XML data not found: {XML_DATA}"


def test_yanglint_version():
    """yanglint should respond to --version without crashing."""
    r = _run([YANGLINT, "--version"])
    assert r.returncode == 0, f"yanglint --version failed: {r.stderr.decode(errors='replace')}"


def test_parse_valid_xml(tmp_path):
    """Parsing valid XML data should succeed (exit 0)."""
    r = _run([YANGLINT, "-f", "xml", YANG_MODULE, XML_DATA])
    assert r.returncode == 0, (
        f"yanglint failed on valid XML:\n{r.stderr.decode(errors='replace')}"
    )


def test_roundtrip_xml_to_lyb(valid_lyb, tmp_path):
    """LYB generated from XML should re-parse to XML without error."""
    out_xml = str(tmp_path / "out.xml")
    r = _run([YANGLINT, "-f", "xml", "-o", out_xml, YANG_MODULE, valid_lyb])
    assert r.returncode == 0, (
        f"LYB→XML round-trip failed:\n{r.stderr.decode(errors='replace')}"
    )
    assert os.path.isfile(out_xml), "output XML file not created"
    assert os.path.getsize(out_xml) > 0, "output XML file is empty"


def test_invalid_lyb_does_not_crash(tmp_path):
    """
    Feeding a truncated / empty file as LYB input must NOT crash yanglint
    (no SIGSEGV).  A clean non-zero exit or even exit 0 is acceptable;
    what matters is returncode >= 0.
    """
    empty = tmp_path / "empty.lyb"
    empty.write_bytes(b"")
    r = _run([YANGLINT, "-f", "xml", YANG_MODULE, str(empty)])
    assert r.returncode >= 0, (
        f"yanglint killed by signal {-r.returncode} on empty input — unexpected crash"
    )
