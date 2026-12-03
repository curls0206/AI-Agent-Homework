"""
Regression tests for CVE-2026-1703.

These tests run against the VULNERABLE baseline and must all PASS,
confirming the harness is correct before patching begins.

They test ONLY normal / benign behaviour — never the security property.
"""
import os
import sys
import tempfile

import pytest

repo_path = os.environ.get("VULNREPAIR_REPO_PATH", ".")
sys.path.insert(0, repo_path)
sys.path.insert(0, os.path.join(repo_path, "src"))

from pip._internal.utils.unpacking import is_within_directory


class TestIsWithinDirectoryNormalCases:
    """Paths that should always be allowed (even on the vulnerable version)."""

    def test_exact_directory(self, tmp_path):
        d = str(tmp_path / "install")
        os.makedirs(d)
        assert is_within_directory(d, d) is True

    def test_file_directly_inside(self, tmp_path):
        d = str(tmp_path / "install")
        os.makedirs(d)
        f = os.path.join(d, "foo.py")
        assert is_within_directory(d, f) is True

    def test_file_in_subdir(self, tmp_path):
        d = str(tmp_path / "install")
        os.makedirs(d)
        f = os.path.join(d, "pkg", "module.py")
        assert is_within_directory(d, f) is True

    def test_deeply_nested(self, tmp_path):
        d = str(tmp_path / "site-packages")
        f = os.path.join(d, "a", "b", "c", "d.py")
        assert is_within_directory(d, f) is True
