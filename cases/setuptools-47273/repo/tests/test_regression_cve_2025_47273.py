"""
Regression tests for CVE-2025-47273.

These tests verify that PackageIndex's normal filename-resolution behavior
continues to work after patching.  They are designed to PASS on the
vulnerable baseline (78.1.0) as well as on any correct fix, so that the
pipeline can confirm:

  baseline : these pass  +  PoC shows "vulnerable"
  after fix: these pass  +  PoC shows "blocked"

Security verification is handled entirely by the PoC harness.
"""
import os
import tempfile

from setuptools.package_index import egg_info_for_url


# ---------------------------------------------------------------------------
# egg_info_for_url — nominal URL handling
# ---------------------------------------------------------------------------

def test_simple_sdist_url():
    """Tarball URL: filename extracted correctly."""
    name, frag = egg_info_for_url(
        "https://files.pythonhosted.org/packages/setuptools-78.1.0.tar.gz"
    )
    assert name == "setuptools-78.1.0.tar.gz"
    assert frag == ""


def test_wheel_url():
    """.whl URL filename extracted correctly."""
    name, frag = egg_info_for_url(
        "https://files.pythonhosted.org/packages/"
        "setuptools-78.1.0-py3-none-any.whl"
    )
    assert name == "setuptools-78.1.0-py3-none-any.whl"
    assert frag == ""


def test_egg_fragment():
    """Fragment after # is returned as frag, not included in name."""
    name, frag = egg_info_for_url(
        "http://example.com/packages/foo-1.0.tar.gz#egg=foo-1.0"
    )
    assert name == "foo-1.0.tar.gz"
    assert "egg=foo-1.0" in frag


def test_url_no_file_component():
    """URL with no file in the path component."""
    name, frag = egg_info_for_url("http://example.com/")
    # name is whatever the last path component is; just verify no crash
    assert isinstance(name, str)


def test_zip_url():
    """.zip package URL."""
    name, _ = egg_info_for_url("http://example.com/packages/mylib-2.3.zip")
    assert name == "mylib-2.3.zip"


# ---------------------------------------------------------------------------
# resolve_download_filename — safe URLs stay within tmpdir
# ---------------------------------------------------------------------------

def _resolve(url: str, tmpdir: str) -> str:
    """
    Call the best available filename-resolution method.
    Works on both 78.1.0 (vulnerable) and the patched version.
    """
    from setuptools.package_index import PackageIndex
    if hasattr(PackageIndex, "_resolve_download_filename"):
        return PackageIndex._resolve_download_filename(url, tmpdir)
    # Reproduce the pre-patch logic for a plain safe URL
    name, _ = egg_info_for_url(url)
    if not name:
        name = "__downloaded__"
    if name.endswith(".egg.zip"):
        name = name[:-4]
    return os.path.join(tmpdir, name)


def test_safe_url_within_tmpdir():
    """A normal package URL resolves inside tmpdir."""
    with tempfile.TemporaryDirectory(prefix="safe_dl_") as tmpdir:
        url = "https://files.pythonhosted.org/packages/setuptools-78.1.0.tar.gz"
        result = _resolve(url, tmpdir)
        assert result.startswith(tmpdir)
        assert os.path.basename(result) == "setuptools-78.1.0.tar.gz"


def test_egg_zip_stripped():
    """A URL ending in .egg.zip resolves to .egg (strip extra .zip)."""
    with tempfile.TemporaryDirectory(prefix="safe_dl_") as tmpdir:
        url = "http://example.com/packages/mylib-1.0-py3.8.egg.zip"
        result = _resolve(url, tmpdir)
        assert result.endswith(".egg")
        assert result.startswith(tmpdir)


def test_no_path_uses_default():
    """URLs with no filename component use a safe default name."""
    with tempfile.TemporaryDirectory(prefix="safe_dl_") as tmpdir:
        url = "http://example.com/"
        result = _resolve(url, tmpdir)
        assert result.startswith(tmpdir)
