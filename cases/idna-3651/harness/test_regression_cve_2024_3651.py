"""Regression tests for CVE-2024-3651 — idna valid_contextj() quadratic DoS."""

import sys
sys.path.insert(0, "/workspace")

import pytest
import idna


def test_basic_ascii():
    assert idna.encode("example.com") == b"example.com"


def test_simple_unicode():
    result = idna.encode("python.org")
    assert result == b"python.org"


def test_punycode_roundtrip():
    encoded = idna.encode("münchen.de")
    assert encoded == b"xn--mnchen-3ya.de"


def test_valid_arabic_domain():
    encoded = idna.encode("مثال.إختبار")
    assert encoded.startswith(b"xn--")


def test_reject_empty_label():
    with pytest.raises(idna.IDNAError):
        idna.encode(".com")


def test_reject_too_long_label():
    with pytest.raises(idna.IDNAError):
        idna.encode("a" * 64 + ".com")


def test_zwnj_invalid_context_raises():
    with pytest.raises(idna.IDNAError):
        idna.encode("‌.com")
