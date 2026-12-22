"""Regression tests for CVE-2024-34064 scenario.

These tests run against the source tree (src/jinja2/) not the installed
package, so they work correctly inside vulnrepair's materialized snapshot.
"""
from __future__ import annotations

import os
import sys

# Ensure we import from the snapshot source, not site-packages.
_src = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, os.path.abspath(_src))

import pytest
from jinja2 import Environment


@pytest.fixture
def env():
    return Environment(autoescape=True)


def test_basic_rendering():
    e = Environment()
    assert e.from_string("Hello {{ name }}!").render(name="World") == "Hello World!"


def test_xmlattr_safe_keys(env):
    t = env.from_string("<div{{ d | xmlattr }}>")
    result = t.render(d={"class": "my-list", "id": "item-1"})
    assert 'class="my-list"' in result
    assert 'id="item-1"' in result


def test_xmlattr_value_escaping(env):
    t = env.from_string("<div{{ d | xmlattr }}>")
    result = t.render(d={"data": "<script>alert(1)</script>"})
    assert "<script>" not in result
    assert "&lt;script&gt;" in result


def test_xmlattr_none_values_skipped(env):
    t = env.from_string("<div{{ d | xmlattr }}>")
    result = t.render(d={"class": "foo", "hidden": None})
    assert "hidden" not in result
    assert 'class="foo"' in result


def test_xmlattr_spaces_in_key_rejected(env):
    t = env.from_string("<div{{ d | xmlattr }}>")
    with pytest.raises(ValueError):
        t.render(d={"bad key": "value"})


def test_autoescape_html_entity(env):
    t = env.from_string("{{ text }}")
    result = t.render(text="<b>bold</b>")
    assert "<b>" not in result
    assert "&lt;b&gt;" in result
