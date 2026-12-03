"""Baseline regression tests for CVE-2025-58367 environment sanity."""
import sys
import os

repo = os.environ.get("VULNREPAIR_REPO_PATH", os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, repo)

from deepdiff import DeepDiff, Delta


def test_values_changed():
    d = DeepDiff({"a": 1}, {"a": 2})
    result = {"a": 1} + Delta(d)
    assert result == {"a": 2}


def test_item_added():
    d = DeepDiff({"x": 10}, {"x": 10, "y": 20})
    result = {"x": 10} + Delta(d)
    assert result == {"x": 10, "y": 20}


def test_item_removed():
    d = DeepDiff({"a": 1, "b": 2}, {"a": 1})
    result = {"a": 1, "b": 2} + Delta(d)
    assert result == {"a": 1}


def test_delta_roundtrip():
    t1 = {"name": "alice", "score": 100}
    t2 = {"name": "alice", "score": 200, "level": 5}
    result = t1 + Delta(DeepDiff(t1, t2))
    assert result == t2


def test_list_delta():
    result = [1, 2, 3] + Delta(DeepDiff([1, 2, 3], [1, 2, 4]))
    assert result == [1, 2, 4]
