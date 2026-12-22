"""
Remove the repo root from sys.path so that tests import the installed gitpython
dependencies (gitdb, smmap) rather than accidentally shadowing them with the
local git/ package directory during collection.

The repo root is re-inserted at the front by each test that needs to import
the patched/unpatched git module explicitly.
"""
import os
import sys

_repo = os.path.realpath(
    os.environ.get(
        "VULNREPAIR_REPO_PATH",
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
)
sys.path = [p for p in sys.path if p and os.path.realpath(p) != _repo]
