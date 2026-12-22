"""Remove the repo root from sys.path before test collection.

The repo contains aiohttp/web_urldispatcher.py so that model-generated diffs
can be applied correctly.  That directory would shadow the system-installed
aiohttp package unless we strip the repo root from sys.path here.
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
