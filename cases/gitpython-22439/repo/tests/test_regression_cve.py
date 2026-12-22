"""
Regression tests for CVE-2022-24439.

Verify that Repo.clone_from() still works correctly for legitimate URLs
after the security patch is applied.
"""
import os
import subprocess
import sys

import pytest

REPO_PATH = os.path.realpath(
    os.environ.get(
        "VULNREPAIR_REPO_PATH",
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
)

# Ensure the repo under test is first in path
if REPO_PATH not in [os.path.realpath(p) for p in sys.path]:
    sys.path.insert(0, REPO_PATH)

import git  # noqa: E402


_GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_AUTHOR_NAME": "CVE Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "CVE Test",
}


def _make_local_repo(path: str) -> None:
    """Initialise a local git repository with one empty commit."""
    subprocess.run(["git", "init", path], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", path, "commit", "--allow-empty", "-m", "init"],
        check=True,
        capture_output=True,
        env=_GIT_ENV,
    )


def test_clone_from_local_repo_succeeds(tmp_path):
    """Cloning a legitimate local repository must still succeed after the patch."""
    src = str(tmp_path / "source")
    dest = str(tmp_path / "dest")
    _make_local_repo(src)
    cloned = git.Repo.clone_from(src, dest)
    assert os.path.isdir(dest)
    assert os.path.isdir(os.path.join(dest, ".git"))
    cloned.close()


def test_clone_from_accepts_file_protocol(tmp_path):
    """file:// protocol URLs (explicit scheme) must also be accepted."""
    src = str(tmp_path / "source2")
    dest = str(tmp_path / "dest2")
    _make_local_repo(src)
    file_url = f"file://{src}"
    cloned = git.Repo.clone_from(file_url, dest)
    assert os.path.isdir(dest)
    cloned.close()
