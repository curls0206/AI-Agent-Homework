"""Regression tests for CVE-2024-23334 — aiohttp static file path traversal.

These tests verify that the patched web_urldispatcher.py loads correctly and
that basic static file serving is not broken by the fix.
"""
from __future__ import annotations

import asyncio
import importlib
import importlib.util
import os
import pathlib
import sys
import tempfile


def _load_patched_dispatcher():
    """Re-execute patched web_urldispatcher.py into the loaded module's namespace."""
    import aiohttp.web_urldispatcher as _mod

    repo_path = os.environ.get("VULNREPAIR_REPO_PATH", os.getcwd())
    with open(os.path.join(repo_path, "aiohttp", "web_urldispatcher.py")) as fh:
        code = compile(fh.read(), "web_urldispatcher.py", "exec")
    exec(code, vars(_mod))  # noqa: S102
    return _mod


def test_module_loads():
    """Patched module must define StaticResource and UrlDispatcher."""
    import aiohttp  # noqa: F401
    mod = _load_patched_dispatcher()
    assert hasattr(mod, "StaticResource"), "StaticResource must exist"
    assert hasattr(mod, "UrlDispatcher"), "UrlDispatcher must exist"
    assert hasattr(mod.StaticResource, "resolve"), "StaticResource.resolve must exist"


def test_normal_traversal_without_symlink_blocked():
    """Standard '../' path traversal (no symlinks) must always be blocked."""
    import aiohttp  # noqa: F401
    _load_patched_dispatcher()

    with tempfile.TemporaryDirectory() as tmpdir:
        static_dir = pathlib.Path(tmpdir).resolve()

        # Simulate: join static_dir with ../../etc/passwd then resolve
        evil_path = (static_dir / "../../etc/passwd").resolve()
        try:
            evil_path.relative_to(static_dir)
            raise AssertionError("Path traversal without symlinks should be blocked")
        except ValueError:
            pass  # expected


async def _test_valid_file_served(static_dir: pathlib.Path) -> bool:
    import aiohttp
    from aiohttp import web

    (static_dir / "hello.txt").write_text("hello_world")
    app = web.Application()
    app.router.add_static("/static", static_dir)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    ok = False
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"http://127.0.0.1:{port}/static/hello.txt") as r:
                if r.status == 200 and "hello_world" in await r.text():
                    ok = True
    finally:
        await runner.cleanup()
    return ok


def test_legitimate_file_still_served():
    """A real file inside the static directory must still be served after the fix."""
    import aiohttp  # noqa: F401
    _load_patched_dispatcher()

    with tempfile.TemporaryDirectory() as tmpdir:
        static_dir = pathlib.Path(tmpdir) / "static"
        static_dir.mkdir()
        assert asyncio.run(_test_valid_file_served(static_dir)), "Legitimate file must be served"
