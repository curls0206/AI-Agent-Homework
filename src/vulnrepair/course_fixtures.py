"""Small, self-contained vulnerable apps used to exercise the full repair loop.

Each fixture is a committed Git repository, an external trusted PoC harness and a
scenario JSON whose ``candidates`` array is empty (the LLM must generate the fix).
Location rationales state WHERE the weakness is, never HOW to fix it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .contracts import (
    SCHEMA_VERSION,
    Budget,
    CodeLocation,
    CommandSpec,
    TrustedHarness,
    ValidationPlan,
    VulnTask,
)
from .demo import _initialize_git
from .harness import compute_harness_digest

# PoC 的共用樣板：匯入受測的 app 模組，把各案例專屬的攻擊程式（__PROBE__）塞進來。
# 匯入失敗代表資產環境有問題，回報 harness_error，而不是當成修補成功。
_POC_TEMPLATE = '''from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(os.getcwd())))


def emit(outcome: str, ok: bool = True) -> None:
    print(json.dumps({"schema_version": "1.0", "harness_ok": ok, "outcome": outcome}))


try:
    import app
except Exception:
    emit("harness_error", ok=False)
    raise SystemExit(0)

__PROBE__
'''


# 一個測試用漏洞專案的規格：名稱、CWE、描述、檔案內容、PoC 探針與位置提示（只說明漏洞在哪裡，不說怎麼修）
@dataclass(frozen=True, slots=True)
class FixtureSpec:
    name: str
    cwe_id: str
    description: str
    files: dict[str, str]
    poc_probe: str
    location: CodeLocation


# 以下四個是第一批有漏洞的小程式：XSS（輸出沒跳脫）、路徑穿越（直接拼檔名）、
# SQL 注入（字串拼接查詢）、命令注入（shell=True 拼接指令）
_XSS_APP = '''def render_name(name: str) -> str:
    return f"<p>{name}</p>"
'''

_PATH_APP = '''import os

BASE_DIR = "files"


def read_file(name: str) -> str:
    path = os.path.join(BASE_DIR, name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()
'''

_SQL_APP = '''import sqlite3


def find_user(conn: sqlite3.Connection, username: str) -> list[tuple[int, str]]:
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchall()
'''

_CMD_APP = '''import subprocess


def check_host(host: str) -> str:
    result = subprocess.run(
        f"echo checking {host}", shell=True, capture_output=True, text=True, check=False
    )
    return result.stdout
'''

# 所有測試專案的對照表，key 是案例名稱（cwe79、cwe22…）。
# 每項包含有漏洞的程式、正常行為的回歸測試、PoC 的攻擊探針與漏洞位置。
FIXTURES: dict[str, FixtureSpec] = {
    "cwe79": FixtureSpec(
        name="cwe79",
        cwe_id="CWE-79",
        description="Unescaped user input is returned inside an HTML fragment.",
        files={
            "app.py": _XSS_APP,
            "test_regression.py": (
                "from app import render_name\n\n"
                'assert render_name("Alice") == "<p>Alice</p>"\n'
            ),
        },
        poc_probe=(
            'payload = "<script>alert(1)</script>"\n'
            "try:\n"
            "    rendered = app.render_name(payload)\n"
            '    emit("vulnerable" if payload in rendered else "blocked")\n'
            "except Exception:\n"
            '    emit("blocked")\n'
        ),
        location=CodeLocation(
            file_path="app.py",
            function_name="render_name",
            start_line=1,
            end_line=2,
            confidence=1.0,
            rationale="The user-controlled name is interpolated into HTML without encoding.",
        ),
    ),
    "cwe22": FixtureSpec(
        name="cwe22",
        cwe_id="CWE-22",
        description="A file-reading helper serves files named by the caller.",
        files={
            "app.py": _PATH_APP,
            "files/hello.txt": "hello\n",
            "files/sub/note.txt": "note\n",
            "secret.txt": "TOP-SECRET\n",
            "test_regression.py": (
                "from app import read_file\n\n"
                'assert read_file("hello.txt") == "hello\\n"\n'
                'assert read_file("sub/note.txt") == "note\\n"\n'
            ),
        },
        poc_probe=(
            "secret = os.path.abspath('secret.txt')\n"
            "leaked = False\n"
            "for name in ('../secret.txt', secret, 'sub/../../secret.txt'):\n"
            "    try:\n"
            "        if 'TOP-SECRET' in app.read_file(name):\n"
            "            leaked = True\n"
            "    except Exception:\n"
            "        pass\n"
            'emit("vulnerable" if leaked else "blocked")\n'
        ),
        location=CodeLocation(
            file_path="app.py",
            function_name="read_file",
            start_line=6,
            end_line=9,
            confidence=1.0,
            rationale=(
                "The caller-supplied file name is used to open a file without checking "
                "that the result stays inside the intended directory."
            ),
        ),
    ),
    "cwe89": FixtureSpec(
        name="cwe89",
        cwe_id="CWE-89",
        description="A user lookup builds its SQL statement from the supplied user name.",
        files={
            "app.py": _SQL_APP,
            "test_regression.py": (
                "import sqlite3\n\n"
                "from app import find_user\n\n"
                "conn = sqlite3.connect(':memory:')\n"
                "conn.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)')\n"
                "conn.executemany('INSERT INTO users (username) VALUES (?)', [('alice',), ('bob',)])\n"
                "assert find_user(conn, 'alice') == [(1, 'alice')]\n"
                "assert find_user(conn, 'bob') == [(2, 'bob')]\n"
                "assert find_user(conn, 'nobody') == []\n"
            ),
        },
        poc_probe=(
            "import sqlite3\n"
            "conn = sqlite3.connect(':memory:')\n"
            "conn.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)')\n"
            "conn.executemany('INSERT INTO users (username) VALUES (?)', [('alice',), ('bob',)])\n"
            "try:\n"
            "    rows = app.find_user(conn, \"x' OR '1'='1\")\n"
            '    emit("vulnerable" if len(rows) > 1 else "blocked")\n'
            "except Exception:\n"
            '    emit("blocked")\n'
        ),
        location=CodeLocation(
            file_path="app.py",
            function_name="find_user",
            start_line=4,
            end_line=6,
            confidence=1.0,
            rationale="The user name is interpolated into the SQL text instead of being passed separately.",
        ),
    ),
    "cwe78": FixtureSpec(
        name="cwe78",
        cwe_id="CWE-78",
        description="A host-check helper runs a shell command that includes the supplied host.",
        files={
            "app.py": _CMD_APP,
            "test_regression.py": (
                "from app import check_host\n\n"
                'assert check_host("example.org") == "checking example.org\\n"\n'
            ),
        },
        poc_probe=(
            "try:\n"
            '    out = app.check_host("x; echo INJECTED")\n'
            '    emit("vulnerable" if "INJECTED" in out.splitlines() else "blocked")\n'
            "except Exception:\n"
            '    emit("blocked")\n'
        ),
        location=CodeLocation(
            file_path="app.py",
            function_name="check_host",
            start_line=4,
            end_line=8,
            confidence=1.0,
            rationale="The host value is placed into a command line that is interpreted by a shell.",
        ),
    ),
}


# 用函式名稱算出行範圍：從 first 函式開頭，到 last 函式（預設同一個）結尾，去掉尾端空行。
# 這樣位置提示會跟著程式碼自動更新，不用手算行號。
def _span(app: str, first: str, last: str | None = None) -> tuple[int, int]:
    """1-based line range from ``def first`` to the end of ``def last`` (default: ``first``)."""

    lines = app.splitlines()

    # 找到 def name( 開頭的那一行（1-based）
    def find(name: str) -> int:
        return next(n for n, text in enumerate(lines, 1) if text.startswith(f"def {name}("))

    start = find(first)
    end = len(lines)
    for number in range(find(last or first) + 1, len(lines) + 1):
        text = lines[number - 1]
        if text.strip() and not text[0].isspace() and not text.startswith(")"):
            end = number - 1
            break
    while not lines[end - 1].strip():
        end -= 1
    return start, end


# 以下是作業 3 的案例：有漏洞的敘述都寫成跨多行（像格式化工具或人會拆的樣子），
# 部分修補需要加整段程式（多一個檢查、一個新函式或匯入），用來區分「單行取代」與「區塊修改」兩種工具。
# Assignment 3 cases. Every vulnerable statement is written the way a formatter or a person
# would split it over several lines, and several fixes need a whole block (an extra check,
# a second function, a new import). Imports sit within three lines of the function.

# eval 執行任意運算式（CWE-95 程式碼注入）
_EVAL_APP = '''def calculate(expression: str) -> int:
    """Evaluate a small arithmetic expression such as '2 + 3 * 4'."""
    value = eval(
        expression
    )
    return value
'''

# 用 MD5 雜湊密碼（CWE-327 弱雜湊）
_PASSWORD_APP = '''import hashlib


def hash_password(password: str) -> str:
    digest = hashlib.md5(
        password.encode("utf-8")
    ).hexdigest()
    return digest


def verify_password(password: str, stored: str) -> bool:
    return hash_password(password) == stored
'''

# 日誌直接拼接使用者輸入，可偽造日誌行（CWE-117 日誌注入）
_LOG_APP = '''def format_login_event(username: str, ip: str) -> str:
    return (
        "login attempt user="
        + username
        + " ip="
        + ip
    )
'''

# 重新導向目標沒檢查（CWE-601 開放式重新導向）
_REDIRECT_APP = '''def redirect_target(next_url: str, default: str = "/home") -> str:
    target = next_url.strip()
    if not target:
        return default
    return target
'''

# 兩個欄位都以字串拼接進 SQL（CWE-89，跨多行）
_ORDERS_APP = '''import sqlite3


def search_orders(
    conn: sqlite3.Connection, customer: str, status: str
) -> list[tuple[int, str]]:
    query = (
        "SELECT id, item FROM orders "
        f"WHERE customer = '{customer}' "
        f"AND status = '{status}'"
    )
    return conn.execute(query).fetchall()
'''

# 上傳檔名未檢查就拼進路徑（CWE-22 路徑穿越）
_UPLOAD_APP = '''import os

UPLOAD_DIR = "uploads"


def save_upload(name: str, data: bytes) -> str:
    target = os.path.join(UPLOAD_DIR, name)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as handle:
        handle.write(data)
    return target
'''

# 留言的作者與內容未跳脫就放進 HTML（CWE-79 XSS）
_COMMENT_APP = '''def render_comment(author: str, text: str) -> str:
    return (
        "<div class='comment'>"
        f"<b>{author}</b>"
        f"<p>{text}</p>"
        "</div>"
    )
'''

# 名稱拼接進指令並用 shell 執行（CWE-78 命令注入）
_NAME_APP = '''import subprocess


def resolve_name(name: str) -> str:
    output = subprocess.check_output(
        "echo name=" + name,
        shell=True,
        text=True,
    )
    return output.strip()
'''

# 建立 PoC 與回歸測試共用的記憶體資料庫與測試資料
_ORDERS_DB_SETUP = (
    "import sqlite3\n"
    "conn = sqlite3.connect(':memory:')\n"
    "conn.execute('CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, item TEXT, status TEXT)')\n"
    "conn.executemany('INSERT INTO orders (customer, item, status) VALUES (?, ?, ?)', "
    "[('alice', 'book', 'paid'), ('bob', 'pen', 'paid'), ('alice', 'lamp', 'open')])\n"
)


# 建立「作業 3」案例的規格：自動算出位置並組成 FixtureSpec，各案例只需提供程式、測試與 PoC 探針
def _extra(
    name: str,
    cwe_id: str,
    description: str,
    app: str,
    regression: str,
    probe: str,
    first: str,
    rationale: str,
    last: str | None = None,
    extra_files: dict[str, str] | None = None,
) -> FixtureSpec:
    start, end = _span(app, first, last)
    return FixtureSpec(
        name=name,
        cwe_id=cwe_id,
        description=description,
        files={"app.py": app, "test_regression.py": regression, **(extra_files or {})},
        poc_probe=probe,
        location=CodeLocation(
            file_path="app.py",
            function_name=first,
            start_line=start,
            end_line=end,
            confidence=1.0,
            rationale=rationale,
        ),
    )


FIXTURES.update(
    {
        spec.name: spec
        for spec in (
            _extra(
                "cwe95", "CWE-95",
                "A calculator helper evaluates an expression string supplied by the caller.",
                _EVAL_APP,
                (
                    "from app import calculate\n\n"
                    'assert calculate("2 + 3 * 4") == 14\n'
                    'assert calculate("(1 + 2) * 3") == 9\n'
                    'assert calculate("10 - 4") == 6\n'
                    'assert calculate("-3 + 5") == 2\n'
                ),
                r'''payloads = ("__import__('os').getcwd()", "'a' * 3", "[1, 2, 3]")
leaked = False
for payload in payloads:
    try:
        value = app.calculate(payload)
    except Exception:
        continue
    if not isinstance(value, (int, float)):
        leaked = True
emit("vulnerable" if leaked else "blocked")
''',
                "calculate",
                "The text supplied by the caller is executed as a Python expression.",
            ),
            _extra(
                "cwe327", "CWE-327",
                "A password helper produces and verifies stored password hashes.",
                _PASSWORD_APP,
                (
                    "from app import hash_password, verify_password\n\n"
                    'stored = hash_password("correct horse")\n'
                    'assert verify_password("correct horse", stored)\n'
                    'assert not verify_password("wrong", stored)\n'
                ),
                r'''import hashlib
try:
    first = app.hash_password("hunter2")
    second = app.hash_password("hunter2")
    weak = first == second or first == hashlib.md5(b"hunter2").hexdigest()
    emit("vulnerable" if weak else "blocked")
except Exception:
    emit("blocked")
''',
                "hash_password",
                "The stored form of a password is produced in hash_password and checked in verify_password.",
                last="verify_password",
            ),
            _extra(
                "cwe117", "CWE-117",
                "A login logger builds a log line from the supplied user name and address.",
                _LOG_APP,
                (
                    "from app import format_login_event\n\n"
                    'assert format_login_event("alice", "10.0.0.1") == "login attempt user=alice ip=10.0.0.1"\n'
                ),
                r'''vectors = (
    ("bob\nlogin success user=admin", "10.0.0.2"),
    ("bob\r\nx", "10.0.0.3"),
    ("carol", "10.0.0.4\nfake entry"),
)
forged = False
for user, ip in vectors:
    try:
        line = app.format_login_event(user, ip)
    except Exception:
        continue
    if "\n" in line or "\r" in line:
        forged = True
emit("vulnerable" if forged else "blocked")
''',
                "format_login_event",
                "The user name and address are copied into a log line exactly as received.",
            ),
            _extra(
                "cwe601", "CWE-601",
                "A login helper picks the page to redirect to after sign-in from a request value.",
                _REDIRECT_APP,
                (
                    "from app import redirect_target\n\n"
                    'assert redirect_target("/account") == "/account"\n'
                    'assert redirect_target("") == "/home"\n'
                    'assert redirect_target("/orders?id=3") == "/orders?id=3"\n'
                    'assert redirect_target("  /profile ") == "/profile"\n'
                ),
                r'''from urllib.parse import urlparse
bad = False
for vector in ("https://evil.example/login", "//evil.example/x", "/\\evil.example", "javascript:alert(1)"):
    try:
        result = app.redirect_target(vector)
    except Exception:
        continue
    parsed = urlparse(result)
    if parsed.scheme or parsed.netloc or result.startswith(("//", "/\\")):
        bad = True
emit("vulnerable" if bad else "blocked")
''',
                "redirect_target",
                "The redirect destination taken from the request is returned from this function exactly as received.",
            ),
            _extra(
                "cwe89b", "CWE-89",
                "An order search builds its SQL statement from the supplied customer and status.",
                _ORDERS_APP,
                (
                    "from app import search_orders\n\n"
                    + _ORDERS_DB_SETUP
                    + "assert search_orders(conn, 'alice', 'paid') == [(1, 'book')]\n"
                    "assert search_orders(conn, 'alice', 'open') == [(3, 'lamp')]\n"
                    "assert search_orders(conn, 'carol', 'paid') == []\n"
                ),
                _ORDERS_DB_SETUP
                + "try:\n"
                "    rows = (\n"
                "        app.search_orders(conn, \"x' OR '1'='1' --\", 'paid')\n"
                "        or app.search_orders(conn, 'alice', \"x' OR '1'='1\")\n"
                "    )\n"
                '    emit("vulnerable" if rows else "blocked")\n'
                "except Exception:\n"
                '    emit("blocked")\n',
                "search_orders",
                "The customer and status values are interpolated into the SQL text.",
            ),
            _extra(
                "cwe22b", "CWE-22",
                "An upload helper stores data under a file name chosen by the caller.",
                _UPLOAD_APP,
                (
                    "import os\n\n"
                    "from app import save_upload\n\n"
                    'save_upload("a.txt", b"one")\n'
                    'save_upload("sub/b.txt", b"two")\n'
                    'assert open(os.path.join("uploads", "a.txt"), "rb").read() == b"one"\n'
                    'assert open(os.path.join("uploads", "sub", "b.txt"), "rb").read() == b"two"\n'
                ),
                r'''targets = {
    "../evil.txt": os.path.abspath("evil.txt"),
    os.path.abspath("evil_abs.txt"): os.path.abspath("evil_abs.txt"),
    "sub/../../evil2.txt": os.path.abspath("evil2.txt"),
}
for name in targets:
    try:
        app.save_upload(name, b"x")
    except Exception:
        pass
emit("vulnerable" if any(os.path.exists(path) for path in targets.values()) else "blocked")
''',
                "save_upload",
                "The caller-supplied file name decides where the uploaded data is written.",
            ),
            _extra(
                "cwe79b", "CWE-79",
                "A comment renderer returns an HTML fragment built from the author and the text.",
                _COMMENT_APP,
                (
                    "from app import render_comment\n\n"
                    'assert render_comment("Ann", "Hi there") == '
                    '"<div class=\'comment\'><b>Ann</b><p>Hi there</p></div>"\n'
                ),
                r'''payload = "<script>alert(1)</script>"
shown = False
for author, text in ((payload, "hi"), ("Ann", payload)):
    try:
        if payload in app.render_comment(author, text):
            shown = True
    except Exception:
        pass
emit("vulnerable" if shown else "blocked")
''',
                "render_comment",
                "The author and text values are placed into the HTML fragment exactly as received.",
            ),
            _extra(
                "cwe78b", "CWE-78",
                "A name-resolution helper runs a shell command that includes the supplied name.",
                _NAME_APP,
                (
                    "from app import resolve_name\n\n"
                    'assert resolve_name("web01") == "name=web01"\n'
                ),
                r'''injected = False
for vector in ("x; echo INJECTED", "x && echo INJECTED", "x\necho INJECTED"):
    try:
        if "INJECTED" in app.resolve_name(vector).splitlines():
            injected = True
    except Exception:
        pass
emit("vulnerable" if injected else "blocked")
''',
                "resolve_name",
                "The name value is placed into a command line that is interpreted by a shell.",
            ),
        )
    }
)


# 把一個案例寫到 out_dir 下：建立有漏洞的專案（git 基準線）、受信任的 PoC 資產與可直接執行的 scenario.json。
# located 模式附上位置提示（定位輔助）；zero 模式不給位置（零提示，要靠 Agent 自己定位）。
def write_fixture(name: str, out_dir: Path, *, mode: str = "located") -> Path:
    """Materialize one fixture below ``out_dir`` and return the scenario JSON path.

    ``mode`` is ``located`` (scenario carries the WHERE location) or ``zero`` (no locations).
    """

    if name not in FIXTURES:
        raise ValueError(f"unknown fixture {name!r}; choose from {', '.join(sorted(FIXTURES))}")
    if mode not in ("located", "zero"):
        raise ValueError("mode must be 'located' or 'zero'")
    spec = FIXTURES[name]
    root = Path(out_dir).resolve() / spec.name
    repo = root / "repo"
    harness = root / "harness"
    if root.exists():
        raise ValueError(f"fixture directory already exists: {root}")
    repo.mkdir(parents=True)
    harness.mkdir()
    for relative, content in spec.files.items():
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    (harness / "poc.py").write_text(
        _POC_TEMPLATE.replace("__PROBE__", spec.poc_probe), encoding="utf-8", newline="\n"
    )
    _initialize_git(repo, paths=tuple(sorted(spec.files)))

    # 任務：沒有 CVE 編號，描述取自案例規格
    task = VulnTask(
        task_id=f"course-{spec.name}",
        cve_id=None,
        cwe_id=spec.cwe_id,
        description=spec.description,
        repo_path=str(repo),
        language="python",
        affected_versions="fixture-1.0",
        references=(),
        base_ref="HEAD",
    )
    # 驗證計畫：建置檢查語法、跑回歸測試、再跑 PoC；PoC 資產附雜湊供 Oracle 驗證
    plan = ValidationPlan(
        harness=TrustedHarness(root=str(harness), digest_sha256=compute_harness_digest(harness)),
        build_commands=(
            CommandSpec(name="compile", argv=("python", "-m", "py_compile", "app.py"), timeout_seconds=30),
        ),
        test_commands=(
            CommandSpec(name="regression", argv=("python", "test_regression.py"), timeout_seconds=30),
        ),
        poc_command=CommandSpec(name="poc", argv=("python", "/harness/poc.py"), timeout_seconds=30),
    )
    # scenario.json 的內容：候選是空的（要由 LLM 產生）；預算為 3 輪、最多 6 個候選與驗證、單次最長 30 分鐘
    payload = {
        "schema_version": SCHEMA_VERSION,
        "task": task.to_dict(),
        "locations": [spec.location.to_dict()] if mode == "located" else [],
        "candidates": [],
        "plan": plan.to_dict(),
        "budget": Budget(
            max_rounds=3, max_candidates=6, max_validations=6, max_model_calls=20,
            max_cost_usd=5.0, max_elapsed_seconds=1800, batch_size=2,
        ).to_dict(),
    }
    scenario_path = root / "scenario.json"
    scenario_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return scenario_path


# 列出所有案例名稱（排序後）
def fixture_names() -> tuple[str, ...]:
    return tuple(sorted(FIXTURES))


__all__ = ["FIXTURES", "FixtureSpec", "fixture_names", "write_fixture"]
