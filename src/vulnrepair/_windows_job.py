"""Windows Job Object containment and the trusted launch barrier.

The command runner starts this file as a tiny wrapper process.  The wrapper
blocks on stdin until the coordinator has placed it in a Job Object, closing
the race in which an uncontained command could create descendants before job
assignment.  Every process subsequently created by the wrapper inherits the
job membership.
"""

from __future__ import annotations

import ctypes
import subprocess
import sys
from collections.abc import Sequence
from typing import Any, cast

# Windows API 常數：Job Object 的設定類別、「關閉時殺掉全部成員」旗標、行程存取權限、等待結果，以及啟動失敗時的代碼與標記
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_SYNCHRONIZE = 0x00100000
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_SPAWN_ERROR_EXIT = 255
_SPAWN_ERROR_MARKER = "VULNREPAIR_WINDOWS_WRAPPER_SPAWN_ERROR:"


# 以下三個 ctypes 結構對應 Windows 的 JOBOBJECT_EXTENDED_LIMIT_INFORMATION，
# 欄位順序與型別必須和作業系統定義完全一致
class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


# 結構二：基本限制資訊（含「關閉時殺掉全部成員」旗標）
class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


# 結構三：延伸限制資訊，內含上面兩個結構
class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


# 擁有一個「關閉時殺掉全部成員」的 Windows Job Object。
# 把指令的行程放進去，逾時時一關閉就能連同所有子孫行程一起終止，不會留下殘留行程。
class WindowsJob:
    """Own a kill-on-close Windows Job Object handle."""

    # 初始化：保存設定並檢查參數
    def __init__(self) -> None:
        if "WinDLL" not in ctypes.__dict__:
            raise OSError("Windows Job Objects are only available on Windows")
        loader = cast(Any, ctypes.__dict__["WinDLL"])
        self._kernel32: Any = loader("kernel32", use_last_error=True)
        self._process_handle: int | None = None
        self._configure_functions()
        handle = self._kernel32.CreateJobObjectW(None, None)
        if not handle:
            self._raise_last_error("CreateJobObjectW")
        self._handle: int | None = int(handle)
        information = _ExtendedLimitInformation()
        information.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        configured = self._kernel32.SetInformationJobObject(
            self._handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(information),
            ctypes.sizeof(information),
        )
        if not configured:
            self.close()
            self._raise_last_error("SetInformationJobObject")

    # 宣告 kernel32 各函式的參數與回傳型別（ctypes 需要，否則 64 位元下控制代碼會被截斷）
    def _configure_functions(self) -> None:
        self._kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        self._kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        self._kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        self._kernel32.SetInformationJobObject.restype = ctypes.c_int
        self._kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        self._kernel32.OpenProcess.restype = ctypes.c_void_p
        self._kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self._kernel32.AssignProcessToJobObject.restype = ctypes.c_int
        self._kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self._kernel32.WaitForSingleObject.restype = ctypes.c_uint32
        self._kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        self._kernel32.CloseHandle.restype = ctypes.c_int

    # 把（仍卡在啟動閘門的）包裝行程放進 Job；之後它產生的所有行程都自動屬於這個 Job
    def assign_pid(self, pid: int) -> None:
        """Assign a still-blocked wrapper process to this job."""

        if self._handle is None:
            raise OSError("Windows Job Object is already closed")
        if self._process_handle is not None:
            raise OSError("Windows Job Object already has an assigned process")
        process_handle = self._kernel32.OpenProcess(
            _PROCESS_TERMINATE | _PROCESS_SET_QUOTA | _SYNCHRONIZE,
            False,
            pid,
        )
        if not process_handle:
            self._raise_last_error("OpenProcess")
        try:
            assigned = self._kernel32.AssignProcessToJobObject(self._handle, process_handle)
            if not assigned:
                self._raise_last_error("AssignProcessToJobObject")
            self._process_handle = int(process_handle)
        except BaseException:
            self._kernel32.CloseHandle(process_handle)
            raise

    # 不等管道、直接查詢包裝行程是否已結束（WaitForSingleObject 逾時 0）
    def process_exited(self) -> bool:
        """Poll the wrapper's process handle without waiting on inherited pipes."""

        if self._process_handle is None:
            raise OSError("Windows Job Object has no assigned process")
        result = int(self._kernel32.WaitForSingleObject(self._process_handle, 0))
        if result == _WAIT_OBJECT_0:
            return True
        if result == _WAIT_TIMEOUT:
            return False
        self._raise_last_error("WaitForSingleObject")
        return False

    # 關閉 Job 控制代碼；因為設了 kill-on-close，所有尚在執行的成員會被終止
    def close(self) -> None:
        """Close the sole job handle, terminating all remaining members."""

        job_handle, self._handle = self._handle, None
        process_handle, self._process_handle = self._process_handle, None
        if job_handle is not None:
            self._kernel32.CloseHandle(job_handle)
        if process_handle is not None:
            self._kernel32.CloseHandle(process_handle)

    # 把 Windows 的最後錯誤碼轉成 OSError
    @staticmethod
    def _raise_last_error(operation: str) -> None:
        get_last_error = cast(Any, ctypes.__dict__["get_last_error"])
        error_code = int(get_last_error())
        raise OSError(error_code, f"{operation} failed", None, error_code)


# 啟動閘門：先等協調器寫入一個 \x00（代表已把自己放進 Job），才真正執行指令。
# 這樣能避免指令在被管控之前就產生逃出 Job 的子行程。
def launch_barrier(argv: Sequence[str]) -> int:
    """Wait for job assignment, then run one command without a shell."""

    if not argv:
        print(f"{_SPAWN_ERROR_MARKER} command argv is empty", file=sys.stderr)
        return _SPAWN_ERROR_EXIT
    release = sys.stdin.buffer.read(1)
    if release != b"\x00":
        return _SPAWN_ERROR_EXIT
    try:
        process = subprocess.Popen(tuple(argv), stdin=subprocess.DEVNULL)
    except (OSError, ValueError) as exc:
        print(f"{_SPAWN_ERROR_MARKER} {exc}", file=sys.stderr)
        return _SPAWN_ERROR_EXIT
    return process.wait()


if __name__ == "__main__":
    raise SystemExit(launch_barrier(sys.argv[1:]))
