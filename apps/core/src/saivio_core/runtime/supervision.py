"""Ensuring the sidecar cannot outlive its supervisor (ADR-001 section 5.5).

Two mechanisms, both active at once.

**Job Object (Windows).** The parent creates a job with
``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` and assigns the child. When the parent's
handle closes - including on crash or a Task Manager kill - the kernel
terminates the child. This is the only mechanism that survives the parent being
killed without warning, because it does not require the parent to run any code.

**stdin watchdog (portable).** The child watches its stdin. When the parent
dies, its end of the pipe closes and the read returns EOF. This covers
platforms without Job Objects, and covers the case where job assignment fails.

Neither replaces the other. The watchdog cannot act if the child is blocked in
a way that never returns to its reader; the Job Object does not exist off
Windows. Running both means a single failure does not leave a privileged
process listening with a valid credential.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable
from typing import BinaryIO

__all__ = ["assign_to_kill_on_close_job", "job_objects_supported", "watch_for_parent_exit"]


def job_objects_supported() -> bool:
    return sys.platform == "win32"


def assign_to_kill_on_close_job(pid: int) -> bool:
    """Assign ``pid`` to a kill-on-close job. Returns whether it took effect.

    Called by the *parent* - a job is a property of the supervisor, not of the
    supervised. Returns ``False`` rather than raising off Windows, and on
    failure, because the caller's correct response is identical either way: log
    it, and rely on the watchdog. A supervisor that refused to start because
    one of two redundant mechanisms was unavailable would be less safe, not
    more.

    NOTE: the Windows path is UNVERIFIED. It is written against the documented
    Win32 API but has not been executed on Windows. Do not treat it as working
    until it has been.
    """
    if not job_objects_supported():
        return False

    # Imported here, not at module scope: ctypes.wintypes does not exist off
    # Windows, so a global import would break the module everywhere else.
    import ctypes
    from ctypes import wintypes

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JobObjectExtendedLimitInformation = 9
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.POINTER(ctypes.c_ulong)),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return False

    limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        ctypes.byref(limits),
        ctypes.sizeof(limits),
    ):
        kernel32.CloseHandle(job)
        return False

    handle = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
    if not handle:
        kernel32.CloseHandle(job)
        return False

    assigned = bool(kernel32.AssignProcessToJobObject(job, handle))
    kernel32.CloseHandle(handle)
    # The job handle is deliberately NOT closed: closing it is precisely what
    # kills the child. It is released when this process exits, which is the
    # behaviour we want.
    return assigned


def watch_for_parent_exit(
    on_exit: Callable[[], None],
    *,
    stream: BinaryIO | None = None,
) -> threading.Thread:
    """Call ``on_exit`` when stdin reaches EOF, i.e. when the parent is gone.

    Runs on a daemon thread so it can never keep the process alive on its own -
    a watchdog that prevents shutdown would be worse than no watchdog.

    Any data the parent sends is discarded. This channel carries no protocol;
    only its closure is meaningful, which means nothing a compromised parent
    writes can be interpreted as a command.
    """
    source = stream if stream is not None else sys.stdin.buffer

    def _watch() -> None:
        try:
            while source.read(1):
                pass
        except (OSError, ValueError):
            # Closed or invalid stream is indistinguishable from EOF for our
            # purposes, and both mean the parent is unreachable.
            pass
        on_exit()

    thread = threading.Thread(target=_watch, name="saivio-parent-watchdog", daemon=True)
    thread.start()
    return thread
