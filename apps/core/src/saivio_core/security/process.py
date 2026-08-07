"""The only sanctioned way to run a child process.

Implements ADR-001 section 6.3. Direct use of :mod:`subprocess` elsewhere is
banned by lint rule (``TID251`` in ``pyproject.toml``) because a single
forgotten ``env=`` argument reopens the escalation path this module exists to
close - and that omission is invisible in review, since the code works.

Child process contract (R4)
---------------------------
Everything Saivio spawns - scanners today, transcribers and automation later -
runs under these terms. They are guarantees a child may rely on, and limits it
cannot exceed.

**Environment.** Constructed from ``CHILD_ENV_GRANTS``, never inherited. A
child receives no credential, no proxy configuration, and no variable added to
the sidecar after this list was written. Additional values must be passed
explicitly via ``extra_env`` and are rejected if they collide with the
denylist. A child needing a variable that is absent is a request to amend the
grants table with a justification, not to widen inheritance.

**Working directory.** Mandatory and explicit. There is no default, because a
default would be the sidecar's own directory, and a scanner whose relative
paths resolve against our source tree is a bug waiting to be reported as a
finding. Callers pass the narrowest directory that suffices.

**Timeout.** Mandatory, defaulting to ``DEFAULT_TIMEOUT_SECONDS``. "No limit"
cannot be expressed. A hung child must not be able to wedge the sidecar, and a
scanner that has stopped making progress is not producing a verdict worth
waiting for.

**stdout / stderr.** Both captured in full, decoded as text, never streamed to
the sidecar's own streams - the sidecar's stdout carries the readiness
handshake, and a child writing to it would corrupt the protocol. Output is
returned to the caller and is *untrusted data*: it originates from a program
processing hostile input and must be parsed defensively, never evaluated,
never interpolated into a shell command, and never logged verbatim without
consideration for secrets it may echo.

**Exit codes.** Returned unmodified as ``ChildResult.returncode``. Zero means
the child completed; it does *not* mean the scan was clean. ``succeeded`` is
the conjunction of a zero exit and no timeout, and callers must treat every
other outcome as *inconclusive* rather than as an absence of findings (R1).
Timeout is reported as ``timed_out=True`` with ``returncode=-1``, as data
rather than as an exception, because an exception is easier to swallow than a
field is to ignore.

**No shell, ever.** ``shell=False`` is not configurable. Argument lists are
never handed to a command interpreter, so quoting and metacharacters in a
scanned filename cannot become command injection.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from saivio_core.security.environment import build_child_environment

__all__ = [
    "DEFAULT_HANDLERS",
    "ChildResult",
    "open_with_default_handler",
    "run_child",
    "spawn_detached",
]

#: The platform's "open this with whatever is registered" command.
DEFAULT_HANDLERS = {"win32": "explorer.exe", "darwin": "open", "linux": "xdg-open"}


def open_with_default_handler(path: Path) -> tuple[int, str] | None:
    """Open ``path`` with the platform handler. ``(pid, handler)``, or ``None``.

    ``None`` means no handler is installed - a headless Linux box with no
    ``xdg-open``. That is *unavailable*, not *opened*, and the caller must not
    render it as success.

    The one place in Saivio where a path becomes a process argument. That makes
    the caller's obligation explicit and narrow: **``path`` must be a location
    the system produced, never a string the caller supplied.** ``file.open``
    satisfies it by only ever passing a path its scoped index returned.

    ``shell=False`` as everywhere, so a filename containing a quote, a semicolon
    or a metacharacter is one argument rather than a command line. That is what
    makes passing an argument safe at all; the scope check above is what makes
    it *correct*.

    Windows uses ``explorer.exe`` rather than ``os.startfile`` so the call has a
    pid to report and one code path to test. **UNVERIFIED** on Windows - the
    development sandbox is Linux (B1).
    """
    handler = DEFAULT_HANDLERS.get(
        "win32"
        if sys.platform.startswith("win")
        else "darwin"
        if sys.platform.startswith("darwin")
        else "linux",
        "xdg-open",
    )
    located = shutil.which(handler)
    if located is None:
        return None

    process = subprocess.Popen(  # noqa: S603 - argv is a list; path is index-produced
        [located, str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=build_child_environment(),
        cwd=os.path.expanduser("~"),
        close_fds=True,
        shell=False,
        start_new_session=not sys.platform.startswith("win"),
    )
    return process.pid, handler


def spawn_with_path(executable: Path, path: Path) -> int:
    """Start ``executable`` with ``path`` as its only argument. Returns the pid.

    Sits between ``spawn_detached`` (no arguments at all) and
    ``open_with_default_handler`` (the platform decides the program). This one is
    for "open *this* project in *that* editor", where both halves are chosen by
    Saivio rather than by the caller.

    **Both arguments must be system-produced.** The executable comes from the
    application allowlist and the path from a scoped index; neither is ever
    caller text. That is the whole safety argument, and it lives with the
    callers - this function cannot check it.

    One argument, not a list, deliberately. A variadic version would be a
    general-purpose command runner wearing a narrower name, and the first caller
    to pass user input into it would reopen everything the allowlist closes.
    """
    process = subprocess.Popen(  # noqa: S603 - argv is a list; both halves are system-produced
        [str(executable), str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=build_child_environment(),
        cwd=os.path.expanduser("~"),
        close_fds=True,
        shell=False,
        start_new_session=not sys.platform.startswith("win"),
    )
    return process.pid


def spawn_detached(executable: Path) -> int:
    """Start ``executable`` so it outlives the sidecar, and return its pid.

    The counterpart to ``run_child``: that one runs a program *for* an answer
    and waits, this one hands a program to the user and forgets it. A desktop
    application must not be parented to the sidecar - it would die when the
    sidecar does, which is not what "open Chrome" means.

    It lives here rather than beside its caller because this is the module
    allowed to touch ``subprocess`` (ADR-001 §6.3, enforced by TID251). The rule
    exists so environment sanitisation cannot be bypassed by a caller who did
    not think about it, and a spawn that skipped ``build_child_environment``
    would hand the session token to a browser.

    stdio goes to DEVNULL in both directions. The sidecar's stdout is the
    readiness protocol and its stderr is the journal (ADR-001 §5.2), so an
    inherited handle would let a launched application corrupt either stream.

    Takes an executable and no arguments, deliberately. Arguments are the part a
    caller could influence; refusing to forward any keeps this primitive
    incapable of being turned into "run this command line".

    Windows detachment flags are reasoned from the documented API and are
    **UNVERIFIED** here - the development sandbox is Linux (B1).
    """
    creation_flags = 0
    start_new_session = False
    if sys.platform.startswith("win"):  # pragma: no cover - Windows-only, UNVERIFIED
        creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        start_new_session = True

    process = subprocess.Popen(  # noqa: S603 - a resolved allowlist entry, never caller text
        [str(executable)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=build_child_environment(),
        cwd=os.path.expanduser("~"),
        close_fds=True,
        shell=False,
        start_new_session=start_new_session,
        creationflags=creation_flags,
    )
    return process.pid


#: Default ceiling for a child process. Scanners that legitimately need longer
#: pass an explicit value; the point is that "no limit" is never the default.
DEFAULT_TIMEOUT_SECONDS = 120.0


@dataclass(frozen=True, slots=True)
class ChildResult:
    """Outcome of a child process run.

    ``timed_out`` is carried explicitly rather than signalled by an exception
    so that callers handle it as an ordinary outcome. A timed-out scan is
    *inconclusive*, never *clean* (R1), and an exception is easier to swallow
    than a field is to ignore.
    """

    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool

    @property
    def succeeded(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def run_child(
    argv: Sequence[str],
    *,
    cwd: Path,
    extra_env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    stdin_data: str | None = None,
) -> ChildResult:
    """Run ``argv`` with a sanitised environment and return its result.

    ``argv`` must be a non-empty sequence of arguments. A string is rejected:
    passing one would be interpreted character by character on POSIX, and would
    invite the caller to build a command line by concatenation.
    """
    if isinstance(argv, str) or not argv:
        raise ValueError("argv must be a non-empty sequence of arguments, not a string.")

    env = build_child_environment(extra=extra_env)

    try:
        completed = subprocess.run(  # noqa: S603 - argv is a list; shell is never used
            list(argv),
            cwd=str(cwd),
            env=env,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as expired:
        return ChildResult(
            argv=tuple(argv),
            returncode=-1,
            stdout=_as_text(expired.stdout),
            stderr=_as_text(expired.stderr),
            timed_out=True,
        )

    return ChildResult(
        argv=tuple(argv),
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
        timed_out=False,
    )


def _as_text(value: str | bytes | None) -> str:
    """TimeoutExpired may carry bytes even in text mode, depending on when the
    timeout fired. Normalise rather than let the type leak to callers."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value
