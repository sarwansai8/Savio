"""``app.launch`` — start a declared desktop application.

The first ``MUTATING`` capability in the project. Everything before this reads,
sends, or hashes; this one changes the state of the machine, and it is the first
thing to exercise the confirmation path that ADR-002 §6 has required all along.

Why the caller names an application, never a program
----------------------------------------------------
The obvious interface is "launch this executable". It is also remote code
execution with a consent dialog in front of it: anything that can reach the
gateway - a malicious page driving a local agent, a poisoned workflow, a bug in
the planner - would be one confirmation away from running an arbitrary binary
with the user's privileges.

So the request carries a **logical name** (``"chrome"``), and this module maps it
to a program. Names not in ``APPLICATIONS`` are refused before anything is
spawned, exactly as ``dns_resolve.resolvable()`` refuses an internal hostname
before the query leaves. The allowlist is the security boundary; the spawn is
just what happens after it.

A path, an argument, a shell metacharacter, or an unknown name are all the same
answer: ``out_of_scope``. There is deliberately no "launch anything" escape
hatch, because the first time one exists it becomes the only one anybody uses.

What this does not do
---------------------
No arguments are accepted or forwarded. "Open Chrome" is in scope; "open Chrome
at this URL" is a different capability with a different disclosure, because the
argument is attacker-reachable in a way the application name is not.

Windows is the primary target (R9) and the Windows resolution paths here are
reasoned from documented locations and are **UNVERIFIED** - the development
sandbox is Linux. Same standing caveat as ``file_hash``.
"""

from __future__ import annotations

import shutil
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.security.process import spawn_detached

__all__ = [
    "APPLICATIONS",
    "APP_LAUNCH",
    "AppLaunchExecutor",
    "Application",
    "LaunchedProcess",
    "ProcessLauncher",
    "SystemLauncher",
    "resolve",
]

APP_LAUNCH = Capability(
    id="app.launch",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure=(
        "Start an application on this computer. Only applications Saivio already "
        "knows about can be started, no files or web addresses are opened with "
        "them, and nothing is sent anywhere - it all stays on this machine."
    ),
    # Saivio starts the process; it cannot promise to unstart it, and whatever
    # the application does next is outside this capability's control. Declaring
    # it reversible would be a claim we cannot keep - and the contract tests
    # require an irreversible capability to be MUTATING, which it is.
    reversible=False,
)


@dataclass(frozen=True, slots=True)
class Application:
    """One launchable application, declared per platform.

    ``commands`` are looked up on PATH; ``paths`` are absolute locations tried
    when PATH does not have it, which on Windows is the normal case for GUI
    applications. Both are declarations, never anything the caller supplies.
    """

    name: str
    commands: tuple[str, ...] = ()
    paths: tuple[str, ...] = field(default=())


#: The allowlist. Adding an application is a deliberate edit to this table, which
#: is the point: there is no discovery path that can add one at runtime.
#:
#: Keyed by logical name, then by ``sys.platform`` prefix, so one entry describes
#: an application across the platforms Saivio runs on.
APPLICATIONS: dict[str, dict[str, Application]] = {
    "chrome": {
        "win32": Application(
            "chrome",
            commands=("chrome.exe",),
            paths=(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ),
        ),
        "linux": Application(
            "chrome", commands=("google-chrome", "google-chrome-stable", "chromium")
        ),
        "darwin": Application(
            "chrome", paths=("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",)
        ),
    },
    "vscode": {
        "win32": Application("vscode", commands=("code.cmd", "code.exe")),
        "linux": Application("vscode", commands=("code",)),
        "darwin": Application(
            "vscode",
            commands=("code",),
            paths=("/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",),
        ),
    },
    "notepad": {
        "win32": Application("notepad", commands=("notepad.exe",)),
        # Deliberately absent on other platforms. A "nearest equivalent" mapping
        # would mean "open Notepad" silently started something else, and a
        # capability that does something other than what it disclosed is worse
        # than one that refuses.
    },
    "files": {
        "win32": Application("files", commands=("explorer.exe",)),
        "linux": Application("files", commands=("nautilus", "dolphin", "thunar", "xdg-open")),
        "darwin": Application("files", commands=("open",)),
    },
}

#: An application name is a short identifier, not a path. Checked before the
#: allowlist so the refusal reason is the same for "not a name" and "not known".
MAX_NAME_LENGTH = 32
_ALLOWED_NAME = set("abcdefghijklmnopqrstuvwxyz0123456789-_")


@dataclass(frozen=True, slots=True)
class LaunchedProcess:
    """What a launcher reports after starting something."""

    pid: int
    executable: str


class ProcessLauncher(Protocol):
    """Finds an application and starts it. ``None`` means "not installed".

    The seam exists because the Capability Quality Standard executes every
    registered capability to check its evidence shape, and asserts that the
    execution *succeeds*. That was safe while every capability read, hashed or
    sent something; the first mutating capability would have made the test suite
    launch real applications.

    The capability must not know which implementation it holds. Production gets
    ``SystemLauncher``; the standard and the unit tests get a recorder. Only the
    allowlist check happens above this line, so no injected launcher can widen
    what is launchable - it only changes what happens after the decision.
    """

    def launch(self, application: str) -> LaunchedProcess | None: ...


def _platform_key() -> str:
    if sys.platform.startswith("win"):
        return "win32"
    if sys.platform.startswith("darwin"):
        return "darwin"
    return "linux"


def named(name: str) -> str | None:
    """The canonical allowlist key for ``name``, or ``None`` if it is not one.

    Fail-closed. Anything carrying a separator, an argument, or a shell
    metacharacter is rejected here rather than sanitised, for the same reason
    ``dns_resolve._clean`` refuses control characters instead of escaping them.
    """
    candidate = name.strip().lower()
    if not candidate or len(candidate) > MAX_NAME_LENGTH:
        return None
    if not set(candidate) <= _ALLOWED_NAME:
        return None
    return candidate if candidate in APPLICATIONS else None


def resolve(name: str, *, platform: str | None = None) -> Path | None:
    """The program ``name`` refers to on this platform, if it is installed.

    Returns ``None`` for an unknown name *and* for a known one that is not
    installed. The caller distinguishes them: the first is out of scope, the
    second is merely unavailable, and reporting them the same way would tell a
    user to install something they were never allowed to launch.
    """
    key = named(name)
    if key is None:
        return None
    entry = APPLICATIONS[key].get(platform or _platform_key())
    if entry is None:
        return None

    for command in entry.commands:
        found = shutil.which(command)
        if found:
            return Path(found)
    for path in entry.paths:
        candidate = Path(path)
        if candidate.is_file():
            return candidate
    return None


class SystemLauncher:
    """The production launcher: resolve on this machine, then start detached."""

    def launch(self, application: str) -> LaunchedProcess | None:
        executable = resolve(application)
        if executable is None:
            return None
        return LaunchedProcess(pid=spawn_detached(executable), executable=str(executable))


class AppLaunchExecutor:
    """Starts one declared application."""

    def __init__(self, *, launcher: ProcessLauncher | None = None) -> None:
        self._launcher: ProcessLauncher = launcher if launcher is not None else SystemLauncher()

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        name = (request.target or "").strip()
        key = named(name)
        if key is None:
            # Not an allowlisted application. Same answer for a path, an
            # argument, and an unknown name - the caller learns only that this
            # is not something Saivio launches. This check is above the
            # launcher seam, so no injected launcher can widen it.
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="out_of_scope"
            )

        try:
            started = self._launcher.launch(key)
        except OSError as error:
            # The category, never the message: a spawn failure can carry a path
            # or a system string, and this reaches evidence and logs (R8).
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.FAILED,
                detail=type(error).__name__,
            )

        if started is None:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_installed"
            )

        return ExecutionResult.success(
            request.capability_id,
            {
                "application": key,
                "executable": started.executable,
                "pid": started.pid,
                "platform": _platform_key(),
                "launched_at": time.time(),
            },
        )
