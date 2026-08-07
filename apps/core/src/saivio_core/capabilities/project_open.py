"""``project.open`` — find a project by name and open it in an editor.

``MUTATING`` + ``EgressClass.NONE``. The composition the execution layer was
built for: a scoped index finds the project, the application allowlist supplies
the editor, and neither half comes from the caller.

What a project is
-----------------
A directory containing a **marker** - ``.git``, ``pyproject.toml``,
``package.json`` and friends. That is a fact on disk rather than a heuristic,
which matters because the alternative ("directories that look like code") is a
guess that would quietly include and exclude the wrong things.

Once a marker is found the walk stops descending. A repository containing a
vendored sub-project should open as the repository, which is what a user means
by "my project", and it also bounds the walk sharply.

The invariant, restated for two inputs
--------------------------------------
``file.open`` had one system-produced value (the path). This has two:

* the **editor** comes from ``app_launch.APPLICATIONS`` - the same allowlist
  that stops ``app.launch`` becoming remote code execution;
* the **project path** comes from the scoped index.

``spawn_with_path`` receives both and neither is caller text. A caller can
influence *which* allowlisted project is chosen, never *what* is run.

Ranking is directory modification time, most recent first - the same recency
rule as ``file.find``, and the honest answer to "the project I was working on
yesterday" without inventing a relevance score.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.capabilities.app_launch import resolve as resolve_application
from saivio_core.capabilities.file_find import (
    SKIPPED_DIRECTORIES,
    FilesystemIndex,
    searchable,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.security.process import spawn_with_path

__all__ = [
    "DEFAULT_EDITOR",
    "MAX_PROJECTS",
    "PROJECT_MARKERS",
    "PROJECT_OPEN",
    "FilesystemProjectIndex",
    "OpenedProject",
    "Project",
    "ProjectIndex",
    "ProjectOpenExecutor",
    "ProjectOpener",
    "SystemProjectOpener",
]

PROJECT_OPEN = Capability(
    id="project.open",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure=(
        "Find one of your projects by name and open it in your code editor. Only "
        "folders inside the locations you have told Saivio about are considered, "
        "and nothing is sent anywhere - it all stays on this machine."
    ),
    reversible=False,
)

#: What makes a directory a project. A fact on disk, not a guess.
PROJECT_MARKERS = (
    ".git",
    "pyproject.toml",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    ".saivio",
)

#: The application the project is handed to. A key in ``app_launch.APPLICATIONS``,
#: so the editor is subject to the same allowlist as ``app.launch`` rather than
#: being a second, weaker path to starting a program.
DEFAULT_EDITOR = "vscode"

MAX_PROJECTS = 25
MAX_DIRECTORIES_SCANNED = 20_000


@dataclass(frozen=True, slots=True)
class Project:
    """A project directory. Metadata only."""

    name: str
    path: str
    marker: str
    modified_at: float


@dataclass(frozen=True, slots=True)
class OpenedProject:
    """What an opener reports."""

    pid: int
    editor: str


class ProjectIndex(Protocol):
    """Where projects are looked for.

    The same seam as ``FileIndex`` and for the same reason: the Capability
    Quality Standard executes every registered capability and asserts success,
    which cannot depend on whether the test machine happens to have projects.
    """

    @property
    def roots(self) -> tuple[Path, ...]: ...

    def search(self, query: str, *, limit: int) -> list[Project]: ...


class FilesystemProjectIndex:
    """Walk the declared roots looking for marker directories.

    Shares its roots with ``FilesystemIndex`` by default, so "the folders you
    told Saivio about" means one thing across every capability rather than two
    lists that can drift apart.
    """

    def __init__(self, roots: tuple[Path, ...] | None = None) -> None:
        self._roots = roots if roots is not None else FilesystemIndex().roots

    @property
    def roots(self) -> tuple[Path, ...]:
        return self._roots

    def search(self, query: str, *, limit: int) -> list[Project]:
        found: list[Project] = []
        scanned = 0
        for root in self._roots:
            for directory, subdirectories, filenames in os.walk(root, followlinks=False):
                scanned += 1
                if scanned > MAX_DIRECTORIES_SCANNED:
                    return _ranked(found, limit)

                subdirectories[:] = [
                    name
                    for name in subdirectories
                    if name not in SKIPPED_DIRECTORIES and not name.startswith(".")
                ]

                here = Path(directory)
                marker = _marker_in(here, subdirectories, filenames)
                if marker is None:
                    continue

                # Stop descending: a repository containing a vendored
                # sub-project should open as the repository.
                subdirectories.clear()

                if query not in here.name.lower():
                    continue
                described = _describe(here, marker, root)
                if described is not None:
                    found.append(described)
        return _ranked(found, limit)


def _marker_in(directory: Path, subdirectories: list[str], filenames: list[str]) -> str | None:
    """The first marker present, or ``None``.

    Reads the names ``os.walk`` already produced rather than stat-ing each
    candidate, so identifying a project costs nothing beyond the walk.
    """
    present = set(subdirectories) | set(filenames)
    # ``.git`` is pruned from ``subdirectories`` above before this runs on the
    # parent, so check the directory itself for it.
    if (directory / ".git").exists():
        return ".git"
    for marker in PROJECT_MARKERS:
        if marker in present:
            return marker
    return None


def _describe(directory: Path, marker: str, root: Path) -> Project | None:
    """A project record, or ``None`` if it must not be reported.

    Containment is checked on the resolved path, so a symlinked directory
    pointing outside the roots is refused - the same rule ``file.find`` applies
    to files.
    """
    try:
        resolved = directory.resolve()
        if not resolved.is_dir():
            return None
        resolved.relative_to(root.resolve())
        stat = resolved.stat()
    except (OSError, ValueError):
        return None

    return Project(
        name=resolved.name,
        path=str(resolved),
        marker=marker,
        modified_at=stat.st_mtime,
    )


def _ranked(found: list[Project], limit: int) -> list[Project]:
    return sorted(found, key=lambda item: item.modified_at, reverse=True)[:limit]


class ProjectOpener(Protocol):
    """Hands a project directory to an editor."""

    def open(self, project: Path) -> OpenedProject | None: ...


class SystemProjectOpener:
    """Resolve the editor from the application allowlist, then launch it.

    ``None`` means the editor is not installed - which is *unavailable*, never
    "opened". Resolution goes through ``app_launch.resolve`` rather than a path
    of its own, so there is exactly one table describing what Saivio may start.
    """

    def __init__(self, editor: str = DEFAULT_EDITOR) -> None:
        self._editor = editor

    def open(self, project: Path) -> OpenedProject | None:
        executable = resolve_application(self._editor)
        if executable is None:
            return None
        return OpenedProject(pid=spawn_with_path(executable, project), editor=self._editor)


class ProjectOpenExecutor:
    """Finds one project by name and opens it in an editor."""

    def __init__(
        self, *, index: ProjectIndex | None = None, opener: ProjectOpener | None = None
    ) -> None:
        self._index: ProjectIndex = index if index is not None else FilesystemProjectIndex()
        self._opener: ProjectOpener = opener if opener is not None else SystemProjectOpener()

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        query = searchable(request.target or "")
        if query is None:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="out_of_scope"
            )

        if not self._index.roots:
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.UNAVAILABLE,
                detail="no_indexed_locations",
            )

        try:
            matches = self._index.search(query, limit=MAX_PROJECTS)
        except OSError as error:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail=type(error).__name__
            )

        if not matches:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_found"
            )

        best = matches[0]
        try:
            opened = self._opener.open(Path(best.path))
        except OSError as error:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail=type(error).__name__
            )

        if opened is None:
            # The project exists and was not opened. R1: never a success.
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.UNAVAILABLE,
                detail="editor_not_installed",
            )

        return ExecutionResult.success(
            request.capability_id,
            {
                "project": best.name,
                "path": best.path,
                "marker": best.marker,
                "modified_at": best.modified_at,
                "matches": len(matches),
                "ambiguous": len(matches) > 1,
                "editor": opened.editor,
                "pid": opened.pid,
                "opened_at": time.time(),
            },
        )
