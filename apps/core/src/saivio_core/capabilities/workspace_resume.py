"""``workspace.resume`` — reopen what you were last working on.

``MUTATING`` + ``EgressClass.NONE``. The first capability where the *user names
nothing*: "resume my work" carries no target, and Saivio decides which project
that means. Everything before this answered a question the caller posed; this
one answers a question the caller only implied.

Choosing without being told
---------------------------
The choice is the most recently modified project inside the declared roots -
recency again, for the same reason as ``file.find`` and ``project.open``: it is
a fact the filesystem already knows, and the alternative is a relevance model
with nothing to calibrate it against.

An optional name fragment narrows it ("resume my Saivio work"), and is scoped
exactly as ``project.open`` scopes its target. The difference between "no
target" and "a target that is not a name" matters: the first is the whole point
of this capability, the second is still refused.

What it does not do
-------------------
It opens the project. It does **not** open the recent files individually.

That was the tempting version, and it is wrong twice over. Opening ten files is
ten mutating actions behind a single confirmation - the user consented to
"resume my work", not to ten unnamed programs handling ten unnamed documents.
And editors already restore their own session, so the second-best outcome of
doing it would be duplicate tabs.

Instead the recent files are *reported*: counted in evidence and listed in the
``workspace.recent_files`` artifact. That is what a summary layer needs to say
"you were editing planner.py before you stopped" - a fact Saivio observed, not
an action it took.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Protocol

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.capabilities.file_find import FilesystemIndex, IndexedFile, searchable
from saivio_core.capabilities.project_open import (
    MAX_PROJECTS,
    FilesystemProjectIndex,
    ProjectIndex,
    ProjectOpener,
    SystemProjectOpener,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

__all__ = [
    "MAX_RECENT_FILES",
    "WORKSPACE_RESUME",
    "FilesystemRecentFiles",
    "RecentFiles",
    "WorkspaceResumeExecutor",
]

WORKSPACE_RESUME = Capability(
    id="workspace.resume",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure=(
        "Reopen the project you worked on most recently in your code editor, and "
        "list the files you changed there last. Only folders inside the locations "
        "you have told Saivio about are considered, and nothing is sent anywhere - "
        "it all stays on this machine."
    ),
    reversible=False,
)

#: How many recent files are reported. Reported, never opened.
MAX_RECENT_FILES = 10


class RecentFiles(Protocol):
    """The most recently modified files inside one project."""

    def recent(self, project: Path, limit: int) -> list[IndexedFile]: ...


class FilesystemRecentFiles:
    """Reuses the file index, scoped to a single project directory.

    An empty query matches every filename, so this is the existing walk with a
    different root rather than a second traversal implementation - which means
    it inherits the pruning of ``.git`` and ``node_modules``, the symlink
    containment check, and the scan bound without restating any of them.
    """

    def recent(self, project: Path, limit: int) -> list[IndexedFile]:
        return FilesystemIndex(roots=(project,)).search("", extension=None, limit=limit)


class WorkspaceResumeExecutor:
    """Reopens the most recent project and reports what was recently touched."""

    def __init__(
        self,
        *,
        projects: ProjectIndex | None = None,
        opener: ProjectOpener | None = None,
        recent: RecentFiles | None = None,
    ) -> None:
        self._projects: ProjectIndex = (
            projects if projects is not None else FilesystemProjectIndex()
        )
        self._opener: ProjectOpener = opener if opener is not None else SystemProjectOpener()
        self._recent: RecentFiles = recent if recent is not None else FilesystemRecentFiles()

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        supplied = (request.target or "").strip()
        if supplied:
            query = searchable(supplied)
            if query is None:
                # A target that is not a name is still refused. Only the *absence*
                # of one is special here.
                return ExecutionResult.failure(
                    request.capability_id, ExecutionStatus.UNAVAILABLE, detail="out_of_scope"
                )
        else:
            # No target: every project is a candidate and recency decides.
            query = ""

        if not self._projects.roots:
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.UNAVAILABLE,
                detail="no_indexed_locations",
            )

        try:
            matches = self._projects.search(query, limit=MAX_PROJECTS)
        except OSError as error:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail=type(error).__name__
            )

        if not matches:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="no_project_found"
            )

        best = matches[0]
        project_path = Path(best.path)

        try:
            opened = self._opener.open(project_path)
        except OSError as error:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail=type(error).__name__
            )

        if opened is None:
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.UNAVAILABLE,
                detail="editor_not_installed",
            )

        # Only after the project is open, and never fatal: the resume succeeded
        # whether or not the file listing did, so a failure here degrades the
        # report rather than the outcome.
        try:
            files = self._recent.recent(project_path, MAX_RECENT_FILES)
        except OSError:
            files = []

        store = request.parameters.get("artifacts")
        if store is not None and files:
            store.put(
                "workspace.recent_files",
                [
                    {
                        "name": item.name,
                        "path": item.path,
                        "extension": item.extension,
                        "modified_at": item.modified_at,
                    }
                    for item in files
                ],
            )

        newest = files[0] if files else None
        return ExecutionResult.success(
            request.capability_id,
            {
                "project": best.name,
                "path": best.path,
                "marker": best.marker,
                "modified_at": best.modified_at,
                "matches": len(matches),
                "chosen_by": "name" if query else "recency",
                "editor": opened.editor,
                "pid": opened.pid,
                "recent_files": len(files),
                # What a summary layer says "you were editing X" from. Always
                # present, ``None`` when the project has no readable files.
                "last_file": newest.name if newest else None,
                "last_file_at": newest.modified_at if newest else None,
                "resumed_at": time.time(),
            },
        )
