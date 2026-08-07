"""``file.open`` — find a file by name and open it with its default application.

``MUTATING`` + ``EgressClass.NONE``. Mutating because it starts a program, for
the same reason ``app.launch`` is: Saivio cannot promise to close it again, and
whatever the application does next is outside this capability's control.

The composition, and the invariant that makes it safe
-----------------------------------------------------
This is ``file.find`` and ``app.launch`` joined together, and joining them is
exactly where a path could sneak in. So:

    **The opener only ever receives a path the index produced.**

The request carries a name fragment, never a location. It is scoped by
``file_find.searchable``, resolved through the same ``FileIndex``, and the
resulting ``IndexedFile.path`` is what gets opened. There is no branch in which
caller text becomes a path, which is what stops "open my resume" from becoming
"open /etc/shadow in a text editor".

That invariant is a test (``test_the_opener_only_receives_paths_the_index_produced``),
not just a comment, because it is the one property whose loss would not be
visible in review.

Ambiguity
---------
When several files match, the most recently modified one is opened and the match
count is reported, rather than refusing. Refusing would make the common case -
three copies of ``resume.pdf`` in different folders - unusable, and this is a
MUTATING capability, so the user is confirming before anything happens and sees
the count while doing it.

``ambiguous`` is in evidence precisely so a confirmation prompt can say "3 files
matched; opening the newest" instead of silently picking.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.capabilities.file_find import (
    MAX_RESULTS,
    FileIndex,
    FilesystemIndex,
    extension_filter,
    searchable,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.security.process import open_with_default_handler

__all__ = [
    "FILE_OPEN",
    "FileOpenExecutor",
    "FileOpener",
    "OpenedFile",
    "SystemFileOpener",
]

FILE_OPEN = Capability(
    id="file.open",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure=(
        "Find a file by name in the folders you have told Saivio about and open "
        "it with whichever application your computer normally uses for it. "
        "Nothing is sent anywhere - it all stays on this machine."
    ),
    # Saivio starts the application; it cannot promise to close it, and cannot
    # control what the application does with the file once open.
    reversible=False,
)


@dataclass(frozen=True, slots=True)
class OpenedFile:
    """What an opener reports. ``handler`` is the command, not the application."""

    pid: int
    handler: str


class FileOpener(Protocol):
    """Opens a path with the platform's registered application.

    A seam for the same reason ``ProcessLauncher`` is one: the Capability
    Quality Standard executes every registered capability and asserts success,
    and doing that for real would open documents on the machine running the
    tests.

    Implementations receive a path, so the scope decision has already been made
    above them. An injected opener changes *how* a file is opened, never *which*
    files may be.
    """

    def open(self, path: Path) -> OpenedFile | None: ...


class SystemFileOpener:
    """The production opener: hand the path to the platform handler."""

    def open(self, path: Path) -> OpenedFile | None:
        opened = open_with_default_handler(path)
        if opened is None:
            return None
        pid, handler = opened
        return OpenedFile(pid=pid, handler=handler)


class FileOpenExecutor:
    """Finds one file by name and opens it."""

    def __init__(self, *, index: FileIndex | None = None, opener: FileOpener | None = None) -> None:
        self._index: FileIndex = index if index is not None else FilesystemIndex()
        self._opener: FileOpener = opener if opener is not None else SystemFileOpener()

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

        extension = extension_filter(request.parameters.get("extension"))
        try:
            matches = self._index.search(query, extension=extension, limit=MAX_RESULTS)
        except OSError as error:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail=type(error).__name__
            )

        if not matches:
            # R1. Nothing was opened, so this is not a success with an empty
            # result - unlike ``file.find``, where "searched and found nothing"
            # is a complete answer. Here the requested action did not happen.
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_found"
            )

        best = matches[0]
        try:
            # The only path handed to the opener, and it came from the index.
            opened = self._opener.open(Path(best.path))
        except OSError as error:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail=type(error).__name__
            )

        if opened is None:
            # No registered handler - a headless box with no xdg-open. The file
            # exists and was not opened, which is unavailable, never success.
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="no_handler"
            )

        return ExecutionResult.success(
            request.capability_id,
            {
                "name": best.name,
                "path": best.path,
                "extension": best.extension,
                "size_bytes": best.size_bytes,
                "modified_at": best.modified_at,
                "matches": len(matches),
                # So a confirmation prompt can say "3 matched; opening the
                # newest" rather than silently choosing.
                "ambiguous": len(matches) > 1,
                "pid": opened.pid,
                "handler": opened.handler,
                "opened_at": time.time(),
            },
        )
