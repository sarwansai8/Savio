"""``file.find`` — locate a file by name within indexed locations.

``READ_ONLY`` + ``EgressClass.NONE``. Metadata only: a name, a path, a size and
a modification time. The file is never opened and its contents are never read,
which is what keeps this read-only rather than a content operation.

The scope is the security boundary
----------------------------------
A search capability that accepts a path is a filesystem oracle: point it at
``/etc``, ``C:\\Users\\someone-else`` or a network share and it reports what
exists. So the request carries a **name fragment**, never a location, and the
locations searched are declared - the same shape as ``app_launch``'s allowlist
and ``dns_resolve``'s scoping.

Anything with a path separator, a parent reference, or a control character is
refused before the index is touched. There is no "search everywhere" option,
because the first time one exists it becomes the only one anybody uses.

Symlinks are not followed. A link inside an indexed root pointing at ``/etc``
would otherwise re-open exactly the traversal the roots exist to prevent.

Why one match in evidence, and the rest in an artifact
------------------------------------------------------
Evidence is scalars-only (CQS), because it crosses a JSON boundary and reaches
logs. A result *list* cannot go there. ``dns.resolve`` hit this first and settled
it: structured data goes to the artifact store for the next capability to read,
and evidence carries the scalar summary a human acts on.

So evidence answers "which file did you mean?" with the best match plus how many
others there were - which is what "open my resume" needs - and a workflow that
wants all of them reads the ``files.matches`` artifact.

Ranking is *most recently modified first*, deliberately and not by relevance
score. A score would be a tuned constant with nothing to tune it against
(FUTURE-RESEARCH, measurement-gated), whereas recency is a fact the filesystem
already knows and is what "yesterday's PDF" means.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

__all__ = [
    "DEFAULT_ROOT_NAMES",
    "FILE_FIND",
    "MAX_RESULTS",
    "FileFindExecutor",
    "FileIndex",
    "FilesystemIndex",
    "IndexedFile",
    "extension_filter",
    "searchable",
]

FILE_FIND = Capability(
    id="file.find",
    tier=RiskTier.READ_ONLY,
    egress=EgressClass.NONE,
    disclosure=(
        "Look for a file by name in the folders you have told Saivio about. Only "
        "the file's name, size and date are read - never what is inside it - and "
        "nothing is sent anywhere; it all stays on this machine."
    ),
)

#: Folders searched when nothing else is configured, relative to the user's home.
#:
#: Deliberately not the home directory itself. Home contains credentials, SSH
#: keys, browser profiles and application state, and a search capability that
#: could enumerate them is a much larger thing than "find my resume".
DEFAULT_ROOT_NAMES = ("Documents", "Downloads", "Desktop", "Projects")

#: Bounds on one search. A user asking for "report" in a large Documents folder
#: should get an answer, not a walk of every file on the disk.
MAX_RESULTS = 50
MAX_FILES_SCANNED = 50_000
MAX_QUERY_LENGTH = 128
MAX_EXTENSION_LENGTH = 16

#: Directories never descended into. Version control and dependency trees are
#: enormous and are never what a user means by "find my file"; the dotted ones
#: hold application state and credentials.
SKIPPED_DIRECTORIES = frozenset(
    {".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
)


@dataclass(frozen=True, slots=True)
class IndexedFile:
    """One file's metadata. Never its contents."""

    name: str
    path: str
    extension: str
    size_bytes: int
    modified_at: float


def searchable(query: str) -> str | None:
    """The normalised query, or ``None`` if it is not one.

    Fail-closed, and refusing rather than sanitising. A query containing a
    separator is not a name fragment with a slash in it - it is somebody trying
    to address a location, and stripping the slash would answer a question that
    was never in scope.
    """
    candidate = query.strip()
    if not candidate or len(candidate) > MAX_QUERY_LENGTH:
        return None
    if any(character < " " or character == "\x7f" for character in candidate):
        return None
    if "/" in candidate or "\\" in candidate or "\x00" in candidate:
        return None
    if ".." in candidate:
        return None
    return candidate.lower()


def extension_filter(value: object) -> str | None:
    """A normalised extension filter, or ``None`` for "any"."""
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower().lstrip(".")
    if not candidate or len(candidate) > MAX_EXTENSION_LENGTH:
        return None
    if not candidate.isalnum():
        return None
    return candidate


class FileIndex(Protocol):
    """Where a search looks.

    A seam for the same reason ``ProcessLauncher`` is one: the Capability
    Quality Standard executes every registered capability and asserts success,
    and a filesystem-backed index would make that assertion depend on which
    folders happen to exist on the machine running the tests.

    The scope check sits *above* this protocol, so an injected index cannot
    widen what may be searched - only where the search is served from.
    """

    @property
    def roots(self) -> tuple[Path, ...]: ...

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]: ...


class FilesystemIndex:
    """The production index: walk the declared roots on demand.

    Walked per request rather than cached. A stale index answers confidently
    about files that have moved or been deleted, which is the third outcome
    state - the search succeeds and is wrong - and a persistent index is a
    component with its own invalidation story, not a detail of this capability.
    The cost is bounded by ``MAX_FILES_SCANNED``.
    """

    def __init__(self, roots: tuple[Path, ...] | None = None) -> None:
        self._roots = roots if roots is not None else _default_roots()

    @property
    def roots(self) -> tuple[Path, ...]:
        return self._roots

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
        found: list[IndexedFile] = []
        scanned = 0
        for root in self._roots:
            for directory, subdirectories, filenames in os.walk(root, followlinks=False):
                # Pruned in place: os.walk reads this list to decide where to go
                # next, so removing an entry stops the descent entirely.
                subdirectories[:] = [
                    name
                    for name in subdirectories
                    if name not in SKIPPED_DIRECTORIES and not name.startswith(".")
                ]
                for filename in filenames:
                    scanned += 1
                    if scanned > MAX_FILES_SCANNED:
                        return _ranked(found, limit)
                    if query not in filename.lower():
                        continue
                    candidate = Path(directory) / filename
                    indexed = _describe(candidate, root)
                    if indexed is None:
                        continue
                    if extension is not None and indexed.extension != extension:
                        continue
                    found.append(indexed)
        return _ranked(found, limit)


def _describe(candidate: Path, root: Path) -> IndexedFile | None:
    """Metadata for ``candidate``, or ``None`` if it must not be reported.

    The containment check is on the *resolved* path, so a symlink inside a root
    pointing outside it is refused rather than reported. ``os.walk`` is already
    told not to follow directory links; this closes the file-link case.
    """
    try:
        resolved = candidate.resolve()
        if not resolved.is_file():
            return None
        resolved.relative_to(root.resolve())
        stat = resolved.stat()
    except (OSError, ValueError):
        # ValueError: relative_to on a path outside the root. OSError: a broken
        # link, a permission denial, or a race with a file being removed. In
        # every case the answer is "not reportable", never a partial record.
        return None

    return IndexedFile(
        name=resolved.name,
        path=str(resolved),
        extension=resolved.suffix.lstrip(".").lower(),
        size_bytes=stat.st_size,
        modified_at=stat.st_mtime,
    )


def _ranked(found: list[IndexedFile], limit: int) -> list[IndexedFile]:
    """Most recently modified first. See the module docstring for why not a score."""
    return sorted(found, key=lambda item: item.modified_at, reverse=True)[:limit]


def _default_roots() -> tuple[Path, ...]:
    home = Path.home()
    return tuple(candidate for name in DEFAULT_ROOT_NAMES if (candidate := home / name).is_dir())


class FileFindExecutor:
    """Finds files by name within the indexed locations."""

    def __init__(self, *, index: FileIndex | None = None) -> None:
        self._index: FileIndex = index if index is not None else FilesystemIndex()

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        query = searchable(request.target or "")
        if query is None:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="out_of_scope"
            )

        if not self._index.roots:
            # R1. "No indexed locations" is not "no matching files": the second
            # would tell a user their resume does not exist, when in truth we
            # never had anywhere to look.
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

        store = request.parameters.get("artifacts")
        if store is not None and matches:
            # Structure for code, scalars for humans and logs - the split
            # ``dns.resolve`` established.
            store.put(
                "files.matches",
                [
                    {
                        "name": item.name,
                        "path": item.path,
                        "extension": item.extension,
                        "size_bytes": item.size_bytes,
                        "modified_at": item.modified_at,
                    }
                    for item in matches
                ],
            )

        best: IndexedFile | None = matches[0] if matches else None
        return ExecutionResult.success(
            request.capability_id,
            {
                # Always present, ``None`` when nothing matched, so a reader can
                # tell "searched, found nothing" from a key that vanished.
                "name": best.name if best else None,
                "path": best.path if best else None,
                "extension": best.extension if best else None,
                "size_bytes": best.size_bytes if best else None,
                "modified_at": best.modified_at if best else None,
                "matches": len(matches),
                "truncated": len(matches) >= MAX_RESULTS,
                "roots_searched": len(self._index.roots),
                "searched_at": time.time(),
            },
        )
