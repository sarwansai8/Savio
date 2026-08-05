"""Where the audit log lives (ADR-003 §5).

The privacy argument is the load-bearing one. An audit log records what the user
did on their own machine; putting it on a synced path means it leaves the
machine by default, which contradicts VISION.md Principle 2. The SQLite history
on this project is a secondary reason, not the main one.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

__all__ = [
    "SYNC_MARKERS",
    "AuditLocationError",
    "assert_safe_log_dir",
    "default_log_dir",
    "default_log_path",
]

#: Directory names that indicate a cloud-sync client owns the path. Matched
#: case-insensitively against every path component.
SYNC_MARKERS: frozenset[str] = frozenset(
    {
        "onedrive",
        "dropbox",
        "google drive",
        "googledrive",
        "icloud",
        "icloud drive",
        "com~apple~clouddocs",
        "box",
        "nextcloud",
        "syncthing",
        "pcloud",
        "mega",
        "yandexdisk",
    }
)

#: Files that mark a directory as the project root. Used to refuse a log path
#: inside the working tree - the convenience change that would otherwise erode
#: the privacy guarantee during development (TESTPLAN F13).
_REPO_MARKERS = ("pyproject.toml", ".git")


class AuditLocationError(RuntimeError):
    """The requested audit location is not permitted."""


def default_log_dir() -> Path:
    """Per-user application data directory, outside any repository."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP")
        if not base:
            raise AuditLocationError("Neither LOCALAPPDATA nor TEMP is set.")
        return Path(base) / "Saivio" / "audit"

    xdg = os.environ.get("XDG_DATA_HOME")
    root = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return root / "saivio" / "audit"


def default_log_path(chain_id: str = "default") -> Path:
    return default_log_dir() / f"{chain_id}.jsonl"


def assert_safe_log_dir(directory: Path) -> None:
    """Refuse a synced path or one inside a repository.

    Raises rather than relocating. Silently moving the log would mean the caller
    believes it is writing somewhere it is not, and an audit trail nobody can
    find is worse than one that refused to start.
    """
    resolved = directory.expanduser().resolve()

    lowered = {part.lower() for part in resolved.parts}
    offending = sorted(lowered & SYNC_MARKERS)
    if offending:
        raise AuditLocationError(
            f"Refusing to write the audit log to a cloud-synced path "
            f"({', '.join(offending)}): the log would leave the machine. "
            f"See ADR-003 section 5."
        )

    for candidate in (resolved, *resolved.parents):
        if any((candidate / marker).exists() for marker in _REPO_MARKERS):
            raise AuditLocationError(
                f"Refusing to write the audit log inside a repository "
                f"({candidate}). See ADR-003 section 5."
            )
