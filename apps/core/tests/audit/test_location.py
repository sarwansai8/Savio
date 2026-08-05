"""Storage location — TESTPLAN F13 (ADR-003 §5).

The privacy property: an audit log on a synced path leaves the machine by
default. This is the test that stops someone redirecting the log into the project
directory for convenience during development and quietly eroding it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from saivio_core.audit import (
    AuditLocationError,
    AuditLog,
    assert_safe_log_dir,
    default_log_dir,
    default_log_path,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


# --- the default is outside the repository and outside sync ----------------


def test_default_dir_is_not_inside_the_repository() -> None:
    resolved = default_log_dir().expanduser()
    assert REPO_ROOT not in resolved.parents
    assert resolved != REPO_ROOT


def test_default_dir_is_not_on_a_synced_path() -> None:
    parts = {part.lower() for part in default_log_dir().parts}
    assert "onedrive" not in parts
    assert "dropbox" not in parts


def test_default_dir_is_accepted_by_its_own_guard() -> None:
    """The default must satisfy the rule it is checked against, or the sidecar
    refuses to start on a clean machine."""
    assert_safe_log_dir(default_log_dir())


def test_default_path_is_a_jsonl_file_named_for_the_chain() -> None:
    assert default_log_path("security").name == "security.jsonl"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows layout")
def test_windows_default_is_under_localappdata() -> None:  # pragma: no cover
    assert "Saivio" in default_log_dir().parts


# --- refusals --------------------------------------------------------------


def test_repository_path_is_refused() -> None:
    with pytest.raises(AuditLocationError, match="inside a repository"):
        assert_safe_log_dir(REPO_ROOT / "audit")


def test_path_inside_the_source_tree_is_refused() -> None:
    with pytest.raises(AuditLocationError, match="inside a repository"):
        assert_safe_log_dir(REPO_ROOT / "src" / "saivio_core" / "logs")


@pytest.mark.parametrize(
    "marker",
    ["OneDrive", "Dropbox", "Google Drive", "iCloud", "Nextcloud", "Box"],
)
def test_synced_paths_are_refused(tmp_path: Path, marker: str) -> None:
    with pytest.raises(AuditLocationError, match="cloud-synced"):
        assert_safe_log_dir(tmp_path / marker / "Saivio" / "audit")


def test_sync_marker_matching_is_case_insensitive(tmp_path: Path) -> None:
    with pytest.raises(AuditLocationError, match="cloud-synced"):
        assert_safe_log_dir(tmp_path / "onedrive" / "audit")


def test_marker_anywhere_in_the_path_is_refused(tmp_path: Path) -> None:
    """Depth does not make it safe: the sync client owns the whole subtree."""
    with pytest.raises(AuditLocationError, match="cloud-synced"):
        assert_safe_log_dir(tmp_path / "Users" / "sai" / "OneDrive" / "a" / "b" / "c")


def test_a_plain_temporary_path_is_accepted(tmp_path: Path) -> None:
    assert_safe_log_dir(tmp_path / "audit")


# --- the log itself enforces it -------------------------------------------


def test_audit_log_refuses_a_repository_path() -> None:
    with pytest.raises(AuditLocationError):
        AuditLog(REPO_ROOT / "audit.jsonl")


def test_audit_log_refuses_a_synced_path(tmp_path: Path) -> None:
    with pytest.raises(AuditLocationError):
        AuditLog(tmp_path / "OneDrive" / "audit.jsonl")


def test_the_escape_hatch_is_not_configurable() -> None:
    """`allow_unsafe_location` exists for tests writing to tmp_path. It must not
    be reachable from configuration, or F13 becomes a setting."""
    import inspect

    source = inspect.getsource(AuditLog)
    assert "allow_unsafe_location" in source
    assert "environ" not in source, "location guard must not read the environment"
