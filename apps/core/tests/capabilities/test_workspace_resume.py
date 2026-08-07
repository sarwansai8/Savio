"""``workspace.resume`` — the capability that chooses for you.

Two things distinguish it from ``project.open`` and both are tested here:

* **no target is legitimate**, and recency decides;
* **a target that is not a name is still refused**, because "no target" being
  meaningful must not make "any target" acceptable.

And one thing it deliberately does not do: open the recent files. That is
asserted, because the tempting version of this capability opens ten programs
behind one confirmation.
"""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.file_find import IndexedFile
from saivio_core.capabilities.project_open import FilesystemProjectIndex, OpenedProject, Project
from saivio_core.capabilities.workspace_resume import (
    MAX_RECENT_FILES,
    WORKSPACE_RESUME,
    FilesystemRecentFiles,
    WorkspaceResumeExecutor,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.workflow.artifacts import ArtifactStore

CAPABILITY = WORKSPACE_RESUME.id


class _Opener:
    def __init__(self, pid: int = 8080) -> None:
        self.opened: list[Path] = []
        self._pid = pid

    def open(self, project: Path) -> OpenedProject:
        self.opened.append(project)
        return OpenedProject(pid=self._pid, editor="vscode")


class _NoEditor:
    def open(self, project: Path) -> OpenedProject | None:
        return None


class _Exploding:
    def open(self, project: Path) -> OpenedProject | None:
        raise PermissionError("/secret denied")


class _EmptyProjects:
    @property
    def roots(self) -> tuple[Path, ...]:
        return ()

    def search(self, query: str, *, limit: int) -> list[Project]:
        raise AssertionError("must not search when there are no roots")


class _BrokenRecent:
    def recent(self, project: Path, limit: int) -> list[IndexedFile]:
        raise OSError("disk")


def _project(root: Path, name: str, *, age_seconds: float = 0.0) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ".git").mkdir(exist_ok=True)
    if age_seconds:
        stamp = time.time() - age_seconds
        os.utime(directory, (stamp, stamp))
    return directory


def _file(path: Path, *, age_seconds: float = 0.0) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    if age_seconds:
        stamp = time.time() - age_seconds
        os.utime(path, (stamp, stamp))
    return path


def _run(
    target: str | None,
    projects: object,
    opener: object,
    *,
    recent: object | None = None,
    parameters: dict[str, object] | None = None,
) -> ExecutionResult:
    executor = WorkspaceResumeExecutor(
        projects=projects,  # type: ignore[arg-type]
        opener=opener,  # type: ignore[arg-type]
        recent=recent,  # type: ignore[arg-type]
    )
    return asyncio.run(
        executor.run(ExecutionRequest(CAPABILITY, target=target, parameters=parameters or {}))
    )


# --- the declaration ------------------------------------------------------


def test_it_is_mutating_and_needs_confirmation() -> None:
    assert WORKSPACE_RESUME.tier is RiskTier.MUTATING
    assert WORKSPACE_RESUME.needs_confirmation
    assert not WORKSPACE_RESUME.reversible


def test_it_declares_no_egress() -> None:
    assert WORKSPACE_RESUME.egress is EgressClass.NONE


def test_voice_can_never_resume_a_workspace() -> None:
    from saivio_core.authz import CallerClass, GrantStore, authorize

    grants = GrantStore()
    grants.grant(WORKSPACE_RESUME)
    assert not authorize(WORKSPACE_RESUME, caller=CallerClass.VOICE, grants=grants).allowed


# --- choosing without being told ------------------------------------------


@pytest.mark.parametrize("target", [None, "", "   "])
def test_no_target_resumes_the_most_recent_project(target: str | None, tmp_path: Path) -> None:
    """The point of the capability. "Resume my work" names nothing."""
    _project(tmp_path, "old-thing", age_seconds=604_800)
    newest = _project(tmp_path, "current-thing")
    opener = _Opener()

    result = _run(target, FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["project"] == "current-thing"
    assert result.data["chosen_by"] == "recency"
    assert opener.opened == [newest]


def test_a_name_narrows_the_choice(tmp_path: Path) -> None:
    """ "Resume my Saivio work" - still recency, within the named subset."""
    _project(tmp_path, "unrelated")
    wanted = _project(tmp_path, "saivio", age_seconds=3_600)
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["project"] == "saivio"
    assert result.data["chosen_by"] == "name"
    assert opener.opened == [wanted]


@pytest.mark.parametrize(
    "target",
    [
        "/etc",
        "../../etc",
        "..",
        r"C:\Users\someone",
        "//server/share",
        "sub/dir",
        "x" * 129,
        "sai\nvio",
        "saivio\x00",
    ],
)
def test_a_target_that_is_not_a_name_is_still_refused(target: str, tmp_path: Path) -> None:
    """ "No target" being meaningful must not make "any target" acceptable."""
    _project(tmp_path, "saivio")
    opener = _Opener()

    result = _run(target, FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"
    assert opener.opened == []


# --- what it refuses to do ------------------------------------------------


def test_it_opens_the_project_and_nothing_else(tmp_path: Path) -> None:
    """**The** restraint test.

    Opening the recent files would be ten mutating actions behind one
    confirmation. The user consented to "resume my work", not to ten unnamed
    programs handling ten unnamed documents.
    """
    project = _project(tmp_path, "saivio")
    for index in range(5):
        _file(project / f"module{index}.py")
    opener = _Opener()

    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["recent_files"] == 5
    # One open: the project. Not one per file.
    assert opener.opened == [project]


# --- reporting ------------------------------------------------------------


def test_it_reports_the_most_recently_touched_file(tmp_path: Path) -> None:
    """What a summary layer turns into "you were editing planner.py"."""
    project = _project(tmp_path, "saivio")
    _file(project / "old.py", age_seconds=86_400)
    _file(project / "planner.py")
    opener = _Opener()

    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["last_file"] == "planner.py"
    assert result.data["last_file_at"] is not None


def test_recent_files_are_capped(tmp_path: Path) -> None:
    project = _project(tmp_path, "saivio")
    for index in range(MAX_RECENT_FILES + 5):
        _file(project / f"file{index}.py")

    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), _Opener())

    assert result.data is not None
    assert result.data["recent_files"] == MAX_RECENT_FILES


def test_the_recent_file_list_goes_to_the_artifact_store(tmp_path: Path) -> None:
    project = _project(tmp_path, "saivio")
    _file(project / "planner.py")
    _file(project / "engine.py")
    store = ArtifactStore()

    _run(
        None, FilesystemProjectIndex(roots=(tmp_path,)), _Opener(), parameters={"artifacts": store}
    )

    listed = store.get("workspace.recent_files")
    assert isinstance(listed, list)
    assert {item["name"] for item in listed} == {"planner.py", "engine.py"}


def test_a_project_with_no_files_still_resumes(tmp_path: Path) -> None:
    """An empty repository is a legitimate thing to reopen."""
    _project(tmp_path, "saivio")
    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), _Opener())

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["recent_files"] == 0
    assert result.data["last_file"] is None
    assert result.data["last_file_at"] is None


def test_nothing_is_published_when_there_are_no_recent_files(tmp_path: Path) -> None:
    _project(tmp_path, "saivio")
    store = ArtifactStore()
    _run(
        None, FilesystemProjectIndex(roots=(tmp_path,)), _Opener(), parameters={"artifacts": store}
    )
    assert store.names == frozenset()


def test_a_failed_file_listing_does_not_fail_the_resume(tmp_path: Path) -> None:
    """The project is open. Degrading the report is right; failing the whole
    operation would undo nothing and report a success as a failure."""
    project = _project(tmp_path, "saivio")
    opener = _Opener()

    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), opener, recent=_BrokenRecent())

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["recent_files"] == 0
    assert opener.opened == [project]


# --- R1 -------------------------------------------------------------------


def test_no_indexed_locations_is_unavailable() -> None:
    result = _run(None, _EmptyProjects(), _Opener())
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_indexed_locations"


def test_no_project_found_is_unavailable_not_a_success(tmp_path: Path) -> None:
    """Nothing was resumed, so this is not a success with an empty result."""
    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), _Opener())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_project_found"
    assert result.data is None


def test_a_missing_editor_is_unavailable_never_success(tmp_path: Path) -> None:
    _project(tmp_path, "saivio")
    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), _NoEditor())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "editor_not_installed"
    assert result.data is None


def test_an_open_failure_is_a_category_never_a_system_message(tmp_path: Path) -> None:
    _project(tmp_path, "saivio")
    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), _Exploding())

    assert result.status is ExecutionStatus.FAILED
    assert result.detail == "PermissionError"
    assert result.data is None


def test_an_index_failure_never_opens_anything(tmp_path: Path) -> None:
    class _Broken:
        @property
        def roots(self) -> tuple[Path, ...]:
            return (tmp_path,)

        def search(self, query: str, *, limit: int) -> list[Project]:
            raise OSError("disk")

    opener = _Opener()
    result = _run(None, _Broken(), opener)

    assert result.status is ExecutionStatus.FAILED
    assert opener.opened == []


# --- evidence and the recent-files reader ---------------------------------


def test_evidence_is_scalars_only(tmp_path: Path) -> None:
    project = _project(tmp_path, "saivio")
    _file(project / "planner.py")
    result = _run(None, FilesystemProjectIndex(roots=(tmp_path,)), _Opener())

    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


def test_the_recent_files_reader_returns_newest_first(tmp_path: Path) -> None:
    project = _project(tmp_path, "saivio")
    _file(project / "old.py", age_seconds=86_400)
    _file(project / "new.py")

    found = FilesystemRecentFiles().recent(project, MAX_RECENT_FILES)

    assert [item.name for item in found] == ["new.py", "old.py"]


def test_the_recent_files_reader_inherits_the_pruning_rules(tmp_path: Path) -> None:
    """It is the file index with a different root, so .git and node_modules are
    skipped without this module restating the rule."""
    project = _project(tmp_path, "saivio")
    _file(project / "node_modules" / "vendored.js")
    _file(project / "real.py")

    found = FilesystemRecentFiles().recent(project, MAX_RECENT_FILES)

    assert [item.name for item in found] == ["real.py"]
