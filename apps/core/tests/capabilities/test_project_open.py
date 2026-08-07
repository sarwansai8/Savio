"""``project.open`` — two system-produced inputs instead of one.

``file.open`` had to keep caller text out of a path. This has to keep it out of
a path *and* an executable, so the load-bearing test is
``test_neither_the_editor_nor_the_path_comes_from_the_caller``.

No editor is ever started: the opener is injected.
"""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.project_open import (
    DEFAULT_EDITOR,
    PROJECT_MARKERS,
    PROJECT_OPEN,
    FilesystemProjectIndex,
    OpenedProject,
    Project,
    ProjectOpenExecutor,
    SystemProjectOpener,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

CAPABILITY = PROJECT_OPEN.id


class _Opener:
    def __init__(self, pid: int = 7007, editor: str = "vscode") -> None:
        self.opened: list[Path] = []
        self._pid = pid
        self._editor = editor

    def open(self, project: Path) -> OpenedProject:
        self.opened.append(project)
        return OpenedProject(pid=self._pid, editor=self._editor)


class _NoEditor:
    def __init__(self) -> None:
        self.opened: list[Path] = []

    def open(self, project: Path) -> OpenedProject | None:
        self.opened.append(project)
        return None


class _Exploding:
    def open(self, project: Path) -> OpenedProject | None:
        raise PermissionError("/secret denied")


class _EmptyIndex:
    @property
    def roots(self) -> tuple[Path, ...]:
        return ()

    def search(self, query: str, *, limit: int) -> list[Project]:
        raise AssertionError("must not search when there are no roots")


def _project(root: Path, name: str, *, marker: str = ".git", age_seconds: float = 0.0) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    if marker == ".git":
        (directory / ".git").mkdir()
    else:
        (directory / marker).write_text("x")
    if age_seconds:
        stamp = time.time() - age_seconds
        os.utime(directory, (stamp, stamp))
    return directory


def _run(target: str | None, index: object, opener: object) -> ExecutionResult:
    executor = ProjectOpenExecutor(index=index, opener=opener)  # type: ignore[arg-type]
    return asyncio.run(executor.run(ExecutionRequest(CAPABILITY, target=target)))


# --- the declaration ------------------------------------------------------


def test_it_is_mutating_and_needs_confirmation() -> None:
    assert PROJECT_OPEN.tier is RiskTier.MUTATING
    assert PROJECT_OPEN.needs_confirmation
    assert not PROJECT_OPEN.reversible


def test_it_declares_no_egress() -> None:
    assert PROJECT_OPEN.egress is EgressClass.NONE


def test_voice_can_never_open_a_project() -> None:
    from saivio_core.authz import CallerClass, GrantStore, authorize

    grants = GrantStore()
    grants.grant(PROJECT_OPEN)
    assert not authorize(PROJECT_OPEN, caller=CallerClass.VOICE, grants=grants).allowed


# --- the security property ------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "/etc",
        "/home/someone/.ssh",
        "../../etc",
        "..",
        r"C:\Users\someone\Projects",
        "//server/share",
        "sub/dir",
        "",
        "   ",
        "x" * 129,
        "saivio\x00",
        "sai\nvio",
    ],
)
def test_a_target_that_addresses_a_location_never_reaches_the_opener(
    target: str, tmp_path: Path
) -> None:
    _project(tmp_path, "saivio")
    opener = _Opener()
    result = _run(target, FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"
    assert opener.opened == []


def test_neither_the_editor_nor_the_path_comes_from_the_caller(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """**The** invariant. ``spawn_with_path`` receives an executable from the
    application allowlist and a path from the scoped index; the caller supplied
    neither.

    This is the test that fails if someone routes a caller string into either
    half of the command.
    """
    project = _project(tmp_path, "saivio")
    launched: list[tuple[Path, Path]] = []

    monkeypatch.setattr(
        "saivio_core.capabilities.project_open.resolve_application",
        lambda name: Path("/usr/bin/code") if name == DEFAULT_EDITOR else None,
    )

    def _spawn(executable: Path, path: Path) -> int:
        launched.append((executable, path))
        return 99

    monkeypatch.setattr("saivio_core.capabilities.project_open.spawn_with_path", _spawn)

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), SystemProjectOpener())

    assert result.status is ExecutionStatus.SUCCEEDED
    assert launched == [(Path("/usr/bin/code"), project)]


def test_the_editor_is_resolved_through_the_application_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One table describes what Saivio may start. A second resolution path here
    would be a weaker way to launch a program."""
    asked: list[str] = []

    def _resolve(name: str) -> Path | None:
        asked.append(name)
        return None

    monkeypatch.setattr("saivio_core.capabilities.project_open.resolve_application", _resolve)
    assert SystemProjectOpener().open(Path("/projects/x")) is None
    assert asked == [DEFAULT_EDITOR]


def test_a_project_outside_the_roots_is_not_opened(tmp_path: Path) -> None:
    outside = _project(tmp_path / "elsewhere", "saivio")
    root = tmp_path / "root"
    root.mkdir()
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(root,)), opener)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_found"
    assert opener.opened == []
    assert outside.exists()


def test_a_symlinked_project_escaping_the_root_is_not_reported(tmp_path: Path) -> None:
    outside = _project(tmp_path / "elsewhere", "saivio")
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "saivio").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):  # pragma: no cover - platform dependent
        pytest.skip("symlinks unavailable on this platform")

    result = _run("saivio", FilesystemProjectIndex(roots=(root,)), _Opener())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_found"


# --- discovery ------------------------------------------------------------


@pytest.mark.parametrize("marker", PROJECT_MARKERS)
def test_every_declared_marker_identifies_a_project(marker: str, tmp_path: Path) -> None:
    _project(tmp_path, "saivio", marker=marker)
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["marker"] == marker


def test_a_directory_without_a_marker_is_not_a_project(tmp_path: Path) -> None:
    (tmp_path / "saivio").mkdir()
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_found"
    assert opener.opened == []


def test_a_nested_project_opens_as_the_outer_repository(tmp_path: Path) -> None:
    """A vendored sub-project is not what a user means by "my project"."""
    outer = _project(tmp_path, "saivio")
    _project(outer / "vendor", "saivio-inner", marker="package.json")
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["matches"] == 1
    assert opener.opened == [outer]


def test_the_most_recently_modified_project_wins(tmp_path: Path) -> None:
    """ "The project I was working on yesterday"."""
    _project(tmp_path / "archive", "saivio", age_seconds=604_800)
    newest = _project(tmp_path / "current", "saivio")
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["matches"] == 2
    assert result.data["ambiguous"] is True
    assert opener.opened == [newest]


def test_matching_is_case_insensitive(tmp_path: Path) -> None:
    _project(tmp_path, "Saivio-Core")
    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _Opener())
    assert result.status is ExecutionStatus.SUCCEEDED


def test_noise_directories_are_not_searched(tmp_path: Path) -> None:
    _project(tmp_path / "node_modules", "saivio", marker="package.json")
    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _Opener())
    assert result.status is ExecutionStatus.UNAVAILABLE


def test_project_roots_default_to_the_file_index_roots(monkeypatch: pytest.MonkeyPatch) -> None:
    """One notion of "the folders you told Saivio about", not two that drift."""
    monkeypatch.setattr(
        "saivio_core.capabilities.project_open.FilesystemIndex",
        lambda: type("_I", (), {"roots": (Path("/declared"),)})(),
    )
    assert FilesystemProjectIndex().roots == (Path("/declared"),)


def test_the_scan_is_bounded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("saivio_core.capabilities.project_open.MAX_DIRECTORIES_SCANNED", 2)
    for index in range(10):
        _project(tmp_path / f"group{index}", "saivio")

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _Opener())

    assert result.status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.UNAVAILABLE}


# --- R1 -------------------------------------------------------------------


def test_no_indexed_locations_is_unavailable() -> None:
    result = _run("saivio", _EmptyIndex(), _Opener())
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_indexed_locations"


def test_a_missing_editor_is_unavailable_never_success(tmp_path: Path) -> None:
    """The project exists and was not opened."""
    _project(tmp_path, "saivio")
    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _NoEditor())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "editor_not_installed"
    assert result.data is None


def test_an_open_failure_is_a_category_never_a_system_message(tmp_path: Path) -> None:
    _project(tmp_path, "saivio")
    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _Exploding())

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
    result = _run("saivio", _Broken(), opener)

    assert result.status is ExecutionStatus.FAILED
    assert opener.opened == []


# --- evidence -------------------------------------------------------------


def test_it_reports_the_declared_evidence(tmp_path: Path) -> None:
    project = _project(tmp_path, "saivio")
    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _Opener(pid=4242))

    assert result.data is not None
    assert result.data["project"] == "saivio"
    assert result.data["path"] == str(project)
    assert result.data["marker"] == ".git"
    assert result.data["editor"] == "vscode"
    assert result.data["pid"] == 4242
    assert result.data["matches"] == 1
    assert result.data["ambiguous"] is False


def test_a_trailing_newline_is_stripped_not_refused() -> None:
    """Surrounding whitespace is normalised; an *embedded* control character is
    refused. Worth pinning because the two look alike and only one is hostile."""
    from saivio_core.capabilities.file_find import searchable

    assert searchable("saivio\n") == "saivio"
    assert searchable("sai\nvio") is None


def test_a_project_path_that_is_not_a_directory_is_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Defensive: a race between the walk and the stat, or a marker sitting
    beside something that is no longer a directory."""
    from saivio_core.capabilities import project_open

    _project(tmp_path, "saivio")
    monkeypatch.setattr(Path, "is_dir", lambda _self: False)
    assert project_open._describe(tmp_path / "saivio", ".git", tmp_path) is None


def test_a_project_that_cannot_be_stat_ed_is_skipped(tmp_path: Path) -> None:
    from saivio_core.capabilities import project_open

    assert project_open._describe(tmp_path / "missing", ".git", tmp_path) is None


def test_a_directory_with_no_marker_reports_none(tmp_path: Path) -> None:
    from saivio_core.capabilities import project_open

    (tmp_path / "plain").mkdir()
    assert project_open._marker_in(tmp_path / "plain", [], []) is None


def test_evidence_is_scalars_only(tmp_path: Path) -> None:
    _project(tmp_path, "saivio")
    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), _Opener())

    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


def test_a_project_whose_name_does_not_match_is_skipped(tmp_path: Path) -> None:
    """Found as a project, rejected by the query. The walk still stops
    descending into it, which is why this branch exists separately."""
    _project(tmp_path, "saivio")
    _project(tmp_path, "unrelated")
    opener = _Opener()

    result = _run("saivio", FilesystemProjectIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["matches"] == 1
    assert result.data["project"] == "saivio"


def test_a_project_outside_its_root_is_refused_by_containment(tmp_path: Path) -> None:
    """The resolved-path check, exercised directly rather than through a
    symlink, so it holds on platforms where symlinks are unavailable."""
    from saivio_core.capabilities import project_open

    outside = _project(tmp_path / "elsewhere", "saivio")
    root = tmp_path / "root"
    root.mkdir()

    assert project_open._describe(outside, ".git", root) is None
