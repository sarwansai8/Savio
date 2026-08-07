"""``file.open`` — the composition of a scoped search and a mutating action.

Joining ``file.find`` to a launch is exactly where a path could sneak in, so the
load-bearing test in this module is
``test_the_opener_only_receives_paths_the_index_produced``. Everything else here
is ordinary; that one is the security property.

No document is ever opened: the opener is injected.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.file_find import FilesystemIndex, IndexedFile
from saivio_core.capabilities.file_open import (
    FILE_OPEN,
    FileOpenExecutor,
    OpenedFile,
    SystemFileOpener,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.security.process import open_with_default_handler
from saivio_core.security.token import TOKEN_ENV_VAR

CAPABILITY = FILE_OPEN.id


class _Opener:
    """Records what it was asked to open. Opens nothing."""

    def __init__(self, pid: int = 5150, handler: str = "xdg-open") -> None:
        self.opened: list[Path] = []
        self._pid = pid
        self._handler = handler

    def open(self, path: Path) -> OpenedFile:
        self.opened.append(path)
        return OpenedFile(pid=self._pid, handler=self._handler)


class _NoHandler:
    def __init__(self) -> None:
        self.opened: list[Path] = []

    def open(self, path: Path) -> OpenedFile | None:
        self.opened.append(path)
        return None


class _Exploding:
    def __init__(self, error: OSError) -> None:
        self._error = error

    def open(self, path: Path) -> OpenedFile | None:
        raise self._error


class _EmptyIndex:
    @property
    def roots(self) -> tuple[Path, ...]:
        return ()

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
        raise AssertionError("must not search when there are no roots")


class _HostileIndex:
    """An index that returns a path outside any root.

    Not a realistic ``FilesystemIndex`` result - it exists to prove where the
    trust boundary is. The opener receives whatever the index returned, so the
    index is trusted and the *caller* is not.
    """

    def __init__(self, path: str) -> None:
        self._path = path

    @property
    def roots(self) -> tuple[Path, ...]:
        return (Path("/indexed"),)

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
        return [
            IndexedFile(
                name=Path(self._path).name,
                path=self._path,
                extension="",
                size_bytes=0,
                modified_at=0.0,
            )
        ]


def _write(path: Path, *, age_seconds: float = 0.0) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    if age_seconds:
        import os

        stamp = time.time() - age_seconds
        os.utime(path, (stamp, stamp))
    return path


def _run(
    target: str | None,
    index: object,
    opener: object,
    *,
    parameters: dict[str, object] | None = None,
) -> ExecutionResult:
    executor = FileOpenExecutor(index=index, opener=opener)  # type: ignore[arg-type]
    return asyncio.run(
        executor.run(ExecutionRequest(CAPABILITY, target=target, parameters=parameters or {}))
    )


# --- the declaration ------------------------------------------------------


def test_it_is_mutating_and_needs_confirmation() -> None:
    """It starts a program. Saivio cannot promise to close it again."""
    assert FILE_OPEN.tier is RiskTier.MUTATING
    assert FILE_OPEN.needs_confirmation
    assert not FILE_OPEN.reversible


def test_it_declares_no_egress() -> None:
    assert FILE_OPEN.egress is EgressClass.NONE


def test_voice_can_never_open_a_file() -> None:
    from saivio_core.authz import CallerClass, GrantStore, authorize

    grants = GrantStore()
    grants.grant(FILE_OPEN)
    decision = authorize(FILE_OPEN, caller=CallerClass.VOICE, grants=grants)
    assert not decision.allowed


# --- the security property ------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "/etc/passwd",
        "/etc/shadow",
        "../../etc/passwd",
        "..",
        r"C:\Windows\System32\config\SAM",
        r"..\..\Windows",
        "//server/share/secrets",
        "sub/dir",
        "",
        "   ",
        "x" * 129,
        "resume\x00.pdf",
        "resume\n.pdf",
    ],
)
def test_a_target_that_addresses_a_location_never_reaches_the_opener(
    target: str, tmp_path: Path
) -> None:
    _write(tmp_path / "resume.pdf")
    opener = _Opener()
    result = _run(target, FilesystemIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"
    assert opener.opened == []


def test_the_opener_only_receives_paths_the_index_produced(tmp_path: Path) -> None:
    """**The** invariant of this capability.

    Whatever the caller writes, the opener receives an ``IndexedFile.path``.
    This is the test that fails if someone 'simplifies' the executor to pass the
    target through when it happens to look like a filename.
    """
    target = _write(tmp_path / "resume.pdf")
    opener = _Opener()

    _run("resume.pdf", FilesystemIndex(roots=(tmp_path,)), opener)

    assert opener.opened == [target]
    assert opener.opened[0].is_absolute()


def test_a_caller_cannot_choose_the_file_by_naming_it_exactly(tmp_path: Path) -> None:
    """Naming a file that exists outside the roots finds nothing, rather than
    opening it. The roots decide, not the precision of the query."""
    outside = _write(tmp_path / "outside" / "secrets.txt")
    root = tmp_path / "root"
    root.mkdir()
    opener = _Opener()

    result = _run("secrets.txt", FilesystemIndex(roots=(root,)), opener)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_found"
    assert opener.opened == []
    assert outside.exists()


# --- R1 -------------------------------------------------------------------


def test_no_indexed_locations_is_unavailable() -> None:
    result = _run("resume", _EmptyIndex(), _Opener())
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_indexed_locations"


def test_a_file_that_is_not_found_is_unavailable_not_a_success(tmp_path: Path) -> None:
    """Unlike file.find, where "searched and found nothing" is a complete
    answer. Here the requested action did not happen."""
    _write(tmp_path / "unrelated.txt")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)), _Opener())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_found"
    assert result.data is None


def test_no_registered_handler_is_unavailable_never_success(tmp_path: Path) -> None:
    """A headless box with no xdg-open. The file exists and was not opened."""
    _write(tmp_path / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)), _NoHandler())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_handler"
    assert result.data is None


def test_an_open_failure_is_a_category_never_a_system_message(tmp_path: Path) -> None:
    """R8: an OSError carries a path and a locale-specific string."""
    _write(tmp_path / "resume.pdf")
    result = _run(
        "resume",
        FilesystemIndex(roots=(tmp_path,)),
        _Exploding(PermissionError("/secret denied")),
    )

    assert result.status is ExecutionStatus.FAILED
    assert result.detail == "PermissionError"
    assert result.data is None


def test_an_index_failure_never_opens_anything(tmp_path: Path) -> None:
    class _Broken:
        @property
        def roots(self) -> tuple[Path, ...]:
            return (tmp_path,)

        def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
            raise OSError("disk")

    opener = _Opener()
    result = _run("resume", _Broken(), opener)

    assert result.status is ExecutionStatus.FAILED
    assert opener.opened == []


# --- opening --------------------------------------------------------------


def test_it_opens_the_match_and_reports_it(tmp_path: Path) -> None:
    target = _write(tmp_path / "My Resume.pdf")
    opener = _Opener(pid=9001, handler="xdg-open")

    result = _run("resume", FilesystemIndex(roots=(tmp_path,)), opener)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["path"] == str(target)
    assert result.data["name"] == "My Resume.pdf"
    assert result.data["extension"] == "pdf"
    assert result.data["pid"] == 9001
    assert result.data["handler"] == "xdg-open"
    assert result.data["matches"] == 1
    assert result.data["ambiguous"] is False
    assert opener.opened == [target]


def test_the_newest_of_several_matches_is_opened_and_flagged_ambiguous(
    tmp_path: Path,
) -> None:
    """Three copies of resume.pdf is the common case, not an error. The count is
    reported so a confirmation prompt can say which one it will open."""
    _write(tmp_path / "old" / "resume.pdf", age_seconds=86_400)
    newest = _write(tmp_path / "new" / "resume.pdf")
    opener = _Opener()

    result = _run("resume", FilesystemIndex(roots=(tmp_path,)), opener)

    assert result.data is not None
    assert result.data["matches"] == 2
    assert result.data["ambiguous"] is True
    assert opener.opened == [newest]


def test_an_extension_filter_narrows_what_is_opened(tmp_path: Path) -> None:
    _write(tmp_path / "report.txt")
    wanted = _write(tmp_path / "report.pdf")
    opener = _Opener()

    result = _run(
        "report",
        FilesystemIndex(roots=(tmp_path,)),
        opener,
        parameters={"extension": "pdf"},
    )

    assert result.data is not None
    assert result.data["matches"] == 1
    assert opener.opened == [wanted]


def test_evidence_is_scalars_only(tmp_path: Path) -> None:
    _write(tmp_path / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)), _Opener())

    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


def test_a_hostile_index_result_is_still_what_gets_opened() -> None:
    """Documents where the trust boundary sits: the index is trusted, the caller
    is not. If a future FileIndex could be influenced, that index is the thing
    to scrutinise - this capability will faithfully open what it returns."""
    opener = _Opener()
    result = _run("anything", _HostileIndex("/etc/passwd"), opener)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert opener.opened == [Path("/etc/passwd")]


# --- the production opener ------------------------------------------------


def test_the_system_opener_reports_none_when_no_handler_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "saivio_core.capabilities.file_open.open_with_default_handler", lambda _p: None
    )
    assert SystemFileOpener().open(tmp_path / "x") is None


def test_the_system_opener_passes_the_handler_result_through(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "saivio_core.capabilities.file_open.open_with_default_handler",
        lambda _p: (321, "open"),
    )
    assert SystemFileOpener().open(tmp_path / "x") == OpenedFile(pid=321, handler="open")


# --- the security primitive -----------------------------------------------


def test_the_handler_primitive_reports_none_when_nothing_is_registered(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A headless box. None is unavailable, and the caller must not read it as
    success - which is what test_no_registered_handler_is_unavailable checks."""
    monkeypatch.setattr("saivio_core.security.process.shutil.which", lambda _c: None)
    assert open_with_default_handler(tmp_path / "x.pdf") is None


@pytest.mark.parametrize(
    ("platform", "expected"),
    [("win32", "explorer.exe"), ("darwin", "open"), ("linux", "xdg-open"), ("freebsd", "xdg-open")],
)
def test_the_handler_primitive_picks_the_platform_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform: str, expected: str
) -> None:
    seen: list[list[str]] = []

    class _Process:
        pid = 4242

    def _popen(argv: list[str], **_kwargs: object) -> _Process:
        seen.append(argv)
        return _Process()

    monkeypatch.setattr("saivio_core.security.process.sys.platform", platform)
    monkeypatch.setattr("saivio_core.security.process.shutil.which", lambda c: f"/usr/bin/{c}")
    monkeypatch.setattr("saivio_core.security.process.subprocess.Popen", _popen)

    target = tmp_path / "report.pdf"
    result = open_with_default_handler(target)

    assert result == (4242, expected)
    assert seen == [[f"/usr/bin/{expected}", str(target)]]


def test_the_handler_primitive_passes_the_path_as_one_argument(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A filename containing a metacharacter is one argument, never a command
    line. shell=False is what makes passing an argument safe at all."""
    seen: list[list[str]] = []
    used: dict[str, object] = {}

    class _Process:
        pid = 1

    def _popen(argv: list[str], **kwargs: object) -> _Process:
        seen.append(argv)
        used.update(kwargs)
        return _Process()

    monkeypatch.setattr("saivio_core.security.process.shutil.which", lambda c: f"/usr/bin/{c}")
    monkeypatch.setattr("saivio_core.security.process.subprocess.Popen", _popen)

    hostile = tmp_path / "report; rm -rf ~.pdf"
    open_with_default_handler(hostile)

    assert seen[0][1] == str(hostile)
    assert len(seen[0]) == 2
    assert used["shell"] is False


def test_the_handler_primitive_does_not_leak_the_session_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The opened document's application must not inherit the credential."""
    used: dict[str, object] = {}

    class _Process:
        pid = 1

    def _popen(argv: list[str], **kwargs: object) -> _Process:
        used.update(kwargs)
        return _Process()

    monkeypatch.setattr("saivio_core.security.process.shutil.which", lambda c: f"/usr/bin/{c}")
    monkeypatch.setattr("saivio_core.security.process.subprocess.Popen", _popen)

    open_with_default_handler(tmp_path / "x.pdf")

    environment = used["env"]
    assert isinstance(environment, dict)
    assert TOKEN_ENV_VAR not in environment
