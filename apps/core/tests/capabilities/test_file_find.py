"""``file.find`` — search scoped to declared locations.

The load-bearing tests are the scope ones. A search capability that can be
pointed at a location is a filesystem oracle, so the question is not "does it
find my resume" but **"what does it refuse to look at"**.

The index is exercised for real against ``tmp_path``: unlike launching a
program, walking a temporary directory mutates nothing, so a stub would only
hide the part most likely to be wrong.
"""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.file_find import (
    FILE_FIND,
    MAX_RESULTS,
    SKIPPED_DIRECTORIES,
    FileFindExecutor,
    FilesystemIndex,
    IndexedFile,
    searchable,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.workflow.artifacts import ArtifactStore

CAPABILITY = FILE_FIND.id


class _EmptyIndex:
    """An index with no declared roots - nowhere to look."""

    @property
    def roots(self) -> tuple[Path, ...]:
        return ()

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
        raise AssertionError("must not search when there are no roots")


class _Exploding:
    def __init__(self, root: Path) -> None:
        self._root = root

    @property
    def roots(self) -> tuple[Path, ...]:
        return (self._root,)

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
        raise PermissionError("/secret/path denied")


def _write(path: Path, *, content: str = "x", age_seconds: float = 0.0) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    if age_seconds:
        stamp = time.time() - age_seconds
        os.utime(path, (stamp, stamp))
    return path


def _run(
    target: str | None,
    index: object,
    *,
    parameters: dict[str, object] | None = None,
) -> ExecutionResult:
    executor = FileFindExecutor(index=index)  # type: ignore[arg-type]
    return asyncio.run(
        executor.run(ExecutionRequest(CAPABILITY, target=target, parameters=parameters or {}))
    )


# --- the declaration ------------------------------------------------------


def test_it_is_read_only_with_no_egress() -> None:
    """Metadata only, never contents, never off the machine."""
    assert FILE_FIND.tier is RiskTier.READ_ONLY
    assert FILE_FIND.egress is EgressClass.NONE


def test_it_needs_no_confirmation() -> None:
    """Reading a directory listing is not a mutating act."""
    assert not FILE_FIND.needs_confirmation


# --- scope: what the query may be ----------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        # Locations, not name fragments. This is the whole boundary.
        "/etc/passwd",
        "/etc",
        "../../etc/passwd",
        "..",
        "../secrets",
        r"C:\Users\someone\Desktop",
        r"..\..\Windows",
        "//server/share",
        "sub/dir",
        # Not a query at all.
        "",
        "   ",
        "x" * 129,
        # Control characters, refused rather than stripped.
        "resume\x00.pdf",
        "resume\n.pdf",
        "resume\x7f",
    ],
)
def test_a_query_that_addresses_a_location_is_refused(target: str, tmp_path: Path) -> None:
    _write(tmp_path / "resume.pdf")
    result = _run(target, FilesystemIndex(roots=(tmp_path,)))

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"
    assert result.data is None


def test_a_missing_target_is_refused() -> None:
    result = _run(None, _EmptyIndex())
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"


def test_an_ordinary_name_fragment_is_accepted() -> None:
    assert searchable("  Resume.PDF  ") == "resume.pdf"
    assert searchable("report") == "report"


# --- R1: nowhere to look is not "nothing found" ---------------------------


def test_no_indexed_locations_is_unavailable_not_an_empty_result() -> None:
    """The R1 case for search. Reporting "no matches" when there was nowhere to
    look would tell a user their file does not exist."""
    result = _run("resume", _EmptyIndex())

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_indexed_locations"
    assert result.data is None


def test_a_search_that_finds_nothing_still_succeeds(tmp_path: Path) -> None:
    """Distinct from the above: we looked, and there was nothing."""
    _write(tmp_path / "unrelated.txt")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["matches"] == 0
    assert result.data["path"] is None
    assert result.data["name"] is None


def test_an_index_failure_is_a_category_never_a_system_message(tmp_path: Path) -> None:
    """R8: an OSError carries a path and a locale-specific string."""
    result = _run("resume", _Exploding(tmp_path))

    assert result.status is ExecutionStatus.FAILED
    assert result.detail == "PermissionError"
    assert result.data is None


# --- finding --------------------------------------------------------------


def test_it_finds_a_file_by_name_fragment(tmp_path: Path) -> None:
    target = _write(tmp_path / "My Resume 2026.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["matches"] == 1
    assert result.data["path"] == str(target)
    assert result.data["name"] == "My Resume 2026.pdf"
    assert result.data["extension"] == "pdf"
    assert result.data["size_bytes"] == 1


def test_matching_is_case_insensitive(tmp_path: Path) -> None:
    _write(tmp_path / "RESUME.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.data is not None
    assert result.data["matches"] == 1


def test_it_searches_subdirectories(tmp_path: Path) -> None:
    target = _write(tmp_path / "work" / "applications" / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.data is not None
    assert result.data["path"] == str(target)


def test_duplicate_names_are_all_counted_and_the_newest_wins(tmp_path: Path) -> None:
    """ "Open my resume" means the one I touched last, not an arbitrary one."""
    _write(tmp_path / "old" / "resume.pdf", age_seconds=86_400)
    newest = _write(tmp_path / "new" / "resume.pdf")
    _write(tmp_path / "older" / "resume.pdf", age_seconds=172_800)

    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))

    assert result.data is not None
    assert result.data["matches"] == 3
    assert result.data["path"] == str(newest)


def test_extension_filtering(tmp_path: Path) -> None:
    _write(tmp_path / "report.txt")
    wanted = _write(tmp_path / "report.pdf")

    result = _run("report", FilesystemIndex(roots=(tmp_path,)), parameters={"extension": "pdf"})

    assert result.data is not None
    assert result.data["matches"] == 1
    assert result.data["path"] == str(wanted)


@pytest.mark.parametrize("supplied", [".PDF", "pdf", "  PDF "])
def test_an_extension_filter_is_normalised(supplied: str, tmp_path: Path) -> None:
    _write(tmp_path / "report.txt")
    _write(tmp_path / "report.pdf")
    result = _run("report", FilesystemIndex(roots=(tmp_path,)), parameters={"extension": supplied})
    assert result.data is not None
    assert result.data["matches"] == 1


@pytest.mark.parametrize("supplied", [None, 42, "", "   ", "not alnum!", "x" * 17, ["pdf"]])
def test_an_unusable_extension_filter_means_any_rather_than_none(
    supplied: object, tmp_path: Path
) -> None:
    """Refusing to filter is safe; silently matching nothing would look like the
    file is missing."""
    _write(tmp_path / "report.txt")
    _write(tmp_path / "report.pdf")
    result = _run("report", FilesystemIndex(roots=(tmp_path,)), parameters={"extension": supplied})
    assert result.data is not None
    assert result.data["matches"] == 2


def test_results_are_capped_and_the_cap_is_reported(tmp_path: Path) -> None:
    for index in range(MAX_RESULTS + 10):
        _write(tmp_path / f"report-{index}.txt")

    result = _run("report", FilesystemIndex(roots=(tmp_path,)))

    assert result.data is not None
    assert result.data["matches"] == MAX_RESULTS
    assert result.data["truncated"] is True


def test_multiple_roots_are_all_searched(tmp_path: Path) -> None:
    first = tmp_path / "Documents"
    second = tmp_path / "Downloads"
    _write(first / "unrelated.txt")
    target = _write(second / "resume.pdf")

    result = _run("resume", FilesystemIndex(roots=(first, second)))

    assert result.data is not None
    assert result.data["path"] == str(target)
    assert result.data["roots_searched"] == 2


# --- scope: what the index refuses to report ------------------------------


def test_a_symlink_escaping_the_root_is_not_reported(tmp_path: Path) -> None:
    """The traversal the roots exist to prevent, arriving by another door."""
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = _write(outside / "resume.pdf", content="secret")

    root = tmp_path / "root"
    root.mkdir()
    link = root / "resume.pdf"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):  # pragma: no cover - platform dependent
        pytest.skip("symlinks unavailable on this platform")

    result = _run("resume", FilesystemIndex(roots=(root,)))

    assert result.data is not None
    assert result.data["matches"] == 0


@pytest.mark.parametrize("skipped", sorted(SKIPPED_DIRECTORIES))
def test_noise_directories_are_never_descended_into(skipped: str, tmp_path: Path) -> None:
    _write(tmp_path / skipped / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.data is not None
    assert result.data["matches"] == 0


def test_hidden_directories_are_skipped(tmp_path: Path) -> None:
    """Application state and credentials live in dotted directories."""
    _write(tmp_path / ".ssh" / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.data is not None
    assert result.data["matches"] == 0


def test_a_directory_whose_name_matches_is_not_a_result(tmp_path: Path) -> None:
    (tmp_path / "resume").mkdir()
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.data is not None
    assert result.data["matches"] == 0


def test_a_broken_link_is_skipped_rather_than_reported(tmp_path: Path) -> None:
    link = tmp_path / "resume.pdf"
    try:
        link.symlink_to(tmp_path / "does-not-exist")
    except (OSError, NotImplementedError):  # pragma: no cover - platform dependent
        pytest.skip("symlinks unavailable on this platform")

    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.data is not None
    assert result.data["matches"] == 0


# --- evidence and artifacts -----------------------------------------------


def test_every_key_is_present_even_when_nothing_matched(tmp_path: Path) -> None:
    """A key that appears only sometimes makes the evidence shape depend on the
    answer, so a reader cannot tell "no match" from "never searched"."""
    _write(tmp_path / "unrelated.txt")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))

    assert result.data is not None
    for key in (
        "name",
        "path",
        "extension",
        "size_bytes",
        "modified_at",
        "matches",
        "truncated",
        "roots_searched",
        "searched_at",
    ):
        assert key in result.data


def test_evidence_is_scalars_only(tmp_path: Path) -> None:
    _write(tmp_path / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))

    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


def test_the_full_result_set_goes_to_the_artifact_store(tmp_path: Path) -> None:
    """Structure for code, scalars for humans and logs - the split dns.resolve
    established. A workflow wanting every match reads the artifact."""
    _write(tmp_path / "a" / "report.txt")
    _write(tmp_path / "b" / "report.txt")
    store = ArtifactStore()

    result = _run("report", FilesystemIndex(roots=(tmp_path,)), parameters={"artifacts": store})

    assert result.data is not None
    assert result.data["matches"] == 2
    matches = store.get("files.matches")
    assert isinstance(matches, list)
    assert len(matches) == 2
    assert {item["name"] for item in matches} == {"report.txt"}


def test_nothing_is_published_when_there_are_no_matches(tmp_path: Path) -> None:
    _write(tmp_path / "unrelated.txt")
    store = ArtifactStore()
    _run("resume", FilesystemIndex(roots=(tmp_path,)), parameters={"artifacts": store})
    assert store.names == frozenset()


def test_it_runs_without_an_artifact_store(tmp_path: Path) -> None:
    _write(tmp_path / "resume.pdf")
    result = _run("resume", FilesystemIndex(roots=(tmp_path,)))
    assert result.status is ExecutionStatus.SUCCEEDED


# --- bounds and defaults --------------------------------------------------


def test_the_scan_is_bounded_so_a_huge_tree_still_answers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A user asking for "report" gets an answer, not a walk of the whole disk.
    The bound returns what was found so far rather than failing."""
    monkeypatch.setattr("saivio_core.capabilities.file_find.MAX_FILES_SCANNED", 3)
    for index in range(20):
        _write(tmp_path / f"report-{index}.txt")

    result = _run("report", FilesystemIndex(roots=(tmp_path,)))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert 0 < result.data["matches"] <= 3


def test_default_roots_are_named_folders_under_home_never_home_itself(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Home holds credentials, SSH keys and browser profiles. A search that
    could enumerate them is a much larger capability than "find my resume"."""
    (tmp_path / "Documents").mkdir()
    (tmp_path / "Downloads").mkdir()
    monkeypatch.setattr("saivio_core.capabilities.file_find.Path.home", lambda: tmp_path)

    roots = FilesystemIndex().roots

    assert tmp_path not in roots
    assert set(roots) == {tmp_path / "Documents", tmp_path / "Downloads"}


def test_a_default_root_that_does_not_exist_is_not_searched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("saivio_core.capabilities.file_find.Path.home", lambda: tmp_path)
    assert FilesystemIndex().roots == ()
