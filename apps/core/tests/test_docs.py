"""The architecture index must match the ADRs it indexes.

A navigational document is only useful while it is true. This one lists every ADR
and its status, and both halves rot silently: an ADR added without an index entry
is invisible, and a status changed in the file but not the index makes the index
actively misleading.

So the index is checked. Same reasoning as the extensibility KPI - a document
nobody re-verifies decays, and the decay is not noticed until someone acts on it.
"""

from __future__ import annotations

import re
from pathlib import Path

DOCS = Path(__file__).resolve().parents[3] / "docs"
ADR_DIR = DOCS / "adr"
OVERVIEW = DOCS / "02_architecture" / "ARCHITECTURE.md"


def _adr_files() -> list[Path]:
    return sorted(ADR_DIR.glob("ADR-*.md"))


def test_the_docs_tree_is_where_we_think_it_is() -> None:
    """Guards the tests below: wrong paths would make them vacuously pass."""
    assert OVERVIEW.is_file(), OVERVIEW
    assert _adr_files(), "no ADRs found"


def test_every_adr_appears_in_the_index() -> None:
    """An ADR absent from the index is a decision nobody navigating the docs will
    find."""
    overview = OVERVIEW.read_text(encoding="utf-8")
    missing = [path.name for path in _adr_files() if path.name not in overview]
    assert not missing, f"ADRs missing from the index: {missing}"


def test_the_index_links_nothing_that_does_not_exist() -> None:
    """The converse: a link to a deleted or renamed ADR sends a reader nowhere."""
    overview = OVERVIEW.read_text(encoding="utf-8")
    linked = set(re.findall(r"\(\.\./adr/(ADR-[^)]+\.md)\)", overview))
    actual = {path.name for path in _adr_files()}
    assert linked <= actual, f"index links non-existent ADRs: {sorted(linked - actual)}"


def test_ratification_claims_match_the_adr_files() -> None:
    """The index must not claim an ADR is ratified when its file does not.

    This check exists because the opposite drift was already present: ADR-001 and
    ADR-002 are cited throughout the code as binding rules, and STATUS.md treats
    them as constraints, while both files still say "awaiting ratification". The
    index records the file's status, so the discrepancy is visible rather than
    quietly resolved in whichever direction is convenient.
    """
    overview = OVERVIEW.read_text(encoding="utf-8")
    for path in _adr_files():
        status_line = next(
            line
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.startswith("**Status:")
        )
        file_says_ratified = "ratified by" in status_line.lower()

        row = next(
            (line for line in overview.splitlines() if path.name in line and line.startswith("|")),
            None,
        )
        assert row is not None, f"{path.name} has no index row"
        index_says_ratified = "**Ratified" in row

        assert index_says_ratified == file_says_ratified, (
            f"{path.name}: index says ratified={index_says_ratified}, "
            f"file says ratified={file_says_ratified}"
        )


def test_the_overview_does_not_restate_the_adrs() -> None:
    """It is a map, not a second copy.

    Length is a crude proxy, but the failure mode is real: an overview that grows
    into an explanation becomes the thing that drifts from the ADRs, and then
    there are two answers to every question.
    """
    lines = OVERVIEW.read_text(encoding="utf-8").splitlines()
    assert len(lines) < 250, f"overview is {len(lines)} lines; it is meant to be a map"
