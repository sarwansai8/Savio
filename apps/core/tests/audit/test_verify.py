"""Verification — TESTPLAN F2, F3, F4, F5, F9, F10."""

from __future__ import annotations

from pathlib import Path

import pytest

from saivio_core.audit import AuditLog, FailureKind, verify_bytes, verify_log


@pytest.fixture
def populated(tmp_path: Path) -> AuditLog:
    log = AuditLog(tmp_path / "audit.jsonl", allow_unsafe_location=True)
    for index in range(5):
        log.append(
            event="intent",
            caller="ui",
            capability=f"sys.op{index}",
            tier="active_scan",
            egress="none",
            target=f"C:/file{index}.txt",
            decision="allowed",
        )
    return log


def _lines(log: AuditLog) -> list[bytes]:
    return log.path.read_bytes().splitlines(keepends=True)


def _kinds(blob: bytes) -> set[str]:
    return {failure.kind.value for failure in verify_bytes(blob).failures}


# --- baseline --------------------------------------------------------------


def test_intact_log_verifies(populated: AuditLog) -> None:
    result = verify_log(populated.path)
    assert result.ok
    assert result.records == 5


def test_missing_file_is_not_a_failure(tmp_path: Path) -> None:
    """An absent log is an empty log, not a corrupt one."""
    assert verify_log(tmp_path / "nothing.jsonl").ok


# --- F2: single-record corruption ------------------------------------------


def test_flipped_byte_mid_log_is_detected(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[2] = lines[2].replace(b'"caller":"ui"', b'"caller":"XX"')
    assert FailureKind.BAD_RECORD_HASH.value in _kinds(b"".join(lines))


def test_corruption_is_reported_at_the_right_line(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[2] = lines[2].replace(b'"caller":"ui"', b'"caller":"XX"')
    failures = verify_bytes(b"".join(lines)).failures
    bad = [f for f in failures if f.kind is FailureKind.BAD_RECORD_HASH]
    assert bad and bad[0].line == 3


def test_malformed_json_is_detected(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[1] = b"{not json at all\n"
    assert FailureKind.MALFORMED_LINE.value in _kinds(b"".join(lines))


def test_missing_field_is_detected(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[1] = lines[1].replace(b'"reason":null,', b"")
    assert FailureKind.MISSING_FIELD.value in _kinds(b"".join(lines))


# --- F3: truncation --------------------------------------------------------


def test_mid_line_truncation_is_detected(populated: AuditLog) -> None:
    blob = populated.path.read_bytes()
    assert FailureKind.PARTIAL_LINE.value in _kinds(blob[: len(blob) - 30])


def test_front_truncation_is_detected(populated: AuditLog) -> None:
    assert FailureKind.BAD_GENESIS.value in _kinds(b"".join(_lines(populated)[1:]))


def test_boundary_tail_truncation_needs_an_external_anchor(
    populated: AuditLog,
) -> None:
    """A log cut at a record boundary is a valid shorter chain.

    Nothing inside the file reveals that records are missing from the end, so
    without an anchor held elsewhere this verifies clean. That is a real
    limitation of the design, recorded here rather than hidden: the assertion
    documents the gap.
    """
    shortened = b"".join(_lines(populated)[:3])
    assert verify_bytes(shortened).ok

    anchored = verify_bytes(shortened, expected_last_sequence=5)
    assert not anchored.ok
    assert FailureKind.TRUNCATED_TAIL.value in {f.kind.value for f in anchored.failures}


def test_anchor_accepts_an_intact_log(populated: AuditLog) -> None:
    assert verify_log(populated.path, expected_last_sequence=5).ok


def test_empty_file_with_an_anchor_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "empty.jsonl"
    path.write_bytes(b"")
    assert not verify_log(path, expected_last_sequence=3).ok


# --- F4: reordering --------------------------------------------------------


def test_swapping_adjacent_records_fails(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[1], lines[2] = lines[2], lines[1]
    kinds = _kinds(b"".join(lines))
    assert FailureKind.CHAIN_BREAK.value in kinds
    assert FailureKind.SEQUENCE_GAP.value in kinds


def test_reversing_the_whole_log_fails(populated: AuditLog) -> None:
    assert not verify_bytes(b"".join(reversed(_lines(populated)))).ok


def test_duplicating_a_record_fails(populated: AuditLog) -> None:
    lines = _lines(populated)
    assert FailureKind.SEQUENCE_GAP.value in _kinds(b"".join([*lines, lines[-1]]))


# --- F5: sequence gaps -----------------------------------------------------


def test_deleting_a_middle_record_reports_gap_and_chain_break(
    populated: AuditLog,
) -> None:
    lines = _lines(populated)
    del lines[2]
    kinds = _kinds(b"".join(lines))
    assert FailureKind.SEQUENCE_GAP.value in kinds
    assert FailureKind.CHAIN_BREAK.value in kinds


def test_rewritten_sequence_number_is_detected(populated: AuditLog) -> None:
    """Editing the number breaks the record's own hash as well as the count."""
    lines = _lines(populated)
    lines[1] = lines[1].replace(b'"sequence":2', b'"sequence":9')
    kinds = _kinds(b"".join(lines))
    assert FailureKind.SEQUENCE_GAP.value in kinds
    assert FailureKind.BAD_RECORD_HASH.value in kinds


# --- F8, F9: format and chain --------------------------------------------


def test_unknown_format_is_reported(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[1] = lines[1].replace(b'"format":"AUDITv1"', b'"format":"AUDITv9"')
    assert FailureKind.UNKNOWN_FORMAT.value in _kinds(b"".join(lines))


def test_record_from_another_chain_is_reported(populated: AuditLog) -> None:
    lines = _lines(populated)
    lines[1] = lines[1].replace(b'"chain_id":"default"', b'"chain_id":"security"')
    kinds = _kinds(b"".join(lines))
    assert FailureKind.WRONG_CHAIN.value in kinds
    assert FailureKind.BAD_RECORD_HASH.value in kinds


def test_verifying_against_the_wrong_chain_id_fails(populated: AuditLog) -> None:
    result = verify_log(populated.path, chain_id="security")
    assert not result.ok
    assert result.kinds() == {FailureKind.WRONG_CHAIN}
