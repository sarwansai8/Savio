"""Chain verification (ADR-003 §6, §8).

Detects corruption, truncation, reordering, sequence gaps, and cross-chain
movement. It is **not** tamper resistance: an attacker who can write to the file
can recompute every hash after an edit and the result verifies cleanly. There is
no secret in this path (ADR-003 §8).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from saivio_core.audit.canonical import (
    FORMAT_V1,
    GENESIS_HASH,
    LINE_FIELD_ORDER,
    compute_record_hash,
)

__all__ = ["Failure", "FailureKind", "VerificationResult", "verify_bytes", "verify_log"]

_SUPPORTED_FORMATS = frozenset({FORMAT_V1})


class FailureKind(Enum):
    MALFORMED_LINE = "malformed_line"
    PARTIAL_LINE = "partial_line"
    MISSING_FIELD = "missing_field"
    UNKNOWN_FORMAT = "unknown_format"
    BAD_RECORD_HASH = "bad_record_hash"
    CHAIN_BREAK = "chain_break"
    SEQUENCE_GAP = "sequence_gap"
    WRONG_CHAIN = "wrong_chain"
    BAD_GENESIS = "bad_genesis"
    TRUNCATED_TAIL = "truncated_tail"


@dataclass(frozen=True, slots=True)
class Failure:
    kind: FailureKind
    line: int
    detail: str


@dataclass(frozen=True, slots=True)
class VerificationResult:
    records: int
    failures: list[Failure] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures

    def kinds(self) -> set[FailureKind]:
        return {failure.kind for failure in self.failures}


def verify_log(
    path: Path,
    *,
    chain_id: str = "default",
    expected_last_sequence: int | None = None,
) -> VerificationResult:
    """Verify a log file.

    ``expected_last_sequence`` is how tail truncation becomes detectable. A log
    cut at a record boundary is a *valid shorter chain* - nothing inside the file
    reveals that records are missing from the end. Detecting it requires an
    anchor held outside the file, and the running process has one: the sequence
    number it last wrote. Without that argument, boundary truncation is reported
    as clean, which is a real limitation and not a bug.
    """
    if not path.exists():
        return VerificationResult(records=0)
    return verify_bytes(
        path.read_bytes(),
        chain_id=chain_id,
        expected_last_sequence=expected_last_sequence,
    )


def verify_bytes(
    blob: bytes,
    *,
    chain_id: str = "default",
    expected_last_sequence: int | None = None,
) -> VerificationResult:
    failures: list[Failure] = []
    previous_hash = GENESIS_HASH
    previous_sequence = 0
    count = 0

    lines = blob.split(b"\n")
    trailing = lines.pop() if lines else b""
    if trailing:
        # Bytes after the final newline: a write interrupted mid-record.
        failures.append(
            Failure(
                FailureKind.PARTIAL_LINE,
                len(lines) + 1,
                f"{len(trailing)} trailing bytes with no newline",
            )
        )

    for index, raw in enumerate(lines, start=1):
        record = _parse(raw, index, failures)
        if record is None:
            continue

        count += 1

        if record["format"] not in _SUPPORTED_FORMATS:
            # Reported, then verification of this record stops: we do not know
            # which rules apply to it, and guessing is how a downgrade succeeds.
            failures.append(
                Failure(
                    FailureKind.UNKNOWN_FORMAT,
                    index,
                    f"unsupported format {record['format']!r}",
                )
            )
            continue

        if record["chain_id"] != chain_id:
            failures.append(
                Failure(
                    FailureKind.WRONG_CHAIN,
                    index,
                    f"record belongs to chain {record['chain_id']!r}",
                )
            )

        expected = compute_record_hash(record)
        if expected != record["record_hash"]:
            failures.append(
                Failure(
                    FailureKind.BAD_RECORD_HASH,
                    index,
                    "record content does not match its own hash",
                )
            )

        if record["previous_hash"] != previous_hash:
            kind = FailureKind.BAD_GENESIS if index == 1 else FailureKind.CHAIN_BREAK
            failures.append(Failure(kind, index, "previous_hash does not match the prior record"))

        sequence = record["sequence"]
        if not isinstance(sequence, int) or sequence != previous_sequence + 1:
            failures.append(
                Failure(
                    FailureKind.SEQUENCE_GAP,
                    index,
                    f"expected sequence {previous_sequence + 1}, found {sequence!r}",
                )
            )

        previous_hash = record["record_hash"]
        previous_sequence = sequence if isinstance(sequence, int) else previous_sequence

    if expected_last_sequence is not None and previous_sequence != expected_last_sequence:
        failures.append(
            Failure(
                FailureKind.TRUNCATED_TAIL,
                len(lines),
                f"expected the chain to end at sequence {expected_last_sequence}, "
                f"but it ends at {previous_sequence}",
            )
        )

    return VerificationResult(records=count, failures=failures)


def _parse(raw: bytes, index: int, failures: list[Failure]) -> dict[str, Any] | None:
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        failures.append(Failure(FailureKind.MALFORMED_LINE, index, str(error)))
        return None

    if not isinstance(record, dict):
        failures.append(Failure(FailureKind.MALFORMED_LINE, index, "not a JSON object"))
        return None

    missing = [key for key in LINE_FIELD_ORDER if key not in record]
    if missing:
        failures.append(Failure(FailureKind.MISSING_FIELD, index, f"missing {missing}"))
        return None

    return record
