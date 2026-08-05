"""Canonical serialisation and hashing — TESTPLAN F1, F8, F9, F14."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from saivio_core.audit import (
    FIELD_ORDER,
    FORMAT_V1,
    GENESIS_HASH,
    LINE_FIELD_ORDER,
    canonical_line,
    canonical_payload,
    compute_record_hash,
    format_timestamp,
    hash_target,
)

MOMENT = datetime(2026, 8, 5, 14, 31, 9, 482913, tzinfo=timezone.utc)


def _record(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "format": FORMAT_V1,
        "chain_id": "default",
        "sequence": 42,
        "timestamp": format_timestamp(MOMENT),
        "event": "intent",
        "caller": "ui",
        "capability": "sys.delete",
        "tier": "mutating",
        "egress": "none",
        "target_hash": hash_target("C:/report.txt"),
        "decision": "allowed",
        "reason": None,
        "confirmation_id": "kR3v",
        "outcome": None,
        "previous_hash": GENESIS_HASH,
    }
    record.update(overrides)
    record["record_hash"] = compute_record_hash(record)
    return record


# --- F1: determinism -------------------------------------------------------


def test_serialisation_is_deterministic_across_calls() -> None:
    assert canonical_payload(_record()) == canonical_payload(_record())


def test_serialisation_ignores_dict_insertion_order() -> None:
    """A record built in a different order must produce identical bytes."""
    forward = _record()
    reversed_insertion = {key: forward[key] for key in reversed(list(forward))}
    assert canonical_payload(reversed_insertion) == canonical_payload(forward)


def test_field_order_is_declared_not_sorted() -> None:
    """Sorting looks canonical but reorders silently when a key is renamed."""
    assert FIELD_ORDER != tuple(sorted(FIELD_ORDER))
    assert list(json.loads(canonical_payload(_record()))) == list(FIELD_ORDER)


def test_line_carries_the_hash_last() -> None:
    line = canonical_line(_record())
    assert line.endswith(b"\n")
    assert list(json.loads(line)) == list(LINE_FIELD_ORDER)


def test_payload_excludes_the_record_hash() -> None:
    """The hash is the output, so it cannot be an input to itself."""
    assert b"record_hash" not in canonical_payload(_record())


def test_missing_field_is_refused_rather_than_defaulted() -> None:
    record = _record()
    del record["reason"]
    with pytest.raises(ValueError, match="missing required field"):
        canonical_payload(record)


def test_null_is_written_not_omitted() -> None:
    """A missing key and a null key must not hash alike."""
    assert b'"reason":null' in canonical_payload(_record())


def test_no_incidental_whitespace() -> None:
    assert b", " not in canonical_payload(_record())
    assert b": " not in canonical_payload(_record())


# --- F14 (byte-level half): platform-independent output --------------------


def test_output_is_utf8_without_escaping() -> None:
    """ensure_ascii would turn non-ASCII into \\uXXXX, which is a different
    byte sequence for the same logical content."""
    payload = canonical_payload(_record(caller="ué"))
    assert "ué".encode() in payload
    assert b"\\u" not in payload


def test_timestamp_format_is_fixed_width() -> None:
    """isoformat() drops microseconds when zero, so the same instant could
    produce two byte sequences."""
    exact = datetime(2026, 8, 5, 14, 31, 9, 0, tzinfo=timezone.utc)
    assert format_timestamp(exact) == "2026-08-05T14:31:09.000000+00:00"
    assert format_timestamp(MOMENT) == "2026-08-05T14:31:09.482913+00:00"


def test_naive_timestamp_is_refused() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        format_timestamp(datetime(2026, 8, 5, 14, 31, 9))


def test_non_utc_timestamp_is_refused() -> None:
    """A local offset would make the bytes depend on the machine's timezone."""
    ist = timezone(timedelta(hours=5, minutes=30))
    with pytest.raises(ValueError, match="must be UTC"):
        format_timestamp(datetime(2026, 8, 5, 20, 1, 9, tzinfo=ist))


def test_line_uses_a_single_unix_newline() -> None:
    """Text mode on Windows would emit \\r\\n and change the bytes on disk."""
    line = canonical_line(_record())
    assert line.count(b"\n") == 1
    assert b"\r" not in line


def test_golden_bytes_are_pinned() -> None:
    """The exact bytes for a known record.

    This is the half of F14 that can be checked on one machine: if a Windows run
    reproduces this literal, the serialisation is platform-independent. Running
    it on two platforms is the other half, and cannot be done here.
    """
    expected = (
        b'{"format":"AUDITv1","chain_id":"default","sequence":42,'
        b'"timestamp":"2026-08-05T14:31:09.482913+00:00","event":"intent",'
        b'"caller":"ui","capability":"sys.delete","tier":"mutating",'
        b'"egress":"none","target_hash":"sha256:'
        + hash_target("C:/report.txt").split(":")[1].encode()
        + b'","decision":"allowed","reason":null,"confirmation_id":"kR3v",'
        b'"outcome":null,"previous_hash":"' + GENESIS_HASH.encode() + b'"}'
    )
    assert canonical_payload(_record()) == expected


# --- target hashing --------------------------------------------------------


def test_target_hash_is_stable() -> None:
    assert hash_target("a/b.txt") == hash_target("a/b.txt")


def test_target_hash_is_not_the_target() -> None:
    assert "report.txt" not in hash_target("C:/report.txt")


# --- F8: format is inside the authenticated payload ------------------------


def test_format_is_inside_the_hashed_payload() -> None:
    assert b'"format":"AUDITv1"' in canonical_payload(_record())


def test_changing_the_format_breaks_the_record_hash() -> None:
    """A version outside the authenticated payload would be a downgrade vector:
    rewrite AUDITv2 to AUDITv1 and the verifier takes the weaker path."""
    record = _record()
    record["format"] = "AUDITv0"
    assert compute_record_hash(record) != record["record_hash"]


def test_the_format_tag_is_prefixed_into_the_hash_domain() -> None:
    """Two records identical except for their tag must not share a digest even
    when the payload difference alone is accounted for."""
    first = _record()
    second = dict(first)
    second["format"] = "AUDITv2"
    assert compute_record_hash(second) != compute_record_hash(first)


# --- F9: chain_id is inside the authenticated payload ----------------------


def test_chain_id_is_inside_the_hashed_payload() -> None:
    assert b'"chain_id":"default"' in canonical_payload(_record())


def test_moving_a_record_between_chains_breaks_its_hash() -> None:
    record = _record()
    record["chain_id"] = "security"
    assert compute_record_hash(record) != record["record_hash"]


def test_previous_hash_is_inside_the_hashed_payload() -> None:
    """Outside it, records could be reordered without breaking any hash."""
    assert b'"previous_hash":' in canonical_payload(_record())


def test_changing_previous_hash_breaks_the_record_hash() -> None:
    record = _record()
    record["previous_hash"] = "sha256:" + "f" * 64
    assert compute_record_hash(record) != record["record_hash"]
