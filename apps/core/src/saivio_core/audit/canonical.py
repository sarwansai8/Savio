"""Canonical serialisation and record hashing (ADR-003 §6).

**This module is the only code path that turns an audit record into bytes.**
Writer and verifier both call it. Two implementations would eventually disagree,
and the failure is asymmetric: the writer keeps producing records only it can
verify, so the log looks healthy until something else reads it (ADR-003 §6.3).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

__all__ = [
    "FIELD_ORDER",
    "FORMAT_V1",
    "GENESIS_HASH",
    "LINE_FIELD_ORDER",
    "canonical_line",
    "canonical_payload",
    "compute_record_hash",
    "format_timestamp",
    "hash_target",
]

#: Format tag. Prefixed into the hash domain so a future AUDITv2 using a
#: different algorithm or encoding yields different digests for the same
#: logical content, and one verifier can read both.
FORMAT_V1 = "AUDITv1"

#: Anchors the front of the chain. A declared constant, never null or empty, so
#: "the log starts here" is distinguishable from "the log was truncated from the
#: front" (ADR-003 §6.2).
GENESIS_HASH = "sha256:" + "0" * 64

#: Declared key order. **Not** ``sort_keys``: sorting looks canonical but
#: silently reorders if a key is renamed, invalidating every historical record
#: at once. ``record_hash`` is absent - it is the output, not an input.
FIELD_ORDER: tuple[str, ...] = (
    "format",
    "chain_id",
    "sequence",
    "timestamp",
    "event",
    "caller",
    "capability",
    "tier",
    "egress",
    "target_hash",
    "decision",
    "reason",
    "confirmation_id",
    "outcome",
    "previous_hash",
)

#: On-disk field order: the hashed payload, then the hash it produced.
LINE_FIELD_ORDER: tuple[str, ...] = (*FIELD_ORDER, "record_hash")

_SEPARATOR = b"\x00"


def _dump(ordered: Mapping[str, Any]) -> bytes:
    return json.dumps(
        dict(ordered),
        ensure_ascii=False,  # UTF-8 output, no \uXXXX escaping
        separators=(",", ":"),  # no incidental whitespace
        allow_nan=False,  # NaN/Infinity are not JSON and would not round-trip
    ).encode("utf-8")


def format_timestamp(moment: datetime) -> str:
    """Fixed-width UTC timestamp.

    ``datetime.isoformat`` omits microseconds when they are zero and renders the
    offset differently across inputs, so the same instant can produce two byte
    sequences. Explicit formatting removes that: always six fractional digits,
    always ``+00:00``.
    """
    if moment.utcoffset() is None:
        raise ValueError("Audit timestamps must be timezone-aware UTC.")
    if moment.utcoffset().total_seconds() != 0:  # type: ignore[union-attr]
        raise ValueError("Audit timestamps must be UTC, not a local offset.")
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+00:00"


def hash_target(normalized_target: str) -> str:
    """Hash a target. Paths are user data; the log must not become an index of
    the user's disk (ADR-003 §4)."""
    digest = hashlib.sha256(normalized_target.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def canonical_payload(record: Mapping[str, Any]) -> bytes:
    """Serialise a record deterministically, excluding ``record_hash``.

    Every field in ``FIELD_ORDER`` must be present. ``None`` is written as
    ``null`` rather than omitted, so a missing key and a null key cannot hash
    alike.
    """
    missing = [key for key in FIELD_ORDER if key not in record]
    if missing:
        raise ValueError(f"Audit record is missing required field(s): {missing}")

    return _dump({key: record[key] for key in FIELD_ORDER})


def canonical_line(record: Mapping[str, Any]) -> bytes:
    """The exact bytes written to disk for one record, newline included.

    Same rules as ``canonical_payload`` plus ``record_hash`` last. The newline is
    an explicit ``b"\\n"`` and the caller must write in binary mode: text mode on
    Windows translates it to ``\\r\\n``, which changes the bytes on disk and
    breaks cross-platform verification (TESTPLAN F14).
    """
    missing = [key for key in LINE_FIELD_ORDER if key not in record]
    if missing:
        raise ValueError(f"Audit record is missing required field(s): {missing}")
    return _dump({key: record[key] for key in LINE_FIELD_ORDER}) + b"\n"


def compute_record_hash(record: Mapping[str, Any]) -> str:
    """``SHA-256(format_tag || 0x00 || canonical_payload)`` (ADR-003 §6.1).

    The tag is read from the record's own ``format`` field, which is also inside
    the payload - so rewriting it to force a weaker verification path breaks the
    record's own hash.
    """
    tag = record["format"]
    if not isinstance(tag, str) or not tag:
        raise ValueError("Audit record has no usable format tag.")
    digest = hashlib.sha256(
        tag.encode("ascii") + _SEPARATOR + canonical_payload(record)
    ).hexdigest()
    return f"sha256:{digest}"
