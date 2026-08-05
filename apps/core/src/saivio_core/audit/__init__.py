"""Audit subsystem (ADR-003).

Append-only JSON Lines with a SHA-256 hash chain. An integrity aid that detects
corruption and casual modification - **not** tamper resistance against an
attacker with local write access (ADR-003 §8).
"""

from __future__ import annotations

from saivio_core.audit.canonical import (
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
from saivio_core.audit.gate import Outcome, audited_operation
from saivio_core.audit.location import (
    SYNC_MARKERS,
    AuditLocationError,
    assert_safe_log_dir,
    default_log_dir,
    default_log_path,
)
from saivio_core.audit.log import AuditLog, AuditWriteError
from saivio_core.audit.verify import (
    Failure,
    FailureKind,
    VerificationResult,
    verify_bytes,
    verify_log,
)

__all__ = [
    "FIELD_ORDER",
    "FORMAT_V1",
    "GENESIS_HASH",
    "LINE_FIELD_ORDER",
    "SYNC_MARKERS",
    "AuditLocationError",
    "AuditLog",
    "AuditWriteError",
    "Failure",
    "FailureKind",
    "Outcome",
    "VerificationResult",
    "assert_safe_log_dir",
    "audited_operation",
    "canonical_line",
    "canonical_payload",
    "compute_record_hash",
    "default_log_dir",
    "default_log_path",
    "format_timestamp",
    "hash_target",
    "verify_bytes",
    "verify_log",
]
