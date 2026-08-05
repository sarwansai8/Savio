"""Operational telemetry.

Distinct from the audit log: the audit log is the tamper-evident record of
privileged operations (ADR-003), this is telemetry. Different retention,
different integrity requirements, different consumers.
"""

from __future__ import annotations

from saivio_core.observability.journal import Journal, Level, NullJournal
from saivio_core.observability.redaction import (
    DENY_KEY_FRAGMENTS,
    MAX_VALUE_LENGTH,
    REDACTED,
    Scalar,
    SecretRegistry,
    redact_fields,
)

__all__ = [
    "DENY_KEY_FRAGMENTS",
    "MAX_VALUE_LENGTH",
    "REDACTED",
    "Journal",
    "Level",
    "NullJournal",
    "Scalar",
    "SecretRegistry",
    "redact_fields",
]
