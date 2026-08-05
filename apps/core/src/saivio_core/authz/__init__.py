"""Authorization model (ADR-002).

ADR-001 proves *who* is calling. This package decides *what they may ask for*.
A valid credential proves identity and nothing else.
"""

from __future__ import annotations

from saivio_core.authz.caller import CALLER_HEADER, CallerClass, ceiling_for, parse_caller
from saivio_core.authz.capability import (
    Capability,
    CapabilityError,
    EgressClass,
    RiskTier,
)
from saivio_core.authz.confirmation import (
    CONFIRMATION_TTL,
    AlreadyUsedError,
    ConfirmationError,
    ConfirmationToken,
    ExpiredTokenError,
    MismatchError,
    UnknownTokenError,
    WrongCallerError,
    new_confirmation,
    normalize_target,
)
from saivio_core.authz.confirmation_store import CONFIRMING_CALLERS, ConfirmationStore
from saivio_core.authz.decision import Decision, DenialReason, authorize
from saivio_core.authz.grants import Grant, GrantStore
from saivio_core.authz.registry import CapabilityRegistry, UndeclaredCapabilityError

__all__ = [
    "CALLER_HEADER",
    "CONFIRMATION_TTL",
    "CONFIRMING_CALLERS",
    "AlreadyUsedError",
    "CallerClass",
    "Capability",
    "CapabilityError",
    "CapabilityRegistry",
    "ConfirmationError",
    "ConfirmationStore",
    "ConfirmationToken",
    "Decision",
    "DenialReason",
    "EgressClass",
    "ExpiredTokenError",
    "Grant",
    "GrantStore",
    "MismatchError",
    "RiskTier",
    "UndeclaredCapabilityError",
    "UnknownTokenError",
    "WrongCallerError",
    "authorize",
    "ceiling_for",
    "new_confirmation",
    "normalize_target",
    "parse_caller",
]
