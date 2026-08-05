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
from saivio_core.authz.decision import Decision, DenialReason, authorize
from saivio_core.authz.grants import Grant, GrantStore
from saivio_core.authz.registry import CapabilityRegistry, UndeclaredCapabilityError

__all__ = [
    "CALLER_HEADER",
    "CallerClass",
    "Capability",
    "CapabilityError",
    "CapabilityRegistry",
    "Decision",
    "DenialReason",
    "EgressClass",
    "Grant",
    "GrantStore",
    "RiskTier",
    "UndeclaredCapabilityError",
    "authorize",
    "ceiling_for",
    "parse_caller",
]
