"""Authorization decisions (ADR-002 section 4.3).

``effective permission = min(caller ceiling, user grant)``, evaluated per
request. Every path that is not an explicit allow is a denial.

Confirmation tokens are Step 6. Until they exist, a mutating operation is
**denied** rather than allowed-pending-confirmation: the fail-closed reading is
the only one that is safe to ship, and it means the confirmation machinery
cannot be forgotten without the feature visibly not working.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from saivio_core.authz.caller import CallerClass, ceiling_for
from saivio_core.authz.capability import Capability, RiskTier
from saivio_core.authz.grants import GrantStore

__all__ = ["Decision", "DenialReason", "authorize"]


class DenialReason(Enum):
    """Machine-readable, so the UI can offer the grant that would fix it."""

    CALLER_CEILING = "caller_ceiling"
    NO_GRANT = "no_grant"
    GRANT_TOO_LOW = "grant_insufficient"
    EGRESS_NOT_GRANTED = "egress_not_granted"
    CONFIRMATION_REQUIRED = "confirmation_required"
    OUT_OF_SCOPE = "target_out_of_scope"


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: DenialReason | None = None
    #: Shown to the user when offering to grant. Never a stack trace, never a
    #: header value - only text written for a human at declaration time.
    disclosure: str | None = None

    @staticmethod
    def allow() -> Decision:
        return Decision(allowed=True)

    @staticmethod
    def deny(reason: DenialReason, capability: Capability) -> Decision:
        return Decision(allowed=False, reason=reason, disclosure=capability.disclosure)


def authorize(
    capability: Capability,
    *,
    caller: CallerClass,
    grants: GrantStore,
    target: str | None = None,
) -> Decision:
    """Decide whether ``caller`` may invoke ``capability`` now.

    Order matters for the quality of the answer, not for safety - every branch
    denies. The ceiling is checked first so that a voice request for a mutating
    operation is reported as "voice cannot do this" rather than "you have not
    granted it", which would invite the user to grant something that still
    would not work.
    """
    if capability.tier > ceiling_for(caller):
        return Decision.deny(DenialReason.CALLER_CEILING, capability)

    # Fail-closed on a missing target, which is a change from the original
    # `target is not None` guard (see below). A scoped capability invoked with no
    # target used to be *allowed*, so the restriction was bypassable by simply
    # omitting the header - the control was optional at the caller's discretion.
    #
    # This was unreachable until the middleware started passing `target` (N3), so
    # nothing had ever exercised it. The old form reads as a null-safety check and
    # is actually a fail-open branch, which is why it survived review.
    #
    # A capability that declares a scope is by definition about a target. Having
    # no target to check is not "nothing to restrict"; it is "cannot verify", and
    # VISION.md's first principle is that those are refused.
    if capability.scope and (target is None or target not in capability.scope):
        return Decision.deny(DenialReason.OUT_OF_SCOPE, capability)

    if capability.tier is not RiskTier.READ_ONLY:
        grant = grants.find(capability.id)
        if grant is None:
            return Decision.deny(DenialReason.NO_GRANT, capability)
        if grant.tier < capability.tier:
            return Decision.deny(DenialReason.GRANT_TOO_LOW, capability)
        if grant.egress < capability.egress:
            # Never silently degrade to a local-only result presented as
            # complete: a partial answer is inconclusive, never clean (R1).
            return Decision.deny(DenialReason.EGRESS_NOT_GRANTED, capability)

    if capability.needs_confirmation:
        return Decision.deny(DenialReason.CONFIRMATION_REQUIRED, capability)

    return Decision.allow()
