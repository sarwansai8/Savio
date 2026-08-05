"""User grants (ADR-002 section 4.2).

Default deny. A grant is per capability, carries an expiry, and is revocable.
Tier and egress are granted separately: permitting a local scan does not permit
sending anything off the machine.

Storage is in memory for now. Durable grants arrive with the state store; the
interface is shaped so that change does not reach callers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from saivio_core.authz.capability import Capability, EgressClass, RiskTier

__all__ = ["Grant", "GrantStore"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class Grant:
    capability_id: str
    tier: RiskTier
    egress: EgressClass
    expires_at: datetime

    def is_live(self, at: datetime | None = None) -> bool:
        return (at or _now()) < self.expires_at


class GrantStore:
    """Holds live grants. Absence of a grant is refusal, never permission."""

    __slots__ = ("_grants",)

    def __init__(self) -> None:
        self._grants: dict[str, Grant] = {}

    def grant(
        self,
        capability: Capability,
        *,
        tier: RiskTier | None = None,
        egress: EgressClass | None = None,
        ttl: timedelta = timedelta(hours=1),
    ) -> Grant:
        """Record a grant for ``capability``, defaulting to exactly what it needs.

        Granting more than the capability declares is refused: a grant that
        over-reaches survives the capability being changed later, and would
        silently authorise the new behaviour.
        """
        effective_tier = capability.tier if tier is None else tier
        effective_egress = capability.egress if egress is None else egress
        if effective_tier > capability.tier or effective_egress > capability.egress:
            raise ValueError(f"Grant for {capability.id!r} exceeds what the capability declares.")
        record = Grant(
            capability_id=capability.id,
            tier=effective_tier,
            egress=effective_egress,
            expires_at=_now() + ttl,
        )
        self._grants[capability.id] = record
        return record

    def revoke(self, capability_id: str) -> None:
        self._grants.pop(capability_id, None)

    def revoke_all(self) -> None:
        self._grants.clear()

    def find(self, capability_id: str, *, at: datetime | None = None) -> Grant | None:
        """Return the live grant, or ``None``. Expired grants are not returned
        and are dropped, so an expiry cannot be resurrected by a clock change."""
        grant = self._grants.get(capability_id)
        if grant is None:
            return None
        if not grant.is_live(at):
            del self._grants[capability_id]
            return None
        return grant
