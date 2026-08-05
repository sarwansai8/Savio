"""Capability descriptors (ADR-002 section 3).

Two orthogonal axes, deliberately not collapsed into one ladder:

* **risk tier** - how much damage the operation can do;
* **egress class** - what leaves the machine.

A reputation lookup is ``active_scan`` + ``metadata``: low blast radius, real
privacy consequence. A local repository scan is ``active_scan`` + ``none``:
identical tier, no privacy consequence. One ladder would force a choice between
over-restricting local scans and under-disclosing external lookups, and under
VISION.md Principle 2 egress is a first-class decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

__all__ = [
    "Capability",
    "CapabilityError",
    "EgressClass",
    "RiskTier",
]


class RiskTier(IntEnum):
    """Blast radius. Ordered, so ceilings and grants compare directly."""

    READ_ONLY = 0
    ACTIVE_SCAN = 1
    MUTATING = 2


class EgressClass(IntEnum):
    """What leaves the machine. Ordered by sensitivity."""

    NONE = 0
    METADATA = 1  # a hash, a domain - derived identifiers
    CONTENT = 2  # user data itself - file bodies, transcripts


class CapabilityError(ValueError):
    """A capability was declared incorrectly and cannot be registered."""


@dataclass(frozen=True, slots=True)
class Capability:
    """What an operation may do, declared where the operation is defined."""

    id: str
    tier: RiskTier
    egress: EgressClass
    disclosure: str
    reversible: bool = True
    scope: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise CapabilityError("Capability id must not be empty.")
        # ADR-002 section 3.3: an operation the user cannot have explained to
        # them cannot be permitted. Enforced at declaration so the failure is a
        # startup error rather than an empty consent dialog.
        if len(self.disclosure.strip()) < 10:
            raise CapabilityError(
                f"Capability {self.id!r} needs disclosure text a user could "
                "actually read before granting it."
            )
        if self.tier is RiskTier.READ_ONLY and self.egress is not EgressClass.NONE:
            # Sending anything off the machine is at minimum an active scan;
            # a read_only capability that phones home is mislabelled, and the
            # mislabelling is what would let it past a read_only ceiling.
            raise CapabilityError(
                f"Capability {self.id!r} is read_only but declares egress "
                f"{self.egress.name}. Egress is never read-only."
            )

    @property
    def needs_confirmation(self) -> bool:
        """Mutating operations require a fresh human act (ADR-002 section 6)."""
        return self.tier is RiskTier.MUTATING
