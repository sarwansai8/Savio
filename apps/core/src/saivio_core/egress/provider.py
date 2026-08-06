"""What one provider is, and how it behaves when things go wrong.

Policy belongs to the provider, not the engine
-----------------------------------------------
"Three attempts" is not an architectural rule. VirusTotal, a metered LLM
endpoint, a best-effort public WHOIS server, and an internal service have
genuinely different reliability characteristics and quota economics, and encoding
one of them in the transport would make the others wrong.

So the engines stay generic - ``retry.py`` knows how to back off, ``breaker.py``
knows how to open a circuit - and a ``ProviderContract`` says what *this* provider
tolerates. It is the transport-layer sibling of ``CapabilityContract``: one
declarative row, consumed by several subsystems, with the Python object
authoritative so there is nothing to drift against.

On layering
-----------
The obvious alternative is a stack of wrappers::

    Metrics(CircuitBreaker(Retry(Egress)))

which is not what this does, for two reasons.

Retry lives inside the client because it needs things a wrapper cannot see
without being handed them: per-attempt telemetry, and a total budget measured
across attempts. A wrapper would either re-implement the timing or take a
callback, and both are worse than a loop.

The breaker sits *outside* retry rather than beside it, because retrying against
a provider known to be down is exactly what the breaker exists to stop. That
ordering is a property of the call path, not of an object graph, and expressing it
as one sequence in one place makes it readable - whereas three constructors nested
in a line make it something you have to reason about.

Single responsibility is preserved by module, not by wrapper class: classification
in ``retry.py``, health tracking in ``breaker.py``, transport in ``client.py``,
policy here. Each is testable alone, and none of them allocate an object per call
to prove it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from saivio_core.egress.breaker import BreakerPolicy
from saivio_core.egress.retry import RetryPolicy

__all__ = ["ProviderContract", "ProviderContractError"]


class ProviderContractError(ValueError):
    """A provider was declared in a way that cannot work.

    Raised at construction, so an incoherent provider cannot be reached rather
    than failing on its first call - the same posture as ``CapabilityContract``.
    """


@dataclass(frozen=True, slots=True)
class ProviderContract:
    """Everything the transport needs to know about one provider.

    Frozen, like ``CapabilityContract``. A contract that can be mutated at runtime
    means one capability's retry behaviour can change another's, and the change
    would be invisible at both call sites.
    """

    #: Stable identifier. Keys the breaker's per-provider state, and appears in
    #: telemetry so a failure can be attributed without parsing a message.
    name: str
    #: Which capability's configuration supplies the key and endpoint. Kept
    #: separate from ``name`` because one provider can serve several capabilities
    #: - domain, path and full-URL reputation may all be VirusTotal - and they are
    #: configured and consented to independently.
    settings_key: str
    retry: RetryPolicy = field(default_factory=RetryPolicy)
    breaker: BreakerPolicy = field(default_factory=BreakerPolicy)
    #: Overrides the client default when set. Configuration can override this in
    #: turn, so the order is: capability settings, then contract, then default.
    timeout_seconds: float | None = None

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ProviderContractError("provider name must not be empty")
        if not self.settings_key.strip():
            raise ProviderContractError(f"{self.name}: settings_key must not be empty")
        if self.timeout_seconds is not None and self.timeout_seconds <= 0:
            raise ProviderContractError(f"{self.name}: timeout_seconds must be positive")

        budget = self.retry.total_budget_seconds
        if (
            budget is not None
            and self.timeout_seconds is not None
            and budget < self.timeout_seconds
        ):
            # A budget smaller than a single attempt's timeout means the first
            # attempt can never finish inside it, so retry is dead code and the
            # deadline is really the budget. Refused because it reads as
            # configured resilience while providing none.
            raise ProviderContractError(
                f"{self.name}: retry budget {budget}s is below the per-attempt "
                f"timeout {self.timeout_seconds}s, so no attempt could complete"
            )
