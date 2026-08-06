"""IP address reputation — the second provider, and the test of the abstraction.

This capability was written to answer one question: *does adding a provider
require changing the transport?* It is deliberately unlike ``url.reputation``:
a different input type with its own validation problem, a different provider,
a different response shape, and a verdict vocabulary that does not match the
first one.

What it reuses without modification: ``EgressClient``, ``RetryPolicy``,
``BreakerPolicy``, ``ProviderMetrics``, ``ProviderContract``, ``CapabilitySettings``,
``ExecutionResult``, and the contract registry. What it adds: an input scoper and
a parser. If that ratio holds for the third provider, the abstraction is sound.

The verdict vocabulary is deliberately different
--------------------------------------------------
Where a URL service answers ``clean`` / ``malicious``, an abuse database answers
with a *confidence score*. Mapping a score to a verdict is a judgement, and the
thresholds are stated here rather than buried: the point is that two providers
answering different questions still produce one vocabulary a caller can act on.

The thresholds are **policy, not measurement**. They are not derived from a
distribution this project has seen, and are marked accordingly - the first real
data should revisit them.
"""

from __future__ import annotations

import json
from typing import Any

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.capabilities.adapter import Verdict, reason_for
from saivio_core.capabilities.ip_scope import IpRefusedError, scope_for_egress
from saivio_core.config import Settings
from saivio_core.egress import BreakerPolicy, EgressClient, ProviderContract, RetryPolicy
from saivio_core.execution import (
    ExecutionContext,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
)

__all__ = ["IP_REPUTATION", "IpReputationExecutor"]

IP_REPUTATION = Capability(
    id="ip.reputation",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.METADATA,
    disclosure=(
        "Check whether an internet IP address is known for abuse. "
        "Only the address is sent to the reputation service, and addresses on "
        "your own network are never sent at all."
    ),
    reversible=True,
)

IP_REPUTATION_PROVIDER = ProviderContract(
    name="abusedb",
    settings_key="ip.reputation",
    # Different policy from the URL provider, which is the point of putting policy
    # on the contract: abuse databases are typically slower and more rate-limited,
    # so this trades an attempt for a longer budget.
    retry=RetryPolicy(max_attempts=3, base_delay_seconds=0.5, total_budget_seconds=12.0),
    breaker=BreakerPolicy(failure_threshold=3, cooldown_seconds=60.0),
    timeout_seconds=6.0,
)

#: Confidence at or above this reads as malicious.
#:
#: POLICY, NOT MEASUREMENT. Not derived from any distribution this project has
#: observed - the first real data should revisit both thresholds. Recorded as a
#: named constant rather than a literal so that revisiting is a one-line edit
#: with a visible history.
MALICIOUS_CONFIDENCE = 75

#: Confidence at or above this, but below malicious, reads as suspicious.
SUSPICIOUS_CONFIDENCE = 25


class IpReputationExecutor:
    """Implements ``Executor`` for ``ip.reputation``.

    Structurally identical to ``DomainReputationExecutor`` - same dependencies,
    same shape - which is the evidence that the adapter lifecycle generalises.
    """

    __slots__ = ("_client", "_settings")

    def __init__(self, *, client: EgressClient, settings: Settings) -> None:
        self._client = client
        self._settings = settings

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        target = _address_for(request)
        if target is None or not target.strip():
            return _unavailable(request.capability_id, "no_target")

        try:
            scoped = scope_for_egress(target)
        except IpRefusedError as error:
            # The refusal *category* is safe to report and useful: "we did not ask
            # about your router" is a better answer than a generic failure. The
            # exception's message is a fixed category string, never the address.
            return _unavailable(request.capability_id, f"address_{error}")

        settings = self._settings.for_capability(request.capability_id)
        response = await self._client.request(
            capability_id=request.capability_id,
            settings=settings,
            path=f"/check/{scoped.for_egress()}",
            provider=IP_REPUTATION_PROVIDER.name,
            retry=IP_REPUTATION_PROVIDER.retry,
            correlation_id=_correlation_of(request),
        )

        if not response.succeeded:
            return _unavailable(request.capability_id, reason_for(response))

        scored = _score_and_verdict(response.body)
        if scored is None:
            return _unavailable(request.capability_id, "unrecognised_response")
        score, verdict = scored

        return ExecutionResult.success(
            request.capability_id,
            {
                "verdict": verdict,
                # The number the verdict came from, not just the bucket it fell in.
                # A caller distinguishing a barely-suspicious address from an
                # overwhelmingly reported one needs this.
                "confidence": score,
                "address": scoped.address,
                "version": scoped.version,
                "provider": IP_REPUTATION_PROVIDER.name,
                "latency_ms": round(response.latency_ms, 1),
            },
        )


def _score_and_verdict(body: str | None) -> tuple[int, str] | None:
    """The score and the verdict it produced, or ``None`` if unreadable.

    Returns both because the bucket loses information the caller may need. An
    earlier version returned only the verdict and discarded the number.

    Same refusal discipline as the URL provider: an answer we cannot read is never
    a verdict. The shapes differ - a score rather than a label - which is exactly
    why the *mapping* belongs in the adapter and the *vocabulary* belongs in one
    shared place.
    """
    if not body:
        return None

    try:
        parsed: Any = json.loads(body)
    except (ValueError, TypeError):
        return None

    if not isinstance(parsed, dict):
        return None

    score = parsed.get("abuse_confidence")
    # bool is a subclass of int, and `True` would otherwise score as 1.
    if isinstance(score, bool) or not isinstance(score, int):
        return None
    if not 0 <= score <= 100:
        # Out of range means we are misreading the field, not that the address is
        # extraordinarily bad.
        return None

    if score >= MALICIOUS_CONFIDENCE:
        return score, Verdict.MALICIOUS
    if score >= SUSPICIOUS_CONFIDENCE:
        return score, Verdict.SUSPICIOUS
    if score > 0:
        return score, Verdict.CLEAN
    # Zero reports is "nobody has said anything", which is not the same as "we
    # checked and it is fine".
    return score, Verdict.UNKNOWN


def _unavailable(capability_id: str, reason: str) -> ExecutionResult:
    return ExecutionResult.failure(capability_id, ExecutionStatus.UNAVAILABLE, detail=reason)


def _address_for(request: ExecutionRequest) -> str | None:
    """The address to check: an artifact if a producer supplied one, else the target.

    Inside ``url.safety`` the target is a URL, and the address comes from
    ``dns.resolve`` via the artifact store. Called directly - a user asking about
    one IP - there is no store and the target *is* the address.

    Only the first address is checked. That is a real limitation rather than an
    oversight: a name with five A records would otherwise cost five reputation
    lookups per workflow, and fanning one step into N is a change to what the
    workflow declared. Recorded so the next person does not assume all of them
    were checked.
    """
    store = request.parameters.get("artifacts")
    if store is not None and store.has("dns.ipv4"):
        addresses = store.get("dns.ipv4")
        if isinstance(addresses, list) and addresses:
            return str(addresses[0])
    return request.target


def _correlation_of(request: ExecutionRequest) -> str | None:
    """The request's correlation id, if the gateway supplied a context.

    Read rather than created. A capability that minted its own identifier would
    produce a second value for one request, and an architecture test fails the
    build if any package outside ``execution.correlation`` calls ``uuid4``.

    ``None`` when an executor is driven directly, as in unit tests - the absence
    is honest, not a fallback identifier that would look real in a log.
    """
    context = request.parameters.get("context")
    return str(context.correlation_id) if isinstance(context, ExecutionContext) else None
