"""Domain reputation lookup — the first capability that leaves the machine.

``ACTIVE_SCAN`` + ``EgressClass.METADATA``. Not ``READ_ONLY``: ``Capability``
refuses read-only with any egress, because a read-only capability that phones
home is mislabelled and the mislabelling is what would let it past a read-only
ceiling. That also means **voice can never invoke this** - voice is hardcoded to
``READ_ONLY`` by ADR-002 §5 - which is the correct outcome for an operation that
sends data to a third party.

What leaves: the registrable domain, and nothing else
------------------------------------------------------
``EgressLevel.DOMAIN``. ``https://alice:pw@app.example.com:8443/reset?token=X``
becomes ``https://app.example.com``. That is unambiguously "a derived identifier"
under ADR-002 §3.2, and it is the only level that cannot carry a secret in a path
segment. ``.path`` and ``.full`` are separate capabilities with separate grants,
so a user consenting to domain lookups has not consented to those.

The property this file exists to protect
-----------------------------------------
**An answer we could not understand is never a clean verdict.**

A reputation lookup exists to inform a decision about whether to trust something.
If the vendor is down, rate-limited, misconfigured, or returns a body in a shape
this adapter does not recognise, the honest answer is "I could not check" -
reported as ``UNAVAILABLE``. Reporting "no threats found" would be worse than not
having the capability at all, because the user would act on it.

That is R1 at its sharpest: *inconclusive, never clean*. Every parse failure
below returns ``UNAVAILABLE`` with a category, and there is no code path from a
malformed response to a verdict.

The one unverified seam
-----------------------
``_verdict_from`` maps a vendor's JSON to a verdict, and the exact key names
depend on which vendor is configured. It is written against a documented, minimal
shape and is **not verified against a live service**, because that needs an API
key this project does not have. Everything underneath it - transport, retry,
breaker, metrics, timeouts, failure classification - is verified against a real
server. When a key exists, the integration test is the last piece, and the
refuse-to-guess behaviour below means an unexpected shape degrades to
``UNAVAILABLE`` rather than to a wrong answer.
"""

from __future__ import annotations

import json
from typing import Any

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.capabilities.url_scope import EgressLevel, UrlRefusedError, strip_for_egress
from saivio_core.config import CapabilitySettings, Settings
from saivio_core.egress import (
    BreakerPolicy,
    EgressClient,
    EgressOutcome,
    EgressResponse,
    ProviderContract,
    RetryPolicy,
)
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

__all__ = [
    "URL_REPUTATION_DOMAIN",
    "DomainReputationExecutor",
    "Verdict",
]

URL_REPUTATION_DOMAIN = Capability(
    id="url.reputation.domain",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.METADATA,
    disclosure=(
        "Check whether a website's domain name is known to be malicious. "
        "Only the domain is sent to the reputation service - never the page "
        "address, and never anything after it."
    ),
    reversible=True,
)

#: Transport policy for the reputation vendor.
#:
#: Two attempts rather than three: a reputation lookup is advisory, and a user
#: waiting on a page-safety answer is better served by a fast "could not check"
#: than by a slow one. The budget keeps the whole sequence inside the
#: capability's own deadline.
REPUTATION_PROVIDER = ProviderContract(
    name="reputation",
    settings_key="url.reputation.domain",
    retry=RetryPolicy(max_attempts=2, base_delay_seconds=0.25, total_budget_seconds=8.0),
    breaker=BreakerPolicy(failure_threshold=5, cooldown_seconds=30.0),
    timeout_seconds=5.0,
)


class Verdict:
    """The only verdicts this capability will report.

    Strings rather than an enum because they cross into evidence, which is
    scalars-only. Declared here so a vendor adapter cannot invent a fourth value
    that consumers have never seen.
    """

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    #: The vendor answered but expressed no opinion. Distinct from CLEAN: "we have
    #: never seen this domain" is not "we checked and it is fine".
    UNKNOWN = "unknown"

    ALL = frozenset({MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN})


class DomainReputationExecutor:
    """Implements ``Executor`` for ``url.reputation.domain``.

    Takes its dependencies rather than constructing them: the client owns a
    connection pool and the breaker owns cross-request health, so building either
    per execution would discard both.
    """

    __slots__ = ("_client", "_settings")

    def __init__(self, *, client: EgressClient, settings: Settings) -> None:
        self._client = client
        self._settings = settings

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        target = request.target
        if target is None or not target.strip():
            return _unavailable(request.capability_id, "no_target")

        # Stripping happens before anything else, so there is no window in which
        # the full URL exists anywhere near the network call.
        try:
            stripped = strip_for_egress(target, EgressLevel.DOMAIN)
        except UrlRefusedError:
            # The message would quote the caller's URL, which may contain a
            # credential (R8). Only the category travels.
            return _unavailable(request.capability_id, "url_refused")

        settings = self._settings.for_capability(request.capability_id)
        response = await self._client.request(
            capability_id=request.capability_id,
            settings=settings,
            path=_lookup_path(settings, stripped.host),
            provider=REPUTATION_PROVIDER.name,
            retry=REPUTATION_PROVIDER.retry,
        )

        if not response.succeeded:
            # Every non-success is inconclusive. Mapping any of them to a verdict
            # would be the failure this capability is most able to cause.
            return _unavailable(request.capability_id, _reason_for(response))

        verdict = _verdict_from(response.body)
        if verdict is None:
            return _unavailable(request.capability_id, "unrecognised_response")

        return ExecutionResult.success(
            request.capability_id,
            {
                "verdict": verdict,
                "domain": stripped.host,
                "provider": REPUTATION_PROVIDER.name,
                "sent": stripped.for_egress(),
                "withheld": stripped.withheld_anything,
                "latency_ms": round(response.latency_ms, 1),
            },
        )


def _lookup_path(settings: CapabilitySettings, host: str) -> str:
    """The path component of the vendor request.

    The host is a validated hostname by this point - ``strip_for_egress`` has
    already refused control characters and anything without an authority - so it
    cannot inject a path segment. Kept as a function so the vendor-specific shape
    has one place to change.
    """
    del settings  # reserved for vendors that key the path on account or version
    return f"/domains/{host}"


def _reason_for(response: EgressResponse) -> str:
    """A stable category for a failed lookup.

    Distinct reasons rather than one "failed", because they lead to different
    user actions: configure a key, wait for a quota window, check the network, or
    try again later.
    """
    if response.outcome is EgressOutcome.NOT_CONFIGURED:
        return "not_configured"
    if response.outcome is EgressOutcome.CIRCUIT_OPEN:
        return "provider_unhealthy"
    if response.outcome is EgressOutcome.RATE_LIMITED:
        return "rate_limited"
    if response.outcome is EgressOutcome.TIMED_OUT:
        return "provider_timeout"
    if response.outcome is EgressOutcome.CLIENT_ERROR:
        # Almost always our key or our request, not the domain being looked up.
        return "lookup_rejected"
    return "provider_unavailable"


def _verdict_from(body: str | None) -> str | None:
    """Map a vendor response to a verdict, or ``None`` if it cannot be read.

    Returns ``None`` rather than guessing. Every ambiguity here resolves to "I
    could not check", because the alternative is telling a user a domain is clean
    on the strength of a response we did not understand.

    **This is the unverified seam.** The shape below is minimal and documented;
    a real vendor's schema is confirmed when a key exists. The refusal behaviour
    is what makes that safe to defer: an unexpected shape degrades to
    ``UNAVAILABLE``, never to a verdict.
    """
    if not body:
        return None

    try:
        parsed: Any = json.loads(body)
    except (ValueError, TypeError):
        return None

    if not isinstance(parsed, dict):
        return None

    raw = parsed.get("verdict")
    if not isinstance(raw, str):
        return None

    candidate = raw.strip().lower()
    # Membership, not a fallback. An unrecognised verdict string is exactly the
    # case where guessing would be worst - a vendor adding "compromised" must not
    # be read as anything other than "we do not understand this answer".
    return candidate if candidate in Verdict.ALL else None


def _unavailable(capability_id: str, reason: str) -> ExecutionResult:
    return ExecutionResult.failure(capability_id, ExecutionStatus.UNAVAILABLE, detail=reason)
