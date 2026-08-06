"""Per-provider counters.

Two layers, different questions
--------------------------------
The journal answers *what happened* - one structured event per attempt, with
enough detail to reconstruct a specific failure. These counters answer *how
often*, in constant space, so "is VirusTotal healthy right now" does not require
replaying a log.

They are complementary, not redundant, and neither replaces the other: a counter
cannot tell you which request failed, and a log cannot tell you the rate without
being aggregated by something that is not here.

No endpoint
-----------
Deliberately no ``/v1/metrics``. Request counts, provider failure rates, latency,
and breaker state are reconnaissance: they reveal which providers are configured
(so which capabilities are worth attacking), when the machine is in use, and
whether a probe is landing. The same reasoning already keeps ``RejectionCounter``
off the HTTP surface - "an endpoint reporting how many times authentication
failed is a probe oracle".

``snapshot()`` returns an immutable value, so a CLI, an admin UI, or an exporter
can consume it later without this module knowing they exist.

Stable names
------------
Metric identities are declared once, as constants. Free-form strings at call
sites drift - ``provider.network_error`` becomes ``provider.net_err`` in one
place - and by the time that reaches an exporter the series has silently split in
two. Renaming one of these should be a deliberate edit here, not an accident
somewhere else.

What is not measured, and why
-----------------------------
Percentiles. ``latency_sum`` and ``latency_max`` give a mean and a worst case,
and a mean is the statistic most likely to mislead about a provider: a service
answering 95% of calls in 40ms and 5% in nine seconds has a mean that looks fine
and a user experience that is not. Real percentiles need a histogram with chosen
buckets, and choosing buckets without a measured latency distribution is the
tuned-constant mistake. ``latency_max`` is kept precisely because it is the one
tail statistic that is exact and free.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from types import MappingProxyType

from saivio_core.egress.result import EgressOutcome, EgressResponse

__all__ = [
    "MAX_TRACKED_PROVIDERS",
    "METRIC_NAMES",
    "ProviderMetrics",
    "ProviderSnapshot",
]

#: Stable metric identities. Declared once so an exporter added later inherits
#: names that have not drifted, and so renaming one is a deliberate edit.
METRIC_NAMES: dict[str, str] = {
    "requests": "provider.requests",
    "succeeded": "provider.success",
    "not_configured": "provider.not_configured",
    "refused": "provider.refused",
    "circuit_open": "provider.circuit_open",
    "timed_out": "provider.timeout",
    "network_error": "provider.network_error",
    "rate_limited": "provider.rate_limited",
    "server_error": "provider.server_error",
    "client_error": "provider.client_error",
    "attempts": "provider.attempts",
    "latency_sum_ms": "provider.latency_ms_sum",
    "latency_max_ms": "provider.latency_ms_max",
}

#: Providers tracked before new ones are ignored.
#:
#: In practice provider names come from ``ProviderContract``, which is a finite
#: declared set - but ``provider`` is a plain string on the request path, and an
#: unbounded dict keyed by caller-influenced values is a slow memory leak. The
#: cap makes that impossible rather than unlikely.
MAX_TRACKED_PROVIDERS = 256


@dataclass(frozen=True, slots=True)
class ProviderSnapshot:
    """One provider's counters at a moment.

    Immutable. Handing out the live counters would let a consumer mutate
    operational state by accident, and would give a reader a view that changes
    underneath them mid-report.
    """

    provider: str
    requests: int = 0
    succeeded: int = 0
    not_configured: int = 0
    refused: int = 0
    circuit_open: int = 0
    timed_out: int = 0
    network_error: int = 0
    rate_limited: int = 0
    server_error: int = 0
    client_error: int = 0
    #: Total attempts across all requests, so ``attempts - requests`` is the
    #: number of retries actually spent.
    attempts: int = 0
    latency_sum_ms: float = 0.0
    latency_max_ms: float = 0.0

    @property
    def retries(self) -> int:
        """Attempts beyond the first. The number retry cost us."""
        return max(0, self.attempts - self.requests)

    @property
    def mean_latency_ms(self) -> float:
        """Mean, with the caveat in the module docstring. Prefer ``latency_max_ms``
        when deciding whether a provider is usable."""
        return self.latency_sum_ms / self.requests if self.requests else 0.0

    @property
    def failures(self) -> int:
        """Everything that was not a success, including our own refusals.

        Deliberately includes ``refused`` and ``circuit_open``: from the caller's
        side the lookup did not produce an answer, whatever the reason. Splitting
        by cause is what the individual counters are for.
        """
        return self.requests - self.succeeded

    def as_metrics(self) -> dict[str, float]:
        """Flat ``{stable_name: value}``, ready for an exporter."""
        return {
            METRIC_NAMES[field]: float(getattr(self, field))
            for field in METRIC_NAMES
            if hasattr(self, field)
        }


class ProviderMetrics:
    """Counters for every provider seen, aggregated in constant space."""

    __slots__ = ("_lock", "_totals")

    def __init__(self) -> None:
        self._totals: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()

    def record(self, response: EgressResponse) -> None:
        """Count one completed request.

        Takes the response rather than loose arguments so a new outcome cannot be
        added without this seeing it - the counter names are derived from
        ``EgressOutcome`` values, so an unmapped outcome shows up as a missing key
        in tests rather than being silently dropped.
        """
        provider = response.provider
        if provider is None:
            # Nothing to attribute it to. Counting unattributed calls under a
            # shared key would mix unrelated providers into one series.
            return

        with self._lock:
            entry = self._totals.get(provider)
            if entry is None:
                if len(self._totals) >= MAX_TRACKED_PROVIDERS:
                    return
                entry = dict.fromkeys(METRIC_NAMES, 0.0)
                self._totals[provider] = entry

            entry["requests"] += 1
            entry["attempts"] += response.attempts
            entry[response.outcome.value] = entry.get(response.outcome.value, 0.0) + 1

            entry["latency_sum_ms"] += response.latency_ms
            if response.latency_ms > entry["latency_max_ms"]:
                entry["latency_max_ms"] = response.latency_ms

    def snapshot(self, provider: str) -> ProviderSnapshot:
        """This provider's counters now, or an empty snapshot if never seen.

        Fields are listed explicitly rather than splatted from the dict. A splat
        typechecks as ``int | float`` for every field and mypy rejects it - which
        is the type system pointing out that a counter and a latency are not the
        same kind of number, and that silently mixing them is how a millisecond
        total ends up rendered as a request count.
        """
        with self._lock:
            entry = self._totals.get(provider)
            values = dict(entry) if entry is not None else {}

        def count(key: str) -> int:
            return int(values.get(key, 0))

        return ProviderSnapshot(
            provider=provider,
            requests=count("requests"),
            succeeded=count("succeeded"),
            not_configured=count("not_configured"),
            refused=count("refused"),
            circuit_open=count("circuit_open"),
            timed_out=count("timed_out"),
            network_error=count("network_error"),
            rate_limited=count("rate_limited"),
            server_error=count("server_error"),
            client_error=count("client_error"),
            attempts=count("attempts"),
            latency_sum_ms=values.get("latency_sum_ms", 0.0),
            latency_max_ms=values.get("latency_max_ms", 0.0),
        )

    def providers(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._totals)

    def snapshot_all(self) -> MappingProxyType[str, ProviderSnapshot]:
        """Every provider's counters, as a read-only mapping."""
        return MappingProxyType(
            {provider: self.snapshot(provider) for provider in self.providers()}
        )

    def reset(self) -> None:
        """Forget everything. For tests, and for an explicit operator action."""
        with self._lock:
            self._totals.clear()


def _outcome_keys() -> frozenset[str]:
    """Every outcome value that must have a counter.

    Used by tests to prove the mapping is complete: adding an ``EgressOutcome``
    without a metric name would otherwise mean that outcome is counted in
    ``requests`` and nowhere else.
    """
    return frozenset(outcome.value for outcome in EgressOutcome)
