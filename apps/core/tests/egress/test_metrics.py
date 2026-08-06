"""Per-provider counters, and their integration with the live call path."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest

from saivio_core.config import CapabilitySettings, Secret
from saivio_core.egress import (
    BreakerPolicy,
    CircuitBreaker,
    EgressClient,
    EgressOutcome,
    EgressResponse,
    ProviderMetrics,
    ProviderSnapshot,
)
from saivio_core.egress.metrics import MAX_TRACKED_PROVIDERS, METRIC_NAMES

PROVIDER = "testvendor"
OTHER = "othervendor"


def _response(outcome: EgressOutcome, **kwargs: Any) -> EgressResponse:
    kwargs.setdefault("provider", PROVIDER)
    return EgressResponse(capability_id="url.reputation.domain", outcome=outcome, **kwargs)


# --- every outcome is counted somewhere ----------------------------------


def test_every_outcome_has_a_metric_name() -> None:
    """The check that keeps the mapping honest.

    Adding an ``EgressOutcome`` without a metric name would mean that outcome is
    counted in ``requests`` and nowhere else - visible as a gap between requests
    and the sum of the parts, which nobody would notice.
    """
    missing = {outcome.value for outcome in EgressOutcome} - set(METRIC_NAMES)
    assert not missing, f"outcomes with no counter: {sorted(missing)}"


@pytest.mark.parametrize("outcome", list(EgressOutcome))
def test_each_outcome_increments_its_own_counter(outcome: EgressOutcome) -> None:
    metrics = ProviderMetrics()
    metrics.record(_response(outcome))
    snapshot = metrics.snapshot(PROVIDER)
    assert getattr(snapshot, outcome.value) == 1
    assert snapshot.requests == 1


def test_the_parts_sum_to_the_whole() -> None:
    """If they ever diverge, an outcome is being counted in requests and nowhere
    else - the exact failure the mapping check above guards against."""
    metrics = ProviderMetrics()
    for outcome in EgressOutcome:
        metrics.record(_response(outcome))

    snapshot = metrics.snapshot(PROVIDER)
    parts = sum(getattr(snapshot, outcome.value) for outcome in EgressOutcome)
    assert parts == snapshot.requests


# --- derived values -------------------------------------------------------


def test_retries_are_attempts_beyond_the_first() -> None:
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED, attempts=3))
    metrics.record(_response(EgressOutcome.SUCCEEDED, attempts=1))

    snapshot = metrics.snapshot(PROVIDER)
    assert snapshot.requests == 2
    assert snapshot.attempts == 4
    assert snapshot.retries == 2


def test_a_retried_request_counts_once() -> None:
    """Counting each attempt as a request would inflate the denominator of every
    rate, making a flaky provider look busier rather than worse."""
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED, attempts=5))
    assert metrics.snapshot(PROVIDER).requests == 1


def test_failures_include_our_own_refusals() -> None:
    """From the caller's side the lookup produced no answer, whatever the reason.
    Splitting by cause is what the individual counters are for."""
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED))
    metrics.record(_response(EgressOutcome.CIRCUIT_OPEN))
    metrics.record(_response(EgressOutcome.TIMED_OUT))
    assert metrics.snapshot(PROVIDER).failures == 2


def test_latency_sum_and_max() -> None:
    metrics = ProviderMetrics()
    for latency in (10.0, 250.0, 40.0):
        metrics.record(_response(EgressOutcome.SUCCEEDED, latency_ms=latency))

    snapshot = metrics.snapshot(PROVIDER)
    assert snapshot.latency_sum_ms == 300.0
    assert snapshot.latency_max_ms == 250.0
    assert snapshot.mean_latency_ms == 100.0


def test_the_mean_hides_the_tail_that_max_exposes() -> None:
    """Documents why max is kept. A provider answering most calls fast and a few
    very slowly has a mean that looks fine and a user experience that is not."""
    metrics = ProviderMetrics()
    for _ in range(19):
        metrics.record(_response(EgressOutcome.SUCCEEDED, latency_ms=40.0))
    metrics.record(_response(EgressOutcome.SUCCEEDED, latency_ms=9000.0))

    snapshot = metrics.snapshot(PROVIDER)
    assert snapshot.mean_latency_ms < 500.0, "the mean looks healthy"
    assert snapshot.latency_max_ms == 9000.0, "the max does not"


def test_mean_of_nothing_is_zero_not_an_error() -> None:
    assert ProviderMetrics().snapshot(PROVIDER).mean_latency_ms == 0.0


# --- isolation and absence ------------------------------------------------


def test_providers_are_counted_separately() -> None:
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED))
    metrics.record(_response(EgressOutcome.TIMED_OUT, provider=OTHER))

    assert metrics.snapshot(PROVIDER).succeeded == 1
    assert metrics.snapshot(PROVIDER).timed_out == 0
    assert metrics.snapshot(OTHER).timed_out == 1


def test_an_unseen_provider_returns_an_empty_snapshot() -> None:
    """Never None. A caller handling both "no snapshot" and "empty snapshot" will
    eventually handle only one of them."""
    snapshot = ProviderMetrics().snapshot("never-called")
    assert isinstance(snapshot, ProviderSnapshot)
    assert snapshot.requests == 0


def test_an_unattributed_response_is_not_counted() -> None:
    """Counting calls with no provider under a shared key would mix unrelated
    providers into one series."""
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED, provider=None))
    assert metrics.providers() == frozenset()


# --- bounded memory -------------------------------------------------------


def test_tracking_is_bounded() -> None:
    """``provider`` is a plain string on the request path, and an unbounded dict
    keyed by caller-influenced values is a slow memory leak."""
    metrics = ProviderMetrics()
    for index in range(MAX_TRACKED_PROVIDERS + 50):
        metrics.record(_response(EgressOutcome.SUCCEEDED, provider=f"vendor-{index}"))
    assert len(metrics.providers()) == MAX_TRACKED_PROVIDERS


def test_known_providers_keep_counting_after_the_cap() -> None:
    """The cap must not stop counting providers already being tracked - that would
    freeze the metrics for real providers because of junk."""
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED))
    for index in range(MAX_TRACKED_PROVIDERS + 10):
        metrics.record(_response(EgressOutcome.SUCCEEDED, provider=f"junk-{index}"))
    metrics.record(_response(EgressOutcome.SUCCEEDED))

    assert metrics.snapshot(PROVIDER).requests == 2


# --- snapshots are immutable ---------------------------------------------


def test_a_snapshot_does_not_change_underneath_the_reader() -> None:
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED))
    taken = metrics.snapshot(PROVIDER)
    metrics.record(_response(EgressOutcome.SUCCEEDED))
    assert taken.requests == 1


def test_a_snapshot_cannot_be_mutated() -> None:
    snapshot = ProviderMetrics().snapshot(PROVIDER)
    with pytest.raises(Exception):  # noqa: B017 - FrozenInstanceError is not public
        snapshot.requests = 99  # type: ignore[misc]


def test_snapshot_all_is_read_only() -> None:
    metrics = ProviderMetrics()
    metrics.record(_response(EgressOutcome.SUCCEEDED))
    everything = metrics.snapshot_all()
    with pytest.raises(TypeError):
        everything["injected"] = ProviderSnapshot(provider="x")  # type: ignore[index]


def test_exported_names_are_stable_identifiers() -> None:
    """Free-form strings at call sites drift, and by the time that reaches an
    exporter the series has silently split in two."""
    snapshot = ProviderMetrics().snapshot(PROVIDER)
    exported = snapshot.as_metrics()
    assert "provider.requests" in exported
    assert "provider.latency_ms_max" in exported
    assert all(name.startswith("provider.") for name in exported)


# --- thread safety --------------------------------------------------------


def test_concurrent_records_lose_nothing() -> None:
    metrics = ProviderMetrics()
    barrier = threading.Barrier(8)

    def hammer() -> None:
        barrier.wait()
        for _ in range(100):
            metrics.record(_response(EgressOutcome.SUCCEEDED, latency_ms=1.0))

    threads = [threading.Thread(target=hammer) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    snapshot = metrics.snapshot(PROVIDER)
    assert snapshot.requests == 800
    assert snapshot.latency_sum_ms == pytest.approx(800.0)


# --- no HTTP surface ------------------------------------------------------


def test_metrics_are_not_exposed_over_http() -> None:
    """Request counts, failure rates and breaker state are reconnaissance: they
    reveal which providers are configured, when the machine is in use, and whether
    a probe is landing. Asserted structurally so adding an endpoint fails here.
    """
    from saivio_core.gateway import authority_for
    from saivio_core.gateway.app import create_app, declared_routes
    from saivio_core.security import SessionToken, generate_token

    app = create_app(token=SessionToken(generate_token()), authority=lambda: authority_for(1))
    paths = [path for _method, path in declared_routes(app)]
    assert not [path for path in paths if "metric" in path or "stat" in path]


# --- the live call path ---------------------------------------------------


def test_a_real_failure_is_counted() -> None:
    """Port 1 on loopback refuses immediately: a genuine NETWORK_ERROR."""
    metrics = ProviderMetrics()

    async def scenario() -> None:
        async with EgressClient(metrics=metrics) as client:
            await client.request(
                capability_id="url.reputation.domain",
                settings=CapabilitySettings(
                    capability_id="url.reputation.domain",
                    secret=Secret("key-value-here", name="SAIVIO_TEST_API_KEY"),
                    endpoint="http://127.0.0.1:1",
                    timeout_seconds=0.5,
                ),
                provider=PROVIDER,
            )

    asyncio.run(scenario())
    snapshot = metrics.snapshot(PROVIDER)
    assert snapshot.requests == 1
    assert snapshot.network_error == 1
    assert snapshot.latency_max_ms > 0


def test_a_circuit_open_refusal_is_counted() -> None:
    """An open circuit must not look like an idle provider - that would hide an
    outage behind a flat graph."""
    metrics = ProviderMetrics()
    breaker = CircuitBreaker(BreakerPolicy(failure_threshold=1, cooldown_seconds=60.0))
    settings = CapabilitySettings(
        capability_id="url.reputation.domain",
        secret=Secret("key-value-here", name="SAIVIO_TEST_API_KEY"),
        endpoint="http://127.0.0.1:1",
        timeout_seconds=0.5,
    )

    async def scenario() -> None:
        async with EgressClient(metrics=metrics, breaker=breaker) as client:
            for _ in range(3):
                await client.request(
                    capability_id="url.reputation.domain",
                    settings=settings,
                    provider=PROVIDER,
                )

    asyncio.run(scenario())
    snapshot = metrics.snapshot(PROVIDER)
    assert snapshot.requests == 3
    assert snapshot.network_error == 1
    assert snapshot.circuit_open == 2


def test_the_client_exposes_its_metrics() -> None:
    async def scenario() -> ProviderMetrics:
        async with EgressClient() as client:
            return client.metrics

    assert isinstance(asyncio.run(scenario()), ProviderMetrics)
