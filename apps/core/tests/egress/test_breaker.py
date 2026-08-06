"""Circuit breaker: state machine, isolation, and the live call path."""

from __future__ import annotations

import asyncio
import io
import json
import threading
from typing import Any

import pytest

from saivio_core.config import CapabilitySettings, Secret
from saivio_core.egress import (
    BreakerPolicy,
    BreakerState,
    CircuitBreaker,
    EgressClient,
    EgressOutcome,
    ProviderContract,
    ProviderContractError,
    RetryPolicy,
)
from saivio_core.observability import Journal, Level

PROVIDER = "testvendor"
OTHER = "othervendor"


def _breaker(**kwargs: Any) -> CircuitBreaker:
    kwargs.setdefault("failure_threshold", 3)
    kwargs.setdefault("cooldown_seconds", 10.0)
    return CircuitBreaker(BreakerPolicy(**kwargs))


# --- the state machine ----------------------------------------------------


def test_starts_closed() -> None:
    assert _breaker().state_of(PROVIDER) is BreakerState.CLOSED


def test_opens_after_the_threshold() -> None:
    breaker = _breaker(failure_threshold=3)
    for _ in range(3):
        breaker.record_failure(PROVIDER)
    assert breaker.state_of(PROVIDER) is BreakerState.OPEN


def test_does_not_open_one_short_of_the_threshold() -> None:
    breaker = _breaker(failure_threshold=3)
    for _ in range(2):
        breaker.record_failure(PROVIDER)
    assert breaker.state_of(PROVIDER) is BreakerState.CLOSED


def test_an_open_circuit_refuses() -> None:
    breaker = _breaker(failure_threshold=1)
    breaker.record_failure(PROVIDER)
    assert not breaker.allows(PROVIDER)


def test_success_resets_the_failure_count() -> None:
    """Consecutive, not cumulative. A provider that fails one request in fifty is
    degraded, not down, and opening on that would refuse forty-nine that would
    have worked."""
    breaker = _breaker(failure_threshold=3)
    breaker.record_failure(PROVIDER)
    breaker.record_failure(PROVIDER)
    breaker.record_success(PROVIDER)
    breaker.record_failure(PROVIDER)
    breaker.record_failure(PROVIDER)
    assert breaker.state_of(PROVIDER) is BreakerState.CLOSED


def test_cooldown_moves_to_half_open() -> None:
    breaker = _breaker(failure_threshold=1, cooldown_seconds=5.0)
    breaker.record_failure(PROVIDER, now=100.0)
    assert breaker.state_of(PROVIDER, now=100.0) is BreakerState.OPEN
    assert not breaker.allows(PROVIDER, now=104.0)
    assert breaker.allows(PROVIDER, now=105.0)


def test_half_open_admits_exactly_one_probe() -> None:
    """Admitting every waiting caller would send the recovering provider the whole
    backlog at once - the thundering herd, arriving through a different door."""
    breaker = _breaker(failure_threshold=1, cooldown_seconds=5.0)
    breaker.record_failure(PROVIDER, now=100.0)

    assert breaker.allows(PROVIDER, now=106.0), "first probe should be admitted"
    assert not breaker.allows(PROVIDER, now=106.0), "second caller joined the probe"
    assert not breaker.allows(PROVIDER, now=106.0)


def test_a_successful_probe_closes_the_circuit() -> None:
    breaker = _breaker(failure_threshold=1, cooldown_seconds=5.0)
    breaker.record_failure(PROVIDER, now=100.0)
    breaker.allows(PROVIDER, now=106.0)
    breaker.record_success(PROVIDER)
    assert breaker.state_of(PROVIDER, now=106.0) is BreakerState.CLOSED
    assert breaker.allows(PROVIDER)


def test_a_failed_probe_reopens_and_restarts_the_cooldown() -> None:
    breaker = _breaker(failure_threshold=3, cooldown_seconds=5.0)
    for _ in range(3):
        breaker.record_failure(PROVIDER, now=100.0)

    breaker.allows(PROVIDER, now=106.0)
    breaker.record_failure(PROVIDER, now=106.0)

    assert not breaker.allows(PROVIDER, now=110.0), "cooldown did not restart"
    assert breaker.allows(PROVIDER, now=111.0)


def test_one_failed_probe_reopens_regardless_of_threshold() -> None:
    """Half-open is already the last chance. Requiring the full threshold again
    would send the recovering provider several more requests to learn what the
    first one said."""
    breaker = _breaker(failure_threshold=10, cooldown_seconds=5.0)
    for _ in range(10):
        breaker.record_failure(PROVIDER, now=100.0)
    breaker.allows(PROVIDER, now=106.0)
    breaker.record_failure(PROVIDER, now=106.0)
    assert breaker.state_of(PROVIDER, now=106.0) is BreakerState.OPEN


def test_reset_forgets_history() -> None:
    breaker = _breaker(failure_threshold=1)
    breaker.record_failure(PROVIDER)
    breaker.reset(PROVIDER)
    assert breaker.state_of(PROVIDER) is BreakerState.CLOSED


# --- isolation ------------------------------------------------------------


def test_providers_are_isolated() -> None:
    """The property the whole design exists for. A single global breaker would let
    the first flaky vendor disable every network capability Saivio has - turning a
    partial degradation into a total one."""
    breaker = _breaker(failure_threshold=2)
    breaker.record_failure(PROVIDER)
    breaker.record_failure(PROVIDER)

    assert breaker.state_of(PROVIDER) is BreakerState.OPEN
    assert breaker.state_of(OTHER) is BreakerState.CLOSED
    assert breaker.allows(OTHER)


def test_recovery_is_also_isolated() -> None:
    breaker = _breaker(failure_threshold=1)
    breaker.record_failure(PROVIDER)
    breaker.record_success(OTHER)
    assert breaker.state_of(PROVIDER) is BreakerState.OPEN


def test_many_providers_do_not_interfere() -> None:
    breaker = _breaker(failure_threshold=1)
    for index in range(20):
        if index % 2 == 0:
            breaker.record_failure(f"vendor-{index}")
    for index in range(20):
        expected = BreakerState.OPEN if index % 2 == 0 else BreakerState.CLOSED
        assert breaker.state_of(f"vendor-{index}") is expected


# --- thread safety --------------------------------------------------------


def test_concurrent_failures_open_exactly_once() -> None:
    """Counters that race would open at the wrong time, or fail to open at all."""
    breaker = _breaker(failure_threshold=50)
    barrier = threading.Barrier(10)

    def hammer() -> None:
        barrier.wait()
        for _ in range(20):
            breaker.record_failure(PROVIDER)

    threads = [threading.Thread(target=hammer) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert breaker.state_of(PROVIDER) is BreakerState.OPEN


def test_concurrent_probe_claims_admit_one() -> None:
    breaker = _breaker(failure_threshold=1, cooldown_seconds=0.0001)
    breaker.record_failure(PROVIDER, now=0.0)

    admitted: list[bool] = []
    lock = threading.Lock()
    barrier = threading.Barrier(8)

    def probe() -> None:
        barrier.wait()
        allowed = breaker.allows(PROVIDER, now=100.0)
        with lock:
            admitted.append(allowed)

    threads = [threading.Thread(target=probe) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert sum(admitted) == 1, f"expected one probe, got {sum(admitted)}"


# --- policy validation ----------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [{"failure_threshold": 0}, {"cooldown_seconds": 0}, {"success_threshold": 0}],
)
def test_incoherent_policies_are_refused(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        BreakerPolicy(**kwargs)


# --- the provider contract ------------------------------------------------


def test_a_contract_carries_its_own_policies() -> None:
    """Policy belongs to the provider. A metered LLM endpoint and a best-effort
    public WHOIS server have genuinely different tolerances."""
    strict = ProviderContract(
        name="metered-llm",
        settings_key="llm.complete",
        retry=RetryPolicy(max_attempts=2),
        breaker=BreakerPolicy(failure_threshold=2, cooldown_seconds=60.0),
    )
    lenient = ProviderContract(
        name="internal",
        settings_key="internal.lookup",
        retry=RetryPolicy(max_attempts=5),
    )
    assert strict.retry.max_attempts == 2
    assert lenient.retry.max_attempts == 5
    assert strict.breaker.failure_threshold == 2
    assert lenient.breaker.failure_threshold == BreakerPolicy().failure_threshold


def test_contracts_are_frozen() -> None:
    contract = ProviderContract(name="v", settings_key="c.x")
    with pytest.raises(Exception):  # noqa: B017 - FrozenInstanceError is not public
        contract.name = "other"  # type: ignore[misc]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": "  ", "settings_key": "c.x"},
        {"name": "v", "settings_key": ""},
        {"name": "v", "settings_key": "c.x", "timeout_seconds": 0},
        {"name": "v", "settings_key": "c.x", "timeout_seconds": -1},
    ],
)
def test_incoherent_contracts_are_refused(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ProviderContractError):
        ProviderContract(**kwargs)


def test_a_budget_below_one_attempt_is_refused() -> None:
    """Reads as configured resilience while providing none: the first attempt
    could never finish inside the budget, so retry is dead code."""
    with pytest.raises(ProviderContractError, match="below the per-attempt"):
        ProviderContract(
            name="v",
            settings_key="c.x",
            timeout_seconds=10.0,
            retry=RetryPolicy(total_budget_seconds=5.0),
        )


# --- the live call path ---------------------------------------------------


CAPABILITY = "url.reputation.domain"


def _settings(endpoint: str) -> CapabilitySettings:
    return CapabilitySettings(
        capability_id=CAPABILITY,
        secret=Secret("key-value-here", name="SAIVIO_TEST_API_KEY"),
        endpoint=endpoint,
        timeout_seconds=0.5,
    )


async def _call(breaker: CircuitBreaker, journal: Journal | None = None) -> Any:
    async with EgressClient(breaker=breaker, journal=journal) as client:
        return await client.request(
            capability_id=CAPABILITY,
            settings=_settings("http://127.0.0.1:1"),
            provider=PROVIDER,
        )


def test_repeated_failures_open_the_circuit_through_the_client() -> None:
    """Port 1 refuses immediately, so each call is a real NETWORK_ERROR."""
    breaker = _breaker(failure_threshold=2)

    async def scenario() -> list[EgressOutcome]:
        return [(await _call(breaker)).outcome for _ in range(3)]

    outcomes = asyncio.run(scenario())
    assert outcomes[0] is EgressOutcome.NETWORK_ERROR
    assert outcomes[1] is EgressOutcome.NETWORK_ERROR
    assert outcomes[2] is EgressOutcome.CIRCUIT_OPEN


def test_an_open_circuit_sends_nothing() -> None:
    breaker = _breaker(failure_threshold=1)

    async def scenario() -> float:
        await _call(breaker)
        second = await _call(breaker)
        latency: float = second.latency_ms
        return latency

    # A refused call does no I/O at all, so it cannot have taken measurable time
    # connecting. This is the property that makes the breaker worth having.
    assert asyncio.run(scenario()) == 0.0


def test_circuit_open_is_distinct_from_refused() -> None:
    """A user seeing "refused" cannot tell a misconfiguration from an outage."""
    distinct = {EgressOutcome.CIRCUIT_OPEN, EgressOutcome.REFUSED}
    assert len(distinct) == 2
    assert not EgressOutcome.CIRCUIT_OPEN.is_retryable


def test_circuit_open_is_logged_with_the_state() -> None:
    breaker = _breaker(failure_threshold=1)
    stream = io.StringIO()

    async def scenario() -> None:
        journal = Journal(stream=stream, min_level=Level.DEBUG)
        await _call(breaker, journal)
        await _call(breaker, journal)

    asyncio.run(scenario())
    events = [json.loads(line) for line in stream.getvalue().splitlines() if line]
    opened = [event for event in events if event["event"] == "egress.circuit_open"]
    assert opened
    assert opened[0]["provider"] == PROVIDER
    assert opened[0]["state"] == "open"


def test_a_call_with_no_provider_bypasses_the_breaker() -> None:
    """The breaker is keyed by provider, so an unattributed call has nothing to
    key on. It must not silently share another provider's state."""
    breaker = _breaker(failure_threshold=1)

    async def scenario() -> EgressOutcome:
        async with EgressClient(breaker=breaker) as client:
            for _ in range(3):
                result = await client.request(
                    capability_id=CAPABILITY,
                    settings=_settings("http://127.0.0.1:1"),
                )
            return result.outcome

    assert asyncio.run(scenario()) is EgressOutcome.NETWORK_ERROR
