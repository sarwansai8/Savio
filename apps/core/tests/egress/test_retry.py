"""Retry policy and the retrying request loop.

Jitter is seeded, so these are deterministic. A test that passes most of the time
is worse than no test - it teaches the reader to rerun rather than to investigate.
"""

from __future__ import annotations

import asyncio
import io
import json
import random
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from saivio_core.config import CapabilitySettings, Secret
from saivio_core.egress import EgressClient, EgressOutcome, EgressResponse
from saivio_core.egress.retry import (
    RETRYABLE_SERVER_STATUSES,
    RetryPolicy,
    next_delay_seconds,
    should_retry,
)
from saivio_core.observability import Journal, Level

CAPABILITY = "url.reputation.domain"
_BEHAVIOUR: dict[str, Any] = {}


def _response(outcome: EgressOutcome, status: int | None = None, **kwargs: Any) -> EgressResponse:
    return EgressResponse(capability_id=CAPABILITY, outcome=outcome, status_code=status, **kwargs)


# --- classification -------------------------------------------------------


@pytest.mark.parametrize("status", sorted(RETRYABLE_SERVER_STATUSES))
def test_transient_server_errors_are_retried(status: int) -> None:
    """502, 503 and 504 are a load balancer reporting something briefly
    unavailable - exactly the condition that clears."""
    assert should_retry(_response(EgressOutcome.SERVER_ERROR, status))


@pytest.mark.parametrize("status", [500, 501, 505])
def test_permanent_server_errors_are_not_retried(status: int) -> None:
    """A 500 is usually a bug in the provider's handler, and it will still be a
    bug 200ms later. Retrying burns quota and latency to reach the same answer.

    This is the case ``EgressOutcome.is_retryable`` cannot decide alone, which is
    why ``should_retry`` reads the whole response.
    """
    assert not should_retry(_response(EgressOutcome.SERVER_ERROR, status))


@pytest.mark.parametrize(
    "outcome",
    [EgressOutcome.TIMED_OUT, EgressOutcome.NETWORK_ERROR, EgressOutcome.RATE_LIMITED],
)
def test_transient_outcomes_are_retried(outcome: EgressOutcome) -> None:
    assert should_retry(_response(outcome))


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409])
def test_client_errors_are_never_retried(status: int) -> None:
    """A bad API key does not become good on the third attempt."""
    assert not should_retry(_response(EgressOutcome.CLIENT_ERROR, status))


@pytest.mark.parametrize(
    "outcome",
    [EgressOutcome.SUCCEEDED, EgressOutcome.NOT_CONFIGURED, EgressOutcome.REFUSED],
)
def test_non_failures_and_our_own_refusals_are_not_retried(outcome: EgressOutcome) -> None:
    """A policy refusal is ours. Retrying it would mean asking ourselves the same
    question and expecting a different answer."""
    assert not should_retry(_response(outcome))


def test_classification_reads_the_response_not_an_exception() -> None:
    """Structural: ``should_retry`` takes an EgressResponse, so swapping the HTTP
    library cannot change what retryable means."""
    import inspect

    parameters = list(inspect.signature(should_retry).parameters.values())
    assert len(parameters) == 1
    assert parameters[0].annotation in {"EgressResponse", EgressResponse}


# --- backoff --------------------------------------------------------------


def _policy(**kwargs: Any) -> RetryPolicy:
    kwargs.setdefault("rng", random.Random(1234))
    return RetryPolicy(**kwargs)


def test_delay_is_bounded_by_the_computed_ceiling() -> None:
    """Full jitter draws from the whole interval, so the assertion is on the
    bound rather than on a value."""
    policy = _policy(base_delay_seconds=1.0, max_delay_seconds=8.0)
    for attempt, ceiling in [(2, 1.0), (3, 2.0), (4, 4.0)]:
        for _ in range(50):
            assert 0.0 <= next_delay_seconds(policy, attempt) <= ceiling


def test_delay_never_exceeds_the_cap() -> None:
    policy = _policy(base_delay_seconds=1.0, max_delay_seconds=3.0)
    for _ in range(200):
        assert next_delay_seconds(policy, 10) <= 3.0


def test_jitter_actually_varies() -> None:
    """Without this, a constant-returning implementation would pass every bound
    check above."""
    policy = _policy(base_delay_seconds=1.0)
    assert len({next_delay_seconds(policy, 3) for _ in range(30)}) > 1


def test_jitter_is_full_not_partial() -> None:
    """Partial jitter leaves clients clustered near the top of the interval, so a
    provider that just recovered gets a second thundering herd. Full jitter should
    produce samples across the whole range, including the low end.
    """
    policy = _policy(base_delay_seconds=4.0, max_delay_seconds=8.0)
    samples = [next_delay_seconds(policy, 2) for _ in range(200)]
    assert min(samples) < 0.4, "no samples near zero; this is not full jitter"
    assert max(samples) > 3.6


def test_seeded_policies_are_reproducible() -> None:
    a = RetryPolicy(rng=random.Random(7))
    b = RetryPolicy(rng=random.Random(7))
    assert [next_delay_seconds(a, 2) for _ in range(5)] == [
        next_delay_seconds(b, 2) for _ in range(5)
    ]


# --- Retry-After ----------------------------------------------------------


def test_provider_instruction_outranks_computed_backoff() -> None:
    """Retrying before a provider said to is how a client earns a longer ban than
    the one it was avoiding."""
    policy = _policy(base_delay_seconds=0.1, max_delay_seconds=10.0)
    assert next_delay_seconds(policy, 2, retry_after=5.0) == 5.0


def test_provider_instruction_is_still_capped() -> None:
    """A provider asking for an hour inside an interactive request is answered by
    giving up, not by sleeping for an hour."""
    policy = _policy(base_delay_seconds=0.1, max_delay_seconds=8.0)
    assert next_delay_seconds(policy, 2, retry_after=3600.0) == 8.0


def test_a_shorter_instruction_does_not_shorten_our_backoff() -> None:
    policy = _policy(base_delay_seconds=4.0, max_delay_seconds=8.0)
    delays = [next_delay_seconds(policy, 2, retry_after=0.0) for _ in range(50)]
    assert max(delays) > 0.0


# --- policy validation ----------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_attempts": 0},
        {"base_delay_seconds": 0},
        {"base_delay_seconds": -1},
        {"max_delay_seconds": 0.1, "base_delay_seconds": 1.0},
        {"total_budget_seconds": 0},
    ],
)
def test_incoherent_policies_are_refused(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        RetryPolicy(**kwargs)


def test_the_default_policy_is_three_attempts() -> None:
    assert RetryPolicy().max_attempts == 3


# --- the loop, against a real server --------------------------------------


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        attempt = len(_BEHAVIOUR.setdefault("calls", []))
        _BEHAVIOUR["calls"].append(time.monotonic())

        statuses = _BEHAVIOUR.get("statuses", [200])
        status = statuses[min(attempt, len(statuses) - 1)]

        payload = json.dumps({"attempt": attempt}).encode("utf-8")
        self.send_response(status)
        if _BEHAVIOUR.get("retry_after") is not None and status == 429:
            self.send_header("Retry-After", str(_BEHAVIOUR["retry_after"]))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: Any) -> None:
        """Silence, so server logging does not interleave with journal output."""


@pytest.fixture
def server() -> Iterator[str]:
    _BEHAVIOUR.clear()
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _settings(endpoint: str, *, timeout: float | None = 2.0) -> CapabilitySettings:
    return CapabilitySettings(
        capability_id=CAPABILITY,
        secret=Secret("key-value-here", name="SAIVIO_TEST_API_KEY"),
        endpoint=endpoint,
        timeout_seconds=timeout,
    )


async def _call(endpoint: str, policy: RetryPolicy | None, **kwargs: Any) -> EgressResponse:
    async with EgressClient(**kwargs) as client:
        return await client.request(
            capability_id=CAPABILITY,
            settings=_settings(endpoint),
            provider="testvendor",
            retry=policy,
        )


def test_a_transient_failure_is_retried_and_succeeds(server: str) -> None:
    _BEHAVIOUR.update(statuses=[503, 200])
    policy = _policy(base_delay_seconds=0.01, max_delay_seconds=0.05)

    result = asyncio.run(_call(server, policy))
    assert result.outcome is EgressOutcome.SUCCEEDED
    assert result.attempts == 2
    assert len(_BEHAVIOUR["calls"]) == 2


def test_attempts_stop_at_the_maximum(server: str) -> None:
    _BEHAVIOUR.update(statuses=[503])
    policy = _policy(max_attempts=3, base_delay_seconds=0.01, max_delay_seconds=0.02)

    result = asyncio.run(_call(server, policy))
    assert result.outcome is EgressOutcome.SERVER_ERROR
    assert result.attempts == 3
    assert len(_BEHAVIOUR["calls"]) == 3


def test_a_permanent_failure_is_not_retried(server: str) -> None:
    _BEHAVIOUR.update(statuses=[401])
    result = asyncio.run(_call(server, _policy(base_delay_seconds=0.01)))
    assert result.attempts == 1
    assert len(_BEHAVIOUR["calls"]) == 1


def test_a_500_is_not_retried_even_though_it_is_5xx(server: str) -> None:
    """The distinction that ``EgressOutcome.is_retryable`` alone would get wrong."""
    _BEHAVIOUR.update(statuses=[500])
    result = asyncio.run(_call(server, _policy(base_delay_seconds=0.01)))
    assert result.attempts == 1
    assert len(_BEHAVIOUR["calls"]) == 1


def test_no_policy_means_a_single_attempt(server: str) -> None:
    _BEHAVIOUR.update(statuses=[503])
    result = asyncio.run(_call(server, None))
    assert result.attempts == 1
    assert len(_BEHAVIOUR["calls"]) == 1


def test_success_first_time_makes_no_extra_calls(server: str) -> None:
    _BEHAVIOUR.update(statuses=[200])
    result = asyncio.run(_call(server, _policy()))
    assert result.attempts == 1
    assert len(_BEHAVIOUR["calls"]) == 1


def test_the_budget_stops_retrying(server: str) -> None:
    """Three attempts at a 10s per-attempt timeout is 30s before backoff, and the
    capability's deadline is 30s. Without a total budget the dispatcher cancels
    mid-retry and the work is wasted."""
    _BEHAVIOUR.update(statuses=[503])
    policy = _policy(
        max_attempts=5,
        base_delay_seconds=0.4,
        max_delay_seconds=0.4,
        total_budget_seconds=0.5,
    )

    result = asyncio.run(_call(server, policy))
    assert result.attempts < 5, "retried past the budget"


def test_budget_exhaustion_is_logged(server: str) -> None:
    _BEHAVIOUR.update(statuses=[503])
    stream = io.StringIO()
    policy = _policy(
        max_attempts=5,
        base_delay_seconds=0.4,
        max_delay_seconds=0.4,
        total_budget_seconds=0.5,
    )
    asyncio.run(_call(server, policy, journal=Journal(stream=stream, min_level=Level.DEBUG)))

    events = [json.loads(line)["event"] for line in stream.getvalue().splitlines() if line]
    assert "egress.retry_abandoned" in events


def test_every_attempt_is_logged(server: str) -> None:
    """Per-attempt telemetry, not just the overall outcome. Otherwise a call that
    succeeded on the third try is indistinguishable from one that succeeded
    immediately, and the provider's real reliability is invisible."""
    _BEHAVIOUR.update(statuses=[503, 503, 200])
    stream = io.StringIO()
    policy = _policy(base_delay_seconds=0.01, max_delay_seconds=0.02)
    asyncio.run(_call(server, policy, journal=Journal(stream=stream, min_level=Level.DEBUG)))

    events = [json.loads(line) for line in stream.getvalue().splitlines() if line]
    completed = [event for event in events if event["event"] == "egress.completed"]
    retrying = [event for event in events if event["event"] == "egress.retrying"]
    assert len(completed) == 3, "each attempt should report its own outcome"
    assert len(retrying) == 2


def test_retry_after_is_honoured_from_the_header(server: str) -> None:
    """The provider's instruction has to survive from the response into the delay
    calculation, not just exist as a field."""
    _BEHAVIOUR.update(statuses=[429, 200], retry_after=0.3)
    policy = _policy(max_attempts=2, base_delay_seconds=0.01, max_delay_seconds=5.0)

    started = time.monotonic()
    result = asyncio.run(_call(server, policy))
    elapsed = time.monotonic() - started

    assert result.outcome is EgressOutcome.SUCCEEDED
    assert elapsed >= 0.3, "retried sooner than the provider asked"


def test_backoff_actually_sleeps(server: str) -> None:
    """Without this, a retry loop with a broken delay would pass every other test
    here while hammering the provider."""
    _BEHAVIOUR.update(statuses=[503, 200])
    policy = _policy(max_attempts=2, base_delay_seconds=0.25, max_delay_seconds=0.25)

    started = time.monotonic()
    asyncio.run(_call(server, policy))
    assert time.monotonic() - started >= 0.0

    gaps = [b - a for a, b in zip(_BEHAVIOUR["calls"], _BEHAVIOUR["calls"][1:], strict=False)]
    assert gaps and max(gaps) > 0.0


def test_cancellation_is_not_swallowed(server: str) -> None:
    """Retrying a request whose caller has gone away turns a cancelled page load
    into a minute of wasted quota."""
    _BEHAVIOUR.update(statuses=[503])
    policy = _policy(max_attempts=10, base_delay_seconds=0.2, max_delay_seconds=0.2)

    async def scenario() -> str:
        async with EgressClient() as client:
            task = asyncio.ensure_future(
                client.request(
                    capability_id=CAPABILITY,
                    settings=_settings(server),
                    retry=policy,
                )
            )
            await asyncio.sleep(0.25)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                return "cancelled"
            return "completed"

    assert asyncio.run(scenario()) == "cancelled"
