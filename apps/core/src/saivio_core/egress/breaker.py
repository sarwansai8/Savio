"""Per-provider circuit breaker.

What it protects
----------------
Retry makes a *single* call resilient. The breaker protects everything else from
a provider that is not coming back: without it, every request pays the full retry
sequence - three attempts plus backoff - to reach the same failure, so an outage
at one vendor turns into latency for every user of it, plus a steady stream of
traffic at a service that is already struggling.

Isolation is the point
----------------------
State is keyed by provider. VirusTotal being down must not stop Safe Browsing,
WHOIS, or a local inference gateway. A single global breaker would mean the first
flaky vendor disables every network capability Saivio has - turning a partial
degradation into a total one, which is precisely backwards for a system whose
whole premise is that local-first work continues when the network does not.

Only *transient* failures count
--------------------------------
A wrong API key returns 401 forever. Counting that toward the breaker would open
the circuit on a configuration mistake and then report the provider as down,
sending the user to debug a network problem they do not have. The breaker
therefore counts exactly what ``should_retry`` counts, so the two cannot drift
into disagreeing about what "broken" means.

``CIRCUIT_OPEN`` is its own outcome, not ``REFUSED``
-----------------------------------------------------
Both are refusals we make locally, but they mean different things to a user.
``REFUSED`` says "your request was rejected by policy" - check what you sent.
``CIRCUIT_OPEN`` says "this provider has been failing, so we are not asking right
now" - wait, or use another provider. Collapsing them would leave a user unable
to tell a misconfiguration from an outage, which is the same reasoning that keeps
``NOT_CONFIGURED`` separate from ``NETWORK_ERROR``.

Half-open admits exactly one probe
-----------------------------------
When the cooldown expires the breaker allows a single request through. Admitting
all waiting callers would send the recovering provider the full backlog at once -
the thundering herd that jitter exists to prevent, arriving through a different
door. One probe succeeds and the circuit closes; one probe fails and the cooldown
restarts.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from enum import Enum

__all__ = [
    "BreakerPolicy",
    "BreakerState",
    "CircuitBreaker",
]


class BreakerState(Enum):
    #: Requests pass through. Normal operation.
    CLOSED = "closed"
    #: Requests are refused without being sent. The provider is failing.
    OPEN = "open"
    #: One probe is allowed through to test whether the provider recovered.
    HALF_OPEN = "half_open"


@dataclass(frozen=True, slots=True)
class BreakerPolicy:
    """When to trip and how long to wait.

    Part of the provider contract rather than a global constant: a paid LLM
    endpoint with a strict quota, a best-effort public WHOIS server, and an
    internal service have genuinely different tolerances.
    """

    #: Consecutive transient failures before the circuit opens. Consecutive, not a
    #: rate: a provider that fails one request in fifty is degraded, not down, and
    #: opening on that would refuse forty-nine requests that would have worked.
    failure_threshold: int = 5
    #: How long the circuit stays open before admitting a probe.
    cooldown_seconds: float = 30.0
    #: Consecutive successes in half-open before closing. One is usually right;
    #: a provider that flaps will re-open on the next failure anyway.
    success_threshold: int = 1

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1")
        if self.cooldown_seconds <= 0:
            raise ValueError("cooldown_seconds must be positive")
        if self.success_threshold < 1:
            raise ValueError("success_threshold must be at least 1")


@dataclass
class _ProviderState:
    state: BreakerState = BreakerState.CLOSED
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    opened_at: float = 0.0
    #: Set while a half-open probe is in flight, so a second caller arriving
    #: concurrently is refused rather than joining the probe.
    probe_in_flight: bool = False


class CircuitBreaker:
    """Tracks per-provider health and decides whether to allow a call.

    Thread-safe. Requests are served on an event loop but audit writes and other
    work already run on worker threads, and a breaker whose counters race would
    open at the wrong time - or worse, fail to open at all.

    Deliberately *not* a wrapper around the client. A breaker that owned the call
    would have to know about settings, retries and telemetry to pass them through;
    instead it answers two questions - "may I call?" and "here is what happened" -
    which is all the state machine needs and all it can get wrong.
    """

    __slots__ = ("_lock", "_policy", "_states")

    def __init__(self, policy: BreakerPolicy | None = None) -> None:
        self._policy = policy if policy is not None else BreakerPolicy()
        self._states: dict[str, _ProviderState] = {}
        self._lock = threading.Lock()

    def state_of(self, provider: str, *, now: float | None = None) -> BreakerState:
        """Current state, resolving an expired cooldown to ``HALF_OPEN``.

        Takes ``now`` like every other method that consults the clock. An earlier
        version read ``time.monotonic()`` unconditionally, so a caller injecting a
        clock into ``allows`` and ``record_failure`` got the real one here - and
        the two disagreed about whether the cooldown had expired. Found by a test
        that used an injected timeline and saw HALF_OPEN where it had just
        recorded a failure.
        """
        moment = time.monotonic() if now is None else now
        with self._lock:
            return self._resolve(provider, moment).state

    def allows(self, provider: str, *, now: float | None = None) -> bool:
        """Whether a call to ``provider`` may proceed.

        Claims the half-open probe slot as a side effect when it returns ``True``
        in ``HALF_OPEN``. Checking and claiming separately would let two callers
        both see "probe available" and both send one, which is the small herd
        this design exists to avoid.
        """
        moment = time.monotonic() if now is None else now
        with self._lock:
            entry = self._resolve(provider, moment)

            if entry.state is BreakerState.CLOSED:
                return True
            if entry.state is BreakerState.OPEN:
                return False

            if entry.probe_in_flight:
                return False
            entry.probe_in_flight = True
            return True

    def record_success(self, provider: str) -> None:
        with self._lock:
            entry = self._states.setdefault(provider, _ProviderState())
            entry.probe_in_flight = False
            entry.consecutive_failures = 0

            if entry.state is BreakerState.HALF_OPEN:
                entry.consecutive_successes += 1
                if entry.consecutive_successes >= self._policy.success_threshold:
                    entry.state = BreakerState.CLOSED
                    entry.consecutive_successes = 0
            else:
                entry.consecutive_successes = 0

    def record_failure(self, provider: str, *, now: float | None = None) -> None:
        """Record a *transient* failure. Permanent ones must not be passed here.

        The caller filters, using the same classification retry uses, so the two
        cannot drift into disagreeing about what counts as broken.
        """
        moment = time.monotonic() if now is None else now
        with self._lock:
            entry = self._states.setdefault(provider, _ProviderState())
            entry.probe_in_flight = False
            entry.consecutive_successes = 0
            entry.consecutive_failures += 1

            if entry.state is BreakerState.HALF_OPEN:
                # The probe failed. Back to open, cooldown restarts from now.
                entry.state = BreakerState.OPEN
                entry.opened_at = moment
                return

            if entry.consecutive_failures >= self._policy.failure_threshold:
                entry.state = BreakerState.OPEN
                entry.opened_at = moment

    def reset(self, provider: str) -> None:
        """Forget a provider's history. For tests and for an explicit user retry."""
        with self._lock:
            self._states.pop(provider, None)

    def _resolve(self, provider: str, now: float) -> _ProviderState:
        """State with the cooldown applied. Caller holds the lock."""
        entry = self._states.setdefault(provider, _ProviderState())
        if (
            entry.state is BreakerState.OPEN
            and now - entry.opened_at >= self._policy.cooldown_seconds
        ):
            entry.state = BreakerState.HALF_OPEN
            entry.consecutive_successes = 0
            entry.probe_in_flight = False
        return entry
