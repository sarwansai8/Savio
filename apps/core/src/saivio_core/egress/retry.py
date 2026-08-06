"""Retry policy for outbound calls.

Classification, not exception types
-----------------------------------
The retry decision reads an ``EgressResponse``. It knows nothing about httpx,
sockets, DNS, or providers, so a new provider or a swapped HTTP library cannot
change what "retryable" means.

Where the classification lives is the subtle part. ``EgressOutcome.is_retryable``
is a coarse gate, but it cannot decide 5xx on its own: **502, 503 and 504 are
worth retrying and 500 is not.** A 502 or 504 is a load balancer reporting that
something behind it was briefly unavailable, which is exactly the condition that
clears. A 500 is usually a bug in the provider's handler, and it will still be a
bug 200ms later - retrying it burns quota and latency to reach the same answer.

So the decision is a function of the whole response, and it lives here next to the
policy that consumes it rather than being split between an enum and a caller.

Budget, not just per-attempt timeouts
--------------------------------------
Three attempts at a 10s per-attempt timeout is 30s of network time before any
backoff, and the capability's own deadline is 30s. Retrying without a total
budget means the dispatcher cancels mid-retry: the work is wasted, the user waits
the full deadline, and the result is a timeout that a shorter retry would have
avoided.

``RetryPolicy.deadline`` therefore bounds the whole sequence. Attempts stop when
the remaining budget cannot fit another attempt, and the last response is
returned as-is rather than being replaced with a synthetic timeout - the caller
should see what actually happened on the final try.

Full jitter
-----------
``delay = random_between(0, min(cap, base * 2**attempt))``.

Not "exponential plus a little noise": full jitter, where the delay is drawn from
the whole interval. With many clients retrying a provider that just recovered,
partial jitter still leaves them clustered near the top of each interval and the
provider gets a second thundering herd. Full jitter spreads them across it. The
cost is that an individual retry can happen sooner than the nominal backoff, which
is acceptable because the cap still bounds the worst case.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from saivio_core.egress.result import EgressOutcome, EgressResponse

__all__ = [
    "RETRYABLE_SERVER_STATUSES",
    "RetryPolicy",
    "next_delay_seconds",
    "should_retry",
]

#: 5xx codes worth a second attempt. 500 is deliberately absent - see the module
#: docstring. 501 (not implemented) and 505 (version unsupported) are permanent
#: statements about the endpoint and are likewise excluded.
RETRYABLE_SERVER_STATUSES = frozenset({502, 503, 504})


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """How many times, how long between, and how long in total.

    Frozen: a policy that can be mutated at runtime is a way for one capability's
    retry behaviour to change another's.
    """

    #: Total attempts including the first. 3 means one try and two retries.
    max_attempts: int = 3
    #: First backoff interval. Doubles each attempt, before jitter.
    base_delay_seconds: float = 0.5
    #: Ceiling on a single backoff, so exponential growth cannot outrun the budget.
    max_delay_seconds: float = 8.0
    #: Total wall-clock budget for the whole sequence, or ``None`` for per-attempt
    #: bounds only. Callers inside a capability should always set this from the
    #: capability's own deadline.
    total_budget_seconds: float | None = None
    #: Injected so tests are deterministic. Jitter that cannot be pinned produces
    #: a test that passes most of the time, which is worse than no test.
    #:
    #: Deliberately ``random`` and not ``secrets``. Jitter here is a *fairness*
    #: mechanism - it spreads reconnects so a recovering provider is not hit by a
    #: synchronised herd - not a secret. An attacker who predicts a backoff
    #: interval learns when we will retry a request they cannot see, which buys
    #: them nothing. A cryptographic generator also cannot be seeded, so switching
    #: would trade reproducible tests for an imaginary property.
    rng: random.Random = field(default_factory=random.Random, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts counts the first try, so it is at least 1")
        if self.base_delay_seconds <= 0:
            raise ValueError("base_delay_seconds must be positive")
        if self.max_delay_seconds < self.base_delay_seconds:
            raise ValueError("max_delay_seconds must be at least base_delay_seconds")
        if self.total_budget_seconds is not None and self.total_budget_seconds <= 0:
            raise ValueError("total_budget_seconds must be positive when set")


def should_retry(response: EgressResponse) -> bool:
    """Whether repeating this identical request could plausibly succeed.

    Reads the response, never an exception. A retry module that caught
    ``httpx.ConnectError`` would have to be edited every time the HTTP library
    changed, and would silently stop retrying anything it had not been taught.
    """
    if response.outcome is EgressOutcome.SERVER_ERROR:
        # The one case the outcome alone cannot decide.
        return response.status_code in RETRYABLE_SERVER_STATUSES
    return response.outcome.is_retryable


def next_delay_seconds(
    policy: RetryPolicy,
    attempt: int,
    retry_after: float | None = None,
) -> float:
    """Backoff before attempt number ``attempt`` (1-based, so the first retry is 2).

    ``retry_after`` is the provider's own instruction, from the ``Retry-After``
    header. It wins over computed backoff when it is longer, because retrying
    before a provider said to is how a client earns a longer ban than the one it
    was avoiding. It is still capped by ``max_delay_seconds``: a provider asking
    for 3600 seconds inside an interactive request is answered by giving up, not
    by sleeping for an hour.
    """
    exponent = max(0, attempt - 2)
    ceiling = min(policy.max_delay_seconds, policy.base_delay_seconds * (2**exponent))
    # Full jitter: drawn from the whole interval, not clustered near the top.
    delay = policy.rng.uniform(0.0, ceiling)

    if retry_after is not None and retry_after > delay:
        delay = min(retry_after, policy.max_delay_seconds)
    return delay
