"""Outbound network access, under policy.

The only place in this codebase that talks to the internet. Destinations come
from configuration, never from a caller - see ``client.py`` for why that is a
security property rather than a convenience.

Layering is by module, not by wrapper class: classification in ``retry.py``,
health tracking in ``breaker.py``, per-provider policy in ``provider.py``,
transport in ``client.py``. See ``provider.py`` for why not a wrapper stack.
"""

from __future__ import annotations

from saivio_core.egress.breaker import BreakerPolicy, BreakerState, CircuitBreaker
from saivio_core.egress.client import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    EgressClient,
)
from saivio_core.egress.metrics import (
    METRIC_NAMES,
    ProviderMetrics,
    ProviderSnapshot,
)
from saivio_core.egress.provider import ProviderContract, ProviderContractError
from saivio_core.egress.result import EgressOutcome, EgressResponse
from saivio_core.egress.retry import (
    RETRYABLE_SERVER_STATUSES,
    RetryPolicy,
    next_delay_seconds,
    should_retry,
)

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_RESPONSE_BYTES",
    "METRIC_NAMES",
    "RETRYABLE_SERVER_STATUSES",
    "BreakerPolicy",
    "BreakerState",
    "CircuitBreaker",
    "EgressClient",
    "EgressOutcome",
    "EgressResponse",
    "ProviderContract",
    "ProviderContractError",
    "ProviderMetrics",
    "ProviderSnapshot",
    "RetryPolicy",
    "next_delay_seconds",
    "should_retry",
]
