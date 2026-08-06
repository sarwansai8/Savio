"""Outbound network access, under policy.

The only place in this codebase that talks to the internet. Destinations come
from configuration, never from a caller - see ``client.py`` for why that is a
security property rather than a convenience.
"""

from __future__ import annotations

from saivio_core.egress.client import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    EgressClient,
)
from saivio_core.egress.result import EgressOutcome, EgressResponse

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "MAX_RESPONSE_BYTES",
    "EgressClient",
    "EgressOutcome",
    "EgressResponse",
]
