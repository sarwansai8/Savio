"""Transport boundary for the sidecar (ADR-001)."""

from __future__ import annotations

from saivio_core.gateway.app import RejectionCounter, create_app
from saivio_core.gateway.boundary import BoundaryMiddleware, RejectionReason
from saivio_core.gateway.server import (
    LOOPBACK_ADDRESS,
    READY_PREFIX,
    BoundSocket,
    authority_for,
    bind_loopback,
    format_ready_line,
    parse_ready_line,
)

__all__ = [
    "LOOPBACK_ADDRESS",
    "READY_PREFIX",
    "BoundSocket",
    "BoundaryMiddleware",
    "RejectionCounter",
    "RejectionReason",
    "authority_for",
    "bind_loopback",
    "create_app",
    "format_ready_line",
    "parse_ready_line",
]
