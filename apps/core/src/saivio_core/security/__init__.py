"""Security primitives for the sidecar boundary.

This package implements ADR-001. Nothing here depends on a transport: the
boundary's authentication and isolation decisions must be testable without a
socket.
"""

from __future__ import annotations

from saivio_core.security.environment import (
    CHILD_ENV_ALLOWLIST,
    ChildEnvironmentError,
    bootstrap_session_token,
    build_child_environment,
    scrub_token,
)
from saivio_core.security.process import ChildResult, run_child, spawn_detached
from saivio_core.security.token import (
    SecretSink,
    SecurityBootstrapError,
    SessionToken,
    TokenFormatError,
    TokenMissingError,
    TokenWeakError,
    generate_token,
    load_token,
)

__all__ = [
    "CHILD_ENV_ALLOWLIST",
    "ChildEnvironmentError",
    "ChildResult",
    "SecretSink",
    "SecurityBootstrapError",
    "SessionToken",
    "TokenFormatError",
    "TokenMissingError",
    "TokenWeakError",
    "bootstrap_session_token",
    "build_child_environment",
    "generate_token",
    "load_token",
    "run_child",
    "scrub_token",
    "spawn_detached",
]
