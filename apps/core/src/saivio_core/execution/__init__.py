"""Execution dispatch (Milestone 2 Step 8).

Sits below authorization, confirmation, and audit. Adding a capability means
registering an executor; it must never mean editing the dispatcher.
"""

from __future__ import annotations

from saivio_core.execution.context import ExecutionContext
from saivio_core.execution.correlation import (
    CORRELATION_HEADER,
    CorrelationId,
    generate_correlation_id,
    parse_correlation_id,
)
from saivio_core.execution.dispatcher import (
    DEFAULT_TIMEOUT_SECONDS,
    Dispatcher,
    DispatcherError,
    DuplicateExecutorError,
    Executor,
    Registration,
    UnknownCapabilityError,
)
from saivio_core.execution.types import ExecutionRequest, ExecutionResult, ExecutionStatus

__all__ = [
    "CORRELATION_HEADER",
    "DEFAULT_TIMEOUT_SECONDS",
    "CorrelationId",
    "Dispatcher",
    "DispatcherError",
    "DuplicateExecutorError",
    "ExecutionContext",
    "ExecutionRequest",
    "ExecutionResult",
    "ExecutionStatus",
    "Executor",
    "Registration",
    "UnknownCapabilityError",
    "generate_correlation_id",
    "parse_correlation_id",
]
