"""Execution dispatcher (Milestone 2 Step 8).

Receives an already-authorised request and routes it to the executor registered
for that capability. It knows nothing about HTTP, nothing about planning, and
nothing about which capability is "important" - adding a capability must not
require changing this file.

What it owns:

* the capability-id -> executor mapping, and its integrity;
* deadlines, so one slow executor cannot hold a request open indefinitely;
* exception isolation, so an executor raising cannot be mistaken for a verdict.

What it deliberately does not own: audit records. The authorization middleware
already writes intent before and outcome after (ADR-002 §4.3). Writing them here
too would double every record, and moving them here would put the audit decision
below the authorization decision that depends on it.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

import anyio

from saivio_core.authz import Capability
from saivio_core.execution.types import ExecutionRequest, ExecutionResult, ExecutionStatus

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "Dispatcher",
    "DispatcherError",
    "DuplicateExecutorError",
    "Executor",
    "Registration",
    "UnknownCapabilityError",
]

#: Ceiling for any single execution. "No limit" cannot be expressed, for the same
#: reason it cannot be expressed for subprocesses: a hung executor must not be
#: able to wedge the sidecar.
DEFAULT_TIMEOUT_SECONDS = 30.0


@runtime_checkable
class Executor(Protocol):
    """One capability's implementation.

    Async because every realistic executor is I/O bound - a reputation lookup, a
    file read, a subprocess. A synchronous executor blocks the event loop, so the
    contract makes the asynchronous case the default rather than the exception.
    """

    async def run(self, request: ExecutionRequest) -> ExecutionResult: ...


class DispatcherError(RuntimeError):
    """A dispatch could not be attempted."""


class UnknownCapabilityError(DispatcherError):
    """No executor is registered for that capability.

    Raised rather than returned as a failed result: an unregistered capability is
    a programming or configuration error, not an operational outcome, and
    flattening it into ``ExecutionStatus.FAILED`` would hide a missing wiring bug
    inside ordinary failure statistics.
    """


class DuplicateExecutorError(DispatcherError):
    """Two different executors were registered for one capability."""


@dataclass(frozen=True, slots=True)
class Registration:
    capability: Capability
    executor: Executor
    timeout: float


class Dispatcher:
    """Thread-safe registry of executors, plus the dispatch itself."""

    __slots__ = ("_lock", "_registrations")

    def __init__(self) -> None:
        self._registrations: dict[str, Registration] = {}
        self._lock = threading.Lock()

    # -- registration -----------------------------------------------------

    def register(
        self,
        capability: Capability,
        executor: Executor,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        """Bind one executor to one capability.

        Re-registering the identical capability and executor is a no-op, so that
        module reimport is harmless. Registering a *different* executor for a
        capability that already has one is refused: silently replacing would mean
        the last import to run decides what a capability does.
        """
        if timeout <= 0:
            raise ValueError(f"Timeout for {capability.id!r} must be positive; got {timeout}.")
        if not isinstance(executor, Executor):
            raise TypeError(f"Executor for {capability.id!r} does not implement `async run`.")

        with self._lock:
            existing = self._registrations.get(capability.id)
            if existing is not None:
                if existing.executor is executor and existing.capability == capability:
                    return
                raise DuplicateExecutorError(
                    f"{capability.id!r} already has an executor; refusing to replace it."
                )
            self._registrations[capability.id] = Registration(
                capability=capability, executor=executor, timeout=timeout
            )

    def registered(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._registrations)

    def capability_for(self, capability_id: str) -> Capability:
        """The declared capability, for a caller that needs its tier or egress."""
        return self._registration(capability_id).capability

    def _registration(self, capability_id: str) -> Registration:
        with self._lock:
            registration = self._registrations.get(capability_id)
        if registration is None:
            raise UnknownCapabilityError(f"No executor is registered for {capability_id!r}.")
        return registration

    # -- dispatch ---------------------------------------------------------

    async def dispatch(self, request: ExecutionRequest) -> ExecutionResult:
        """Run the registered executor under its deadline.

        Never propagates an executor's exception. Every failure becomes a status,
        because an exception escaping here would reach a caller that has no way to
        distinguish "the scan found nothing" from "the scan did not happen" - and
        that distinction is the whole of R1.

        ``BaseException`` is deliberately *not* caught: cancellation and
        ``KeyboardInterrupt`` must continue to propagate, or shutdown stops
        working.
        """
        registration = self._registration(request.capability_id)

        try:
            with anyio.fail_after(registration.timeout):
                result = await registration.executor.run(request)
        except TimeoutError:
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.TIMED_OUT,
                detail=f"exceeded {registration.timeout:g}s",
            )
        except Exception as error:
            # Type name only. An exception message from an executor processing
            # hostile input may quote that input, or a secret it found (R8).
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.FAILED,
                detail=type(error).__name__,
            )

        if not isinstance(result, ExecutionResult):
            # A misbehaving executor must not be able to inject an arbitrary
            # object into the response path.
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.FAILED,
                detail="executor_returned_non_result",
            )

        if result.capability_id != request.capability_id:
            # An executor answering for a capability it was not asked about would
            # let one capability's grant authorise another's work.
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.FAILED,
                detail="capability_mismatch",
            )

        return result
