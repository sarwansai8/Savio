"""Execution request and result types.

A failed execution is *inconclusive*, never *clean* (R1). That is why
``ExecutionResult`` carries a status rather than an optional payload: a caller
cannot mistake "nothing came back" for "nothing was found".
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__all__ = ["ExecutionRequest", "ExecutionResult", "ExecutionStatus"]


class ExecutionStatus(Enum):
    SUCCEEDED = "succeeded"
    #: The executor ran and raised. Not a verdict; the operation did not complete.
    FAILED = "failed"
    #: The executor exceeded its deadline and was cancelled.
    TIMED_OUT = "timed_out"
    #: A precondition the executor needs was absent - no API key, no network,
    #: a missing tool. Distinct from FAILED because the fix is different.
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    """What the dispatcher hands an executor.

    Deliberately narrow. The executor receives the capability it was registered
    for, the target, and typed parameters - not the HTTP scope, not the session
    token, not the caller's headers. An executor that cannot reach the transport
    cannot leak it.
    """

    capability_id: str
    target: str | None = None
    parameters: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """The outcome of one dispatch.

    ``data`` is only meaningful when ``status`` is ``SUCCEEDED``; the constructor
    refuses any other combination so a caller reading ``data`` without checking
    ``status`` cannot silently treat a failure as an empty success.
    """

    capability_id: str
    status: ExecutionStatus
    data: Mapping[str, Any] | None = None
    #: Short, non-sensitive category. Never an exception message: executor output
    #: originates from attacker-controlled input and may echo secrets (R8).
    detail: str | None = None

    def __post_init__(self) -> None:
        if self.status is not ExecutionStatus.SUCCEEDED and self.data is not None:
            raise ValueError(
                f"ExecutionResult for {self.capability_id!r} carries data with "
                f"status {self.status.value}; only SUCCEEDED may carry data."
            )

    @property
    def succeeded(self) -> bool:
        return self.status is ExecutionStatus.SUCCEEDED

    @staticmethod
    def success(capability_id: str, data: Mapping[str, Any]) -> ExecutionResult:
        return ExecutionResult(capability_id, ExecutionStatus.SUCCEEDED, data=data)

    @staticmethod
    def failure(
        capability_id: str,
        status: ExecutionStatus,
        detail: str | None = None,
    ) -> ExecutionResult:
        if status is ExecutionStatus.SUCCEEDED:
            raise ValueError("failure() cannot construct a SUCCEEDED result.")
        return ExecutionResult(capability_id, status, detail=detail)
