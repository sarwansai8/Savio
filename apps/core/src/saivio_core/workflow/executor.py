"""A workflow, presented to the gateway as an ordinary capability.

This is what makes "workflow = capability" real rather than a slogan. The
gateway does not know it is running a workflow: it authorises, audits, routes and
times one capability id, through exactly the code path every other capability
uses. Nothing new writes to the audit chain, nothing new decides authorization,
and there is no second request pipeline to keep in step with the first.

The engine runs *inside* the executor, so the steps it dispatches are the
implementation of an operation the user already consented to - not separate
operations needing their own decisions.
"""

from __future__ import annotations

from saivio_core.execution import (
    Dispatcher,
    ExecutionContext,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
)
from saivio_core.observability import Journal

from .engine import evidence_of, run
from .types import Workflow

__all__ = ["WorkflowExecutor"]


class WorkflowExecutor:
    """Runs one workflow's steps and returns its assessment as evidence.

    Holds the same ``Dispatcher`` that holds it. That looks circular and is not:
    the dispatcher is created first and this executor is registered into it
    afterwards, so by the time ``run`` is called the registration is complete.
    Passing the dispatcher rather than a fresh one is the point - the steps must
    resolve through the same registry, with the same timeouts, that a direct
    call to those capabilities would use.
    """

    def __init__(self, workflow: Workflow, dispatcher: Dispatcher, journal: Journal) -> None:
        self._workflow = workflow
        self._dispatcher = dispatcher
        self._journal = journal

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        target = request.target
        if target is None:
            # Fail-closed, and as a value rather than an exception: a workflow
            # with no target is a caller error, not a broken system.
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail="no_target"
            )

        context = request.parameters.get("context")
        if not isinstance(context, ExecutionContext):
            # A programming error, so it raises: every gateway path builds a
            # context, and silently inventing one here would mint a second
            # correlation ID for a request that already has one.
            raise RuntimeError(
                f"Workflow {self._workflow.id!r} dispatched without an ExecutionContext."
            )

        assessment = await run(
            self._workflow,
            target,
            dispatcher=self._dispatcher,
            context=context,
            journal=self._journal,
        )
        return ExecutionResult.success(request.capability_id, evidence_of(assessment))
