"""Running a workflow.

Steps run **concurrently**. A safety question that consults four sources should
take as long as the slowest, not the sum - and more importantly, a serial engine
makes the whole answer hostage to the first slow provider's timeout.

Three properties this engine guarantees, each of which is a test:

* **One correlation ID for the whole workflow.** Every step, every vendor call
  and every log line shares it, so an investigator can see the fan-out as one
  event rather than four unrelated ones.
* **One shared deadline.** The workflow's remaining time bounds every step, so
  four steps with a 30s capability timeout cannot take two minutes. Steps never
  extend it - ``with_deadline`` only ever tightens.
* **A step that fails does not cancel its siblings.** The other sources are still
  worth having; the failure is recorded and R1 handles the consequence at
  aggregation. Cancelling siblings would turn one flaky provider into a total
  outage.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

import anyio

from saivio_core.capabilities.adapter import Verdict
from saivio_core.execution import (
    Dispatcher,
    ExecutionContext,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
)
from saivio_core.observability import Journal

from .aggregate import assess
from .artifacts import ArtifactStore
from .types import Assessment, Step, StepOutcome, Workflow

__all__ = ["run"]


def _verdict_of(result: ExecutionResult) -> str | None:
    """The verdict a completed step reported, if it reported one.

    Reads defensively: a capability is free to return data that is not an
    opinion, and an unrecognised value is treated as *no* verdict rather than
    passed through. An adapter cannot smuggle a fifth verdict into the risk
    engine by returning a novel string.
    """
    if not result.succeeded or result.data is None:
        return None
    raw = result.data.get("verdict")
    return raw if isinstance(raw, str) and raw in Verdict.ALL else None


async def _run_step(
    step: Step,
    target: str,
    dispatcher: Dispatcher,
    context: ExecutionContext,
    into: dict[str, StepOutcome],
    artifacts: ArtifactStore,
    stage: int,
) -> None:
    """Execute one step and record its outcome. Never raises.

    A raising step would abort the task group and take its siblings with it. The
    dispatcher already converts executor failures into ``ExecutionResult``
    values, so this is a belt-and-braces guard against the dispatcher itself -
    and against a capability that is registered but somehow unknown.
    """
    started = time.monotonic()
    try:
        result = await dispatcher.dispatch(
            ExecutionRequest(
                capability_id=step.capability_id,
                target=target,
                parameters={
                    "context": context,
                    "deadline": context.remaining_seconds,
                    # One store per run. A capability reads what earlier stages
                    # produced and writes what it produces; it never learns which
                    # capability produced what, so no coupling is created.
                    "artifacts": artifacts,
                },
            )
        )
    except Exception as error:  # see docstring: a raising step would kill its siblings
        into[step.capability_id] = StepOutcome(
            capability_id=step.capability_id,
            status=ExecutionStatus.FAILED,
            detail=type(error).__name__,
            duration_ms=round((time.monotonic() - started) * 1000, 1),
            stage=stage,
        )
        return

    into[step.capability_id] = StepOutcome(
        capability_id=step.capability_id,
        status=result.status,
        verdict=_verdict_of(result),
        detail=result.detail,
        duration_ms=round((time.monotonic() - started) * 1000, 1),
        stage=stage,
    )


async def run(
    workflow: Workflow,
    target: str,
    *,
    dispatcher: Dispatcher,
    context: ExecutionContext,
    journal: Journal,
) -> Assessment:
    """Run every step of ``workflow`` against ``target`` and assess the result."""
    outcomes: dict[str, StepOutcome] = {}
    artifacts = ArtifactStore()

    # Stages run in order; the steps inside one stage run together. A workflow
    # with no artifact dependencies is a single stage, so the fully-parallel case
    # is unchanged - ordering costs nothing when nothing needs ordering.
    for number, stage in enumerate(workflow.stages, start=1):
        async with anyio.create_task_group() as steps:
            for step in stage:
                steps.start_soon(
                    _run_step, step, target, dispatcher, context, outcomes, artifacts, number
                )

    # Declaration order, not completion order: the same workflow must produce the
    # same evidence ordering every run, or two identical assessments will look
    # different to anything comparing them.
    assessment = assess(
        workflow.id,
        (outcomes[step.capability_id] for step in workflow.steps),
    )

    journal.info(
        "workflow.completed",
        correlation_id=str(context.correlation_id),
        workflow=workflow.id,
        caller=context.caller.value,
        risk=assessment.risk.value,
        reason=assessment.reason,
        completed=assessment.completed,
        reporting=assessment.reporting,
        total=assessment.total,
        duration_ms=round(context.elapsed_ms, 1),
    )
    return assessment


def evidence_of(assessment: Assessment) -> Mapping[str, Any]:
    """The response payload for an assessment.

    Counts, categories and capability IDs only - no target, no provider message,
    no exception text. Everything here crosses into a response and a log (R8).
    """
    return {
        "workflow": assessment.workflow_id,
        "risk": assessment.risk.value,
        "reason": assessment.reason,
        "stages": max((outcome.stage for outcome in assessment.outcomes), default=0),
        "sources": {
            "total": assessment.total,
            "completed": assessment.completed,
            "reporting": assessment.reporting,
        },
        "steps": [
            {
                "capability": outcome.capability_id,
                "status": outcome.status.value,
                "verdict": outcome.verdict,
                "reason": outcome.detail,
                # The timeline. Durations and a stage number are counters, not
                # content, so they are safe to surface and to log (R8). Steps
                # sharing a stage ran concurrently: their times overlap rather
                # than sum, which is why the stage number is here and not implied
                # by position.
                "duration_ms": outcome.duration_ms,
                "stage": outcome.stage,
            }
            for outcome in assessment.outcomes
        ],
    }
