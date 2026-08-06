"""Running a workflow: concurrency, one identifier, one deadline, isolation."""

from __future__ import annotations

import io
import json
import time
from typing import Any

import anyio
import pytest

from saivio_core.authz import CallerClass, Capability, EgressClass, RiskTier
from saivio_core.capabilities.adapter import Verdict
from saivio_core.execution import (
    Dispatcher,
    ExecutionContext,
    ExecutionRequest,
    ExecutionResult,
)
from saivio_core.observability import Journal, Level
from saivio_core.workflow import Risk, Step, Workflow, evidence_of, run

SLEEP = 0.30


def _capability(name: str) -> Capability:
    return Capability(
        id=name,
        tier=RiskTier.ACTIVE_SCAN,
        egress=EgressClass.METADATA,
        disclosure=f"Ask {name} about this target. Only the target is sent.",
    )


class _Slow:
    """A stub provider. A class, not a bare coroutine function, because
    ``Executor`` is a protocol requiring ``async run`` - the dispatcher refuses
    anything else, which is what stops a plain function being registered by
    accident."""

    def __init__(self, verdict: str, seen: list[str], delay: float = SLEEP) -> None:
        self._verdict = verdict
        self._seen = seen
        self._delay = delay

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        context = request.parameters.get("context")
        self._seen.append(str(context.correlation_id) if context else "none")
        await anyio.sleep(self._delay)
        return ExecutionResult.success(
            request.capability_id, {"verdict": self._verdict, "provider": "stub"}
        )


class _Raising:
    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        raise RuntimeError("provider exploded")


def _slow(verdict: str, seen: list[str]) -> _Slow:
    return _Slow(verdict, seen)


def _raising() -> _Raising:
    return _Raising()


def _dispatcher(executors: dict[str, Any]) -> Dispatcher:
    dispatcher = Dispatcher()
    for name, executor in executors.items():
        dispatcher.register(_capability(name), executor, timeout=5.0)
    return dispatcher


def _journal(stream: io.StringIO) -> Journal:
    return Journal(stream=stream, min_level=Level.DEBUG)


def _events(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


# --- steps run concurrently ------------------------------------------------


def test_steps_run_in_parallel_not_in_series() -> None:
    """Three sources at 300ms each: ~300ms concurrently, ~900ms serially.

    Measured rather than asserted from the use of a task group, because
    ``start_soon`` in a loop that is accidentally awaited would still read like
    concurrency and would not be.
    """
    seen: list[str] = []
    workflow = Workflow(id="w", question="?", steps=(Step("a"), Step("b"), Step("c")))
    dispatcher = _dispatcher({name: _slow(Verdict.CLEAN, seen) for name in ("a", "b", "c")})
    stream = io.StringIO()

    started = time.monotonic()
    assessment = anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=dispatcher,
            context=ExecutionContext(caller=CallerClass.RESTRICTED),
            journal=_journal(stream),
        )
    )
    elapsed = time.monotonic() - started

    assert assessment.risk is Risk.CLEAN
    assert elapsed < SLEEP * 2, f"steps appear to be serial: {elapsed:.2f}s for 3x{SLEEP}s"


def test_every_step_receives_the_same_correlation_id() -> None:
    """One question, one identifier - the fan-out must read as one event."""
    seen: list[str] = []
    workflow = Workflow(id="w", question="?", steps=(Step("a"), Step("b")))
    dispatcher = _dispatcher({name: _slow(Verdict.CLEAN, seen) for name in ("a", "b")})
    context = ExecutionContext()

    anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=dispatcher,
            context=context,
            journal=_journal(io.StringIO()),
        )
    )
    assert set(seen) == {str(context.correlation_id)}


# --- one failing step does not take the others with it --------------------


def test_a_raising_step_does_not_cancel_its_siblings() -> None:
    """A task group cancels every sibling when one task raises.

    That default would turn one flaky provider into a total outage, so the engine
    catches per step. This test fails loudly if that catch is ever removed - the
    other two steps would report nothing.
    """
    seen: list[str] = []
    workflow = Workflow(id="w", question="?", steps=(Step("a"), Step("boom"), Step("c")))
    dispatcher = _dispatcher(
        {
            "a": _slow(Verdict.CLEAN, seen),
            "boom": _raising(),
            "c": _slow(Verdict.CLEAN, seen),
        }
    )
    assessment = anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=dispatcher,
            context=ExecutionContext(),
            journal=_journal(io.StringIO()),
        )
    )
    assert assessment.total == 3
    assert assessment.completed == 2, "siblings were cancelled by the failing step"
    # R1: two clean, one failed - and therefore not clean.
    assert assessment.risk is Risk.INCONCLUSIVE


def test_a_failing_step_records_a_category_not_a_message() -> None:
    """R8: 'provider exploded' must not reach the outcome."""
    workflow = Workflow(id="w", question="?", steps=(Step("boom"),))
    assessment = anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=_dispatcher({"boom": _raising()}),
            context=ExecutionContext(),
            journal=_journal(io.StringIO()),
        )
    )
    detail = assessment.outcomes[0].detail
    assert detail is not None
    assert "exploded" not in detail


# --- evidence ordering and shape ------------------------------------------


def test_evidence_follows_declaration_order_not_completion_order() -> None:
    """The slow step is declared first. If ordering followed completion, two
    identical runs would produce differently ordered evidence."""
    seen: list[str] = []

    quick = _Slow(Verdict.CLEAN, seen, delay=0.0)

    workflow = Workflow(id="w", question="?", steps=(Step("slow"), Step("fast")))
    dispatcher = _dispatcher({"slow": _slow(Verdict.CLEAN, seen), "fast": quick})
    assessment = anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=dispatcher,
            context=ExecutionContext(),
            journal=_journal(io.StringIO()),
        )
    )
    assert [outcome.capability_id for outcome in assessment.outcomes] == ["slow", "fast"]


def test_the_response_payload_never_contains_the_target() -> None:
    """R8, at the last place a value could escape: the response."""
    workflow = Workflow(id="w", question="?", steps=(Step("a"),))
    assessment = anyio.run(
        lambda: run(
            workflow,
            "C:/Users/sai/secret-marker.txt",
            dispatcher=_dispatcher({"a": _slow(Verdict.CLEAN, [])}),
            context=ExecutionContext(),
            journal=_journal(io.StringIO()),
        )
    )
    assert "secret-marker" not in json.dumps(evidence_of(assessment))


def test_the_workflow_logs_one_completion_event_with_counts() -> None:
    stream = io.StringIO()
    workflow = Workflow(id="url.safety", question="?", steps=(Step("a"), Step("boom")))
    anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=_dispatcher({"a": _slow(Verdict.CLEAN, []), "boom": _raising()}),
            context=ExecutionContext(),
            journal=_journal(stream),
        )
    )
    completions = [e for e in _events(stream) if e["event"] == "workflow.completed"]
    assert len(completions) == 1
    event = completions[0]
    assert event["workflow"] == "url.safety"
    assert event["risk"] == "inconclusive"
    assert (event["completed"], event["total"]) == (1, 2)
    assert "example.com" not in json.dumps(event), "R8: the target reached telemetry"


# --- declaration guards ----------------------------------------------------


def test_a_workflow_with_no_steps_is_refused() -> None:
    with pytest.raises(ValueError):
        Workflow(id="w", question="?", steps=())


def test_a_workflow_cannot_repeat_a_capability() -> None:
    """Two identical steps would double-count one source's opinion, which is a
    quiet way to weight a provider without saying so."""
    with pytest.raises(ValueError):
        Workflow(id="w", question="?", steps=(Step("a"), Step("a")))


def test_declared_workflows_only_reference_real_capabilities() -> None:
    """A workflow naming a capability that does not exist would fail at runtime
    as an unrelated error. Caught here instead."""
    from saivio_core.capabilities import contracts
    from saivio_core.workflow import workflows

    declared = {row.capability.id for row in contracts()}
    for workflow in workflows():
        for step in workflow.steps:
            assert step.capability_id in declared, (
                f"workflow {workflow.id!r} names undeclared {step.capability_id!r}"
            )
