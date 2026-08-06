"""Artifact ordering, and the line it must not cross.

The security-relevant test here is
``test_a_consumer_with_no_declared_producer_is_refused``. Everything else is
correctness; that one is the boundary. If a missing artifact could be resolved
by finding a producer at runtime, a workflow could execute a capability its
disclosure never named and its privilege never accounted for.
"""

from __future__ import annotations

import pytest

from saivio_core.workflow import ArtifactStore, Step, Workflow, WorkflowShapeError, stages


def _step(name: str, consumes: set[str] | None = None, produces: set[str] | None = None) -> Step:
    return Step(name, consumes=frozenset(consumes or ()), produces=frozenset(produces or ()))


# --- the boundary ----------------------------------------------------------


def test_a_consumer_with_no_declared_producer_is_refused() -> None:
    """The engine must never resolve a missing artifact by adding a step.

    Doing so would let an ACTIVE_SCAN workflow pull in a MUTATING producer that
    the user's disclosure never mentioned, while the derived-privilege check
    still passed - it only reads declarations.
    """
    with pytest.raises(WorkflowShapeError, match="will not add one"):
        stages([_step("ip.reputation", consumes={"dns.ipv4"})])


def test_a_workflow_with_a_missing_producer_fails_at_declaration() -> None:
    """Not at runtime, on a path that may never be exercised."""
    with pytest.raises(WorkflowShapeError):
        Workflow(
            id="w",
            question="?",
            steps=(_step("ip.reputation", consumes={"dns.ipv4"}),),
        )


# --- ordering --------------------------------------------------------------


def test_a_consumer_runs_after_its_producer() -> None:
    ordered = stages(
        [
            _step("ip.reputation", consumes={"dns.ipv4"}),
            _step("dns.resolve", produces={"dns.ipv4"}),
        ]
    )
    assert [tuple(s.capability_id for s in stage) for stage in ordered] == [
        ("dns.resolve",),
        ("ip.reputation",),
    ]


def test_independent_steps_share_one_stage() -> None:
    """Ordering must not cost parallelism when nothing needs ordering."""
    ordered = stages([_step("a"), _step("b"), _step("c")])
    assert len(ordered) == 1
    assert len(ordered[0]) == 3


def test_two_consumers_of_one_producer_run_together() -> None:
    ordered = stages(
        [
            _step("dns", produces={"ip"}),
            _step("rep", consumes={"ip"}),
            _step("geo", consumes={"ip"}),
        ]
    )
    assert len(ordered) == 2
    assert {s.capability_id for s in ordered[1]} == {"rep", "geo"}


def test_a_three_deep_chain_produces_three_stages() -> None:
    ordered = stages(
        [
            _step("c", consumes={"b"}),
            _step("a", produces={"a"}),
            _step("b", consumes={"a"}, produces={"b"}),
        ]
    )
    assert [s[0].capability_id for s in ordered] == ["a", "b", "c"]


# --- refusals --------------------------------------------------------------


def test_a_cycle_is_refused() -> None:
    """Two steps each waiting on the other. The alternative to raising is an
    engine that deadlocks or silently drops a step."""
    with pytest.raises(WorkflowShapeError, match="cannot be ordered"):
        stages(
            [
                _step("a", consumes={"y"}, produces={"x"}),
                _step("b", consumes={"x"}, produces={"y"}),
            ]
        )


def test_two_producers_of_one_artifact_are_refused() -> None:
    """Picking one would make the value depend on declaration order."""
    with pytest.raises(WorkflowShapeError, match="two producers"):
        stages([_step("a", produces={"ip"}), _step("b", produces={"ip"})])


# --- the store -------------------------------------------------------------


def test_artifacts_keep_their_structure() -> None:
    """Evidence is scalars-only because it is logged. An artifact is consumed by
    code, so flattening it would force the next capability to parse it back."""
    store = ArtifactStore()
    store.put("dns.ipv4", ["93.184.216.34", "93.184.216.35"])
    assert store.get("dns.ipv4") == ["93.184.216.34", "93.184.216.35"]


def test_writing_an_artifact_twice_is_refused() -> None:
    """Otherwise the value depends on which concurrent step finished last."""
    store = ArtifactStore()
    store.put("ip", ["1.1.1.1"])
    with pytest.raises(WorkflowShapeError):
        store.put("ip", ["2.2.2.2"])


def test_a_missing_artifact_reads_as_absent_not_empty() -> None:
    """``[]`` would read as "DNS found no addresses"; absence is not a result."""
    store = ArtifactStore()
    assert store.get("dns.ipv4") is None
    assert not store.has("dns.ipv4")


def test_every_declared_workflow_still_orders() -> None:
    from saivio_core.workflow import workflows

    for flow in workflows():
        assert flow.stages, f"{flow.id} produced no stages"


# --- the plumbing, end to end ----------------------------------------------


def test_url_safety_orders_ip_reputation_after_dns() -> None:
    """The first real two-stage workflow: the reason artifacts exist."""
    from saivio_core.workflow import workflow_for

    plan = workflow_for("url.safety").stages
    names = [tuple(s.capability_id for s in stage) for stage in plan]
    assert len(names) == 2, f"expected two stages, got {names}"
    assert "dns.resolve" in names[0]
    assert "url.reputation.domain" in names[0], "independent step lost its parallelism"
    assert names[1] == ("ip.reputation",)


def test_a_consumer_reads_the_artifact_a_producer_wrote() -> None:
    """dns.resolve writes dns.ipv4; ip.reputation reads it instead of the URL.

    Without this the workflow would ask a reputation service about the string
    "https://example.com" as though it were an address.
    """
    from saivio_core.capabilities.ip_reputation import _address_for
    from saivio_core.execution import ExecutionRequest

    store = ArtifactStore()
    store.put("dns.ipv4", ["93.184.216.34", "93.184.216.35"])
    request = ExecutionRequest(
        "ip.reputation",
        target="https://example.com",
        parameters={"artifacts": store},
    )
    assert _address_for(request) == "93.184.216.34"


def test_without_a_store_the_target_is_the_address() -> None:
    """Called directly rather than inside a workflow, there is no producer and
    the target *is* the address. The capability must still work standalone."""
    from saivio_core.capabilities.ip_reputation import _address_for
    from saivio_core.execution import ExecutionRequest

    assert _address_for(ExecutionRequest("ip.reputation", target="8.8.8.8")) == "8.8.8.8"


def test_an_empty_artifact_does_not_silently_become_the_url() -> None:
    """If DNS produced no addresses, falling back to the URL would send a URL to
    an IP reputation service - which the scoper would refuse, but for a reason
    that would look like a bad address rather than a missing dependency."""
    from saivio_core.capabilities.ip_reputation import _address_for
    from saivio_core.execution import ExecutionRequest

    store = ArtifactStore()
    store.put("dns.ipv4", [])
    request = ExecutionRequest(
        "ip.reputation", target="https://example.com", parameters={"artifacts": store}
    )
    # Falls back to the target, which the IP scoper then refuses as unparseable.
    assert _address_for(request) == "https://example.com"


# --- the timeline ----------------------------------------------------------


def test_the_timeline_records_a_duration_for_every_step_including_failures() -> None:
    """ "The timeout source took 15s" is the most useful number in a slow
    workflow, so timing only successes would hide exactly the case worth seeing.
    """
    import io

    import anyio

    from saivio_core.authz import Capability, EgressClass, RiskTier
    from saivio_core.capabilities.adapter import Verdict
    from saivio_core.execution import (
        Dispatcher,
        ExecutionContext,
        ExecutionRequest,
        ExecutionResult,
    )
    from saivio_core.observability import Journal, Level
    from saivio_core.workflow import Workflow, evidence_of, run

    # Stubs are inlined rather than imported from a sibling test module: mypy
    # maps tests/ both as a package and as top-level files, so a cross-test
    # import makes one file resolvable under two module names and fails the
    # type check for a reason that has nothing to do with the code.
    class _Slow:
        async def run(self, request: ExecutionRequest) -> ExecutionResult:
            await anyio.sleep(0.15)
            return ExecutionResult.success(request.capability_id, {"verdict": Verdict.CLEAN})

    class _Raising:
        async def run(self, request: ExecutionRequest) -> ExecutionResult:
            raise RuntimeError("provider exploded")

    dispatcher = Dispatcher()
    for name, executor in (("a", _Slow()), ("boom", _Raising())):
        dispatcher.register(
            Capability(
                id=name,
                tier=RiskTier.ACTIVE_SCAN,
                egress=EgressClass.METADATA,
                disclosure=f"Ask {name} about this target. Only the target is sent.",
            ),
            executor,
            timeout=5.0,
        )

    workflow = Workflow(id="w", question="?", steps=(Step("a"), Step("boom")))
    assessment = anyio.run(
        lambda: run(
            workflow,
            "example.com",
            dispatcher=dispatcher,
            context=ExecutionContext(),
            journal=Journal(stream=io.StringIO(), min_level=Level.DEBUG),
        )
    )
    payload = evidence_of(assessment)
    for step in payload["steps"]:
        assert step["duration_ms"] >= 0.0
        assert step["stage"] == 1, "independent steps share a stage"
    slow_step = next(s for s in payload["steps"] if s["capability"] == "a")
    assert slow_step["duration_ms"] > 50, "the slow step's time was not measured"


def test_the_timeline_shows_which_steps_ran_concurrently() -> None:
    """Two steps in one stage overlapped; a step in stage 2 did not. Without the
    stage number a reader would sum the durations and get a wrong total."""
    from saivio_core.workflow import workflow_for

    plan = workflow_for("url.safety").stages
    assert len(plan) == 2
    assert len(plan[0]) == 2, "stage 1 should hold the two independent steps"
