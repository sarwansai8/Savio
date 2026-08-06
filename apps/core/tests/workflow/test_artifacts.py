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
