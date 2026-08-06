"""Declared workflows.

One tuple, the same shape as ``capabilities/registry.py``: adding a workflow is a
row, not an edit to the engine.

``url.safety`` now runs two steps: ``dns.resolve`` and ``url.reputation.domain``.
That is the first workflow whose aggregation receives *mixed* evidence - one step
that reports facts and no verdict, one that reports a verdict - which is what the
precedence rules were written for and could not previously be exercised.

``ip.reputation`` now runs in stage 2, consuming the ``dns.ipv4`` artifact that
``dns.resolve`` produces. It is *declared*, not discovered: the engine orders
steps and never adds them, so the workflow's privilege stays computable from its
declaration.
"""

from __future__ import annotations

from .types import Step, Workflow

__all__ = ["WORKFLOWS", "route_for", "workflow_for", "workflows"]

WORKFLOWS: tuple[Workflow, ...] = (
    Workflow(
        id="url.safety",
        question="Is this website safe?",
        steps=(
            Step("dns.resolve", produces=frozenset({"dns.ipv4", "dns.ipv6"})),
            Step("url.reputation.domain"),
            # Runs in stage 2: it consumes what DNS produces. Declared here, not
            # discovered at runtime - the engine orders steps, never adds them.
            Step("ip.reputation", consumes=frozenset({"dns.ipv4"})),
        ),
    ),
    Workflow(
        id="ip.safety",
        question="Is this IP address dangerous?",
        steps=(Step("ip.reputation"),),
    ),
)


def workflows() -> tuple[Workflow, ...]:
    return WORKFLOWS


def workflow_for(workflow_id: str) -> Workflow:
    for workflow in WORKFLOWS:
        if workflow.id == workflow_id:
            return workflow
    raise KeyError(f"No workflow declared with id {workflow_id!r}.")


def route_for(workflow: Workflow) -> str:
    """The HTTP path a workflow is served at.

    One prefix, ``/v1``, shared with every capability route. A second prefix
    would be two conventions with no benefit, and the first person to add a
    route would have to guess which one applies.
    """
    return f"/v1/workflows/{workflow.id}"
