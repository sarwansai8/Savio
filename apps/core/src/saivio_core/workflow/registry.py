"""Declared workflows.

One tuple, the same shape as ``capabilities/registry.py``: adding a workflow is a
row, not an edit to the engine.

``url.safety`` now runs two steps: ``dns.resolve`` and ``url.reputation.domain``.
That is the first workflow whose aggregation receives *mixed* evidence - one step
that reports facts and no verdict, one that reports a verdict - which is what the
precedence rules were written for and could not previously be exercised.

**Still missing, recorded rather than hidden.** ``ip.reputation`` is not a step
here yet, because nothing feeds it: the engine dispatches every step against the
same target, and the IP has to come *from* the DNS answer. Chaining a step's
output into another step's input is a real feature the engine does not have, and
it should be added when a second workflow needs it rather than invented now for
one. Until then ``ip.safety`` takes an address directly.
"""

from __future__ import annotations

from .types import Step, Workflow

__all__ = ["WORKFLOWS", "route_for", "workflow_for", "workflows"]

WORKFLOWS: tuple[Workflow, ...] = (
    Workflow(
        id="url.safety",
        question="Is this website safe?",
        steps=(Step("dns.resolve"), Step("url.reputation.domain")),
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
