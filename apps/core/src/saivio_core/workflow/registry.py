"""Declared workflows.

One tuple, the same shape as ``capabilities/registry.py``: adding a workflow is a
row, not an edit to the engine.

**Measured limitation, recorded rather than hidden.** The flagship question "is
this URL safe?" wants domain reputation *and* the reputation of the IP it
resolves to. Saivio has both capabilities - but no DNS capability, so there is
nothing to turn the URL into an IP. ``url.safety`` therefore declares the one
step it can honestly run today.

That makes ``dns.resolve`` the highest-value capability to add next, ahead of
anything on a feature list: it is the missing edge that turns the flagship
workflow from one source into three. A workflow engine consulting a single
source is not yet earning its existence.
"""

from __future__ import annotations

from .types import Step, Workflow

__all__ = ["WORKFLOWS", "route_for", "workflow_for", "workflows"]

WORKFLOWS: tuple[Workflow, ...] = (
    Workflow(
        id="url.safety",
        question="Is this website safe?",
        steps=(Step("url.reputation.domain"),),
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
