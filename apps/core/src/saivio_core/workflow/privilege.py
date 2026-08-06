"""A workflow's privilege, derived from the steps it runs.

Sai's rule: **lowest privilege wins.** A workflow cannot be less privileged than
the most privileged thing it does, so its tier and egress are the *maximum* over
its steps. The consequence is the one that matters: a voice caller, hardcoded to
``READ_ONLY`` (ADR-002), cannot run a workflow containing an ``ACTIVE_SCAN``
step - even though it could run every ``READ_ONLY`` step in that workflow
individually.

Deriving rather than declaring is deliberate. A hand-written tier on a workflow
would be a number someone has to remember to raise when a step is added, and the
failure mode is silent: the workflow keeps its old, lower tier and becomes a way
to reach a privileged capability through an unprivileged door. ``max`` over the
steps cannot drift.

``EgressClass`` and ``RiskTier`` are both ``IntEnum`` and documented as ordered,
so ``max`` is meaningful here rather than incidental.
"""

from __future__ import annotations

from collections.abc import Mapping

from saivio_core.authz import Capability, EgressClass, RiskTier

from .types import Workflow

__all__ = ["capability_for", "privilege_of"]


def privilege_of(
    workflow: Workflow, capabilities: Mapping[str, Capability]
) -> tuple[RiskTier, EgressClass]:
    """The tier and egress a caller must be permitted to run ``workflow``."""
    missing = [
        step.capability_id for step in workflow.steps if step.capability_id not in capabilities
    ]
    if missing:
        raise KeyError(f"Workflow {workflow.id!r} names undeclared capabilities: {missing}")

    steps = [capabilities[step.capability_id] for step in workflow.steps]
    return (
        max(step.tier for step in steps),
        max(step.egress for step in steps),
    )


def capability_for(workflow: Workflow, capabilities: Mapping[str, Capability]) -> Capability:
    """The workflow as a capability, so the gateway can authorise and audit it.

    This is what makes a workflow a first-class operation rather than a shortcut
    around the authorization model: it is granted, denied, and written to the
    audit chain exactly like any other capability, through the same code path.

    The disclosure is composed from the steps' own disclosures. A user consenting
    to a workflow is consenting to everything it does, so the sentence they read
    has to say so - a generic "runs a safety check" would be consent to something
    unspecified.
    """
    tier, egress = privilege_of(workflow, capabilities)
    steps = [capabilities[step.capability_id] for step in workflow.steps]
    detail = " ".join(step.disclosure for step in steps)
    return Capability(
        id=workflow.id,
        tier=tier,
        egress=egress,
        disclosure=f"{workflow.question} To answer, Saivio does the following. {detail}",
    )
