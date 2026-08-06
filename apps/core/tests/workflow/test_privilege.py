"""A workflow's privilege is derived, never declared.

The failure this prevents is silent and is the reason derivation beats a written
constant: someone adds a MUTATING step to a workflow whose tier still says
READ_ONLY, and the workflow becomes a way to reach a privileged capability
through an unprivileged door. Every test passes, because nothing was checking.
"""

from __future__ import annotations

import pytest

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.capabilities import contracts
from saivio_core.workflow import Step, Workflow, capability_for, privilege_of, workflows


def _capability(name: str, tier: RiskTier, egress: EgressClass) -> Capability:
    return Capability(
        id=name,
        tier=tier,
        egress=egress,
        disclosure=f"Do {name}. Stated so a user can consent to it.",
        reversible=tier is not RiskTier.MUTATING,
    )


LOOKUP = {
    "read": _capability("read", RiskTier.READ_ONLY, EgressClass.NONE),
    "scan": _capability("scan", RiskTier.ACTIVE_SCAN, EgressClass.METADATA),
    "mutate": _capability("mutate", RiskTier.MUTATING, EgressClass.CONTENT),
}


def _workflow(*names: str) -> Workflow:
    return Workflow(id="w", question="?", steps=tuple(Step(name) for name in names))


# --- the maximum, not the first, not the average --------------------------


def test_privilege_is_the_maximum_over_steps() -> None:
    tier, egress = privilege_of(_workflow("read", "scan"), LOOKUP)
    assert tier is RiskTier.ACTIVE_SCAN
    assert egress is EgressClass.METADATA


def test_one_privileged_step_raises_the_whole_workflow() -> None:
    """The rule that matters. A workflow that is mostly harmless is not harmless."""
    tier, egress = privilege_of(_workflow("read", "scan", "mutate"), LOOKUP)
    assert tier is RiskTier.MUTATING
    assert egress is EgressClass.CONTENT


def test_step_order_does_not_change_privilege() -> None:
    """Taking the first step's tier would be an easy and undetectable mistake."""
    assert privilege_of(_workflow("mutate", "read"), LOOKUP) == privilege_of(
        _workflow("read", "mutate"), LOOKUP
    )


def test_an_all_read_only_workflow_stays_read_only() -> None:
    """Derivation must not inflate privilege either - that would make voice
    unable to run things it is entitled to run."""
    tier, egress = privilege_of(_workflow("read"), LOOKUP)
    assert tier is RiskTier.READ_ONLY
    assert egress is EgressClass.NONE


def test_tier_and_egress_are_maximised_independently() -> None:
    """The two axes are maximised separately, not taken from one winning step.

    The first draft of this test used a READ_ONLY capability with CONTENT egress
    and was refused at construction: ADR-002 forbids it, because egress is never
    read-only. So the axes are independent only above that floor, which is what
    this now asserts - a quiet MUTATING step and a loud ACTIVE_SCAN one.
    """
    lookup = dict(LOOKUP)
    lookup["quiet_mutate"] = _capability("quiet_mutate", RiskTier.MUTATING, EgressClass.METADATA)
    lookup["loud_scan"] = _capability("loud_scan", RiskTier.ACTIVE_SCAN, EgressClass.CONTENT)
    tier, egress = privilege_of(_workflow("quiet_mutate", "loud_scan"), lookup)
    assert tier is RiskTier.MUTATING, "from the quiet mutating step"
    assert egress is EgressClass.CONTENT, "from the loud scanning step"


def test_egress_can_never_come_from_a_read_only_step() -> None:
    """ADR-002, asserted here because it is what makes the axes only partly
    independent: a workflow with any egress is at least an active scan."""
    from saivio_core.authz.capability import CapabilityError

    with pytest.raises(CapabilityError):
        _capability("impossible", RiskTier.READ_ONLY, EgressClass.METADATA)


# --- a voice caller cannot reach a scan through a workflow ----------------


def test_a_read_only_caller_cannot_run_a_scanning_workflow() -> None:
    """ADR-002 hardcodes voice to READ_ONLY. Asserted as the tier comparison the
    gateway performs, so a workflow cannot become a privilege-escalation door."""
    tier, _ = privilege_of(_workflow("read", "scan"), LOOKUP)
    assert tier > RiskTier.READ_ONLY


# --- the derived capability ------------------------------------------------


def test_the_disclosure_names_everything_the_workflow_does() -> None:
    """Consent to a workflow is consent to every step. A generic sentence would
    be consent to something unspecified."""
    capability = capability_for(_workflow("read", "scan"), LOOKUP)
    assert "Do read." in capability.disclosure
    assert "Do scan." in capability.disclosure


def test_an_undeclared_step_is_refused_loudly() -> None:
    """A workflow naming a capability that does not exist must not silently
    produce a low privilege by skipping it."""
    with pytest.raises(KeyError):
        privilege_of(_workflow("read", "ghost"), LOOKUP)


# --- against the real registry --------------------------------------------


def test_every_declared_workflow_derives_a_usable_capability() -> None:
    lookup = {row.capability.id: row.capability for row in contracts()}
    for workflow in workflows():
        capability = capability_for(workflow, lookup)
        assert capability.id == workflow.id
        assert capability.disclosure.startswith(workflow.question)
        # Every step's privilege is covered by the workflow's.
        for step in workflow.steps:
            assert capability.tier >= lookup[step.capability_id].tier
            assert capability.egress >= lookup[step.capability_id].egress
