"""Capability descriptors and the registry (ADR-002 sections 3, 3.4)."""

from __future__ import annotations

import pytest

from saivio_core.authz import (
    Capability,
    CapabilityError,
    CapabilityRegistry,
    EgressClass,
    RiskTier,
    UndeclaredCapabilityError,
)

DISCLOSURE = "Read the list of running processes on this computer."


def _cap(**overrides: object) -> Capability:
    base: dict[str, object] = {
        "id": "test.capability",
        "tier": RiskTier.READ_ONLY,
        "egress": EgressClass.NONE,
        "disclosure": DISCLOSURE,
    }
    base.update(overrides)
    return Capability(**base)  # type: ignore[arg-type]


# --- descriptor validity ---------------------------------------------------


def test_valid_capability_is_accepted() -> None:
    assert _cap().id == "test.capability"


def test_empty_id_is_refused() -> None:
    with pytest.raises(CapabilityError):
        _cap(id="   ")


@pytest.mark.parametrize("disclosure", ["", "   ", "scan", "\n\t "])
def test_missing_disclosure_is_refused(disclosure: str) -> None:
    """An operation the user cannot have explained to them cannot be granted.
    Enforced at declaration, so the failure is a startup error rather than an
    empty consent dialog.

    The check is a floor against empty and placeholder text, not a judge of
    quality: ``"do a thing"`` is ten characters and would pass. Whether a
    disclosure actually informs the user is a review question, and pretending
    a length check settles it would be worse than admitting it does not.
    """
    with pytest.raises(CapabilityError):
        _cap(disclosure=disclosure)


@pytest.mark.parametrize("egress", [EgressClass.METADATA, EgressClass.CONTENT])
def test_read_only_capability_cannot_declare_egress(egress: EgressClass) -> None:
    """Sending anything off the machine is at minimum an active scan. The
    mislabelling is what would let it past a read_only ceiling."""
    with pytest.raises(CapabilityError, match="never read-only"):
        _cap(egress=egress)


def test_active_scan_may_declare_egress() -> None:
    assert _cap(tier=RiskTier.ACTIVE_SCAN, egress=EgressClass.METADATA).egress is (
        EgressClass.METADATA
    )


def test_capabilities_are_immutable() -> None:
    capability = _cap()
    with pytest.raises((AttributeError, TypeError)):
        capability.tier = RiskTier.MUTATING  # type: ignore[misc]


def test_only_mutating_needs_confirmation() -> None:
    assert _cap(tier=RiskTier.MUTATING).needs_confirmation
    assert not _cap(tier=RiskTier.ACTIVE_SCAN).needs_confirmation
    assert not _cap().needs_confirmation


def test_tiers_are_ordered() -> None:
    """Ceilings and grants compare directly, so the ordering is load-bearing."""
    assert RiskTier.READ_ONLY < RiskTier.ACTIVE_SCAN < RiskTier.MUTATING
    assert EgressClass.NONE < EgressClass.METADATA < EgressClass.CONTENT


# --- registry --------------------------------------------------------------


def test_declared_capability_is_found() -> None:
    registry = CapabilityRegistry()
    capability = _cap()
    registry.declare("GET", "/v1/thing", capability)
    assert registry.find("GET", "/v1/thing") is capability


def test_lookup_is_method_sensitive() -> None:
    registry = CapabilityRegistry()
    registry.declare("GET", "/v1/thing", _cap())
    assert registry.find("POST", "/v1/thing") is None


def test_method_case_does_not_matter() -> None:
    registry = CapabilityRegistry()
    registry.declare("get", "/v1/thing", _cap())
    assert registry.find("GET", "/v1/thing") is not None


def test_undeclared_route_raises_on_require() -> None:
    with pytest.raises(UndeclaredCapabilityError):
        CapabilityRegistry().require("GET", "/v1/missing")


def test_redeclaring_a_route_with_a_different_capability_is_refused() -> None:
    """The last import to run must not decide security."""
    registry = CapabilityRegistry()
    registry.declare("GET", "/v1/thing", _cap(id="first"))
    with pytest.raises(CapabilityError, match="refusing to redeclare"):
        registry.declare("GET", "/v1/thing", _cap(id="second"))


def test_redeclaring_the_identical_capability_is_harmless() -> None:
    """Module reimport must not be a failure; only a *change* is."""
    registry = CapabilityRegistry()
    registry.declare("GET", "/v1/thing", _cap())
    registry.declare("GET", "/v1/thing", _cap())
    assert registry.find("GET", "/v1/thing") is not None


def test_validate_complete_passes_when_all_routes_declared() -> None:
    registry = CapabilityRegistry()
    registry.declare("GET", "/a", _cap(id="a"))
    registry.declare("POST", "/b", _cap(id="b"))
    registry.validate_complete([("GET", "/a"), ("POST", "/b")])


def test_validate_complete_fails_on_any_undeclared_route() -> None:
    registry = CapabilityRegistry()
    registry.declare("GET", "/a", _cap(id="a"))
    with pytest.raises(UndeclaredCapabilityError, match="POST /b"):
        registry.validate_complete([("GET", "/a"), ("POST", "/b")])


def test_validate_complete_reports_every_missing_route_at_once() -> None:
    """Fixing them one restart at a time teaches developers to distrust it."""
    with pytest.raises(UndeclaredCapabilityError) as error:
        CapabilityRegistry().validate_complete([("GET", "/a"), ("POST", "/b")])
    assert "GET /a" in str(error.value)
    assert "POST /b" in str(error.value)
