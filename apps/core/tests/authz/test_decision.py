"""Permission evaluation (ADR-002 sections 4.1-4.3, 6)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from saivio_core.authz import (
    CallerClass,
    Capability,
    DenialReason,
    EgressClass,
    GrantStore,
    RiskTier,
    authorize,
    ceiling_for,
    parse_caller,
)

READ = Capability(
    id="sys.read",
    tier=RiskTier.READ_ONLY,
    egress=EgressClass.NONE,
    disclosure="Read information about this computer.",
)
SCAN = Capability(
    id="sys.scan",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.NONE,
    disclosure="Scan files on this computer for known threats.",
)
LOOKUP = Capability(
    id="sys.lookup",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.METADATA,
    disclosure="Send a file fingerprint to a threat database for checking.",
)
DELETE = Capability(
    id="sys.delete",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure="Delete the selected file from this computer.",
    reversible=False,
)
SCOPED = Capability(
    id="sys.scoped",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.NONE,
    disclosure="Scan only the Downloads folder on this computer.",
    scope=frozenset({"downloads"}),
)


@pytest.fixture
def grants() -> GrantStore:
    return GrantStore()


# --- default deny ----------------------------------------------------------


def test_read_only_needs_no_grant(grants: GrantStore) -> None:
    """Observing local state is the one thing that does not require consent;
    everything above it does."""
    assert authorize(READ, caller=CallerClass.UI, grants=grants).allowed


@pytest.mark.parametrize("capability", [SCAN, LOOKUP, DELETE])
def test_everything_above_read_only_is_denied_without_a_grant(
    grants: GrantStore, capability: Capability
) -> None:
    decision = authorize(capability, caller=CallerClass.UI, grants=grants)
    assert not decision.allowed


def test_denial_carries_a_machine_readable_reason_and_disclosure(
    grants: GrantStore,
) -> None:
    """So the UI can offer exactly the grant that would fix it."""
    decision = authorize(SCAN, caller=CallerClass.UI, grants=grants)
    assert decision.reason is DenialReason.NO_GRANT
    assert decision.disclosure == SCAN.disclosure


# --- grants ----------------------------------------------------------------


def test_granted_scan_is_allowed(grants: GrantStore) -> None:
    grants.grant(SCAN)
    assert authorize(SCAN, caller=CallerClass.UI, grants=grants).allowed


def test_revoked_grant_denies_again(grants: GrantStore) -> None:
    grants.grant(SCAN)
    grants.revoke(SCAN.id)
    assert not authorize(SCAN, caller=CallerClass.UI, grants=grants).allowed


def test_expired_grant_denies(grants: GrantStore) -> None:
    grants.grant(SCAN, ttl=timedelta(seconds=-1))
    decision = authorize(SCAN, caller=CallerClass.UI, grants=grants)
    assert decision.reason is DenialReason.NO_GRANT


def test_grant_cannot_exceed_what_the_capability_declares(grants: GrantStore) -> None:
    """An over-reaching grant survives the capability changing later, and would
    silently authorise the new behaviour."""
    with pytest.raises(ValueError, match="exceeds"):
        grants.grant(SCAN, tier=RiskTier.MUTATING)


def test_a_grant_for_one_capability_does_not_authorise_another(
    grants: GrantStore,
) -> None:
    grants.grant(SCAN)
    assert not authorize(LOOKUP, caller=CallerClass.UI, grants=grants).allowed


# --- egress is granted separately ------------------------------------------


def test_tier_grant_does_not_imply_egress(grants: GrantStore) -> None:
    """Permitting a local scan must not permit sending anything off-machine."""
    grants.grant(LOOKUP, egress=EgressClass.NONE)
    decision = authorize(LOOKUP, caller=CallerClass.UI, grants=grants)
    assert decision.reason is DenialReason.EGRESS_NOT_GRANTED


def test_egress_grant_allows_the_lookup(grants: GrantStore) -> None:
    grants.grant(LOOKUP)
    assert authorize(LOOKUP, caller=CallerClass.UI, grants=grants).allowed


# --- caller ceilings -------------------------------------------------------


def test_voice_ceiling_is_read_only() -> None:
    assert ceiling_for(CallerClass.VOICE) is RiskTier.READ_ONLY


def test_voice_cannot_reach_mutating_even_with_a_grant(grants: GrantStore) -> None:
    """Two independent mechanisms keep mutation away from voice; this is the
    ceiling. Audio must never become an authorisation channel."""
    grants.grant(DELETE)
    decision = authorize(DELETE, caller=CallerClass.VOICE, grants=grants)
    assert decision.reason is DenialReason.CALLER_CEILING


def test_voice_cannot_reach_active_scan_even_with_a_grant(grants: GrantStore) -> None:
    grants.grant(SCAN)
    decision = authorize(SCAN, caller=CallerClass.VOICE, grants=grants)
    assert decision.reason is DenialReason.CALLER_CEILING


def test_voice_may_read(grants: GrantStore) -> None:
    assert authorize(READ, caller=CallerClass.VOICE, grants=grants).allowed


def test_scheduler_cannot_mutate(grants: GrantStore) -> None:
    """Nobody is present to confirm."""
    grants.grant(DELETE)
    decision = authorize(DELETE, caller=CallerClass.SCHEDULER, grants=grants)
    assert decision.reason is DenialReason.CALLER_CEILING


def test_ceiling_is_reported_before_missing_grant(grants: GrantStore) -> None:
    """Reporting 'not granted' would invite the user to grant something that
    still would not work."""
    decision = authorize(DELETE, caller=CallerClass.VOICE, grants=grants)
    assert decision.reason is DenialReason.CALLER_CEILING


# --- caller parsing --------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ui", CallerClass.UI),
        ("VOICE", CallerClass.VOICE),
        ("  scheduler  ", CallerClass.SCHEDULER),
        (None, CallerClass.RESTRICTED),
        ("", CallerClass.RESTRICTED),
        ("administrator", CallerClass.RESTRICTED),
        ("../../ui", CallerClass.RESTRICTED),
    ],
)
def test_caller_parsing_falls_back_to_restricted(raw: str | None, expected: CallerClass) -> None:
    assert parse_caller(raw) is expected


def test_unknown_caller_gets_the_lowest_ceiling_not_the_highest(
    grants: GrantStore,
) -> None:
    """Defaulting to UI would be fail-open: it carries the highest ceiling."""
    grants.grant(SCAN)
    assert not authorize(SCAN, caller=CallerClass.RESTRICTED, grants=grants).allowed
    assert authorize(READ, caller=CallerClass.RESTRICTED, grants=grants).allowed


# --- scope -----------------------------------------------------------------


def test_target_outside_scope_is_denied(grants: GrantStore) -> None:
    grants.grant(SCOPED)
    decision = authorize(SCOPED, caller=CallerClass.UI, grants=grants, target="system32")
    assert decision.reason is DenialReason.OUT_OF_SCOPE


def test_target_inside_scope_is_allowed(grants: GrantStore) -> None:
    grants.grant(SCOPED)
    assert authorize(SCOPED, caller=CallerClass.UI, grants=grants, target="downloads").allowed


# --- fail closed until Step 6 ----------------------------------------------


def test_mutating_is_denied_even_when_fully_granted(grants: GrantStore) -> None:
    """Confirmation tokens are Step 6. Until they exist, mutation is denied
    rather than allowed-pending-confirmation, so the machinery cannot be
    forgotten without the feature visibly not working."""
    grants.grant(DELETE)
    decision = authorize(DELETE, caller=CallerClass.UI, grants=grants)
    assert not decision.allowed
    assert decision.reason is DenialReason.CONFIRMATION_REQUIRED


@pytest.mark.parametrize("caller", list(CallerClass))
def test_no_caller_can_execute_a_mutating_capability(
    grants: GrantStore, caller: CallerClass
) -> None:
    """The exhaustive form: there is no bypass for any caller class."""
    grants.grant(DELETE)
    assert not authorize(DELETE, caller=caller, grants=grants).allowed
