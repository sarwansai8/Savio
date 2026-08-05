"""The Capability Quality Standard, as tests over every declared contract.

Every test here is parametrised over ``CONTRACTS``. That is the whole design: a
new capability is a new row, and it inherits every check below without anyone
remembering to extend this file. A checklist in a document would be followed for
three capabilities; this fails the build for the fourth.

Split of responsibility with ``registry.py``: anything checkable from the
declaration is enforced at import there, so a bad contract cannot even be
imported. What is left here is what needs to actually *run* an executor.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities import build_dispatcher, contracts
from saivio_core.capabilities.registry import (
    MAX_CAPABILITY_TIMEOUT_SECONDS,
    CapabilityContract,
    CapabilityContractError,
)
from saivio_core.execution import Dispatcher, ExecutionRequest, ExecutionStatus

ALL = contracts()


def _ids(rows: tuple[CapabilityContract, ...]) -> list[str]:
    return [row.capability.id for row in rows]


@pytest.fixture(params=ALL, ids=_ids(ALL))
def contract(request: pytest.FixtureRequest) -> CapabilityContract:
    row: CapabilityContract = request.param
    return row


# --- there is something to check -------------------------------------------


def test_at_least_one_capability_is_declared() -> None:
    """Guards the parametrised tests below: an empty CONTRACTS would make every
    one of them vacuously pass."""
    assert ALL


# --- declaration standard --------------------------------------------------


def test_disclosure_is_something_a_user_could_act_on(contract: CapabilityContract) -> None:
    """ADR-002 §3.3. The descriptor enforces a 10-character floor, which "do a
    thing" clears; a real disclosure has to say what is touched and where it
    goes."""
    disclosure = contract.capability.disclosure
    assert len(disclosure) >= 30, "too short to explain anything"
    assert disclosure[0].isupper(), "shown to a user verbatim"
    assert disclosure.rstrip().endswith("."), "shown to a user verbatim"


def test_egress_is_disclosed_when_it_exists(contract: CapabilityContract) -> None:
    """A capability that sends data off the machine must say so in the text the
    user consents to, not only in an enum they never see."""
    if contract.capability.egress is EgressClass.NONE:
        return
    lowered = contract.capability.disclosure.lower()
    assert any(
        word in lowered for word in ("send", "sent", "upload", "share", "shared", "online")
    ), "declares egress but the disclosure does not tell the user anything leaves"


def test_no_egress_is_stated_positively(contract: CapabilityContract) -> None:
    """The converse is worth saying out loud: a local-only capability should tell
    the user it is local, because 'nothing is sent anywhere' is the sentence that
    earns a grant."""
    if contract.capability.egress is not EgressClass.NONE:
        return
    lowered = contract.capability.disclosure.lower()
    assert "nothing is sent" in lowered or "stays on" in lowered


def test_mutating_capabilities_require_confirmation(contract: CapabilityContract) -> None:
    if contract.capability.tier is RiskTier.MUTATING:
        assert contract.capability.needs_confirmation


def test_irreversible_capabilities_are_mutating(contract: CapabilityContract) -> None:
    """An operation that cannot be undone but is not classified as mutating would
    slip past a mutating ceiling and skip confirmation entirely."""
    if not contract.capability.reversible:
        assert contract.capability.tier is RiskTier.MUTATING


def test_read_only_capabilities_have_no_egress(contract: CapabilityContract) -> None:
    if contract.capability.tier is RiskTier.READ_ONLY:
        assert contract.capability.egress is EgressClass.NONE


def test_timeout_is_bounded(contract: CapabilityContract) -> None:
    assert 0 < contract.timeout <= MAX_CAPABILITY_TIMEOUT_SECONDS


def test_capability_id_is_namespaced(contract: CapabilityContract) -> None:
    """``file.hash``, not ``hash``. A flat namespace collides as soon as two
    domains want the same verb, and the collision surfaces as a duplicate-route
    error a long way from its cause."""
    assert "." in contract.capability.id
    assert contract.capability.id == contract.capability.id.lower()


# --- wiring completeness ---------------------------------------------------


def test_every_contract_is_dispatchable(contract: CapabilityContract) -> None:
    assert contract.capability.id in build_dispatcher().registered()


def test_dispatcher_registers_nothing_extra() -> None:
    """A capability reachable through the dispatcher but absent from CONTRACTS
    would be one nothing in this file checks."""
    assert build_dispatcher().registered() == frozenset(row.capability.id for row in ALL)


def test_routes_are_unique() -> None:
    routes = [(row.method, row.path) for row in ALL]
    assert len(routes) == len(set(routes))


def test_ids_are_unique() -> None:
    ids = _ids(ALL)
    assert len(ids) == len(set(ids))


# --- the evidence contract, checked by running the thing -------------------


def test_evidence_matches_the_declared_shape(contract: CapabilityContract, tmp_path: Path) -> None:
    """The declaration is only worth having if it matches reality.

    Without this, ``evidence_keys`` is documentation - and a capability could
    rename ``digest`` to ``hash`` and break every consumer while the contract
    still claimed otherwise.
    """
    request = _representative_request(contract, tmp_path)
    if request is None:
        pytest.skip(f"no representative input defined for {contract.capability.id}")

    result = asyncio.run(build_dispatcher().dispatch(request))
    assert result.status is ExecutionStatus.SUCCEEDED, result.detail
    assert result.data is not None
    assert frozenset(result.data) == contract.evidence_keys


def test_evidence_values_are_scalars(contract: CapabilityContract, tmp_path: Path) -> None:
    """Evidence crosses a JSON boundary and may reach a log. A nested structure
    is where something unintended hides, which is the same reason journal fields
    are scalars only."""
    request = _representative_request(contract, tmp_path)
    if request is None:
        pytest.skip(f"no representative input defined for {contract.capability.id}")

    result = asyncio.run(build_dispatcher().dispatch(request))
    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


def test_a_missing_target_is_never_a_success(contract: CapabilityContract) -> None:
    """Whatever the capability does, "I could not look" must not be reported as
    "I looked and found nothing" (R1)."""
    result = asyncio.run(
        build_dispatcher().dispatch(ExecutionRequest(contract.capability.id, target=None))
    )
    if result.succeeded:
        pytest.skip(f"{contract.capability.id} legitimately needs no target")
    assert result.data is None
    assert result.detail


def _representative_request(
    contract: CapabilityContract, tmp_path: Path
) -> ExecutionRequest | None:
    """Valid input for one capability.

    A lookup rather than something clever: each capability's meaningful input is
    specific to it, and the failure mode of guessing is a test that passes
    because it never really ran. An unknown id skips loudly instead.
    """
    if contract.capability.id == "file.hash":
        target = tmp_path / "sample.bin"
        target.write_bytes(b"contract sample")
        return ExecutionRequest(contract.capability.id, target=str(target))
    return None


def test_every_contract_has_a_representative_input(
    contract: CapabilityContract, tmp_path: Path
) -> None:
    """The skips above must not become the normal case.

    This is the test that fails when someone adds a capability and does not tell
    the standard how to exercise it - which is precisely the moment the checks
    above would otherwise start silently skipping.
    """
    assert _representative_request(contract, tmp_path) is not None


# --- the contract type itself refuses bad declarations ---------------------


def _row(**overrides: object) -> CapabilityContract:
    base = ALL[0]
    fields: dict[str, object] = {
        "capability": base.capability,
        "executor": base.executor,
        "method": base.method,
        "path": base.path,
        "timeout": base.timeout,
        "evidence_keys": base.evidence_keys,
    }
    fields.update(overrides)
    return CapabilityContract(**fields)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("overrides", "because"),
    [
        ({"method": "post"}, "route keys are compared exactly"),
        ({"path": "v1/x"}, "path must be absolute"),
        ({"timeout": 0.0}, "no deadline is not a deadline"),
        ({"timeout": -1.0}, "negative deadline"),
        ({"timeout": MAX_CAPABILITY_TIMEOUT_SECONDS + 1}, "over the ceiling"),
        ({"evidence_keys": frozenset()}, "undeclared output shape"),
        ({"executor": object()}, "does not implement async run"),
    ],
)
def test_bad_contracts_are_refused(overrides: dict[str, object], because: str) -> None:
    with pytest.raises(CapabilityContractError):
        _row(**overrides)


def test_timeout_at_the_ceiling_is_allowed() -> None:
    assert _row(timeout=MAX_CAPABILITY_TIMEOUT_SECONDS).timeout == MAX_CAPABILITY_TIMEOUT_SECONDS


def test_a_valid_row_is_accepted() -> None:
    """Otherwise the parametrised refusals above would pass against a type that
    rejects everything."""
    assert _row().capability.id == ALL[0].capability.id


# --- sanity: the standard is checking a real digest ------------------------


def test_file_hash_digest_is_correct(tmp_path: Path) -> None:
    """One capability-specific assertion, because a contract that is well-formed
    and wrong is still wrong."""
    target = tmp_path / "sample.bin"
    payload = b"contract sample"
    target.write_bytes(payload)

    result = asyncio.run(
        Dispatcher.dispatch(
            build_dispatcher(),
            ExecutionRequest("file.hash", target=str(target)),
        )
    )
    assert result.data is not None
    assert result.data["digest"] == hashlib.sha256(payload).hexdigest()
