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
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities import contracts
from saivio_core.capabilities.app_launch import LaunchedProcess
from saivio_core.capabilities.file_find import IndexedFile
from saivio_core.capabilities.file_open import OpenedFile
from saivio_core.capabilities.project_open import OpenedProject, Project
from saivio_core.capabilities.registry import (
    MAX_CAPABILITY_TIMEOUT_SECONDS,
    CapabilityContract,
    CapabilityContractError,
    CapabilityDependencies,
)
from saivio_core.capabilities.registry import build_dispatcher as _build
from saivio_core.config import CapabilitySettings, Secret, Settings
from saivio_core.egress import EgressClient
from saivio_core.execution import Dispatcher, ExecutionRequest, ExecutionStatus, Executor

ALL = contracts()


class _RecordingLauncher:
    """A ``ProcessLauncher`` that reports a launch without performing one.

    Deliberately returns a plausible result rather than ``None``: the standard
    asserts that a representative execution *succeeds*, and a launcher that
    always failed would turn that assertion into one about the recorder.
    """

    def __init__(self) -> None:
        self.launched: list[str] = []

    def launch(self, application: str) -> LaunchedProcess:
        self.launched.append(application)
        return LaunchedProcess(pid=4242, executable=f"/recorded/{application}")


class _StubIndex:
    """A ``FileIndex`` with a declared root and a fixed answer.

    Not a filesystem: the standard asserts a representative execution succeeds,
    and a real index would make that depend on which folders exist wherever the
    tests happen to run.
    """

    @property
    def roots(self) -> tuple[Path, ...]:
        return (Path("/indexed"),)

    def search(self, query: str, *, extension: str | None, limit: int) -> list[IndexedFile]:
        return [
            IndexedFile(
                name="report.pdf",
                path="/indexed/report.pdf",
                extension="pdf",
                size_bytes=1024,
                modified_at=1_700_000_000.0,
            )
        ]


class _StubOpener:
    """Reports an open without performing one."""

    def open(self, path: Path) -> OpenedFile:
        return OpenedFile(pid=4343, handler="recorded")


class _StubProjects:
    """A ``ProjectIndex`` with a declared root and a fixed answer."""

    @property
    def roots(self) -> tuple[Path, ...]:
        return (Path("/indexed"),)

    def search(self, query: str, *, limit: int) -> list[Project]:
        return [
            Project(
                name="saivio",
                path="/indexed/saivio",
                marker=".git",
                modified_at=1_700_000_000.0,
            )
        ]


class _StubProjectOpener:
    def open(self, project: Path) -> OpenedProject:
        return OpenedProject(pid=4444, editor="recorded")


class _StubRecentFiles:
    def recent(self, project: Path, limit: int) -> list[IndexedFile]:
        return [
            IndexedFile(
                name="planner.py",
                path="/indexed/saivio/planner.py",
                extension="py",
                size_bytes=512,
                modified_at=1_700_000_000.0,
            )
        ]


def _deps(settings: Settings | None = None) -> CapabilityDependencies:
    """Dependencies for building executors under test.

    A real ``EgressClient`` rather than a stub: constructing one opens no
    connections, and using the real type means a factory that mishandles it fails
    here rather than in production.
    """
    return CapabilityDependencies(
        client=EgressClient(),
        settings=settings if settings is not None else Settings(),
        # A mutating capability must be exercised by this standard, not exempted
        # from it - but exercising it for real would launch applications from the
        # test suite. The recorder keeps every other assertion (status, evidence
        # shape, scalars, dispatchability) honest while the machine is untouched.
        launcher=_RecordingLauncher(),
        index=_StubIndex(),
        opener=_StubOpener(),
        projects=_StubProjects(),
        project_opener=_StubProjectOpener(),
        recent_files=_StubRecentFiles(),
    )


def build_dispatcher(rows: Any = None, settings: Settings | None = None) -> Dispatcher:
    """Local helper so every test below reads the same as before the factory
    change - the dependency plumbing is not what these tests are about."""
    return _build(_deps(settings), rows)


class _StubProvider(BaseHTTPRequestHandler):
    """A minimal reputation service.

    A network capability cannot succeed without one, and without a success the
    evidence-shape check below would silently skip for every future network
    capability - the exact rot ``test_every_contract_has_a_representative_input``
    exists to prevent. So the standard supplies a server rather than lowering the
    bar.
    """

    def do_GET(self) -> None:
        # Carries both adapters' shapes at once. A per-capability stub would mean
        # the standard knows which provider it is serving, which is exactly the
        # coupling these contracts exist to avoid.
        payload = json.dumps({"verdict": "clean", "abuse_confidence": 3}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: Any) -> None:
        """Silence."""


@pytest.fixture(scope="module")
def stub_provider() -> Iterator[str]:
    httpd = HTTPServer(("127.0.0.1", 0), _StubProvider)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _settings_for(contract: CapabilityContract, endpoint: str) -> Settings:
    """Configuration a capability needs to be exercisable, if any."""
    if contract.capability.egress is EgressClass.NONE:
        return Settings()
    return Settings(
        capabilities={
            contract.capability.id: CapabilitySettings(
                capability_id=contract.capability.id,
                secret=Secret("stub-key-value", name="SAIVIO_STUB_API_KEY"),
                endpoint=endpoint,
                timeout_seconds=2.0,
            )
        }
    )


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


def test_the_built_executor_implements_the_protocol(contract: CapabilityContract) -> None:
    """The check that used to live in ``__post_init__``.

    It could not stay there once contracts held a factory instead of an instance -
    but dropping it would mean a capability whose factory returns the wrong thing
    fails at its first request instead of at build time.
    """
    executor = contract.executor_factory(_deps())
    assert isinstance(executor, Executor), f"{contract.capability.id} is not an Executor"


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


def test_evidence_matches_the_declared_shape(
    contract: CapabilityContract, tmp_path: Path, stub_provider: str
) -> None:
    """The declaration is only worth having if it matches reality.

    Without this, ``evidence_keys`` is documentation - and a capability could
    rename ``digest`` to ``hash`` and break every consumer while the contract
    still claimed otherwise.
    """
    request = _representative_request(contract, tmp_path)
    if request is None:
        pytest.skip(f"no representative input defined for {contract.capability.id}")

    settings = _settings_for(contract, stub_provider)
    result = asyncio.run(build_dispatcher(settings=settings).dispatch(request))
    assert result.status is ExecutionStatus.SUCCEEDED, result.detail
    assert result.data is not None
    assert frozenset(result.data) == contract.evidence_keys


def test_evidence_values_are_scalars(
    contract: CapabilityContract, tmp_path: Path, stub_provider: str
) -> None:
    """Evidence crosses a JSON boundary and may reach a log. A nested structure
    is where something unintended hides, which is the same reason journal fields
    are scalars only."""
    request = _representative_request(contract, tmp_path)
    if request is None:
        pytest.skip(f"no representative input defined for {contract.capability.id}")

    settings = _settings_for(contract, stub_provider)
    result = asyncio.run(build_dispatcher(settings=settings).dispatch(request))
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
    if contract.capability.id == "url.reputation.domain":
        return ExecutionRequest(contract.capability.id, target="https://example.com/page?q=1")
    if contract.capability.id == "ip.reputation":
        # A genuinely public address. Measured, not assumed: the RFC 5737
        # documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) are all
        # `is_private` in Python and the scoper correctly refuses them, which is
        # how this test found my first choice was wrong.
        return ExecutionRequest(contract.capability.id, target="8.8.8.8")
    if contract.capability.id == "dns.resolve":
        return ExecutionRequest(contract.capability.id, target="example.com")
    if contract.capability.id == "workspace.resume":
        return ExecutionRequest(contract.capability.id, target="saivio")
    if contract.capability.id == "project.open":
        return ExecutionRequest(contract.capability.id, target="saivio")
    if contract.capability.id == "file.open":
        return ExecutionRequest(contract.capability.id, target="report")
    if contract.capability.id == "file.find":
        return ExecutionRequest(contract.capability.id, target="report")
    if contract.capability.id == "app.launch":
        # An allowlisted name. Resolution and spawning are the recorder's job;
        # what this exercises is the scoping, the evidence shape and the route.
        return ExecutionRequest(contract.capability.id, target="chrome")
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
        "executor_factory": base.executor_factory,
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
        ({"executor_factory": "not callable"}, "factory is not callable"),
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
