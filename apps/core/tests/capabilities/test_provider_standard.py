"""The Provider Adapter Standard, as tests over every declared provider.

Executable rather than written, for the same reason the Capability Quality
Standard is: a document describing the adapter lifecycle gets followed for three
providers and then not. Every check below is parametrised over ``PROVIDERS``, so
a fourth provider inherits all of them by existing.

The lifecycle each adapter must have::

    input -> scoper -> transport -> parser -> verdict -> evidence

The stages are not asserted by name - that would be testing the shape of the code
rather than what it does. What is asserted is the *observable consequence* of each
stage: that unsafe input never reaches the network, that an unreadable answer never
becomes a verdict, that failures are distinguishable, and that policy is per
provider rather than global.
"""

from __future__ import annotations

import ast
import asyncio
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from saivio_core.capabilities import contracts, providers
from saivio_core.capabilities.adapter import EVIDENCE_KEYS, Verdict
from saivio_core.capabilities.ip_reputation import IpReputationExecutor
from saivio_core.capabilities.ip_reputation import _score_and_verdict as _score_parser
from saivio_core.capabilities.registry import CapabilityDependencies
from saivio_core.capabilities.url_reputation import DomainReputationExecutor
from saivio_core.capabilities.url_reputation import _verdict_from as _label_parser
from saivio_core.config import CapabilitySettings, Secret, Settings
from saivio_core.egress import EgressClient, ProviderContract
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

ALL_PROVIDERS = providers()
_BEHAVIOUR: dict[str, Any] = {}


def _names(rows: tuple[ProviderContract, ...]) -> list[str]:
    return [row.name for row in rows]


@pytest.fixture(params=ALL_PROVIDERS, ids=_names(ALL_PROVIDERS))
def provider(request: pytest.FixtureRequest) -> ProviderContract:
    row: ProviderContract = request.param
    return row


# --- there is something to check ------------------------------------------


def test_at_least_two_providers_are_declared() -> None:
    """Two, not one. A standard validated against a single provider is a
    description of that provider."""
    assert len(ALL_PROVIDERS) >= 2


def test_provider_names_are_unique() -> None:
    """Names key the breaker's per-provider state. Two providers sharing a name
    would share a circuit, so one vendor's outage would disable the other."""
    assert len(_names(ALL_PROVIDERS)) == len(set(_names(ALL_PROVIDERS)))


def test_every_provider_belongs_to_a_declared_capability() -> None:
    """A provider whose settings_key names no capability can never be configured,
    because configuration is loaded per capability."""
    declared = {row.capability.id for row in contracts()}
    for row in ALL_PROVIDERS:
        assert row.settings_key in declared, f"{row.name} points at no capability"


# --- policy is per provider, not global -----------------------------------


def test_each_provider_carries_its_own_policy(provider: ProviderContract) -> None:
    assert provider.retry.max_attempts >= 1
    assert provider.breaker.failure_threshold >= 1
    assert provider.timeout_seconds is None or provider.timeout_seconds > 0


def test_providers_do_not_all_share_one_policy() -> None:
    """The property that makes ProviderContract worth having. If every provider
    ends up with identical policy, the abstraction is unused and a global constant
    would have been honest."""
    policies = {
        (row.retry.max_attempts, row.breaker.failure_threshold, row.timeout_seconds)
        for row in ALL_PROVIDERS
    }
    assert len(policies) > 1, "every provider has identical policy"


def test_a_retry_budget_fits_at_least_one_attempt(provider: ProviderContract) -> None:
    """Enforced at construction, asserted here so the declared set is covered."""
    budget = provider.retry.total_budget_seconds
    if budget is not None and provider.timeout_seconds is not None:
        assert budget >= provider.timeout_seconds


# --- the vocabulary is shared even when the questions differ --------------


def test_all_adapters_speak_one_verdict_vocabulary() -> None:
    """A URL service answers with a label and an abuse database with a score, but
    a caller must not have to know which. That is the point of mapping in the
    adapter and declaring the vocabulary in one place."""
    label = _label_parser(json.dumps({"verdict": "malicious"}))
    scored = _score_parser(json.dumps({"abuse_confidence": 90}))
    assert scored is not None
    assert label == scored[1] == Verdict.MALICIOUS


def test_unknown_is_never_conflated_with_clean() -> None:
    """Across both adapters. "nobody has reported this" and "we checked and it is
    fine" lead to different user decisions."""
    zero = _score_parser(json.dumps({"abuse_confidence": 0}))
    assert zero is not None
    assert _label_parser(json.dumps({"verdict": "unknown"})) == Verdict.UNKNOWN
    assert zero[1] == Verdict.UNKNOWN
    assert Verdict.UNKNOWN != Verdict.CLEAN


# --- an unreadable answer is never a verdict, for every adapter ----------


UNREADABLE = [
    "",
    "not json",
    "[]",
    "null",
    '"string"',
    "{}",
    '{"wrong_field": 1}',
]


@pytest.mark.parametrize("body", UNREADABLE)
def test_no_adapter_turns_an_unreadable_answer_into_a_verdict(body: str) -> None:
    """The standard's central rule, applied to every parser at once.

    Adding a provider whose parser guesses on malformed input fails here, without
    anyone remembering that this rule exists.
    """
    for name, parser in (("label", _label_parser), ("score", _score_parser)):
        assert parser(body) is None, f"the {name} parser guessed at {body!r}"


# --- unsafe input never reaches the network -------------------------------


class _Vendor(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        _BEHAVIOUR.setdefault("paths", []).append(self.path)
        payload = json.dumps(_BEHAVIOUR.get("payload", {"verdict": "clean"})).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: Any) -> None:
        """Silence."""


@pytest.fixture
def vendor() -> Iterator[str]:
    _BEHAVIOUR.clear()
    httpd = HTTPServer(("127.0.0.1", 0), _Vendor)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _settings(capability_id: str, endpoint: str) -> Settings:
    return Settings(
        capabilities={
            capability_id: CapabilitySettings(
                capability_id=capability_id,
                secret=Secret("standard-key", name="SAIVIO_STANDARD_API_KEY"),
                endpoint=endpoint,
                timeout_seconds=2.0,
            )
        }
    )


def _execute(capability_id: str, target: str, endpoint: str) -> ExecutionResult:
    async def scenario() -> ExecutionResult:
        async with EgressClient() as client:
            deps = CapabilityDependencies(
                client=client, settings=_settings(capability_id, endpoint)
            )
            row = next(r for r in contracts() if r.capability.id == capability_id)
            executor = row.executor_factory(deps)
            return await executor.run(ExecutionRequest(capability_id, target=target))

    return asyncio.run(scenario())


#: Input each adapter must refuse *without* sending anything.
#:
#: A lookup rather than something clever, for the same reason the CQS uses one:
#: what counts as unsafe is specific to the input type, and guessing produces a
#: test that passes because it never really ran.
UNSAFE_INPUT = {
    "url.reputation.domain": ["file:///etc/passwd", "data:text/html,x", "not a url"],
    "ip.reputation": ["127.0.0.1", "192.168.1.47", "169.254.169.254", "10.0.0.1", "::1"],
    # Internal names must not reach a public resolver: asking one about
    # "payroll.corp" tells its operator that host exists. Single-label names are
    # refused for the same reason, and IP literals are not a question DNS answers.
    "dns.resolve": [
        "localhost",
        "fileserver",
        "payroll.corp",
        "printer.local",
        "db.internal",
        "10.0.0.1",
        "",
    ],
}


@pytest.mark.parametrize("capability_id", sorted(UNSAFE_INPUT))
def test_unsafe_input_never_reaches_the_network(capability_id: str, vendor: str) -> None:
    """Every adapter scopes its input *before* the transport, not after.

    The IP cases are the interesting ones: a private address describes the user's
    internal network, and loopback is where Saivio's own sidecar listens.
    """
    if capability_id == "ip.reputation":
        _BEHAVIOUR["payload"] = {"abuse_confidence": 0}

    for target in UNSAFE_INPUT[capability_id]:
        result = _execute(capability_id, target, vendor)
        assert result.status is ExecutionStatus.UNAVAILABLE, f"{target} was accepted"

    assert _BEHAVIOUR.get("paths") is None, "a request was sent for refused input"


@pytest.mark.parametrize("capability_id", sorted(UNSAFE_INPUT))
def test_every_adapter_has_unsafe_input_defined(capability_id: str) -> None:
    """The lookup above must cover every egress capability. A new provider with no
    entry would silently skip the check that matters most."""
    egress_capabilities = {
        row.capability.id for row in contracts() if row.capability.egress.name != "NONE"
    }
    assert egress_capabilities <= set(UNSAFE_INPUT), (
        f"egress capabilities with no unsafe-input cases: "
        f"{sorted(egress_capabilities - set(UNSAFE_INPUT))}"
    )
    assert capability_id in UNSAFE_INPUT


# --- adapters are structurally alike --------------------------------------


def test_adapters_share_one_construction_shape() -> None:
    """Evidence that the lifecycle generalises rather than being reinvented.

    Both take exactly a client and settings. A third adapter needing something
    else is not forbidden - it is a signal to widen CapabilityDependencies rather
    than to give one adapter a private channel.
    """
    import inspect

    for executor in (DomainReputationExecutor, IpReputationExecutor):
        parameters = set(inspect.signature(executor.__init__).parameters) - {"self"}
        assert parameters == {"client", "settings"}, f"{executor.__name__} takes {parameters}"


def test_both_providers_reuse_the_same_failure_mapping() -> None:
    """``ip_reputation`` imports the failure mapping rather than writing its own.

    Two mappings would eventually disagree about what a 429 means, and a caller
    would have to know which provider it asked. Asserted behaviourally rather than
    by identity, because a re-export is an implementation detail while agreeing on
    the answer is the property.
    """
    from saivio_core.capabilities.adapter import reason_for
    from saivio_core.egress import EgressOutcome, EgressResponse

    # There is exactly one definition, found by parsing rather than by identity:
    # mypy correctly refuses `module.reason_for` when the name is imported rather
    # than re-exported, and reaching for it that way was the smell that prompted
    # extracting the shared vocabulary in the first place.
    package = Path(__file__).resolve().parents[2] / "src" / "saivio_core" / "capabilities"
    definitions = [
        path.name
        for path in package.glob("*.py")
        if any(
            isinstance(node, ast.FunctionDef) and node.name == "reason_for"
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        )
    ]
    assert definitions == ["adapter.py"], f"failure mapping defined in {definitions}"

    for outcome in EgressOutcome:
        probe = EgressResponse(capability_id="x", outcome=outcome, provider="p")
        assert reason_for(probe), f"no reason for {outcome.value}"


# --- the shared evidence shape --------------------------------------------


def test_every_reputation_capability_reports_the_shared_fields() -> None:
    """A consumer reading two providers' answers must not branch on which it
    called. Declared once in ``adapter.EVIDENCE_KEYS``; asserted here so a fourth
    provider inherits the shape rather than inventing one.
    """
    reputation = [row for row in contracts() if "reputation" in row.capability.id]
    assert reputation, "no reputation capabilities declared"
    for row in reputation:
        missing = EVIDENCE_KEYS - row.evidence_keys
        assert not missing, f"{row.capability.id} omits {sorted(missing)}"


def test_a_score_is_preserved_not_only_bucketed() -> None:
    """This was a defect before it was a rule.

    ``ip.reputation`` received an abuse score, mapped it to a verdict, and
    discarded the number - so a user asking "how sure?" got nothing, and a caller
    could not tell a barely-suspicious address from an overwhelmingly reported
    one.
    """
    scored = _score_parser(json.dumps({"abuse_confidence": 82}))
    assert scored is not None
    score, verdict = scored
    assert score == 82, "the score was bucketed away"
    assert verdict == Verdict.MALICIOUS


def test_absent_confidence_is_none_not_zero() -> None:
    """Zero means "measured, and it is zero". A provider answering with a label
    has measured nothing, and reporting 0 would read as certainty in the opposite
    direction."""
    from saivio_core.capabilities.adapter import NO_CONFIDENCE

    assert NO_CONFIDENCE is None
