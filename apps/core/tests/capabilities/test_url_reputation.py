"""``url.reputation.domain`` — the first capability that leaves the machine.

The load-bearing tests are the R1 ones. A reputation lookup exists to inform a
trust decision, so reporting "clean" when the lookup did not actually happen is
worse than not having the capability: the user would act on it.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.adapter import Verdict
from saivio_core.capabilities.url_reputation import (
    URL_REPUTATION_DOMAIN,
    DomainReputationExecutor,
    _verdict_from,
)
from saivio_core.config import CapabilitySettings, Secret, Settings
from saivio_core.egress import BreakerPolicy, CircuitBreaker, EgressClient
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

CAPABILITY = URL_REPUTATION_DOMAIN.id
_BEHAVIOUR: dict[str, Any] = {}


class _Vendor(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        _BEHAVIOUR.setdefault("paths", []).append(self.path)
        _BEHAVIOUR.setdefault("headers", []).append(dict(self.headers))

        status = _BEHAVIOUR.get("status", 200)
        body = _BEHAVIOUR.get("body", json.dumps({"verdict": "clean"}))
        payload = body.encode("utf-8")
        self.send_response(status)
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


def _settings(endpoint: str | None, *, key: str | None = "vendor-key-abc") -> Settings:
    return Settings(
        capabilities={
            CAPABILITY: CapabilitySettings(
                capability_id=CAPABILITY,
                secret=Secret(key, name="SAIVIO_URL_REPUTATION_DOMAIN_API_KEY") if key else None,
                endpoint=endpoint,
                timeout_seconds=2.0,
            )
        }
    )


def _run(target: str | None, settings: Settings, **client_kwargs: Any) -> ExecutionResult:
    async def scenario() -> ExecutionResult:
        async with EgressClient(**client_kwargs) as client:
            executor = DomainReputationExecutor(client=client, settings=settings)
            return await executor.run(ExecutionRequest(CAPABILITY, target=target))

    return asyncio.run(scenario())


# --- the declaration ------------------------------------------------------


def test_it_is_active_scan_with_metadata_egress() -> None:
    """Not READ_ONLY: a read-only capability that phones home is mislabelled, and
    the mislabelling is what would let it past a read-only ceiling."""
    assert URL_REPUTATION_DOMAIN.tier is RiskTier.ACTIVE_SCAN
    assert URL_REPUTATION_DOMAIN.egress is EgressClass.METADATA


def test_voice_can_never_invoke_it() -> None:
    """Follows from the tier: voice is hardcoded to READ_ONLY by ADR-002 §5, which
    is the correct outcome for an operation that sends data to a third party."""
    from saivio_core.authz import CallerClass, GrantStore, authorize

    grants = GrantStore()
    grants.grant(URL_REPUTATION_DOMAIN)
    decision = authorize(URL_REPUTATION_DOMAIN, caller=CallerClass.VOICE, grants=grants)
    assert not decision.allowed
    assert decision.reason is not None
    assert decision.reason.value == "caller_ceiling"


def test_the_disclosure_says_what_leaves() -> None:
    lowered = URL_REPUTATION_DOMAIN.disclosure.lower()
    assert "sent" in lowered or "send" in lowered
    assert "domain" in lowered


# --- only the domain leaves ----------------------------------------------


def test_only_the_domain_is_sent(vendor: str) -> None:
    """The privacy property. The full URL carries a reset token; the request must
    not."""
    result = _run(
        "https://alice:pw@app.example.com:8443/reset?token=SEKRIT#frag",
        _settings(vendor),
    )
    assert result.succeeded, result.detail

    sent_paths = " ".join(_BEHAVIOUR["paths"])
    assert "SEKRIT" not in sent_paths
    assert "reset" not in sent_paths
    assert "alice" not in sent_paths
    assert "app.example.com" in sent_paths


def test_evidence_reports_exactly_what_was_sent(vendor: str) -> None:
    """A user consenting to this capability should be able to see the actual
    string that left, not a description of it."""
    result = _run("https://example.com/secret/path?q=1", _settings(vendor))
    assert result.data is not None
    assert result.data["sent"] == "https://example.com"
    assert result.data["confidence"] is None, "a label provider measured nothing"
    assert result.data["domain"] == "example.com"
    assert result.data["withheld"] is True


def test_a_bare_domain_withholds_nothing(vendor: str) -> None:
    result = _run("https://example.com", _settings(vendor))
    assert result.data is not None
    assert result.data["withheld"] is False


@pytest.mark.parametrize("target", ["file:///etc/passwd", "not a url", "", "   "])
def test_unusable_targets_are_refused_without_a_request(target: str, vendor: str) -> None:
    """``file:`` matters most: it names a local path, and sending it would leak
    the user's filesystem layout to a third party."""
    result = _run(target, _settings(vendor))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert _BEHAVIOUR.get("paths") is None, "a request was sent for a refused target"


def test_a_refusal_does_not_echo_the_url(vendor: str) -> None:
    """The message would quote the caller's URL, which may contain a credential."""
    result = _run("file:///home/sai/SECRETFILE.txt", _settings(vendor))
    assert result.detail == "url_refused"
    assert "SECRETFILE" not in str(result.detail)


# --- R1: inconclusive, never clean ---------------------------------------


def test_no_configuration_is_unavailable_not_clean() -> None:
    """The most important test in this file. A user with no API key must not be
    told their domain is fine."""
    result = _run("https://example.com", _settings("https://api.example", key=None))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_configured"
    assert result.data is None


def test_an_unreachable_provider_is_unavailable_not_clean() -> None:
    result = _run("https://example.com", _settings("http://127.0.0.1:1"))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "provider_unavailable"
    assert result.data is None


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (429, "rate_limited"),
        (500, "provider_unavailable"),
        (401, "lookup_rejected"),
        (404, "lookup_rejected"),
    ],
)
def test_provider_failures_map_to_distinct_reasons(vendor: str, status: int, expected: str) -> None:
    """Distinct rather than one "failed", because they lead to different actions:
    configure a key, wait for a quota window, or try again later."""
    _BEHAVIOUR.update(status=status)
    result = _run("https://example.com", _settings(vendor))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == expected


def test_an_open_circuit_is_unavailable_not_clean(vendor: str) -> None:
    breaker = CircuitBreaker(BreakerPolicy(failure_threshold=1, cooldown_seconds=60.0))
    settings = _settings("http://127.0.0.1:1")

    async def scenario() -> ExecutionResult:
        async with EgressClient(breaker=breaker) as client:
            executor = DomainReputationExecutor(client=client, settings=settings)
            await executor.run(ExecutionRequest(CAPABILITY, target="https://a.example"))
            return await executor.run(ExecutionRequest(CAPABILITY, target="https://b.example"))

    result = asyncio.run(scenario())
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "provider_unhealthy"
    assert result.data is None


@pytest.mark.parametrize(
    "body",
    [
        "",
        "not json at all",
        "[]",
        '"a string"',
        "null",
        "{}",
        '{"result": "clean"}',
        '{"verdict": null}',
        '{"verdict": 42}',
        '{"verdict": "compromised"}',
        '{"verdict": ["clean"]}',
    ],
)
def test_an_unreadable_answer_is_never_a_verdict(vendor: str, body: str) -> None:
    """The seam that makes deferring vendor verification safe.

    Every one of these is a response this adapter does not understand. Guessing
    would mean telling a user a domain is clean on the strength of an answer we
    could not read.
    """
    _BEHAVIOUR.update(body=body)
    result = _run("https://example.com", _settings(vendor))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "unrecognised_response"
    assert result.data is None


def test_a_new_vendor_verdict_string_does_not_become_clean() -> None:
    """Membership, not a fallback. A vendor adding "compromised" must read as "we
    do not understand this answer", never as anything else."""
    assert _verdict_from('{"verdict": "compromised"}') is None
    assert _verdict_from('{"verdict": "CLEAN"}') == Verdict.CLEAN


def test_unknown_is_not_clean() -> None:
    """ "We have never seen this domain" is not "we checked and it is fine"."""
    assert Verdict.UNKNOWN != Verdict.CLEAN
    assert _verdict_from('{"verdict": "unknown"}') == Verdict.UNKNOWN


# --- verdicts that are understood ----------------------------------------


@pytest.mark.parametrize("verdict", sorted(Verdict.ALL))
def test_each_declared_verdict_round_trips(vendor: str, verdict: str) -> None:
    _BEHAVIOUR.update(body=json.dumps({"verdict": verdict}))
    result = _run("https://example.com", _settings(vendor))
    assert result.succeeded, result.detail
    assert result.data is not None
    assert result.data["verdict"] == verdict


def test_evidence_is_scalars_only(vendor: str) -> None:
    result = _run("https://example.com", _settings(vendor))
    assert result.data is not None
    for key, value in result.data.items():
        assert isinstance(value, str | int | float | bool | None), f"{key} is {type(value)}"


# --- the credential -------------------------------------------------------


def test_the_key_is_sent_and_the_url_is_not(vendor: str) -> None:
    _run("https://example.com/private?token=SEKRIT", _settings(vendor))
    headers = _BEHAVIOUR["headers"][0]
    assert headers["Authorization"] == "Bearer vendor-key-abc"
    assert "SEKRIT" not in json.dumps(headers)
