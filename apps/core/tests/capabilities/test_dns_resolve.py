"""``dns.resolve`` — the first capability that answers with facts and no verdict.

Written because the aggregate provider tests only ever exercised this
capability's *refusals*. Everything after ``resolvable`` - the six-type query
loop, the parse seam, the artifact write, and every way a resolver can fail -
had no dedicated coverage, which is precisely where a capability that reports
"no records" instead of "I could not ask" would hide.

The load-bearing distinction throughout is R1's: **"this name has no records of
that type" and "the lookup did not happen" must never render the same.** DNS
makes that easy to get wrong, because an empty answer is a legitimate,
successful reply.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from saivio_core.authz import EgressClass, RiskTier
from saivio_core.capabilities.dns_resolve import (
    DNS_RESOLVE,
    MAX_RECORD_LENGTH,
    MAX_RECORDS_PER_TYPE,
    RECORD_TYPES,
    DnsResolveExecutor,
    _clean,
    _decoded,
    parse_answer,
    resolvable,
)
from saivio_core.config import CapabilitySettings, Secret, Settings
from saivio_core.egress import BreakerPolicy, CircuitBreaker, EgressClient
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus
from saivio_core.workflow.artifacts import ArtifactStore

CAPABILITY = DNS_RESOLVE.id

#: DNS numeric type codes, restated rather than imported. If the production
#: mapping is edited by accident these tests must fail, which they cannot do if
#: they read the same constant.
TYPE_CODES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16}

_BEHAVIOUR: dict[str, Any] = {}


class _Resolver(BaseHTTPRequestHandler):
    """A DoH resolver whose answer per record type the test chooses."""

    def do_GET(self) -> None:
        query = parse_qs(urlparse(self.path).query)
        record_type = (query.get("type") or ["A"])[0]
        _BEHAVIOUR.setdefault("types_asked", []).append(record_type)
        _BEHAVIOUR.setdefault("names_asked", []).extend(query.get("name") or [])

        delay = _BEHAVIOUR.get("delay_by_type", {}).get(record_type)
        if delay:
            time.sleep(delay)

        status = _BEHAVIOUR.get("status_by_type", {}).get(
            record_type, _BEHAVIOUR.get("status", 200)
        )

        if record_type in _BEHAVIOUR.get("body_by_type", {}):
            body = _BEHAVIOUR["body_by_type"][record_type]
        else:
            answers = [
                {"name": "example.com.", "type": TYPE_CODES[record_type], "TTL": ttl, "data": data}
                for data, ttl in _BEHAVIOUR.get("records", {}).get(record_type, [])
            ]
            body = json.dumps({"Status": 0 if answers else 3, "Answer": answers})

        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: Any) -> None:
        """Silence."""


@pytest.fixture
def resolver() -> Iterator[str]:
    _BEHAVIOUR.clear()
    httpd = HTTPServer(("127.0.0.1", 0), _Resolver)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _settings(endpoint: str | None, *, timeout: float = 2.0) -> Settings:
    return Settings(
        capabilities={
            CAPABILITY: CapabilitySettings(
                capability_id=CAPABILITY,
                secret=Secret("resolver-key", name="SAIVIO_DNS_RESOLVE_API_KEY"),
                endpoint=endpoint,
                timeout_seconds=timeout,
            )
        }
    )


def _run(
    target: str | None,
    settings: Settings,
    *,
    artifacts: ArtifactStore | None = None,
    **client_kwargs: Any,
) -> ExecutionResult:
    async def scenario() -> ExecutionResult:
        async with EgressClient(**client_kwargs) as client:
            executor = DnsResolveExecutor(client=client, settings=settings)
            parameters = {"artifacts": artifacts} if artifacts is not None else {}
            return await executor.run(
                ExecutionRequest(CAPABILITY, target=target, parameters=parameters)
            )

    return asyncio.run(scenario())


# --- the declaration ------------------------------------------------------


def test_it_is_active_scan_with_metadata_egress() -> None:
    """A resolver operator learns which names are being investigated, so this is
    not READ_ONLY however read-only the DNS query itself feels."""
    assert DNS_RESOLVE.tier is RiskTier.ACTIVE_SCAN
    assert DNS_RESOLVE.egress is EgressClass.METADATA


# --- scoping --------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "example.com",
        "sub.example.com",
        "xn--bcher-kva.de",
        "a-b.example.co.uk",
        "EXAMPLE.COM",
        "example.com.",
    ],
)
def test_public_names_are_resolvable(name: str) -> None:
    assert resolvable(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "   ",
        "localhost",
        "fileserver",
        "payroll.corp",
        "printer.local",
        "db.internal",
        "10.0.0.1",
        "192.168.1.1",
        "::1",
        "under_score.example.com",
        "-leading.example.com",
        "trailing-.example.com",
        "a..b.example.com",
        "münchen.de",
        "x" * 254 + ".com",
        "a" * 64 + ".example.com",
    ],
)
def test_unsafe_or_internal_names_are_refused(name: str) -> None:
    """Fail-closed. Each of these either leaks an internal hostname to a third
    party or is not a question DNS answers."""
    assert not resolvable(name)


def test_an_out_of_scope_name_never_reaches_the_resolver(resolver: str) -> None:
    result = _run("payroll.corp", _settings(resolver))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "out_of_scope"
    assert _BEHAVIOUR.get("types_asked") is None


# --- the parse seam -------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        None,
        42,
        ["1.2.3.4"],
        "",
        "   ",
        "x" * (MAX_RECORD_LENGTH + 1),
        "has\x00null",
        "has\nnewline",
        "has\x7fdelete",
    ],
)
def test_clean_refuses_rather_than_escapes(value: object) -> None:
    """An escaped control character is still a value someone later unescapes."""
    assert _clean(value) is None


def test_clean_keeps_an_ordinary_record_and_trims_it() -> None:
    assert _clean("  1.2.3.4  ") == "1.2.3.4"
    assert _clean("x" * MAX_RECORD_LENGTH) == "x" * MAX_RECORD_LENGTH


@pytest.mark.parametrize("body", ["", None, "not json at all", "{unclosed", "\x00"])
def test_decoded_returns_none_for_anything_that_is_not_json(body: str | None) -> None:
    assert _decoded(body) is None


@pytest.mark.parametrize("payload", [None, [], "a string", 42, {"Answer": "not a list"}, {}])
def test_parse_answer_survives_a_payload_that_is_not_the_contract(payload: Any) -> None:
    assert parse_answer(payload, "A") == ([], None)


def test_parse_answer_selects_only_the_requested_type() -> None:
    """The resolver returns the CNAME chain it followed alongside the answer, so
    filtering by type is what stops a CNAME being reported as an address."""
    payload = {
        "Answer": [
            {"type": TYPE_CODES["CNAME"], "TTL": 60, "data": "alias.example.com"},
            {"type": TYPE_CODES["A"], "TTL": 300, "data": "1.2.3.4"},
            {"type": TYPE_CODES["A"], "TTL": 120, "data": "5.6.7.8"},
        ]
    }
    assert parse_answer(payload, "A") == (["1.2.3.4", "5.6.7.8"], 120)
    assert parse_answer(payload, "CNAME") == (["alias.example.com"], 60)
    assert parse_answer(payload, "MX") == ([], None)


def test_parse_answer_reports_the_smallest_ttl() -> None:
    """The record set is only valid for as long as its shortest-lived member."""
    payload = {
        "Answer": [
            {"type": 1, "TTL": 900, "data": "1.1.1.1"},
            {"type": 1, "TTL": 30, "data": "2.2.2.2"},
        ]
    }
    assert parse_answer(payload, "A") == (["1.1.1.1", "2.2.2.2"], 30)


@pytest.mark.parametrize("ttl", [None, "300", -1, 1.5])
def test_an_unusable_ttl_is_dropped_not_coerced(ttl: Any) -> None:
    """A negative or non-integer TTL is a broken resolver, and inventing a number
    for it would put a fabricated freshness claim into evidence."""
    payload = {"Answer": [{"type": 1, "TTL": ttl, "data": "1.2.3.4"}]}
    assert parse_answer(payload, "A") == (["1.2.3.4"], None)


def test_a_hostile_record_set_is_capped() -> None:
    """The domain's operator chooses how many records come back."""
    payload = {
        "Answer": [
            {"type": 1, "TTL": 300, "data": f"10.0.0.{index}"}
            for index in range(MAX_RECORDS_PER_TYPE * 3)
        ]
    }
    values, _ = parse_answer(payload, "A")
    assert len(values) == MAX_RECORDS_PER_TYPE


def test_unusable_entries_are_skipped_without_discarding_the_answer() -> None:
    payload = {
        "Answer": [
            "not a dict",
            {"type": 1, "TTL": 300, "data": "has\nnewline"},
            {"type": 1, "TTL": 300, "data": "1.2.3.4"},
        ]
    }
    assert parse_answer(payload, "A") == (["1.2.3.4"], 300)


# --- the success path -----------------------------------------------------


def test_a_successful_lookup_reports_every_type_it_asked_about(resolver: str) -> None:
    _BEHAVIOUR.update(
        records={
            "A": [("1.2.3.4", 300), ("5.6.7.8", 120)],
            "AAAA": [("2606:4700::1111", 600)],
            "MX": [("10 mail.example.com", 3600)],
        }
    )
    result = _run("example.com", _settings(resolver))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["a"] == "1.2.3.4 | 5.6.7.8"
    assert result.data["aaaa"] == "2606:4700::1111"
    assert result.data["mx"] == "10 mail.example.com"
    assert result.data["types_answered"] == 3
    assert result.data["types_queried"] == len(RECORD_TYPES)
    assert result.data["types_failed"] == 0
    assert result.data["min_ttl_seconds"] == 120
    assert _BEHAVIOUR["types_asked"] == list(RECORD_TYPES)


def test_every_record_type_is_always_a_key_even_when_absent(resolver: str) -> None:
    """A key that appears only sometimes makes the evidence shape depend on the
    answer, so a reader cannot tell "no MX records" from "MX was never asked"."""
    _BEHAVIOUR.update(records={"A": [("1.2.3.4", 300)]})
    result = _run("example.com", _settings(resolver))

    assert result.data is not None
    for record_type in RECORD_TYPES:
        assert record_type.lower() in result.data
    assert result.data["mx"] is None
    assert result.data["txt"] is None


def test_it_reports_no_verdict(resolver: str) -> None:
    """DNS states facts. Inventing an opinion here would put a judgement into the
    aggregator that no source actually made."""
    _BEHAVIOUR.update(records={"A": [("1.2.3.4", 300)]})
    result = _run("example.com", _settings(resolver))
    assert result.data is not None
    assert "verdict" not in result.data


def test_a_name_with_no_records_succeeds_rather_than_failing(resolver: str) -> None:
    """NXDOMAIN is a successful lookup. Reporting it as a failure would make every
    unregistered domain inconclusive and drown the signal R1 exists to protect."""
    result = _run("example.com", _settings(resolver))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["types_answered"] == 0
    assert result.data["types_failed"] == 0
    assert result.data["min_ttl_seconds"] is None


def test_no_record_value_reaches_the_detail_field(resolver: str) -> None:
    """R8: the answer is attacker-chosen content."""
    _BEHAVIOUR.update(records={"TXT": [("v=spf1 include:evil.example -all", 300)]})
    result = _run("example.com", _settings(resolver))
    assert result.detail is None or "evil.example" not in result.detail


# --- artifacts ------------------------------------------------------------


def test_addresses_are_published_under_concept_names(resolver: str) -> None:
    """``dns.ipv4``, not ``dns.a``: a consumer wanting addresses should not have
    to know the DNS mnemonic for them."""
    _BEHAVIOUR.update(
        records={"A": [("1.2.3.4", 300)], "AAAA": [("2606:4700::1111", 300)], "NS": [("ns1", 300)]}
    )
    store = ArtifactStore()
    result = _run("example.com", _settings(resolver), artifacts=store)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert store.get("dns.ipv4") == ["1.2.3.4"]
    assert store.get("dns.ipv6") == ["2606:4700::1111"]
    assert store.get("dns.ns") == ["ns1"]
    assert not store.has("dns.a")


def test_artifacts_keep_their_structure_while_evidence_stays_scalar(resolver: str) -> None:
    """Joining for the artifact too would force the next capability to split it
    again, introducing a parse that can disagree with this join."""
    _BEHAVIOUR.update(records={"A": [("1.2.3.4", 300), ("5.6.7.8", 300)]})
    store = ArtifactStore()
    result = _run("example.com", _settings(resolver), artifacts=store)

    assert store.get("dns.ipv4") == ["1.2.3.4", "5.6.7.8"]
    assert result.data is not None
    assert result.data["a"] == "1.2.3.4 | 5.6.7.8"


def test_nothing_is_published_when_there_are_no_records(resolver: str) -> None:
    store = ArtifactStore()
    _run("example.com", _settings(resolver), artifacts=store)
    assert store.names == frozenset()


def test_it_runs_without_an_artifact_store(resolver: str) -> None:
    """Standalone use - domain investigation, not only inside ``url.safety``."""
    _BEHAVIOUR.update(records={"A": [("1.2.3.4", 300)]})
    result = _run("example.com", _settings(resolver))
    assert result.status is ExecutionStatus.SUCCEEDED


# --- failure --------------------------------------------------------------


def test_an_unconfigured_capability_is_unavailable_not_empty() -> None:
    result = _run("example.com", Settings(capabilities={}))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_configured"
    assert result.data is None


def test_a_total_resolver_outage_is_unavailable_not_no_records() -> None:
    """The R1 case. An empty record set from a resolver that never answered would
    read as "this domain has no DNS at all", which a user would act on."""
    result = _run("example.com", _settings("http://127.0.0.1:1"))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "resolver_unreachable"
    assert result.data is None


@pytest.mark.parametrize("status", [401, 403, 429, 500, 503])
def test_every_type_failing_on_a_provider_error_is_unavailable(resolver: str, status: int) -> None:
    _BEHAVIOUR.update(status=status)
    result = _run("example.com", _settings(resolver))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "resolver_unreachable"


def test_a_partial_outage_still_answers_and_counts_the_gap(resolver: str) -> None:
    """Some sources beat none, provided the shortfall is visible: ``types_failed``
    is what lets a reader discount the answer."""
    _BEHAVIOUR.update(
        records={"A": [("1.2.3.4", 300)]},
        status_by_type={"TXT": 500, "MX": 503},
    )
    result = _run("example.com", _settings(resolver))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["a"] == "1.2.3.4"
    assert result.data["types_failed"] == 2
    assert result.data["types_answered"] == 1


def test_a_slow_resolver_counts_as_a_failed_type_not_a_hang(resolver: str) -> None:
    _BEHAVIOUR.update(records={"A": [("1.2.3.4", 300)]}, delay_by_type={"TXT": 1.0})
    result = _run("example.com", _settings(resolver, timeout=0.3))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["types_failed"] >= 1
    assert result.data["txt"] is None


def test_an_open_circuit_is_unavailable_not_no_records() -> None:
    breaker = CircuitBreaker(BreakerPolicy(failure_threshold=1, cooldown_seconds=60.0))
    result = _run("example.com", _settings("http://127.0.0.1:1"), breaker=breaker)

    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "resolver_unreachable"
    assert result.data is None


# --- the gap this module exists to document -------------------------------


def test_an_undecodable_body_is_currently_indistinguishable_from_no_records(
    resolver: str,
) -> None:
    """**Finding, not an endorsement.**

    ``_decoded`` states that "a resolver that returns an HTML error page is a
    failure, not a name with no records, and the difference matters to R1" - but
    the executor does not act on it. An HTTP 200 carrying HTML decodes to
    ``None``, ``parse_answer`` yields ``([], None)``, and the type is recorded as
    answered-with-nothing rather than failed.

    So a captive portal or a proxy error page returning 200 for all six types
    produces ``SUCCEEDED`` with ``types_answered=0`` and ``types_failed=0``: the
    exact shape of a real domain with no DNS records. Nothing failed, so R1
    cannot see it - the third outcome state, arriving through a different door.

    This test pins the behaviour so a fix is a deliberate change with a visible
    diff, rather than asserting the behaviour is right.
    """
    _BEHAVIOUR.update(
        body_by_type={record_type: "<html>gateway</html>" for record_type in RECORD_TYPES}
    )
    result = _run("example.com", _settings(resolver))

    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["types_answered"] == 0
    assert result.data["types_failed"] == 0
