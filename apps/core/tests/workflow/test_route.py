"""The workflow route, end to end through the real gateway.

The point of these tests is that there is *nothing new* in the request path. A
workflow is authorised, audited, routed and timed by the same code as any other
capability, so what is asserted here is mostly that the existing guarantees still
hold when the capability happens to be a workflow.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from saivio_core.authz import CapabilityRegistry, GrantStore, RiskTier
from saivio_core.capabilities import contracts
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway.target import encode_target
from saivio_core.observability import Journal, Level
from saivio_core.security import SessionToken, generate_token
from saivio_core.workflow import capability_for, route_for, workflow_for, workflows

AUTHORITY = authority_for(53999)
SECRET = generate_token()
URL_SAFETY = route_for(workflow_for("url.safety"))


@pytest.fixture
def stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def client(stream: io.StringIO) -> Iterator[TestClient]:
    registry = CapabilityRegistry()
    grants = GrantStore()
    lookup = {row.capability.id: row.capability for row in contracts()}
    for row in contracts():
        grants.grant(row.capability)
    for flow in workflows():
        grants.grant(capability_for(flow, lookup))

    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=grants,
        journal=Journal(stream=stream, min_level=Level.DEBUG),
    )
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        yield http


def _headers(target: str, caller: str = "ui") -> dict[str, str]:
    return {
        "Authorization": f"Bearer {SECRET}",
        "Host": AUTHORITY,
        "X-Saivio-Caller": caller,
        "X-Saivio-Target": encode_target(target),
    }


def _events(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


# --- the route exists and answers -----------------------------------------


def test_the_workflow_route_answers(client: TestClient) -> None:
    response = client.post(URL_SAFETY, headers=_headers("https://example.com"))
    assert response.status_code == 200
    body = response.json()
    assert body["capability"] == "url.safety" or body.get("workflow") == "url.safety"


def test_the_response_reports_a_risk_and_no_score(client: TestClient) -> None:
    """No API key is configured, so every source is UNAVAILABLE. R1 end to end:
    the answer must be inconclusive, never clean."""
    body = client.post(URL_SAFETY, headers=_headers("https://example.com")).json()
    payload = json.dumps(body)
    assert "inconclusive" in payload
    for invented in ("score", "confidence_percent", "probability"):
        assert f'"{invented}"' not in payload


def test_every_step_appears_in_the_response(client: TestClient) -> None:
    """Your debugging requirement: every step visible, capabilities only."""
    body = client.post(URL_SAFETY, headers=_headers("https://example.com")).json()
    steps = json.loads(json.dumps(body))
    payload = json.dumps(steps)
    assert "url.reputation.domain" in payload
    assert "normalize" not in payload, "steps are capabilities only"


def test_the_response_carries_the_correlation_id(client: TestClient) -> None:
    response = client.post(URL_SAFETY, headers=_headers("https://example.com"))
    assert response.headers.get("X-Correlation-ID")


def test_one_correlation_id_covers_the_workflow_and_its_steps(
    client: TestClient, stream: io.StringIO
) -> None:
    """The fan-out must read as one event, not several unrelated ones."""
    response = client.post(URL_SAFETY, headers=_headers("https://example.com"))
    given = response.headers["X-Correlation-ID"]
    logged = {event.get("correlation_id") for event in _events(stream) if "correlation_id" in event}
    assert logged == {given}, f"expected one identifier, saw {logged}"


# --- nothing new in the security path -------------------------------------


def test_the_target_never_reaches_the_response_or_the_journal(
    client: TestClient, stream: io.StringIO
) -> None:
    """R8 through the whole workflow path."""
    response = client.post(URL_SAFETY, headers=_headers("https://secret-marker.example"))
    assert "secret-marker" not in response.text
    assert "secret-marker" not in stream.getvalue()


def test_an_unauthenticated_caller_is_refused(client: TestClient) -> None:
    response = client.post(
        URL_SAFETY,
        headers={"Host": AUTHORITY, "X-Saivio-Caller": "ui"},
    )
    assert response.status_code in (401, 403)


def test_a_voice_caller_cannot_run_a_scanning_workflow(client: TestClient) -> None:
    """The consequence of derived privilege, asserted over HTTP.

    ``url.safety`` contains an ACTIVE_SCAN step, so it is an ACTIVE_SCAN
    capability, and ADR-002 pins voice to READ_ONLY. A workflow must not be a
    door around the ceiling.
    """
    lookup = {row.capability.id: row.capability for row in contracts()}
    assert capability_for(workflow_for("url.safety"), lookup).tier > RiskTier.READ_ONLY

    response = client.post(URL_SAFETY, headers=_headers("https://example.com", caller="voice"))
    assert response.status_code == 403


def test_the_workflow_is_audited_as_one_operation(stream: io.StringIO) -> None:
    """The workflow is the audited operation; its steps are not.

    Not "exactly one record": the gateway writes an ``intent`` record before the
    operation proceeds and an ``outcome`` record after (ADR-003 s7), for every
    capability. The first draft of this test asserted one and failed with two,
    which was the pre-existing design rather than a workflow defect.

    The invariant that actually matters is *which capability is named*: the
    workflow, never its steps. Steps dispatched inside the engine never reach the
    middleware, so they write nothing - which is what makes one authorization
    decision correspond to one audited operation.
    """
    from saivio_core.audit import AuditLog

    lookup = {row.capability.id: row.capability for row in contracts()}
    grants = GrantStore()
    for row in contracts():
        grants.grant(row.capability)
    for flow in workflows():
        grants.grant(capability_for(flow, lookup))

    records: list[dict[str, Any]] = []

    class _Recording(AuditLog):
        def append(self, **fields: Any) -> Any:
            records.append(dict(fields))
            return None

    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        grants=grants,
        journal=Journal(stream=stream, min_level=Level.DEBUG),
        audit=_Recording.__new__(_Recording),
    )
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        http.post(URL_SAFETY, headers=_headers("https://example.com"))

    named = [record.get("capability") for record in records]
    events = [record.get("event") for record in records]

    assert set(named) == {"url.safety"}, f"only the workflow should be audited, saw {named}"
    assert events == ["intent", "outcome"], f"expected intent then outcome, saw {events}"
    for flow_step in workflow_for("url.safety").steps:
        assert flow_step.capability_id not in named, (
            f"step {flow_step.capability_id!r} wrote its own audit record"
        )


# --- a workflow may not call a workflow ------------------------------------


def test_no_workflow_references_another_workflow() -> None:
    """Sai's rule. Nesting would create cycles, make privilege derivation
    recursive, and make it ambiguous which capability the audit record names.

    Enforced against the declaration rather than the engine: a nested workflow
    would otherwise only fail at runtime, and only if that path were exercised.
    """
    workflow_ids = {flow.id for flow in workflows()}
    for flow in workflows():
        for step in flow.steps:
            assert step.capability_id not in workflow_ids, (
                f"workflow {flow.id!r} references workflow {step.capability_id!r}; "
                "workflow steps may reference capabilities only"
            )


def test_workflow_steps_are_all_real_capabilities() -> None:
    """The other half: every step names something in CONTRACTS."""
    declared = {row.capability.id for row in contracts()}
    for flow in workflows():
        for step in flow.steps:
            assert step.capability_id in declared
