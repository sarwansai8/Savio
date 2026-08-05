"""Audit in the live request path (ADR-002 §4.3 steps 8-9, §7).

The audit subsystem existing is not the same as the audit subsystem being
enforced. These tests exercise it through the real middleware stack.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import pytest
from fastapi.testclient import TestClient

from saivio_core.audit import AuditLog, AuditWriteError, verify_log
from saivio_core.authz import (
    CallerClass,
    Capability,
    CapabilityRegistry,
    EgressClass,
    GrantStore,
    RiskTier,
)
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway.app import CONFIRM_CAPABILITY, PING_CAPABILITY
from saivio_core.gateway.authorization import AuthorizationMiddleware
from saivio_core.security import SessionToken, generate_token

PORT = 52777
AUTHORITY = authority_for(PORT)
SECRET = generate_token()

MUTATING = Capability(
    id="sys.delete",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure="Delete the selected file from this computer.",
    reversible=False,
)


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "audit.jsonl", allow_unsafe_location=True)


def _build(audit: AuditLog, *, mutating: bool = False) -> Any:
    registry = CapabilityRegistry()
    grants = GrantStore()
    if mutating:
        grants.grant(MUTATING)
    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=grants,
        audit=audit,
    )
    if mutating:
        registry._by_route["GET /v1/ping"] = MUTATING
    registry.declare("POST", "/v1/confirm", CONFIRM_CAPABILITY)
    return app


@pytest.fixture
def client(audit: AuditLog) -> Iterator[TestClient]:
    with TestClient(_build(audit), base_url=f"http://{AUTHORITY}") as http:
        yield http


def _headers(caller: str = "ui", target: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {SECRET}",
        "Host": AUTHORITY,
        "X-Saivio-Caller": caller,
    }
    if target is not None:
        headers["X-Saivio-Target"] = target
    return headers


# --- allowed requests are audited -----------------------------------------


def test_allowed_request_writes_intent_then_outcome(client: TestClient, audit: AuditLog) -> None:
    assert client.get("/v1/ping", headers=_headers()).status_code == 200
    records = audit.read_all()
    assert [record["event"] for record in records] == ["intent", "outcome"]
    assert records[0]["decision"] == "allowed"
    assert records[1]["outcome"] == "succeeded"


def test_audited_requests_produce_a_verifiable_chain(client: TestClient, audit: AuditLog) -> None:
    for _ in range(4):
        client.get("/v1/ping", headers=_headers())
    result = verify_log(audit.path, expected_last_sequence=audit.last_sequence)
    assert result.ok
    assert result.records == 8


def test_record_carries_the_declared_capability_and_caller(
    client: TestClient, audit: AuditLog
) -> None:
    client.get("/v1/ping", headers=_headers(caller="voice"))
    record = audit.read_all()[0]
    assert record["capability"] == PING_CAPABILITY.id
    assert record["caller"] == "voice"
    assert record["tier"] == "read_only"
    assert record["egress"] == "none"


def test_target_is_hashed_not_stored(client: TestClient, audit: AuditLog) -> None:
    client.get("/v1/ping", headers=_headers(target="C:/secret-plans.txt"))
    blob = audit.path.read_text(encoding="utf-8")
    assert "secret-plans" not in blob


# --- denials are recorded --------------------------------------------------


def test_denied_request_is_recorded_with_its_reason(audit: AuditLog) -> None:
    """A denial is a thing that happened. A log of permitted operations only
    cannot answer what was attempted."""
    with TestClient(_build(audit, mutating=True), base_url=f"http://{AUTHORITY}") as http:
        assert http.get("/v1/ping", headers=_headers(caller="voice")).status_code == 403
    records = audit.read_all()
    assert len(records) == 1
    assert records[0]["decision"] == "denied"
    assert records[0]["reason"] == "caller_ceiling"
    assert records[0]["outcome"] is None


def test_unauthenticated_request_is_not_audited(client: TestClient, audit: AuditLog) -> None:
    """The boundary rejects before authorization runs, so an anonymous caller
    cannot write to the audit log at all."""
    assert client.get("/v1/ping", headers={"Host": AUTHORITY}).status_code == 401
    assert audit.read_all() == []


def test_unknown_route_is_not_audited(client: TestClient, audit: AuditLog) -> None:
    assert client.get("/v1/nope", headers=_headers()).status_code == 404
    assert audit.read_all() == []


# --- ADR-002 §7: audit failure refuses mutating operations -----------------


def test_mutating_request_never_reaches_the_intent_write_yet() -> None:
    """The 503 audit-unavailable path is currently UNREACHABLE.

    Every mutating capability is denied at ``confirmation_required`` before the
    intent record is written, because confirmed execution does not exist (D4).
    So ADR-002 section 7 refuse-on-audit-failure cannot be observed through the
    middleware today. Asserting the real behaviour rather than the intended
    behaviour: this test will fail the moment D4 lands, which is the signal to
    reinstate the 503 assertion.
    """
    audit_dir = Path(tempfile.mkdtemp())
    audit = AuditLog(audit_dir / "audit.jsonl", allow_unsafe_location=True)
    with TestClient(_build(audit, mutating=True), base_url=f"http://{AUTHORITY}") as http:
        response = http.get("/v1/ping", headers=_headers(target="C:/x.txt"))
    assert response.status_code == 403
    assert response.json()["reason"] == "confirmation_required"


def test_required_audit_write_failure_propagates(
    audit: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mechanism behind the unreachable 503, covered directly.

    ``required=True`` must let AuditWriteError escape so the middleware can
    refuse; ``required=False`` must swallow it so a failed *outcome* record does
    not turn a completed read into an error the caller sees.
    """
    middleware = AuthorizationMiddleware(
        _noop_app, registry=CapabilityRegistry(), grants=GrantStore(), audit=audit
    )
    monkeypatch.setattr(os, "fsync", _boom)

    with pytest.raises(AuditWriteError):
        anyio.run(
            lambda: middleware._record(
                MUTATING,
                CallerClass.UI,
                event="intent",
                decision="allowed",
                target="C:/x.txt",
                required=True,
            )
        )

    anyio.run(
        lambda: middleware._record(
            MUTATING,
            CallerClass.UI,
            event="outcome",
            decision="allowed",
            target="C:/x.txt",
            required=False,
        )
    )


async def _noop_app(scope: Any, receive: Any, send: Any) -> None:  # pragma: no cover
    return None


def test_failed_write_leaves_no_record_behind(
    audit: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rollback in AuditLog must leave the file empty, not holding a record
    the process disowned."""
    monkeypatch.setattr(os, "fsync", _boom)
    with TestClient(_build(audit), base_url=f"http://{AUTHORITY}") as http:
        http.get("/v1/ping", headers=_headers(target="C:/x.txt"))
    monkeypatch.undo()
    assert audit.read_all() == []
    assert verify_log(audit.path).ok


def test_read_only_request_still_succeeds_when_the_audit_write_fails(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR-002 §7 refuses *mutating* operations on audit failure. Refusing reads
    as well would turn a full disk into a total outage, which the ADR does not
    ask for."""
    monkeypatch.setattr(os, "fsync", _boom)
    assert client.get("/v1/ping", headers=_headers()).status_code == 200


def _boom(_fd: int) -> None:
    raise OSError("simulated fsync failure")


# --- absence of an audit log is not a crash -------------------------------


def test_app_works_without_an_audit_log() -> None:
    """Audit is injected. A caller that does not supply one - the existing
    boundary tests - must keep working."""
    app = create_app(token=SessionToken(SECRET), authority=lambda: AUTHORITY)
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        assert http.get("/v1/ping", headers=_headers()).status_code == 200
