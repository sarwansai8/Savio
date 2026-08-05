"""Telemetry in the live request path — closes C2 (ADR-001 §5.3).

The audit finding was not "there is no logger". It was that ADR-001 §5.3
mandates categorised rejection logging and *nothing emitted it*: the sidecar
refused attacks silently and forgot them. These tests drive real requests
through the assembled middleware stack and assert both halves of that clause —
that the category and counter are emitted, and that the attacker-supplied value
which triggered the rejection never travels with them.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from saivio_core.audit import AuditWriteError
from saivio_core.authz import (
    Capability,
    CapabilityRegistry,
    Decision,
    EgressClass,
    GrantStore,
    RiskTier,
)
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway import authorization as authorization_module
from saivio_core.gateway.app import EAGER_REJECTION_LINES, REJECTION_SAMPLE_INTERVAL
from saivio_core.observability import Journal, Level
from saivio_core.security import SessionToken, generate_token

PORT = 53111
AUTHORITY = authority_for(PORT)
SECRET = generate_token()

#: A mutating capability declared on a route the app does not serve.
#:
#: Authorization runs *before* routing, so a request to this path is denied by
#: the middleware and never reaches the router. That is what lets a denial be
#: exercised without reaching into ``registry._by_route``: the app's own two
#: capabilities are both read-only, and neither can be re-pointed without
#: mutating private state.
DANGEROUS = Capability(
    id="fs.delete",
    tier=RiskTier.MUTATING,
    egress=EgressClass.NONE,
    disclosure="Delete the selected file from this computer.",
    reversible=False,
)
DANGER_PATH = "/v1/danger"


@pytest.fixture
def stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def journal(stream: io.StringIO) -> Journal:
    telemetry = Journal(stream=stream, min_level=Level.DEBUG)
    # Registering the live credential is what makes redaction structural rather
    # than a matter of remembering to redact at each call site.
    telemetry.secrets.register(SECRET)
    return telemetry


def _build(journal: Journal, *, audit: Any = None) -> FastAPI:
    registry = CapabilityRegistry()
    registry.declare("GET", DANGER_PATH, DANGEROUS)
    grants = GrantStore()
    grants.grant(DANGEROUS)
    return create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=grants,
        audit=audit,
        journal=journal,
    )


@pytest.fixture
def client(journal: Journal) -> Iterator[TestClient]:
    with TestClient(_build(journal), base_url=f"http://{AUTHORITY}") as http:
        yield http


def _events(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


def _named(stream: io.StringIO, event: str) -> list[dict[str, Any]]:
    return [item for item in _events(stream) if item["event"] == event]


def _headers(caller: str = "ui") -> dict[str, str]:
    return {
        "Authorization": f"Bearer {SECRET}",
        "Host": AUTHORITY,
        "X-Saivio-Caller": caller,
    }


# --- ADR-001 §5.3: rejections are emitted, by category ---------------------


def test_rejection_is_emitted(client: TestClient, stream: io.StringIO) -> None:
    """The regression this whole module exists to prevent."""
    client.get("/v1/ping", headers={"Host": AUTHORITY})
    assert _named(stream, "boundary.rejected")


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Host": AUTHORITY}, "bad_credential"),
        (
            {"Authorization": f"Bearer {SECRET}", "Host": "attacker.example"},
            "host_mismatch",
        ),
        (
            {
                "Authorization": f"Bearer {SECRET}",
                "Host": AUTHORITY,
                "Origin": "https://x.test",
            },
            "origin_present",
        ),
        (
            {
                "Authorization": f"Bearer {SECRET}",
                "Host": AUTHORITY,
                "X-Forwarded-For": "10.0.0.1",
            },
            "forwarding_header",
        ),
    ],
)
def test_each_rejection_category_is_named(
    client: TestClient,
    stream: io.StringIO,
    headers: dict[str, str],
    expected: str,
) -> None:
    """A single ``boundary.rejected`` with no category would satisfy the letter
    of §5.3 and none of its purpose."""
    client.get("/v1/ping", headers=headers)
    reasons = [item["reason"] for item in _named(stream, "boundary.rejected")]
    assert reasons == [expected]


def test_rejection_carries_the_running_total(client: TestClient, stream: io.StringIO) -> None:
    """§5.3 asks for category *and counter*. Twelve host mismatches in a second
    is the signal; one is noise."""
    for _ in range(3):
        client.get("/v1/ping", headers={"Host": AUTHORITY})
    totals = [item["total"] for item in _named(stream, "boundary.rejected")]
    assert totals == [1, 2, 3]


def test_rejection_volume_is_bounded(client: TestClient, stream: io.StringIO) -> None:
    """One line per rejection is an unauthenticated write amplifier.

    Rejections are logged before authentication succeeds, so request volume from
    a process with no credential would drive unbounded writes to a pipe the shell
    may not be draining - and a full pipe blocks the write while the journal lock
    is held. Sampling is what stops that from being a denial of service.
    """
    attempts = EAGER_REJECTION_LINES + REJECTION_SAMPLE_INTERVAL
    for _ in range(attempts):
        client.get("/v1/ping", headers={"Host": AUTHORITY})

    emitted = _named(stream, "boundary.rejected")
    assert len(emitted) < attempts
    # The eager window in full, then the one sampled line at the interval.
    assert [item["count"] for item in emitted] == [
        *range(1, EAGER_REJECTION_LINES + 1),
        REJECTION_SAMPLE_INTERVAL,
    ]


def test_sampled_lines_still_report_the_exact_count(
    client: TestClient, stream: io.StringIO
) -> None:
    """§5.3 asks for a counter, and sampling must not make it approximate."""
    for _ in range(EAGER_REJECTION_LINES + REJECTION_SAMPLE_INTERVAL):
        client.get("/v1/ping", headers={"Host": AUTHORITY})
    last = _named(stream, "boundary.rejected")[-1]
    assert last["count"] == REJECTION_SAMPLE_INTERVAL
    assert last["total"] == REJECTION_SAMPLE_INTERVAL


def test_categories_are_sampled_independently(client: TestClient, stream: io.StringIO) -> None:
    """A flood of one category must not silence the first instance of another -
    which is the case a reader most needs to see."""
    for _ in range(EAGER_REJECTION_LINES + 5):
        client.get("/v1/ping", headers={"Host": AUTHORITY})
    client.get("/v1/ping", headers={**_headers(), "Origin": "https://x.test"})

    emitted = _named(stream, "boundary.rejected")
    assert emitted[-1]["reason"] == "origin_present"
    assert emitted[-1]["count"] == 1


def test_rejections_are_warnings(client: TestClient, stream: io.StringIO) -> None:
    client.get("/v1/ping", headers={"Host": AUTHORITY})
    levels = {item["level"] for item in _named(stream, "boundary.rejected")}
    assert levels == {"warning"}


def test_allowed_request_is_not_reported_as_rejected(
    client: TestClient, stream: io.StringIO
) -> None:
    response = client.get("/v1/ping", headers=_headers())
    assert response.status_code == 200
    assert not _named(stream, "boundary.rejected")


# --- the negative half of §5.3: supplied values never travel ---------------


def test_wrong_credential_is_never_emitted(client: TestClient, stream: io.StringIO) -> None:
    wrong = generate_token()
    client.get("/v1/ping", headers={"Authorization": f"Bearer {wrong}", "Host": AUTHORITY})
    assert wrong not in stream.getvalue()


def test_the_live_credential_is_never_emitted(client: TestClient, stream: io.StringIO) -> None:
    """Guaranteed by the registry, not by discipline at the call site."""
    for _ in range(3):
        client.get("/v1/ping", headers=_headers())
    assert SECRET not in stream.getvalue()


def test_rebound_host_value_is_never_emitted(client: TestClient, stream: io.StringIO) -> None:
    client.get(
        "/v1/ping",
        headers={"Authorization": f"Bearer {SECRET}", "Host": "attacker.example"},
    )
    assert "attacker.example" not in stream.getvalue()


def test_origin_value_is_never_emitted(client: TestClient, stream: io.StringIO) -> None:
    client.get("/v1/ping", headers={**_headers(), "Origin": "https://evil.test"})
    assert "evil.test" not in stream.getvalue()


# --- authorization decisions (ADR-002) ------------------------------------


def test_voice_denial_names_the_ceiling(client: TestClient, stream: io.StringIO) -> None:
    response = client.get(DANGER_PATH, headers=_headers(caller="voice"))
    assert response.status_code == 403

    denials = _named(stream, "authz.denied")
    assert len(denials) == 1
    assert denials[0]["reason"] == "caller_ceiling"
    assert denials[0]["caller"] == "voice"
    assert denials[0]["capability"] == "fs.delete"
    assert denials[0]["tier"] == "mutating"


def test_ui_denial_names_confirmation(client: TestClient, stream: io.StringIO) -> None:
    """UI clears the ceiling, so the denial is the confirmation requirement -
    a different reason for the same route, which is the point of logging it."""
    client.get(DANGER_PATH, headers=_headers())
    denials = _named(stream, "authz.denied")
    assert [item["reason"] for item in denials] == ["confirmation_required"]


def test_denial_never_emits_the_confirmation_secrets(
    client: TestClient, stream: io.StringIO
) -> None:
    """The denial body carries a token id and a nonce. Neither belongs here."""
    response = client.get(DANGER_PATH, headers={**_headers(), "X-Saivio-Target": "C:/x"})
    issued = response.json()["confirmation"]
    logged = stream.getvalue()
    assert issued["nonce"] not in logged
    assert issued["token"] not in logged


def test_allowed_request_emits_no_denial(client: TestClient, stream: io.StringIO) -> None:
    client.get("/v1/ping", headers=_headers())
    assert not _named(stream, "authz.denied")


# --- audit failure: the one case telemetry is the only record -------------


class _FailingAudit:
    """Stands in for an ``AuditLog`` whose disk has gone away."""

    def append(self, **_fields: object) -> None:
        raise AuditWriteError("simulated write failure")


def test_audit_write_failure_is_emitted(
    journal: Journal, stream: io.StringIO, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forcing a path HTTP cannot currently reach.

    Every mutating capability is denied at ``confirmation_required`` before the
    intent write, so the ADR-002 §7 refusal branch is unreachable end-to-end
    today (D4 in STATUS.md). It will become reachable the moment confirmed
    execution is wired, and at that point this is the *only* record that the
    operation was refused - the audit write that would have recorded it is the
    thing that failed. So the branch is exercised by replacing the authorization
    verdict rather than left untested.
    """
    monkeypatch.setattr(authorization_module, "authorize", lambda *a, **k: Decision(allowed=True))

    with TestClient(_build(journal, audit=_FailingAudit()), base_url=f"http://{AUTHORITY}") as http:
        response = http.get(DANGER_PATH, headers=_headers())

    assert response.status_code == 503
    failures = _named(stream, "audit.write_failed")
    assert len(failures) == 1
    assert failures[0]["level"] == "error"
    assert failures[0]["capability"] == "fs.delete"
    assert failures[0]["consequence"] == "operation_refused"


def test_read_only_audit_failure_does_not_refuse_or_alarm(
    journal: Journal, stream: io.StringIO
) -> None:
    """ADR-002 §7 does not refuse a read whose outcome record failed to write,
    and an error-level line for a completed read would train the reader to
    ignore the level."""
    with TestClient(_build(journal, audit=_FailingAudit()), base_url=f"http://{AUTHORITY}") as http:
        response = http.get("/v1/ping", headers=_headers())

    assert response.status_code == 200
    assert not _named(stream, "audit.write_failed")


# --- default is silence, not stdout noise ---------------------------------


def test_no_journal_means_no_output(capsys: pytest.CaptureFixture[str]) -> None:
    """Every call site that does not inject a journal - which is every
    pre-existing test - must not start writing telemetry, and must never write
    to stdout, which carries the readiness handshake (ADR-001 §5.2)."""
    app = create_app(token=SessionToken(SECRET), authority=lambda: AUTHORITY)
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        http.get("/v1/ping", headers={"Host": AUTHORITY})
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "boundary.rejected" not in captured.err
