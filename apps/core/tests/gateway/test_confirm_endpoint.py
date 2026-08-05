"""The confirmation endpoint, end to end (ADR-002 section 6).

Exercises the full path: a mutating request is denied with a token attached,
the token is presented to ``POST /v1/confirm``, and the outcome is checked.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from saivio_core.authz import (
    Capability,
    CapabilityRegistry,
    ConfirmationStore,
    EgressClass,
    GrantStore,
    RiskTier,
)
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway.app import CONFIRM_CAPABILITY
from saivio_core.security import SessionToken, generate_token

PORT = 52111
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
def store() -> ConfirmationStore:
    return ConfirmationStore()


@pytest.fixture
def client(store: ConfirmationStore) -> Iterator[TestClient]:
    """An app whose /v1/ping is pointed at a mutating capability, so there is
    something confirmable without inventing a route that does not exist yet."""
    registry = CapabilityRegistry()
    grants = GrantStore()
    grants.grant(MUTATING)
    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=grants,
        confirmations=store,
    )
    registry._by_route["GET /v1/ping"] = MUTATING
    registry.declare("POST", "/v1/confirm", CONFIRM_CAPABILITY)
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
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


def _request_mutation(client: TestClient, **kwargs: Any) -> dict[str, Any]:
    response = client.get("/v1/ping", headers=_headers(**kwargs))
    assert response.status_code == 403
    body: dict[str, Any] = response.json()
    return body


def _confirm(client: TestClient, body: dict[str, Any], **overrides: Any) -> Any:
    payload = {
        "token": body["confirmation"]["token"],
        "nonce": body["confirmation"]["nonce"],
        "capability": body["capability"],
        "target": body["confirmation"]["target"],
        "confirmation": "approve",
    }
    payload.update(overrides)
    caller = payload.pop("_caller", "ui")
    return client.post("/v1/confirm", json=payload, headers=_headers(caller=caller))


# --- issuance --------------------------------------------------------------


def test_mutating_request_is_denied_with_a_confirmation_attached(
    client: TestClient,
) -> None:
    """A refusal that only says 'confirm this' leaves nothing to confirm with."""
    body = _request_mutation(client, target="C:/report.txt")
    assert body["reason"] == "confirmation_required"
    assert body["confirmation"]["token"]
    assert body["confirmation"]["nonce"]
    assert body["confirmation"]["expires_at"].endswith("+00:00")


def test_the_mutating_request_itself_is_not_executed(client: TestClient) -> None:
    """403 means denied. Issuing a token authorises nothing by itself."""
    response = client.get("/v1/ping", headers=_headers(target="C:/report.txt"))
    assert response.status_code == 403
    assert "status" not in response.json()


def test_each_request_gets_a_distinct_confirmation(client: TestClient) -> None:
    first = _request_mutation(client, target="C:/a.txt")
    second = _request_mutation(client, target="C:/b.txt")
    assert first["confirmation"]["token"] != second["confirmation"]["token"]
    assert first["confirmation"]["nonce"] != second["confirmation"]["nonce"]


# --- confirming ------------------------------------------------------------


def test_valid_confirmation_succeeds(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    response = _confirm(client, body)
    assert response.status_code == 200
    assert response.json()["status"] == "confirmed"


def test_replay_returns_409(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    assert _confirm(client, body).status_code == 200
    replay = _confirm(client, body)
    assert replay.status_code == 409
    assert replay.json()["error"] == "already_used"


def test_wrong_target_is_refused(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    assert _confirm(client, body, target="C:/other.txt").status_code == 400


def test_wrong_capability_is_refused(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    assert _confirm(client, body, capability="sys.something").status_code == 400


def test_forged_nonce_is_refused(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    assert _confirm(client, body, nonce=generate_token()).status_code == 400


def test_random_token_is_refused(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    assert _confirm(client, body, token=generate_token()).status_code == 400


def test_declining_is_not_approving(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    response = _confirm(client, body, confirmation="decline")
    assert response.status_code == 400
    assert response.json()["error"] == "not_approved"


def test_declining_does_not_spend_the_token(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    _confirm(client, body, confirmation="decline")
    assert _confirm(client, body).status_code == 200


# --- voice can never confirm ------------------------------------------------


def test_voice_cannot_confirm(client: TestClient, store: ConfirmationStore) -> None:
    """Voice may request the operation - the token was issued - but supplying
    the confirmation requires an on-screen act."""
    token = store.issue(
        capability_id=MUTATING.id,
        target="C:/report.txt",
        caller_class=__import__("saivio_core.authz", fromlist=["CallerClass"]).CallerClass.VOICE,
    )
    response = client.post(
        "/v1/confirm",
        json={
            "token": token.token_id,
            "nonce": token.nonce,
            "capability": MUTATING.id,
            "target": "C:/report.txt",
            "confirmation": "approve",
        },
        headers=_headers(caller="voice"),
    )
    assert response.status_code == 403
    assert response.json()["error"] == "caller_may_not_confirm"


def test_refused_voice_confirmation_leaves_the_token_spendable(
    client: TestClient, store: ConfirmationStore
) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    payload = {
        "token": body["confirmation"]["token"],
        "nonce": body["confirmation"]["nonce"],
        "capability": body["capability"],
        "target": body["confirmation"]["target"],
        "confirmation": "approve",
    }
    assert (
        client.post("/v1/confirm", json=payload, headers=_headers(caller="voice")).status_code
        == 403
    )
    assert client.post("/v1/confirm", json=payload, headers=_headers()).status_code == 200


# --- responses leak nothing ------------------------------------------------


def test_refusals_do_not_echo_the_nonce(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    response = _confirm(client, body, capability="sys.wrong")
    assert body["confirmation"]["nonce"] not in response.text


def test_no_cors_header_on_confirmation_responses(client: TestClient) -> None:
    body = _request_mutation(client, target="C:/report.txt")
    for response in (_confirm(client, body), _confirm(client, body)):
        assert "access-control-allow-origin" not in response.headers


def test_unauthenticated_confirm_is_401_not_400(client: TestClient) -> None:
    """The boundary runs first; an anonymous caller learns nothing about
    whether the token was valid."""
    response = client.post(
        "/v1/confirm",
        json={
            "token": "x",
            "nonce": "y",
            "capability": "z",
            "target": "t",
            "confirmation": "approve",
        },
        headers={"Host": AUTHORITY},
    )
    assert response.status_code == 401
