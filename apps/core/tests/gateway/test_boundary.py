"""Transport boundary tests (ADR-001 section 5.3).

Covers test-plan rows A9, A10, and C1-C7. These exercise the real ASGI stack
through httpx rather than calling the middleware directly, because the defects
this boundary must survive live in header handling, not in our own logic.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from saivio_core.gateway import RejectionCounter, RejectionReason, authority_for, create_app
from saivio_core.security import SessionToken, generate_token

PORT = 51234
AUTHORITY = authority_for(PORT)
SECRET = generate_token()


@pytest.fixture
def counter() -> RejectionCounter:
    return RejectionCounter()


@pytest.fixture
def client(counter: RejectionCounter) -> Iterator[TestClient]:
    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        rejections=counter,
    )
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        yield http


def _auth(secret: str = SECRET) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}", "Host": AUTHORITY}


# --- the happy path --------------------------------------------------------


def test_credentialed_request_is_served(client: TestClient) -> None:
    response = client.get("/v1/ping", headers=_auth())
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


# --- C1, C2: credential ----------------------------------------------------


def test_missing_authorization_is_refused(client: TestClient) -> None:
    assert client.get("/v1/ping", headers={"Host": AUTHORITY}).status_code == 401


def test_wrong_credential_is_refused(client: TestClient) -> None:
    assert client.get("/v1/ping", headers=_auth(generate_token())).status_code == 401


def test_credential_without_bearer_scheme_is_refused(client: TestClient) -> None:
    response = client.get("/v1/ping", headers={"Authorization": SECRET, "Host": AUTHORITY})
    assert response.status_code == 401


def test_bearer_scheme_is_case_insensitive(client: TestClient) -> None:
    """RFC 7235 makes the scheme case-insensitive; rejecting `bearer` would be
    a correctness bug that only shows up against a different client."""
    response = client.get(
        "/v1/ping", headers={"Authorization": f"bearer {SECRET}", "Host": AUTHORITY}
    )
    assert response.status_code == 200


def test_empty_bearer_value_is_refused(client: TestClient) -> None:
    response = client.get("/v1/ping", headers={"Authorization": "Bearer ", "Host": AUTHORITY})
    assert response.status_code == 401


def test_non_ascii_credential_is_refused_not_crashed(client: TestClient) -> None:
    """Must be a 401, never a 500 - the comparison path handles it.

    Sent as raw bytes because httpx refuses to encode non-ASCII into a header,
    but an attacker writing to the socket is under no such constraint. Testing
    it through a well-behaved client would have proved nothing.
    """
    response = client.get(
        "/v1/ping",
        headers={"Authorization": b"Bearer \xc3\xa9\xc3\xa9", "Host": AUTHORITY},
    )
    assert response.status_code == 401


# --- C3: Host / DNS rebinding ----------------------------------------------


def test_rebound_host_is_refused(client: TestClient) -> None:
    """The packet arrives on loopback; the header still names the attacker."""
    response = client.get(
        "/v1/ping",
        headers={"Authorization": f"Bearer {SECRET}", "Host": "attacker.example"},
    )
    assert response.status_code == 401


def test_wrong_port_in_host_is_refused(client: TestClient) -> None:
    response = client.get(
        "/v1/ping",
        headers={"Authorization": f"Bearer {SECRET}", "Host": authority_for(PORT + 1)},
    )
    assert response.status_code == 401


def test_localhost_name_is_refused(client: TestClient) -> None:
    """C7: `localhost` may resolve to ::1; only the literal is accepted."""
    response = client.get(
        "/v1/ping",
        headers={"Authorization": f"Bearer {SECRET}", "Host": f"localhost:{PORT}"},
    )
    assert response.status_code == 401


# --- C4: Origin ------------------------------------------------------------


def test_any_origin_is_refused(client: TestClient) -> None:
    response = client.get("/v1/ping", headers={**_auth(), "Origin": "https://evil.test"})
    assert response.status_code == 401


def test_even_a_loopback_origin_is_refused(client: TestClient) -> None:
    """A browser pointed at our own address is still a browser."""
    response = client.get("/v1/ping", headers={**_auth(), "Origin": f"http://{AUTHORITY}"})
    assert response.status_code == 401


# --- C6: forwarding headers ------------------------------------------------


@pytest.mark.parametrize(
    "header",
    [
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Forwarded-Port",
        "X-Real-IP",
        "Forwarded",
    ],
)
def test_forwarding_headers_are_refused(client: TestClient, header: str) -> None:
    response = client.get("/v1/ping", headers={**_auth(), header: "10.0.0.1"})
    assert response.status_code == 401


# --- A9, A10: CORS ---------------------------------------------------------


def test_options_is_refused(client: TestClient) -> None:
    """Rejecting the preflight is what stops a browser ever setting an
    Authorization header cross-origin."""
    assert client.options("/v1/ping", headers=_auth()).status_code == 401


@pytest.mark.parametrize("path", ["/v1/ping", "/does-not-exist"])
def test_no_cors_header_on_any_response(client: TestClient, path: str) -> None:
    for headers in (_auth(), {"Host": AUTHORITY}, {**_auth(), "Origin": "https://x"}):
        response = client.get(path, headers=headers)
        assert "access-control-allow-origin" not in response.headers
        assert "access-control-allow-credentials" not in response.headers


# --- rejection responses carry nothing (B2) --------------------------------


def test_rejection_body_is_empty(client: TestClient) -> None:
    response = client.get("/v1/ping", headers={"Host": AUTHORITY})
    assert response.content == b""


def test_rejection_does_not_echo_the_credential(client: TestClient) -> None:
    wrong = generate_token()
    response = client.get("/v1/ping", headers=_auth(wrong))
    assert wrong not in response.text
    assert wrong not in str(response.headers)


def test_all_rejections_are_indistinguishable(client: TestClient) -> None:
    """Status, body, and headers must not reveal which control fired."""
    cases = [
        {"Host": AUTHORITY},
        {**_auth(generate_token())},
        {"Authorization": f"Bearer {SECRET}", "Host": "attacker.example"},
        {**_auth(), "Origin": "https://evil.test"},
        {**_auth(), "X-Forwarded-For": "10.0.0.1"},
    ]
    responses = [client.get("/v1/ping", headers=h) for h in cases]
    assert {r.status_code for r in responses} == {401}
    assert {r.content for r in responses} == {b""}


# --- readiness gate --------------------------------------------------------


def test_requests_are_refused_before_the_socket_is_bound() -> None:
    """`authority` returning None means "not bound yet". There must be no
    window in which the boundary is installed but not yet enforcing."""
    app = create_app(token=SessionToken(SECRET), authority=lambda: None)
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        assert http.get("/v1/ping", headers=_auth()).status_code == 401


# --- rejection accounting --------------------------------------------------


def test_rejections_are_counted_by_category(client: TestClient, counter: RejectionCounter) -> None:
    client.get("/v1/ping", headers={"Host": AUTHORITY})
    client.get("/v1/ping", headers={**_auth(), "Origin": "https://evil.test"})
    client.get("/v1/ping", headers={**_auth(), "X-Forwarded-For": "1.2.3.4"})

    assert counter.count(RejectionReason.CREDENTIAL) == 1
    assert counter.count(RejectionReason.ORIGIN) == 1
    assert counter.count(RejectionReason.FORWARDED) == 1
    assert counter.total == 3


def test_counter_records_no_values(client: TestClient, counter: RejectionCounter) -> None:
    """Only categories. Attacker-controlled strings never enter our records."""
    secret = generate_token()
    client.get("/v1/ping", headers=_auth(secret))
    assert secret not in str(counter.snapshot())


def test_successful_requests_are_not_counted(client: TestClient, counter: RejectionCounter) -> None:
    client.get("/v1/ping", headers=_auth())
    assert counter.total == 0


# --- no unauthenticated surface --------------------------------------------


@pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc"])
def test_documentation_routes_are_not_exposed(client: TestClient, path: str) -> None:
    """Interactive docs are unauthenticated surface by convention elsewhere."""
    assert client.get(path, headers=_auth()).status_code == 404
