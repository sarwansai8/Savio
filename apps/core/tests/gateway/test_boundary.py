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


# --- header size: Saivio's own policy, not the parser's ---------------------
#
# Added after CI showed the previous approach was not a control at all. The
# tests below are deterministic by construction: they act on parsed headers, so
# no arrival pattern, parser, or operating system can change the answer.


def test_the_parser_alone_does_not_bound_header_size() -> None:
    """The measurement that produced this whole section.

    ``h11``'s ``max_incomplete_event_size`` bounds buffering of an *incomplete*
    event. A 100 KB header block delivered in one read is already complete, so
    the bound is never consulted and the request parses. Delivered in chunks,
    the same bytes are refused.

    That is why relying on it was an accident rather than a policy, and this
    test exists so nobody restores that reliance believing it was ever enough.
    """
    import h11

    request = b"GET /v1/ping HTTP/1.1\r\nHost: x\r\nX-Filler: " + b"A" * 100_000 + b"\r\n\r\n"

    def first_event(chunks: list[bytes]) -> object:
        connection = h11.Connection(h11.SERVER, max_incomplete_event_size=16 * 1024)
        try:
            for chunk in chunks:
                connection.receive_data(chunk)
                while True:
                    event = connection.next_event()
                    if event is h11.NEED_DATA:
                        break
                    return event
        except h11.RemoteProtocolError:
            return "refused"
        return "undecided"

    whole = first_event([request])
    chunked = first_event([request[index : index + 8192] for index in range(0, len(request), 8192)])

    assert isinstance(whole, h11.Request), "one write parses - the bound never fires"
    assert chunked == "refused", "chunked delivery does fire it"


def test_header_bytes_is_computed_from_parsed_headers() -> None:
    from saivio_core.gateway.boundary import header_bytes

    assert header_bytes({"headers": []}) == 0
    # name + value + ": " + CRLF
    assert header_bytes({"headers": [(b"host", b"x")]}) == 4 + 1 + 4
    assert header_bytes({}) == 0


def test_an_oversized_header_is_refused_with_431(client: TestClient) -> None:
    """The acceptance criterion. Deterministic on every platform."""
    from saivio_core.gateway.boundary import MAX_HEADER_BYTES

    headers = _auth() | {"X-Filler": "A" * (MAX_HEADER_BYTES + 1)}
    assert client.get("/v1/ping", headers=headers).status_code == 431


def test_a_header_block_at_the_limit_is_served(client: TestClient) -> None:
    """The ceiling refuses nothing a legitimate caller sends."""
    baseline = client.get("/v1/ping", headers=_auth())
    assert baseline.status_code == 200

    from saivio_core.gateway.boundary import MAX_HEADER_BYTES, header_bytes

    used = header_bytes({"headers": [(k.encode(), v.encode()) for k, v in _auth().items()]})
    headers = _auth() | {"X-Filler": "A" * (MAX_HEADER_BYTES - used - 200)}
    assert client.get("/v1/ping", headers=headers).status_code == 200


def test_the_size_check_runs_before_the_credential(client: TestClient) -> None:
    """It is a resource policy, not an authentication decision.

    An oversized request with a *bad* credential must still answer 431: if it
    answered 401 the check would be running after authentication, and a caller
    could exhaust us by sending huge headers with no credential at all.
    """
    from saivio_core.gateway.boundary import MAX_HEADER_BYTES

    headers = {
        "Host": AUTHORITY,
        "Authorization": f"Bearer {generate_token()}",
        "X-Filler": "A" * (MAX_HEADER_BYTES + 1),
    }
    assert client.get("/v1/ping", headers=headers).status_code == 431


def test_an_oversized_request_with_no_credential_is_still_431(client: TestClient) -> None:
    from saivio_core.gateway.boundary import MAX_HEADER_BYTES

    headers = {"Host": AUTHORITY, "X-Filler": "A" * (MAX_HEADER_BYTES + 1)}
    assert client.get("/v1/ping", headers=headers).status_code == 431


def test_the_rejection_is_counted_by_category(
    client: TestClient, counter: RejectionCounter
) -> None:
    """R8: a category and a counter, never the header that caused it."""
    from saivio_core.gateway.boundary import MAX_HEADER_BYTES

    client.get("/v1/ping", headers=_auth() | {"X-Filler": "A" * (MAX_HEADER_BYTES + 1)})

    assert counter.count(RejectionReason.HEADERS) == 1
    assert RejectionReason.HEADERS == "headers_too_large"


def test_many_small_headers_also_reach_the_ceiling(client: TestClient) -> None:
    """The limit is on the block, not on any single header - otherwise it is
    trivially evaded by splitting one large value across many names."""
    from saivio_core.gateway.boundary import MAX_HEADER_BYTES

    headers = dict(_auth())
    for index in range(60):
        headers[f"X-Pad-{index}"] = "A" * 400
    assert sum(len(k) + len(v) + 4 for k, v in headers.items()) > MAX_HEADER_BYTES

    assert client.get("/v1/ping", headers=headers).status_code == 431
