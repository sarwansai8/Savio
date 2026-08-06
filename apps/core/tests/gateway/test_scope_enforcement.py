"""Scope enforcement through the middleware (N3).

``authorize()`` has always evaluated ``Capability.scope`` against a target, and
``DenialReason.OUT_OF_SCOPE`` has always existed. The middleware called
``authorize()`` without ``target``, so neither could ever fire: a control that
looked like a control and was not, in the same class as D2.

These tests exist because the previous state passed every test in the suite.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from saivio_core.authz import (
    Capability,
    CapabilityRegistry,
    EgressClass,
    GrantStore,
    RiskTier,
)
from saivio_core.gateway import authority_for
from saivio_core.gateway.authorization import TARGET_SCOPE_KEY, AuthorizationMiddleware
from saivio_core.gateway.target import encode_target
from saivio_core.observability import Journal, Level
from saivio_core.security import generate_token

AUTHORITY = authority_for(53222)
SECRET = generate_token()

INSIDE = "C:/Users/sai/workspace/report.txt"
OUTSIDE = "C:/Users/sai/.ssh/id_ed25519"
KANNADA_INSIDE = "C:/Users/sai/workspace/ಕನ್ನಡ.txt"

#: Scope is exact-string membership, not prefix matching. That is a real
#: limitation - "everything under this folder" is not expressible - and it is
#: asserted below rather than glossed over, because a reader could otherwise
#: assume prefix semantics and declare a scope that does not do what they meant.
SCOPED = Capability(
    id="fs.read.scoped",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.NONE,
    disclosure="Read one specific approved file on this computer. Nothing is sent anywhere.",
    scope=frozenset({INSIDE, KANNADA_INSIDE}),
)
UNSCOPED = Capability(
    id="fs.read.any",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.NONE,
    disclosure="Read any file you name on this computer. Nothing is sent anywhere.",
)

SCOPED_PATH = "/v1/scoped"
UNSCOPED_PATH = "/v1/unscoped"


@pytest.fixture
def stream() -> io.StringIO:
    return io.StringIO()


async def _reached(scope: Any, receive: Any, send: Any) -> None:
    """Stands in for a route, and reports the target it was handed.

    A real ``create_app`` cannot be used here: the app declares its own two
    capabilities and has no route to attach a scoped one to. Declaring a phantom
    route proves *denials* (the middleware answers before routing) but every
    allowed request would 404 at the router - which would make "allowed" and
    "route missing" indistinguishable, exactly the confusion this test is
    supposed to rule out.

    Echoing the target back also proves N2 end-to-end: the value the route acts on
    is the decoded one, not the raw header.
    """
    if scope["type"] == "lifespan":
        # The middleware passes non-HTTP scopes straight through, so this stub is
        # the whole app as far as the test client's startup is concerned.
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return

    body = json.dumps({"reached": True, "target": scope.get(TARGET_SCOPE_KEY)}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": body})


@pytest.fixture
def client(stream: io.StringIO) -> Iterator[TestClient]:
    registry = CapabilityRegistry()
    registry.declare("GET", SCOPED_PATH, SCOPED)
    registry.declare("GET", UNSCOPED_PATH, UNSCOPED)
    grants = GrantStore()
    grants.grant(SCOPED)
    grants.grant(UNSCOPED)

    app = AuthorizationMiddleware(
        _reached,
        registry=registry,
        grants=grants,
        journal=Journal(stream=stream, min_level=Level.DEBUG),
    )
    # The middleware is a valid ASGI app; TestClient's annotation asks for
    # MutableMapping scopes where ours are dict, which is stricter than ASGI
    # requires. Ignored here rather than widening the middleware's own types,
    # since those are what mypy checks the production call sites against.
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:  # type: ignore[arg-type]
        yield http


def _headers(target: str | None = None, *, raw: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {SECRET}",
        "Host": AUTHORITY,
        "X-Saivio-Caller": "ui",
    }
    if target is not None:
        headers["X-Saivio-Target"] = encode_target(target)
    if raw is not None:
        headers["X-Saivio-Target"] = raw
    return headers


def _events(stream: io.StringIO, name: str) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in stream.getvalue().splitlines()
        if line and json.loads(line)["event"] == name
    ]


# --- the control now fires -------------------------------------------------


def test_target_outside_scope_is_denied(client: TestClient) -> None:
    """The assertion that would have failed before N3 was fixed."""
    response = client.get(SCOPED_PATH, headers=_headers(OUTSIDE))
    assert response.status_code == 403
    assert response.json()["reason"] == "target_out_of_scope"


def test_target_inside_scope_is_allowed(client: TestClient) -> None:
    response = client.get(SCOPED_PATH, headers=_headers(INSIDE))
    assert response.status_code == 200
    assert response.json()["target"] == INSIDE


def test_non_ascii_target_inside_scope_is_allowed(client: TestClient) -> None:
    """Ties N2 and N3 together: scope comparison happens on the *decoded* target,
    so a Kannada path in the scope set actually matches. Under the old latin-1
    decode this would have compared mojibake against the declared scope and
    denied a permitted file."""
    response = client.get(SCOPED_PATH, headers=_headers(KANNADA_INSIDE))
    assert response.status_code == 200
    assert response.json()["target"] == KANNADA_INSIDE


def test_missing_target_does_not_bypass_scope(client: TestClient) -> None:
    """Fail-closed. A scoped capability invoked with no target must not be treated
    as "no target, therefore nothing out of scope" - that would make the control
    optional at the caller's discretion.
    """
    response = client.get(SCOPED_PATH, headers=_headers())
    assert response.status_code == 403, "a scoped capability was reachable with no target"
    assert response.json()["reason"] == "target_out_of_scope"


def test_unscoped_capability_accepts_any_target(client: TestClient) -> None:
    """A capability declaring no scope is unrestricted, which is why declaring one
    has to work."""
    assert client.get(UNSCOPED_PATH, headers=_headers(OUTSIDE)).status_code == 200


def test_denial_is_logged_with_its_reason(client: TestClient, stream: io.StringIO) -> None:
    client.get(SCOPED_PATH, headers=_headers(OUTSIDE))
    denials = _events(stream, "authz.denied")
    assert [item["reason"] for item in denials] == ["target_out_of_scope"]


def test_denial_does_not_log_the_rejected_path(client: TestClient, stream: io.StringIO) -> None:
    """The path is caller-supplied, and a refused target is exactly the kind of
    value that should not be copied into telemetry (R8)."""
    client.get(SCOPED_PATH, headers=_headers(OUTSIDE))
    assert "id_ed25519" not in stream.getvalue()


# --- scope semantics are exact, and that is a documented limitation --------


def test_scope_is_exact_not_prefix(client: TestClient) -> None:
    """A sibling file inside the same directory is *not* in scope.

    Asserted so nobody declares ``scope={"C:/Users/sai/workspace"}`` expecting it
    to cover the folder. Directory-scoped grants are a separate feature, and the
    absence of them is better stated by a test than assumed from a docstring.
    """
    sibling = "C:/Users/sai/workspace/other.txt"
    response = client.get(SCOPED_PATH, headers=_headers(sibling))
    assert response.status_code == 403
    assert response.json()["reason"] == "target_out_of_scope"


def test_scope_comparison_is_case_sensitive(client: TestClient) -> None:
    """Consistent with ``normalize_target``, which deliberately does not case-fold:
    normalisation must never *widen* equality, and Windows' case-insensitivity is
    a filesystem property this layer cannot assume."""
    response = client.get(SCOPED_PATH, headers=_headers(INSIDE.upper()))
    assert response.status_code == 403


# --- a malformed target is a 400, before any authorization decision -------


def test_malformed_target_is_rejected_before_authorization(client: TestClient) -> None:
    """400, not 403: no authorization decision has been reached, and reporting a
    scope denial would imply one was."""
    response = client.get(SCOPED_PATH, headers=_headers(raw="%FF%FE"))
    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "malformed_target"
    assert body["correlation_id"]


def test_raw_unencoded_non_ascii_target_is_rejected(client: TestClient) -> None:
    """The old bug, arriving over the wire. Previously it decoded as latin-1 and
    silently produced a corrupted target."""
    response = client.request(
        "GET",
        SCOPED_PATH,
        headers=[
            (b"authorization", f"Bearer {SECRET}".encode()),
            (b"host", AUTHORITY.encode()),
            (b"x-saivio-caller", b"ui"),
            (b"x-saivio-target", KANNADA_INSIDE.encode("utf-8")),
        ],
    )
    assert response.status_code == 400


def test_malformed_target_is_logged(client: TestClient, stream: io.StringIO) -> None:
    client.get(SCOPED_PATH, headers=_headers(raw="%FF"))
    assert _events(stream, "target.malformed")


def test_malformed_target_does_not_echo_the_value(client: TestClient) -> None:
    """R8: the response must not quote caller-supplied bytes back."""
    response = client.get(SCOPED_PATH, headers=_headers(raw="%FF%FEMARKER"))
    assert "MARKER" not in response.text
