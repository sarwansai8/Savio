"""Middleware ordering and authorization enforcement (ADR-002 section 4.3).

Required chain::

    BoundaryMiddleware -> AuthorizationMiddleware -> route

Authentication must complete before authorization, or an unauthenticated caller
could read denial reasons and map which capabilities exist. Authorization must
complete before the route, or the handler runs first and the check becomes
advice.

Starlette wraps in reverse - the last middleware added is outermost - so the
correctness of the order is not visible from the two ``add_middleware`` calls.
These tests are what actually hold it.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from saivio_core.authz import CapabilityRegistry, GrantStore
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway.app import PING_CAPABILITY, declared_routes
from saivio_core.gateway.authorization import AuthorizationMiddleware
from saivio_core.gateway.boundary import BoundaryMiddleware
from saivio_core.security import SessionToken, generate_token
from saivio_core.workflow import capability_for, route_for, workflows

PORT = 51999
AUTHORITY = authority_for(PORT)
SECRET = generate_token()


def _build(**kwargs: object) -> object:
    return create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        **kwargs,  # type: ignore[arg-type]
    )


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = _build()
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:  # type: ignore[arg-type]
        yield http


def _auth(caller: str | None = "ui") -> dict[str, str]:
    headers = {"Authorization": f"Bearer {SECRET}", "Host": AUTHORITY}
    if caller is not None:
        headers["X-Saivio-Caller"] = caller
    return headers


# --- the order itself ------------------------------------------------------


def test_boundary_is_outermost_and_authorization_is_inside_it() -> None:
    """Inspects the assembled stack rather than trusting call order."""
    app = _build()
    classes = [m.cls for m in app.user_middleware]  # type: ignore[attr-defined]
    assert classes.index(BoundaryMiddleware) < classes.index(AuthorizationMiddleware), (
        "BoundaryMiddleware must be outermost; Starlette wraps in reverse, so "
        "it must be added last."
    )


def test_unauthenticated_request_never_reaches_authorization(
    client: TestClient,
) -> None:
    """A 403 here would prove authorization ran first and leaked the existence
    of the capability to a caller with no credential."""
    response = client.get("/v1/ping", headers={"Host": AUTHORITY})
    assert response.status_code == 401
    assert response.content == b""


def test_unauthenticated_request_to_an_unknown_route_is_also_401(
    client: TestClient,
) -> None:
    """404 would let an anonymous caller enumerate which routes exist."""
    assert client.get("/v1/nope", headers={"Host": AUTHORITY}).status_code == 401


def test_authenticated_but_unauthorized_request_never_reaches_the_route(
    client: TestClient,
) -> None:
    grants = GrantStore()
    registry = CapabilityRegistry()
    app = _build(registry=registry, grants=grants)
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:  # type: ignore[arg-type]
        # RESTRICTED ceiling is read_only and ping is read_only, so to prove
        # the route is not reached we need a capability that is refused: an
        # unknown path is refused by the registry before any handler exists.
        response = http.get("/v1/unknown", headers=_auth())
        assert response.status_code == 404
        assert response.json()["error"] == "not_found"


# --- authorization behaviour end to end ------------------------------------


def test_allowed_route_is_served(client: TestClient) -> None:
    response = client.get("/v1/ping", headers=_auth())
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_ping_is_reachable_without_a_declared_caller(client: TestClient) -> None:
    """RESTRICTED still permits read-only work, so the fallback is safe rather
    than merely strict."""
    assert client.get("/v1/ping", headers=_auth(caller=None)).status_code == 200


def test_unrecognised_caller_is_restricted_not_trusted(client: TestClient) -> None:
    assert client.get("/v1/ping", headers=_auth(caller="administrator")).status_code == 200


def test_undeclared_route_is_refused_by_the_registry(client: TestClient) -> None:
    """An undeclared route is not a route we know is safe; it is a route
    nobody classified."""
    assert client.get("/v1/not-declared", headers=_auth()).status_code == 404


def test_denials_carry_the_reason_and_disclosure() -> None:
    """Authenticated callers are told why, so consent is possible. This is a
    deliberate difference from the bare 401s the boundary produces."""
    registry = CapabilityRegistry()
    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=GrantStore(),
    )
    # Register a capability the RESTRICTED/UI ceiling cannot satisfy by
    # pointing an existing path at a mutating capability.
    from saivio_core.authz import Capability, EgressClass, RiskTier

    registry._by_route["GET /v1/ping"] = Capability(
        id="test.mutate",
        tier=RiskTier.MUTATING,
        egress=EgressClass.NONE,
        disclosure="Delete something important on this computer.",
    )
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        response = http.get("/v1/ping", headers=_auth())
    assert response.status_code == 403
    body = response.json()
    assert body["reason"] in {"no_grant", "confirmation_required"}
    assert body["disclosure"]
    assert body["capability"] == "test.mutate"


def test_denial_body_contains_no_credential() -> None:
    registry = CapabilityRegistry()
    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=GrantStore(),
    )
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        response = http.get("/v1/missing", headers=_auth())
    assert SECRET not in response.text


# --- startup invariants ----------------------------------------------------


def test_every_route_the_app_serves_is_declared() -> None:
    """Adding a route without declaring it breaks this test, which is the point.

    It has now fired twice: when ``/v1/confirm`` arrived in Step 6, and when the
    first capability route arrived in Step 9.

    Capability routes come from ``CONTRACTS`` rather than being listed here, since
    a hand-maintained list would need editing for every new capability and would
    fail for the wrong reason. The two infrastructure routes *are* listed
    literally, so this does not degrade into comparing one source against itself:
    a route added directly to ``create_app`` appears in ``declared_routes(app)``
    and in neither source, which is exactly the mistake being guarded.
    """
    from saivio_core.capabilities.registry import contracts
    from saivio_core.gateway.app import CONFIRM_CAPABILITY

    app = _build()
    registry = CapabilityRegistry()
    registry.declare("GET", "/v1/ping", PING_CAPABILITY)
    registry.declare("POST", "/v1/confirm", CONFIRM_CAPABILITY)
    for contract in contracts():
        registry.declare(contract.method, contract.path, contract.capability)
    # Workflows are a second source of routes, derived the same way rather than
    # listed: a workflow added to WORKFLOWS must not need this test edited, but a
    # route added directly to create_app must still fail here.
    lookup = {contract.capability.id: contract.capability for contract in contracts()}
    for flow in workflows():
        registry.declare("POST", route_for(flow), capability_for(flow, lookup))

    registry.validate_complete(declared_routes(app))  # type: ignore[arg-type]


def test_the_app_serves_a_route_for_every_contract() -> None:
    """The other direction: a capability that is registered and dispatchable but
    unreachable would pass every other test in the suite."""
    from saivio_core.capabilities.registry import contracts

    served = set(declared_routes(_build()))  # type: ignore[arg-type]
    for flow in workflows():
        assert ("POST", route_for(flow)) in served, f"workflow {flow.id!r} is unreachable"
    for contract in contracts():
        assert (contract.method, contract.path) in served, f"{contract.capability.id} unreachable"


def test_startup_fails_when_a_route_lacks_a_capability() -> None:
    """The invariant that makes 'forgot to classify it' a boot failure."""
    from fastapi import FastAPI

    from saivio_core.authz import UndeclaredCapabilityError

    app = FastAPI()

    @app.get("/v1/undeclared")
    async def undeclared() -> dict[str, str]:  # pragma: no cover - never called
        return {}

    with pytest.raises(UndeclaredCapabilityError, match="/v1/undeclared"):
        CapabilityRegistry().validate_complete(declared_routes(app))


def test_head_and_options_are_not_required_to_declare_capabilities() -> None:
    """HEAD is auto-added beside GET, and OPTIONS is rejected by the boundary
    before authorization ever sees it."""
    app = _build()
    methods = {method for method, _ in declared_routes(app)}  # type: ignore[arg-type]
    assert "HEAD" not in methods
    assert "OPTIONS" not in methods
