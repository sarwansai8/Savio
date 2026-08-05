"""Application assembly.

The boundary is wrapped around the application here, in one place, so that no
route can be added outside it. Routes are not registered with per-route
security dependencies precisely because a route could then forget to declare
one and would still work.

Milestone 2 Step 3 ships exactly one route, and it carries no capability: it
exists so the boundary has something to guard during testing. Capability
descriptors, permission evaluation, confirmation, and audit are Steps 5-7.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable

from fastapi import FastAPI

from saivio_core import __version__
from saivio_core.authz import (
    Capability,
    CapabilityRegistry,
    EgressClass,
    GrantStore,
    RiskTier,
)
from saivio_core.gateway.authorization import AuthorizationMiddleware
from saivio_core.gateway.boundary import BoundaryMiddleware, RejectionReason
from saivio_core.security import SessionToken

__all__ = ["PING_CAPABILITY", "RejectionCounter", "create_app"]

#: The only capability that exists so far. Read-only, no egress, and it still
#: has to declare itself - the registry check is not waived for trivia.
PING_CAPABILITY = Capability(
    id="system.ping",
    tier=RiskTier.READ_ONLY,
    egress=EgressClass.NONE,
    disclosure="Check that the Saivio background service is responding.",
)


class RejectionCounter:
    """Counts rejections by category.

    Categories only - never the supplied header, host, or credential (R8). The
    useful signal is "twelve host mismatches in a second", which says something
    is probing; the values themselves would only be attacker-controlled data in
    our logs.
    """

    def __init__(self) -> None:
        self._counts: Counter[str] = Counter()

    def record(self, reason: str) -> None:
        self._counts[reason] += 1

    @property
    def total(self) -> int:
        return sum(self._counts.values())

    def count(self, reason: str) -> int:
        return self._counts[reason]

    def snapshot(self) -> dict[str, int]:
        return dict(self._counts)

    # Named accessors (R4). Deliberately not exposed over HTTP: an endpoint
    # reporting how many times authentication failed is a probe oracle. These
    # exist so diagnostics can be added later without reshaping the counter.

    @property
    def authentication_failures(self) -> int:
        return self._counts[RejectionReason.CREDENTIAL]

    @property
    def host_failures(self) -> int:
        return self._counts[RejectionReason.HOST] + self._counts[RejectionReason.DUPLICATE]

    @property
    def origin_failures(self) -> int:
        return self._counts[RejectionReason.ORIGIN]


def create_app(
    *,
    token: SessionToken,
    authority: Callable[[], str | None],
    rejections: RejectionCounter | None = None,
    registry: CapabilityRegistry | None = None,
    grants: GrantStore | None = None,
) -> FastAPI:
    """Build the ASGI application with the boundary already in front of it."""
    counter = rejections if rejections is not None else RejectionCounter()
    capabilities = registry if registry is not None else CapabilityRegistry()
    grant_store = grants if grants is not None else GrantStore()

    app = FastAPI(
        title="Saivio sidecar",
        version=__version__,
        # No interactive docs: they are unauthenticated route surface by
        # convention in most deployments, and this process has no audience
        # that needs them.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/v1/ping")
    async def ping() -> dict[str, str]:
        """Liveness probe.

        Behind the boundary like everything else. An unauthenticated health
        endpoint is the exact mistake the Host and Origin checks exist to
        survive, so this one does not become that mistake.
        """
        return {"status": "ok", "version": __version__}

    capabilities.declare("GET", "/v1/ping", PING_CAPABILITY)

    # Startup invariant: every declared route must carry a capability. This
    # runs before the app is returned, so a route added without one fails the
    # process rather than serving unclassified.
    capabilities.validate_complete(declared_routes(app))

    # Middleware order is a security property.
    #
    # Starlette wraps in reverse: the LAST middleware added ends up OUTERMOST.
    # Adding authorization first and the boundary second therefore produces
    #
    #     BoundaryMiddleware -> AuthorizationMiddleware -> route
    #
    # which is required - authorization must never run for a caller whose
    # credential has not been checked, or an unauthenticated request could
    # probe which capabilities exist by reading the denial reasons.
    #
    # `test_middleware_order.py` asserts this, because the correctness of the
    # ordering is not visible from the two calls below.
    app.add_middleware(
        AuthorizationMiddleware,
        registry=capabilities,
        grants=grant_store,
    )
    app.add_middleware(
        BoundaryMiddleware,
        token=token,
        authority=authority,
        on_reject=counter.record,
    )
    return app


def declared_routes(app: FastAPI) -> list[tuple[str, str]]:
    """Every (method, path) pair the application actually serves.

    Read from the app rather than from a hand-maintained list, so a route
    someone adds without declaring a capability is caught by the check instead
    of being absent from both sides of it.
    """
    pairs: list[tuple[str, str]] = []
    for route in app.routes:
        methods = getattr(route, "methods", None)
        path = getattr(route, "path", None)
        if not methods or path is None:
            continue
        for method in methods:
            if method in {"HEAD", "OPTIONS"}:
                # HEAD is auto-added alongside GET, and OPTIONS never reaches
                # authorization - the boundary rejects it outright (ADR-001).
                continue
            pairs.append((method, path))
    return pairs
