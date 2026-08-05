"""Authorization enforcement at the boundary (ADR-002 section 4.3).

Runs immediately after ``BoundaryMiddleware``, so authentication has already
happened and the caller is known to be the shell. Placed here rather than in
route dependencies because a route can forget to declare a dependency and still
work; a route that forgets to declare a *capability* fails at startup.

Denials return 403 with a machine-readable reason and the capability's
disclosure text, so the UI can offer the grant that would fix it. That is a
deliberate difference from the 401s produced by the boundary: by this point the
caller is authenticated, and telling an authenticated shell why it was refused
is what makes consent possible.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from saivio_core.authz import (
    CALLER_HEADER,
    CapabilityRegistry,
    GrantStore,
    UndeclaredCapabilityError,
    authorize,
    parse_caller,
)

__all__ = ["AuthorizationMiddleware"]

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_CALLER_HEADER_BYTES = CALLER_HEADER.encode("latin-1")


class AuthorizationMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        registry: CapabilityRegistry,
        grants: GrantStore,
    ) -> None:
        self._app = app
        self._registry = registry
        self._grants = grants

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        method = scope.get("method", "")
        path = scope.get("path", "")

        try:
            capability = self._registry.require(method, path)
        except UndeclaredCapabilityError:
            # Unknown paths reach here too. Both cases are refusals, and both
            # must be refusals: an undeclared route is not a route we know is
            # safe, it is a route nobody classified.
            await _deny(send, 404, {"error": "not_found"})
            return

        caller = parse_caller(_header(scope, _CALLER_HEADER_BYTES))
        decision = authorize(capability, caller=caller, grants=self._grants)

        if not decision.allowed:
            await _deny(
                send,
                403,
                {
                    "error": "forbidden",
                    "reason": decision.reason.value if decision.reason else "denied",
                    "capability": capability.id,
                    "disclosure": decision.disclosure,
                },
            )
            return

        await self._app(scope, receive, send)


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", ()):
        if key.lower() == name:
            decoded: str = value.decode("latin-1")
            return decoded
    return None


async def _deny(send: Send, status: int, payload: dict[str, object]) -> None:
    body = json.dumps(payload).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
