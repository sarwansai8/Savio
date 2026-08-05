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

import anyio.to_thread

from saivio_core.audit import AuditLog, AuditWriteError
from saivio_core.authz import (
    CALLER_HEADER,
    CallerClass,
    Capability,
    CapabilityRegistry,
    ConfirmationStore,
    DenialReason,
    GrantStore,
    RiskTier,
    UndeclaredCapabilityError,
    authorize,
    parse_caller,
)
from saivio_core.observability import Journal, NullJournal

#: Header carrying the target of the requested operation, so a confirmation can
#: be bound to it. Absent for operations that act on nothing in particular.
TARGET_HEADER = b"x-saivio-target"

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
        confirmations: ConfirmationStore | None = None,
        audit: AuditLog | None = None,
        journal: Journal | None = None,
    ) -> None:
        self._app = app
        self._registry = registry
        self._grants = grants
        self._confirmations = confirmations
        self._audit = audit
        self._journal = journal if journal is not None else NullJournal()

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
            reason = decision.reason.value if decision.reason else "denied"
            payload: dict[str, object] = {
                "error": "forbidden",
                "reason": reason,
                "capability": capability.id,
                "disclosure": decision.disclosure,
            }

            # A refusal that only says "confirm this" leaves the caller nothing
            # to confirm *with*. Issuing the token alongside the denial is what
            # makes the prompt actionable - and it is still a denial: nothing
            # has been authorised, and the token is useless until a human
            # approves on screen.
            if (
                decision.reason is DenialReason.CONFIRMATION_REQUIRED
                and self._confirmations is not None
            ):
                token = self._confirmations.issue(
                    capability_id=capability.id,
                    target=_header(scope, TARGET_HEADER) or capability.id,
                    caller_class=caller,
                )
                payload["confirmation"] = {
                    "token": token.token_id,
                    "nonce": token.nonce,
                    "target": token.normalized_target,
                    "expires_at": token.expires_at.isoformat(),
                }

            await self._record(
                capability,
                caller,
                target=_header(scope, TARGET_HEADER),
                event="intent",
                decision="denied",
                reason=reason,
                required=False,
            )
            self._journal.info(
                "authz.denied",
                capability=capability.id,
                caller=caller.value,
                tier=capability.tier.name.lower(),
                reason=reason,
            )
            await _deny(send, 403, payload)
            return

        # ADR-002 §4.3 step 8: the intent record is durable before the operation
        # runs. For a mutating capability a failed write refuses the request -
        # an action with no record of it is the case the rule exists to prevent.
        target = _header(scope, TARGET_HEADER)
        try:
            await self._record(
                capability,
                caller,
                target=target,
                event="intent",
                decision="allowed",
                required=capability.tier is RiskTier.MUTATING,
            )
        except AuditWriteError:
            # The one case where telemetry is the *only* record: the audit write
            # that would have recorded this failed, so if this line is missing
            # too the refusal leaves no trace at all.
            self._journal.error(
                "audit.write_failed",
                capability=capability.id,
                tier=capability.tier.name.lower(),
                consequence="operation_refused",
            )
            await _deny(send, 503, {"error": "audit_unavailable"})
            return

        try:
            await self._app(scope, receive, send)
        except BaseException as error:
            await self._record(
                capability,
                caller,
                target=target,
                event="outcome",
                decision="allowed",
                outcome="failed",
                reason=type(error).__name__,
                required=False,
            )
            raise

        await self._record(
            capability,
            caller,
            target=target,
            event="outcome",
            decision="allowed",
            outcome="succeeded",
            required=False,
        )

    async def _record(
        self,
        capability: Capability,
        caller: CallerClass,
        *,
        event: str,
        decision: str,
        target: str | None,
        required: bool,
        outcome: str | None = None,
        reason: str | None = None,
    ) -> None:
        """Append one audit record, off the event loop.

        ``fsync`` blocks. Calling it inline would stall every other request on
        this loop for the duration of a disk sync, so the write runs on a worker
        thread. ``AuditLog`` serialises appends internally, so concurrent
        offloaded writes still produce one chain.

        ``required=False`` swallows write failures: for a non-mutating operation
        ADR-002 §7 does not refuse, and an outcome record that cannot be written
        must not turn a completed read into an error the caller sees.
        """
        if self._audit is None:
            return
        try:
            await anyio.to_thread.run_sync(
                lambda: self._audit.append(  # type: ignore[union-attr]
                    event=event,  # type: ignore[arg-type]
                    caller=caller.value,
                    capability=capability.id,
                    tier=capability.tier.name.lower(),
                    egress=capability.egress.name.lower(),
                    target=target,
                    decision=decision,
                    reason=reason,
                    outcome=outcome,
                )
            )
        except AuditWriteError:
            if required:
                raise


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
