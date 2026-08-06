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
from saivio_core.execution import (
    CORRELATION_HEADER,
    CorrelationId,
    ExecutionContext,
    parse_correlation_id,
)
from saivio_core.gateway.target import TARGET_HEADER, TargetEncodingError, decode_target
from saivio_core.observability import Journal, NullJournal

__all__ = [
    "CONTEXT_SCOPE_KEY",
    "TARGET_HEADER",
    "TARGET_SCOPE_KEY",
    "AuthorizationMiddleware",
]

#: Where the request context is published for the route to read. Namespaced so it
#: cannot collide with an ASGI server's or Starlette's own scope keys.
CONTEXT_SCOPE_KEY = "saivio.context"

#: Where the decoded target is published for the route to read. Namespaced so it
#: cannot collide with an ASGI server's or Starlette's own scope keys.
TARGET_SCOPE_KEY = "saivio.target"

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

        # The context is built before anything can fail, so that a 404 for an
        # undeclared route is as traceable as a successful request. An identifier
        # that only exists on the happy path is absent from exactly the events
        # someone is investigating.
        correlation_id, supplied = parse_correlation_id(_raw_header(scope, CORRELATION_HEADER))
        caller = parse_caller(_header(scope, _CALLER_HEADER_BYTES))
        context = ExecutionContext(
            correlation_id=correlation_id,
            caller=caller,
            correlation_supplied=supplied,
        )
        scope[CONTEXT_SCOPE_KEY] = context

        if not supplied and _raw_header(scope, CORRELATION_HEADER) is not None:
            # The caller sent something and it was not usable. Worth saying out
            # loud: a client that believes it is propagating a trace, while every
            # request gets a fresh identifier, is a silent failure.
            self._journal.warning(
                "correlation.replaced",
                correlation_id=str(correlation_id),
                reason="malformed",
            )

        try:
            capability = self._registry.require(method, path)
        except UndeclaredCapabilityError:
            # Unknown paths reach here too. Both cases are refusals, and both
            # must be refusals: an undeclared route is not a route we know is
            # safe, it is a route nobody classified.
            await _deny(send, 404, {"error": "not_found"}, correlation_id)
            return

        # Decoded exactly once, before any consumer sees it (N2). Everything
        # downstream - the authorization decision, the confirmation binding, the
        # audit record, the executor - reads this one value, so they cannot
        # disagree about what the target was.
        try:
            target = decode_target(_raw_header(scope, TARGET_HEADER))
        except TargetEncodingError:
            # 400, not 403: the request is malformed, and no authorization
            # decision has been reached. The reason is deliberately not echoed -
            # the message would quote caller-supplied bytes (R8).
            self._journal.warning(
                "target.malformed",
                correlation_id=str(correlation_id),
                capability=capability.id,
            )
            await _deny(send, 400, {"error": "malformed_target"}, correlation_id)
            return

        # Handed to the route through the scope rather than left for it to parse
        # again. A route that re-read the header would be a second decode site,
        # and the two could drift; this way the executor provably acts on the
        # same string that authorization allowed and audit recorded.
        scope[TARGET_SCOPE_KEY] = target

        # `target=` is what makes Capability.scope real (N3). Without it,
        # `authorize` could never evaluate scope and DenialReason.OUT_OF_SCOPE
        # was unreachable - a control that looked like one and was not.
        decision = authorize(capability, caller=caller, grants=self._grants, target=target)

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
                    target=target or capability.id,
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
                target=target,
                event="intent",
                decision="denied",
                reason=reason,
                required=False,
            )
            self._journal.info(
                "authz.denied",
                correlation_id=str(correlation_id),
                capability=capability.id,
                caller=caller.value,
                tier=capability.tier.name.lower(),
                reason=reason,
            )
            await _deny(send, 403, payload, correlation_id)
            return

        # ADR-002 §4.3 step 8: the intent record is durable before the operation
        # runs. For a mutating capability a failed write refuses the request -
        # an action with no record of it is the case the rule exists to prevent.
        #
        # `target` was decoded once above; it is deliberately not re-read from the
        # headers here. Decoding twice would turn a literal `%25` in a filename
        # into `%`, which is how a percent-encoding scheme becomes a vulnerability.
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
                correlation_id=str(correlation_id),
                capability=capability.id,
                tier=capability.tier.name.lower(),
                consequence="operation_refused",
            )
            await _deny(send, 503, {"error": "audit_unavailable"}, correlation_id)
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


def _raw_header(scope: Scope, name: bytes) -> bytes | None:
    """Header bytes, undecoded.

    The target header must not be decoded here. Deciding an encoding is
    ``gateway.target``'s job, and the latin-1 shortcut below is exactly the defect
    N2 fixed - it succeeds on every input and is wrong on some of them.
    """
    for key, value in scope.get("headers", ()):
        if key.lower() == name:
            raw: bytes = value
            return raw
    return None


def _header(scope: Scope, name: bytes) -> str | None:
    """Header as latin-1.

    Correct only for headers whose values are ASCII by definition -
    ``X-Saivio-Caller`` carries one of five fixed words. Do not reach for this
    for anything user-supplied; use ``_raw_header`` and decode deliberately.
    """
    raw = _raw_header(scope, name)
    return None if raw is None else raw.decode("latin-1")


async def _deny(
    send: Send,
    status: int,
    payload: dict[str, object],
    correlation_id: CorrelationId | None = None,
) -> None:
    """Refuse, echoing the correlation id.

    In the body *and* the header. The body is what a developer reads; the header
    is what survives when a client only logs response metadata. A user reporting
    "it said forbidden" can then be answered by looking up one identifier rather
    than guessing which of the day's requests they meant.
    """
    if correlation_id is not None:
        payload = {**payload, "correlation_id": str(correlation_id)}
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if correlation_id is not None:
        headers.append((CORRELATION_HEADER, str(correlation_id).encode("ascii")))
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": headers,
        }
    )
    await send({"type": "http.response.body", "body": body})
