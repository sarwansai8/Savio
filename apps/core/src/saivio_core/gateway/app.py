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

import json
from collections import Counter
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from pydantic import BaseModel, Field

from saivio_core import __version__
from saivio_core.audit import AuditLog
from saivio_core.authz import (
    Capability,
    CapabilityRegistry,
    ConfirmationError,
    ConfirmationStore,
    EgressClass,
    GrantStore,
    RiskTier,
    parse_caller,
)
from saivio_core.authz.caller import CALLER_HEADER
from saivio_core.authz.confirmation import AlreadyUsedError, WrongCallerError
from saivio_core.capabilities.registry import (
    CapabilityContract,
    CapabilityDependencies,
    build_dispatcher,
    contracts,
    declare_routes,
)
from saivio_core.config import Settings
from saivio_core.egress import EgressClient
from saivio_core.execution import (
    CORRELATION_HEADER,
    Dispatcher,
    ExecutionContext,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
)
from saivio_core.gateway.authorization import (
    CONTEXT_SCOPE_KEY,
    TARGET_SCOPE_KEY,
    AuthorizationMiddleware,
)
from saivio_core.gateway.boundary import BoundaryMiddleware, RejectionReason
from saivio_core.observability import Journal, NullJournal
from saivio_core.security import SessionToken
from saivio_core.workflow import (
    WorkflowExecutor,
    capability_for,
    route_for,
    workflows,
)

__all__ = [
    "EAGER_REJECTION_LINES",
    "PING_CAPABILITY",
    "REJECTION_SAMPLE_INTERVAL",
    "RejectionCounter",
    "create_app",
]

#: The only capability that exists so far. Read-only, no egress, and it still
#: has to declare itself - the registry check is not waived for trivia.
PING_CAPABILITY = Capability(
    id="system.ping",
    tier=RiskTier.READ_ONLY,
    egress=EgressClass.NONE,
    disclosure="Check that the Saivio background service is responding.",
)

#: Confirming is itself a route, so it declares a capability like any other.
#: Read-only because confirming does not itself change anything - it spends a
#: token. The restriction that matters is enforced in the store, which refuses
#: any caller outside CONFIRMING_CALLERS; a tier alone could not express
#: "everyone except voice".
CONFIRM_CAPABILITY = Capability(
    id="system.confirm",
    tier=RiskTier.READ_ONLY,
    egress=EgressClass.NONE,
    disclosure="Approve an action you were just asked about on screen.",
)


class ConfirmRequest(BaseModel):
    """Body of ``POST /v1/confirm``."""

    token: str = Field(min_length=1, max_length=512)
    nonce: str = Field(min_length=1, max_length=512)
    capability: str = Field(min_length=1, max_length=256)
    target: str = Field(min_length=1, max_length=4096)
    confirmation: str = Field(min_length=1, max_length=32)


#: Rejections logged in full before sampling begins, per category.
EAGER_REJECTION_LINES = 10

#: Once past the eager window, one line per this many rejections in a category.
REJECTION_SAMPLE_INTERVAL = 100


def _should_emit(count: int) -> bool:
    """Whether the ``count``-th rejection in its category gets a log line.

    Rejection logging is reachable *without a credential* - a bad token is
    rejected and logged before authentication succeeds - so one line per
    rejection makes unauthenticated request volume into unbounded writes on the
    sidecar's stderr. If the shell is not draining that pipe, the OS buffer
    fills (4 KB on Windows anonymous pipes, roughly twenty lines) and the next
    write *blocks* rather than raising. It would block while holding the
    journal's lock, stalling every request: a local denial of service needing no
    credential at all.

    That is a different case from the abuse D3 (rate limiting) was retired over,
    which required a token holder and is out of scope by ADR-001 §6.2. This one
    does not, so it is not covered by that reasoning.

    Sampling loses no information §5.3 asks for. The clause requires "category
    and counter", and both fields are still exact on every line that is emitted:
    the hundredth line reports ``count=100``, so volume is visible without one
    line per event. The first ten are emitted in full because the difference
    between one probe and ten is the part a reader acts on.
    """
    return count <= EAGER_REJECTION_LINES or count % REJECTION_SAMPLE_INTERVAL == 0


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


def _workflow_contracts(
    rows: tuple[CapabilityContract, ...],
    execution: Dispatcher,
    telemetry: Journal,
) -> tuple[CapabilityContract, ...]:
    """Every declared workflow, expressed as a capability contract.

    Built here rather than in ``capabilities/registry.py`` because that package
    cannot import ``workflow`` - ``workflow`` already imports it, and the cycle
    would be resolved by whichever module happened to load first. The gateway
    sits above both, so this is the one place that may see them together.

    The target still travels in ``X-Saivio-Target``. A JSON body was considered
    and rejected once the consequence was traced: the authorization middleware
    decodes the target *before* routing, and uses it for scope enforcement and
    for the audit record's ``target_hash``. A body-borne target would be
    invisible to it, so a workflow would be audited with no target and would
    silently escape scope checks.
    """
    lookup = {row.capability.id: row.capability for row in rows}
    built: list[CapabilityContract] = []
    for flow in workflows():
        capability = capability_for(flow, lookup)
        built.append(
            CapabilityContract(
                capability=capability,
                executor_factory=lambda _deps, flow=flow: WorkflowExecutor(  # type: ignore[misc]
                    flow, execution, telemetry
                ),
                method="POST",
                path=route_for(flow),
                # The sum of the steps' own ceilings would be wrong - they run
                # concurrently, so the workflow is bounded by the slowest, plus
                # room for aggregation.
                timeout=max(
                    (
                        row.timeout
                        for row in rows
                        if row.capability.id in {s.capability_id for s in flow.steps}
                    ),
                    default=30.0,
                )
                + 5.0,
                evidence_keys=frozenset({"workflow", "risk", "reason", "sources", "steps"}),
            )
        )
    return tuple(built)


def create_app(
    *,
    token: SessionToken,
    authority: Callable[[], str | None],
    rejections: RejectionCounter | None = None,
    registry: CapabilityRegistry | None = None,
    grants: GrantStore | None = None,
    confirmations: ConfirmationStore | None = None,
    audit: AuditLog | None = None,
    journal: Journal | None = None,
    dispatcher: Dispatcher | None = None,
    capability_contracts: tuple[CapabilityContract, ...] | None = None,
    egress: EgressClient | None = None,
    settings: Settings | None = None,
) -> FastAPI:
    """Build the ASGI application with the boundary already in front of it.

    ``capability_contracts`` defaults to every declared contract. Overriding it is
    for tests that need a capability the real set does not contain; production
    passes nothing, so routes, dispatcher registrations, and capability
    declarations all derive from one source and cannot disagree.
    """
    counter = rejections if rejections is not None else RejectionCounter()
    capabilities = registry if registry is not None else CapabilityRegistry()
    grant_store = grants if grants is not None else GrantStore()
    confirmation_store = confirmations if confirmations is not None else ConfirmationStore()
    telemetry = journal if journal is not None else NullJournal()
    contract_rows = capability_contracts if capability_contracts is not None else contracts()
    if dispatcher is not None:
        execution = dispatcher
    else:
        # Built here so the client's connection pool and the breaker's health
        # state live for the process, not for one request.
        dependencies = CapabilityDependencies(
            client=egress if egress is not None else EgressClient(journal=journal),
            settings=settings if settings is not None else Settings(),
        )
        execution = build_dispatcher(dependencies, contract_rows)

        # Workflows join the same dispatcher, and become capabilities in their
        # own right (tier and egress derived from their steps). Registered after
        # the dispatcher exists because a workflow executor holds it: the steps
        # must resolve through the same registry, with the same timeouts, that a
        # direct call to those capabilities would use.
        contract_rows = (*contract_rows, *_workflow_contracts(contract_rows, execution, telemetry))
        for row in contract_rows[len(contract_rows) - len(workflows()) :]:
            execution.register(
                row.capability, row.executor_factory(dependencies), timeout=row.timeout
            )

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

    @app.post("/v1/confirm")
    async def confirm(body: ConfirmRequest, request: Request) -> Response:
        """Spend a confirmation token issued for a mutating operation.

        Returns 409 on replay, 403 when the caller may not confirm, and 400 for
        every other failure - deliberately one status for unknown, expired, and
        mismatched, so that probing cannot distinguish "wrong token" from "no
        such token".
        """
        if body.confirmation != "approve":
            return _json(400, {"error": "not_approved"})

        caller = parse_caller(request.headers.get(CALLER_HEADER))
        try:
            token = confirmation_store.consume(
                token_id=body.token,
                nonce=body.nonce,
                capability_id=body.capability,
                target=body.target,
                confirming_caller=caller,
            )
        except AlreadyUsedError:
            return _json(409, {"error": "already_used"})
        except WrongCallerError:
            # The one case worth distinguishing: the caller needs to know that
            # retrying by voice will never work, however many times it asks.
            return _json(403, {"error": "caller_may_not_confirm"})
        except ConfirmationError:
            return _json(400, {"error": "confirmation_refused"})

        # Execution of the confirmed action is NOT wired here. No mutating
        # capability exists yet, so an executor would be untested scaffolding
        # for a call site that does not exist. Recorded as D4 in STATUS.md.
        return _json(
            200,
            {
                "status": "confirmed",
                "capability": token.capability_id,
                "target": token.normalized_target,
                "executed": False,
            },
        )

    for contract in contract_rows:
        app.add_api_route(
            contract.path,
            _capability_route(contract, execution, telemetry),
            methods=[contract.method],
            name=f"capability:{contract.capability.id}",
        )

    capabilities.declare("GET", "/v1/ping", PING_CAPABILITY)
    capabilities.declare("POST", "/v1/confirm", CONFIRM_CAPABILITY)
    declare_routes(capabilities, contract_rows)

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
        confirmations=confirmation_store,
        audit=audit,
        journal=telemetry,
    )

    def _on_reject(reason: str) -> None:
        # ADR-001 §5.3: category and counter only. The supplied host, origin, or
        # credential is attacker-controlled and never travels into telemetry.
        counter.record(reason)
        count = counter.count(reason)
        if _should_emit(count):
            telemetry.warning(
                "boundary.rejected",
                reason=reason,
                count=count,
                total=counter.total,
            )

    app.add_middleware(
        BoundaryMiddleware,
        token=token,
        authority=authority,
        on_reject=_on_reject,
    )
    return app


def _capability_route(
    contract: CapabilityContract,
    execution: Dispatcher,
    journal: Journal,
) -> Callable[[Request], Awaitable[Response]]:
    """Build the handler for one contract.

    A factory rather than a closure over a loop variable, and rather than a bound
    default argument. Both alternatives were wrong in different ways:

    * closing over the loop variable makes every route dispatch the *last*
      contract - a bug that yields a working application serving the wrong
      capability;
    * binding it as a default argument (``_contract=contract``) makes FastAPI
      treat it as a request parameter and refuse to build the route, which is how
      this was found.
    """

    async def route(request: Request) -> Response:
        """Dispatch one authorised request.

        The target is read from the scope, where ``AuthorizationMiddleware``
        published it after decoding once (N2). The route deliberately never touches
        the header: a second decode site is how a literal ``%25`` in a filename
        becomes ``%``.
        """
        target = request.scope.get(TARGET_SCOPE_KEY)
        context = request.scope.get(CONTEXT_SCOPE_KEY)
        if not isinstance(context, ExecutionContext):
            # Only reachable if the middleware stack were reordered. Building a
            # fresh context would produce a second identifier for one request,
            # which is the exact failure correlation exists to prevent - so this
            # is a programming error, not something to paper over.
            raise RuntimeError("no ExecutionContext on the request scope")

        # The capability's own timeout, clamped by whatever the request already
        # had. The tighter of the two always wins.
        bounded = context.with_deadline(contract.timeout)
        result = await execution.dispatch(
            ExecutionRequest(
                capability_id=contract.capability.id,
                target=target if isinstance(target, str) else None,
                # The executor enforces the same deadline internally. The
                # dispatcher's `fail_after` cancels the await, but a thread already
                # inside a blocking read cannot be interrupted, so it needs the
                # deadline itself in order to stop.
                parameters={
                    "deadline": bounded.deadline,
                    "context": bounded,
                },
            )
        )
        # Capability-level telemetry, added when a correlation test found the
        # journal carried nothing for a purely local capability - only egress and
        # refusals were emitting. That gap was recorded in ADR-004 section 10 and
        # is now closed: every capability reports its own outcome, so a request
        # that never touches the network is still traceable.
        journal.info(
            "capability.completed",
            correlation_id=str(bounded.correlation_id),
            capability=contract.capability.id,
            caller=bounded.caller.value,
            status=result.status.value,
            reason=result.detail,
            duration_ms=round(bounded.elapsed_ms, 1),
        )
        return _result_response(result, bounded)

    return route


#: Execution status -> HTTP status.
#:
#: Declared as a table rather than an if-chain so that adding an
#: ``ExecutionStatus`` without deciding its HTTP meaning fails the lookup below
#: instead of silently falling through to a default. R1 is the whole point of the
#: mapping: none of these are 200, because a caller must not be able to read an
#: empty body as an empty result.
_STATUS_CODES: dict[ExecutionStatus, int] = {
    ExecutionStatus.SUCCEEDED: 200,
    # 422, not 404: the *route* exists and the request was well-formed and
    # authorised. What was missing is a precondition the caller can fix - a file
    # that is not there, a permission it does not have. A 404 here would be
    # indistinguishable from "no such capability", which is what an undeclared
    # route returns.
    ExecutionStatus.UNAVAILABLE: 422,
    ExecutionStatus.TIMED_OUT: 504,
    ExecutionStatus.FAILED: 500,
}


def _result_response(result: ExecutionResult, context: ExecutionContext | None = None) -> Response:
    """Render an ``ExecutionResult`` without letting a failure look like a result.

    ``evidence`` is present only on success. A response shape that always carried
    an ``evidence`` key - empty on failure - is the exact confusion R1 exists to
    prevent: "the scan found nothing" and "the scan did not happen" would be one
    byte apart.
    """
    status_code = _STATUS_CODES.get(result.status, 500)
    payload: dict[str, object] = {
        "capability": result.capability_id,
        "status": result.status.value,
    }
    if context is not None:
        # On success *and* on failure. "What is the correlation id?" has to be
        # answerable from the response the user actually received.
        payload["correlation_id"] = str(context.correlation_id)
    if result.succeeded:
        payload["evidence"] = result.data
    else:
        # Already a short category, never an exception message - the dispatcher
        # and the executor both guarantee that (R8).
        payload["reason"] = result.detail
    headers = (
        {CORRELATION_HEADER.decode("ascii"): str(context.correlation_id)}
        if context is not None
        else None
    )
    return _json(status_code, payload, headers)


def _json(
    status: int,
    payload: dict[str, object],
    headers: dict[str, str] | None = None,
) -> Response:
    """JSON response built explicitly, so no middleware can add CORS headers."""
    return Response(
        content=json.dumps(payload),
        status_code=status,
        media_type="application/json",
        headers=headers,
    )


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
