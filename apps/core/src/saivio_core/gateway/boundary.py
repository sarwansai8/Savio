"""The request-level security boundary (ADR-001 section 5.3).

Pure ASGI middleware rather than a Starlette ``BaseHTTPMiddleware`` subclass:
this runs before anything else in the stack, must not depend on request-body
buffering, and must be impossible to bypass by a route declaring its own
dependencies.

Five independent controls, each defending something different:

``Authorization``
    The only authenticator. A caller either holds the session credential or it
    does not. This is what stops a local process, and it is what stops a
    browser too - a cross-origin request cannot set ``Authorization`` without a
    preflight, which is rejected below.

``Host``
    Defeats DNS rebinding. A rebound page resolves its own name to 127.0.0.1
    and the packet arrives on loopback, but the header still carries the
    attacker's name.

    **Canonicalisation policy (R1): there is none.** The header must equal
    ``127.0.0.1:<bound-port>`` byte for byte. Everything below is refused:

    ======================== ==========================================
    Value                    Why it is refused
    ======================== ==========================================
    ``localhost:PORT``       May resolve to ``::1``; a name is not the
                             literal we bound to
    ``[::1]:PORT``           We do not bind IPv6; nothing should arrive
                             claiming it
    ``127.0.0.1.:PORT``      Trailing dot - a distinct FQDN form that
                             some resolvers accept
    ``127.0.0.1``            No port; cannot match a specific instance
    ``127.0.0.1:0PORT``      Leading zeros; two spellings of one port
    ``127.000.000.001:PORT`` Zero-padded octets, accepted by some parsers
    ``127.0.0.2:PORT``       Also loopback on Linux, and not ours
    duplicate ``Host``       Ambiguous; RFC 9112 makes it malformed
    ======================== ==========================================

    Normalising instead would mean re-implementing address parsing, and
    every published loopback-bypass has come from two parsers disagreeing
    about what an address means. Exact comparison cannot disagree with
    itself. The cost is that a client sending ``localhost`` gets a 401
    rather than a redirect, which for a single known caller is not a cost.

``Origin``
    Present on any browser-issued cross-origin request. Its *absence* proves
    nothing - simple ``<img>`` and ``<script>`` GETs carry none - so this is
    not an authenticator. Its value is defence against our own future
    mistakes: the day someone adds an unauthenticated endpoint, this is what
    still stands between a page and the sidecar.

``X-Forwarded-*`` / ``Forwarded``
    A legitimate caller is a process on this machine talking directly to us.
    These headers mean something is proxying, which is not a supported
    topology and may indicate an attempt to spoof the apparent origin.

Header size
    A ceiling Saivio enforces itself, checked before anything else. Added after
    CI demonstrated that leaving this to the HTTP parser produced a control
    that fired or did not depending on how the bytes arrived - see
    ``MAX_HEADER_BYTES``. This is the only control here that answers 431 rather
    than 401, and the only one whose decision does not depend on the caller's
    identity.

Every other failure produces an identical bare 401 with no body detail, so response
content cannot be used to map which control fired.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from typing import Any

from saivio_core.security import SessionToken

__all__ = ["MAX_HEADER_BYTES", "BoundaryMiddleware", "RejectionReason", "header_bytes"]

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_BEARER_PREFIX = "bearer "

#: Headers that indicate a proxy sits between caller and sidecar.
_FORWARDING_HEADERS = (
    b"forwarded",
    b"x-forwarded-for",
    b"x-forwarded-host",
    b"x-forwarded-proto",
    b"x-forwarded-port",
    b"x-real-ip",
)

#: Headers that may appear at most once. A second copy is refused outright.
_SINGLETON_HEADERS = (b"host", b"authorization", b"origin")


#: Ceiling on the whole request header block, enforced here rather than left to
#: whichever HTTP parser is installed.
#:
#: This exists because CI proved the alternative does not work. ``h11``'s
#: ``max_incomplete_event_size`` bounds *buffering of an incomplete event*, not
#: header size: measured directly, a 100 KB header block arriving in one read
#: parses as a complete request and the bound is never consulted, while the same
#: block arriving in 8 KB or 64 KB chunks is refused. So whether an oversized
#: header was rejected depended on how the bytes happened to arrive - which is a
#: property of the network and the OS, not a security control.
#:
#: 16 KiB matches h11's own default and sits in the range of common server
#: limits (nginx 8 KB buffers, Apache 8190 bytes), so it refuses nothing a
#: legitimate caller sends. The number is not the point; being *ours* is.
MAX_HEADER_BYTES = 16 * 1024


def header_bytes(scope: Scope) -> int:
    """Approximate wire size of the request's header block.

    Reconstructed from the parsed headers rather than measured off the socket,
    because by the time any ASGI application sees a request the raw bytes are
    gone. ``name: value\\r\\n`` is four bytes of framing per header.

    An approximation is honest here: this enforces a policy ceiling, and being
    a few bytes out on a 16 KiB limit changes nothing. What matters is that the
    same input always produces the same answer, on every platform and parser.
    """
    return sum(len(name) + len(value) + 4 for name, value in scope.get("headers", ()))


class RejectionReason:
    """Categories logged on rejection.

    Recorded as a counter by category, never with the supplied value (R8).
    Repeated rejections are the signal that something is probing the port.
    """

    NOT_READY = "not_ready"
    FORWARDED = "forwarding_header"
    ORIGIN = "origin_present"
    HOST = "host_mismatch"
    DUPLICATE = "duplicate_header"
    METHOD = "method_not_allowed"
    CREDENTIAL = "bad_credential"
    HEADERS = "headers_too_large"


class BoundaryMiddleware:
    """Rejects any request that is not a credentialed call from the shell."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        token: SessionToken,
        authority: Callable[[], str | None],
        on_reject: Callable[[str], None] | None = None,
    ) -> None:
        """
        ``authority`` is a callable, not a string, because the expected
        ``Host`` value contains the bound port and the port is not known until
        the socket exists. Returning ``None`` means "not bound yet", and every
        request is refused until it returns a value - so there is no window in
        which the boundary is installed but not yet enforcing.
        """
        self._app = app
        self._token = token
        self._authority = authority
        self._on_reject = on_reject or (lambda _reason: None)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # Websockets and lifespan do not traverse this boundary. Lifespan
            # is internal; websockets are refused outright rather than passed
            # through unchecked.
            if scope["type"] == "lifespan":
                await self._app(scope, receive, send)
                return
            await _close(send)
            return

        # First, and before the credential is even looked at: this is a
        # resource policy, not an authentication decision, and it is the one
        # control that must hold regardless of which parser is underneath.
        if header_bytes(scope) > MAX_HEADER_BYTES:
            self._on_reject(RejectionReason.HEADERS)
            await _headers_too_large(send)
            return

        reason = self._reject_reason(scope)
        if reason is not None:
            self._on_reject(reason)
            await _unauthorized(send)
            return

        await self._app(scope, receive, send)

    def _reject_reason(self, scope: Scope) -> str | None:
        headers: Iterable[tuple[bytes, bytes]] = scope.get("headers", ())
        found: dict[bytes, bytes] = {}
        for key, value in headers:
            lowered = key.lower()
            if lowered in _FORWARDING_HEADERS:
                return RejectionReason.FORWARDED
            if lowered in _SINGLETON_HEADERS and lowered in found:
                # RFC 9112 makes a duplicate Host malformed, and a duplicate
                # Authorization is how a request-smuggling attempt looks when
                # two parsers pick different copies. Refusing is unambiguous;
                # picking one is a guess about which parser is downstream.
                return RejectionReason.DUPLICATE
            found[lowered] = value

        # CORS is never negotiated. Rejecting the preflight is what prevents a
        # browser from ever setting an Authorization header cross-origin.
        if scope.get("method", "").upper() == "OPTIONS":
            return RejectionReason.METHOD

        if b"origin" in found:
            return RejectionReason.ORIGIN

        expected = self._authority()
        if expected is None:
            return RejectionReason.NOT_READY

        host = found.get(b"host")
        if host is None or not _equals(host, expected):
            return RejectionReason.HOST

        if not self._token.verify(_bearer(found.get(b"authorization"))):
            return RejectionReason.CREDENTIAL

        return None


def _bearer(raw: bytes | None) -> str | None:
    """Extract the credential from an Authorization header value."""
    if raw is None:
        return None
    try:
        value = raw.decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 decodes any bytes
        return None
    if not value.lower().startswith(_BEARER_PREFIX):
        return None
    return value[len(_BEARER_PREFIX) :].strip()


def _equals(raw: bytes, expected: str) -> bool:
    try:
        return raw.decode("latin-1") == expected
    except UnicodeDecodeError:  # pragma: no cover
        return False


async def _headers_too_large(send: Send) -> None:
    """A bare 431.

    A deliberate exception to this module's "every failure is an identical 401"
    rule. That rule exists so a response cannot be used to map which control
    fired - which matters for controls that discriminate between callers. This
    one does not: it reports a property of the request the sender already knows,
    reveals nothing about the credential, the bound port, or what exists behind
    the boundary, and answering 401 instead would tell a legitimate caller to go
    looking for an authentication problem they do not have.
    """
    await send(
        {
            "type": "http.response.start",
            "status": 431,
            "headers": [(b"content-length", b"0")],
        }
    )
    await send({"type": "http.response.body", "body": b""})


async def _unauthorized(send: Send) -> None:
    """A bare 401. No body, no hint, and deliberately no CORS headers."""
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [(b"content-length", b"0")],
        }
    )
    await send({"type": "http.response.body", "body": b""})


async def _close(send: Send) -> None:
    await send({"type": "websocket.close", "code": 1008})
