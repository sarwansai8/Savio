"""Sidecar startup, in the order ADR-001 section 5.2 requires.

The whole point of this module is the sequence. Each step advances the
lifecycle, so an accidental reordering during a future refactor raises rather
than quietly opening a window in which an unauthenticated listener exists.

Stream contract for whoever spawns this process
----------------------------------------------
**stdout is protocol.** It carries exactly one line, ``SAIVIO_READY port=N``.
Nothing else is ever written there.

**stderr is telemetry, and the parent MUST drain it.** As of C2 the sidecar
writes JSON lines to stderr. If the parent captures stderr as a pipe and never
reads it, the OS buffer fills - 4 KB for a Windows anonymous pipe, roughly twenty
lines - and the next write *blocks* rather than raising. It would block while the
journal lock is held, stalling every request on the loop.

Emission is sampled (see ``gateway.app._should_emit``) so that unauthenticated
request volume cannot drive that on its own, but sampling bounds the rate, not
the total. A long-lived sidecar whose stderr is never read will still eventually
fill the pipe. Draining it - or redirecting it to a file or to the parent's own
stderr - is a requirement on the parent, not an optimisation.
"""

from __future__ import annotations

import sys
from typing import TextIO

import uvicorn

from saivio_core.gateway import RejectionCounter, bind_loopback, create_app, format_ready_line
from saivio_core.observability import Journal
from saivio_core.runtime.lifecycle import Lifecycle, SidecarState
from saivio_core.runtime.supervision import watch_for_parent_exit
from saivio_core.security import bootstrap_session_token

__all__ = ["MAX_HEADER_BYTES", "run_sidecar"]

#: Ceiling on the request header block, in bytes.
#:
#: 16 KiB is h11's own default, chosen deliberately over a fresh number: the
#: goal here is to stop the limit varying by environment, not to retune it. It
#: also sits in the same range as common server defaults (nginx 8 KB buffers,
#: Apache's 8190-byte limit), so it refuses nothing a legitimate client sends.
MAX_HEADER_BYTES = 16 * 1024


def run_sidecar(*, ready_stream: TextIO | None = None, journal: Journal | None = None) -> int:
    """Start the sidecar and serve until the parent goes away.

    Returns a process exit code. Failures during startup are reported as a
    non-zero code rather than a traceback on stdout, because stdout carries the
    readiness handshake and a traceback there could be misparsed by the shell.
    """
    out = ready_stream if ready_stream is not None else sys.stdout
    # Defaults to stderr. stdout is the handshake channel (ADR-001 §5.2), so a
    # journal writing there would corrupt the protocol.
    telemetry = journal if journal is not None else Journal()

    def _observe(previous: SidecarState, current: SidecarState) -> None:
        telemetry.info("lifecycle.transition", **{"from": previous.value, "to": current.value})

    lifecycle = Lifecycle(observer=_observe)

    # 1. Credential first. Without it there is nothing to install, so there is
    #    no point binding anything.
    token = bootstrap_session_token()
    # Registered before anything else can log: from here on, any field whose
    # value contains the session secret is redacted regardless of the field's
    # name. This is the load-bearing half of R8 - the key denylist only knows
    # the names someone thought of.
    token.protect_in(telemetry.secrets)
    lifecycle.advance(SidecarState.TOKEN_LOADED)

    # 2. bootstrap_session_token scrubs as part of loading; recording the state
    #    separately keeps the model honest about what has happened.
    lifecycle.advance(SidecarState.ENVIRONMENT_SCRUBBED)

    # 3. Build the app with the boundary in front. `authority` closes over a
    #    mutable holder that is empty until the socket exists, so the app is
    #    safe to hold before there is a port.
    bound_authority: dict[str, str] = {}
    counter = RejectionCounter()
    app = create_app(
        token=token,
        authority=lambda: bound_authority.get("value"),
        rejections=counter,
        journal=telemetry,
    )
    lifecycle.advance(SidecarState.MIDDLEWARE_INSTALLED)

    # 4. Only now does a socket exist.
    lifecycle.require(SidecarState.MIDDLEWARE_INSTALLED)
    bound = bind_loopback()
    bound_authority["value"] = bound.authority
    lifecycle.advance(SidecarState.SOCKET_BOUND)

    bound.sock.listen(128)
    lifecycle.advance(SidecarState.LISTENING)

    server = uvicorn.Server(
        uvicorn.Config(
            app,
            log_level="warning",
            # Access logs would record attacker-controlled paths and headers
            # verbatim. Rejections are counted by category instead (R8).
            access_log=False,
            # We own the socket, so uvicorn must not install handlers that
            # would race with our own shutdown path.
            lifespan="on",
            # Both of the following make an existing protection *ours* rather
            # than inherited. uvicorn defaults to http="auto", which selects
            # httptools when it is importable and h11 otherwise - and only h11
            # bounds the header block. So the sidecar's resistance to an
            # oversized header depended on whether an optional C extension
            # happened to be installed, which is not a security control.
            #
            # CI found this: the same commit refused a 100 KB header locally
            # (h11) and accepted it on the runner (httptools present).
            http="h11",
            # Stated rather than inherited. The value is h11's own default, so
            # this pins the behaviour that was already in force wherever the
            # limit worked - it does not introduce a new tuned number.
            h11_max_incomplete_event_size=MAX_HEADER_BYTES,
        )
    )

    def _stop() -> None:
        server.should_exit = True

    watch_for_parent_exit(_stop)

    # 5. Announce only once serving is actually possible. The shell treats this
    #    line as permission to connect, so emitting it early would produce
    #    connection refused errors that look like our bug.
    print(format_ready_line(bound.port), file=out, flush=True)
    lifecycle.advance(SidecarState.SERVING)

    try:
        server.run(sockets=[bound.sock])
    finally:
        lifecycle.advance(SidecarState.SHUTTING_DOWN)
        bound.sock.close()
        lifecycle.advance(SidecarState.STOPPED)

    return 0
