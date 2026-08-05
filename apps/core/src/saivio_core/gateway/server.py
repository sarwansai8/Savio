"""Socket binding and the readiness handshake (ADR-001 section 5.2).

The socket is created here rather than by uvicorn so that ordering is ours to
control and to test: the application - with the boundary already installed - is
built first, and only then is anything bound. There is no moment at which a
listener exists without authentication in front of it.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass

__all__ = [
    "LOOPBACK_ADDRESS",
    "READY_PREFIX",
    "BoundSocket",
    "authority_for",
    "bind_loopback",
    "format_ready_line",
    "parse_ready_line",
]

#: The IPv4 literal, never the name "localhost", which may resolve to ``::1``
#: or to both stacks depending on the resolver. The Host allowlist compares
#: against this exact authority, so an ambiguous bind would mean an ambiguous
#: check.
LOOPBACK_ADDRESS = "127.0.0.1"

#: First token of the line the shell parses from our stdout.
READY_PREFIX = "SAIVIO_READY"


@dataclass(frozen=True, slots=True)
class BoundSocket:
    """A bound, not-yet-listening loopback socket and its assigned port."""

    sock: socket.socket
    port: int

    @property
    def authority(self) -> str:
        return authority_for(self.port)


def authority_for(port: int) -> str:
    """The only acceptable value of the Host header for this process."""
    return f"{LOOPBACK_ADDRESS}:{port}"


def bind_loopback() -> BoundSocket:
    """Bind an OS-assigned ephemeral port on the loopback interface.

    Port 0 asks the kernel to choose. A fixed port could be squatted by another
    process before we start, and a predictable one is easier for a hostile web
    page to probe.

    ``SO_REUSEADDR`` is deliberately **not** set. On Windows it permits another
    process to bind the same address outright, which would let a local attacker
    steal the port mid-session.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((LOOPBACK_ADDRESS, 0))
    except OSError:
        sock.close()
        raise
    port = sock.getsockname()[1]
    return BoundSocket(sock=sock, port=port)


def format_ready_line(port: int) -> str:
    """The handshake line written to stdout once serving can begin.

    Deliberately trivial to parse and free of anything secret: the shell learns
    the port from it, and the credential travels only through the environment.
    """
    return f"{READY_PREFIX} port={port}"


def parse_ready_line(line: str) -> int | None:
    """Return the port from a readiness line, or ``None`` if it is not one.

    Kept beside the formatter so the two cannot drift, and tolerant of trailing
    whitespace because the line crosses a pipe that may translate line endings.
    """
    parts = line.strip().split()
    if len(parts) != 2 or parts[0] != READY_PREFIX:
        return None
    key, _, value = parts[1].partition("=")
    if key != "port" or not value.isdigit():
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None
