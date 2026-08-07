"""End-to-end sidecar tests against a real process on a real socket.

Unit tests in this project have already missed a wire-contract defect that only
a live run caught (R4). Everything here therefore spawns ``python -m
saivio_core`` as a genuine child, reads the handshake from its stdout, and
speaks HTTP over TCP.

Also covers R3: malformed requests are written as raw bytes, because a
well-behaved HTTP client will not produce a duplicate Host header, an
oversized header, or a broken request line.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from saivio_core.gateway import parse_ready_line
from saivio_core.security import generate_token
from saivio_core.security.token import TOKEN_ENV_VAR

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
SECRET = generate_token()
READY_TIMEOUT = 30.0


class Sidecar:
    def __init__(self, process: subprocess.Popen[str], port: int) -> None:
        self.process = process
        self.port = port

    @property
    def authority(self) -> str:
        return f"127.0.0.1:{self.port}"

    def request(self, raw: bytes, *, timeout: float = 5.0) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as sock:
            sock.sendall(raw)
            chunks = []
            try:
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            except (TimeoutError, OSError):
                pass
        return b"".join(chunks)

    def get(self, path: str, headers: str) -> bytes:
        return self.request(
            f"GET {path} HTTP/1.1\r\n{headers}\r\nConnection: close\r\n\r\n".encode()
        )


def _spawn(token: str | None = SECRET) -> subprocess.Popen[str]:
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "PYTHONPATH": str(CORE_SRC)}
    if token is not None:
        env[TOKEN_ENV_VAR] = token
    return subprocess.Popen(
        [sys.executable, "-m", "saivio_core"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )


@pytest.fixture(scope="module")
def sidecar() -> Iterator[Sidecar]:
    process = _spawn()
    assert process.stdout is not None
    deadline = time.monotonic() + READY_TIMEOUT
    port: int | None = None
    while time.monotonic() < deadline:
        line = process.stdout.readline()
        if not line:
            break
        port = parse_ready_line(line)
        if port is not None:
            break
    if port is None:
        process.kill()
        pytest.fail(
            f"no readiness line; stderr={(process.stderr.read() if process.stderr else '')}"
        )

    try:
        yield Sidecar(process, port)
    finally:
        process.kill()
        process.wait(timeout=10)


def _ok(response: bytes) -> bool:
    return response.startswith(b"HTTP/1.1 200")


def _unauthorized(response: bytes) -> bool:
    return response.startswith(b"HTTP/1.1 401")


# --- the handshake and the happy path --------------------------------------


def test_credentialed_request_over_a_real_socket(sidecar: Sidecar) -> None:
    response = sidecar.get(
        "/v1/ping", f"Host: {sidecar.authority}\r\nAuthorization: Bearer {SECRET}"
    )
    assert _ok(response)
    assert b'"status":"ok"' in response.replace(b" ", b"")


def test_port_is_ephemeral(sidecar: Sidecar) -> None:
    assert sidecar.port not in (80, 443, 8000, 8080)


# --- R3: malformed requests a real client would never send -----------------


def test_duplicate_host_header_is_refused(sidecar: Sidecar) -> None:
    """RFC 9112 makes this malformed. Picking one copy is a guess about which
    parser is downstream; refusing is unambiguous."""
    response = sidecar.get(
        "/v1/ping",
        f"Host: {sidecar.authority}\r\nHost: attacker.example\r\nAuthorization: Bearer {SECRET}",
    )
    assert not _ok(response)


def test_duplicate_authorization_header_is_refused(sidecar: Sidecar) -> None:
    response = sidecar.get(
        "/v1/ping",
        f"Host: {sidecar.authority}\r\nAuthorization: Bearer {SECRET}\r\n"
        f"Authorization: Bearer {SECRET}",
    )
    assert not _ok(response)


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "127.0.0.1.",
        "127.000.000.001",
        "127.0.0.2",
        "[::1]",
        "0.0.0.0",  # noqa: S104 - a Host header value, not a bind address
    ],
)
def test_non_canonical_hosts_are_refused(sidecar: Sidecar, host: str) -> None:
    """R1: exact match only. Every published loopback bypass has come from two
    parsers disagreeing about what an address means."""
    response = sidecar.get(
        "/v1/ping", f"Host: {host}:{sidecar.port}\r\nAuthorization: Bearer {SECRET}"
    )
    assert not _ok(response)


def test_host_without_a_port_is_refused(sidecar: Sidecar) -> None:
    response = sidecar.get("/v1/ping", f"Host: 127.0.0.1\r\nAuthorization: Bearer {SECRET}")
    assert not _ok(response)


def test_port_with_leading_zeros_is_refused(sidecar: Sidecar) -> None:
    response = sidecar.get(
        "/v1/ping", f"Host: 127.0.0.1:0{sidecar.port}\r\nAuthorization: Bearer {SECRET}"
    )
    assert not _ok(response)


@pytest.mark.parametrize("scheme", ["Basic", "Digest", "Token", "Bearer:", ""])
def test_wrong_authorization_scheme_is_refused(sidecar: Sidecar, scheme: str) -> None:
    response = sidecar.get(
        "/v1/ping", f"Host: {sidecar.authority}\r\nAuthorization: {scheme} {SECRET}"
    )
    assert _unauthorized(response)


def test_oversized_header_is_refused(sidecar: Sidecar) -> None:
    """Refused, and the process survives it.

    This test used to be flaky and nobody noticed, because it passed for the
    wrong reason. Rejection came from ``h11`` running out of buffer for an
    incomplete event, which only happens when the bytes arrive in pieces - so
    on a machine where the whole 100 KB landed in one read, the request was
    served with a 200. That is how it failed on CI while passing locally.

    Saivio now enforces the ceiling itself in ``BoundaryMiddleware``, so the
    outcome no longer depends on arrival pattern: either the parser refuses it
    first (400) or the boundary does (431). Both are refusals, and one of them
    always happens. The deterministic assertion lives in
    ``tests/gateway/test_boundary.py``; this one proves it end to end through a
    real socket and a real child process.
    """
    response = sidecar.get(
        "/v1/ping",
        f"Host: {sidecar.authority}\r\nAuthorization: Bearer {SECRET}\r\nX-Filler: {'A' * 100_000}",
    )
    assert not _ok(response)
    # Whichever control fired, it must be one of the two - not a timeout, not a
    # dropped connection, and above all not a 200.
    assert b"431" in response[:15] or b"400" in response[:15], response[:64]


def test_malformed_request_line_is_refused(sidecar: Sidecar) -> None:
    assert not _ok(sidecar.request(b"NOT-HTTP\r\n\r\n"))


def test_request_without_crlf_termination_gets_no_response(sidecar: Sidecar) -> None:
    response = sidecar.request(
        f"GET /v1/ping HTTP/1.1\nHost: {sidecar.authority}\n".encode(), timeout=2.0
    )
    assert not _ok(response)


def test_sidecar_survives_every_malformed_request(sidecar: Sidecar) -> None:
    """The point of the whole section: none of the above killed the process."""
    assert sidecar.process.poll() is None
    response = sidecar.get(
        "/v1/ping", f"Host: {sidecar.authority}\r\nAuthorization: Bearer {SECRET}"
    )
    assert _ok(response)


# --- A1: no listener without a credential ----------------------------------


def test_missing_token_never_opens_a_socket() -> None:
    process = _spawn(token=None)
    stdout, stderr = process.communicate(timeout=30)
    assert process.returncode != 0
    assert "SAIVIO_READY" not in stdout, "announced readiness without a credential"
    assert "refusing to start" in stderr


def test_weak_token_never_opens_a_socket() -> None:
    process = _spawn(token="short")  # noqa: S106 - deliberately too weak
    stdout, _ = process.communicate(timeout=30)
    assert process.returncode != 0
    assert "SAIVIO_READY" not in stdout


def test_failure_message_goes_to_stderr_not_the_handshake_stream() -> None:
    """A traceback on stdout could be misparsed by the shell as a handshake."""
    process = _spawn(token=None)
    stdout, stderr = process.communicate(timeout=30)
    assert stdout.strip() == ""
    assert stderr.strip() != ""


# --- C2: telemetry from a real child, on the right stream ------------------


def test_telemetry_goes_to_stderr_and_the_handshake_stays_alone_on_stdout() -> None:
    """The stream split, verified against a real process rather than a buffer.

    Every unit test injects a ``StringIO``, so none of them can catch the one
    mistake that would break the shell: a log line on stdout, where the shell
    parses ``SAIVIO_READY`` and stops. This spawns the sidecar for real, provokes
    a rejection, and reads both streams.
    """
    process = _spawn()
    assert process.stdout is not None and process.stdin is not None

    deadline = time.monotonic() + READY_TIMEOUT
    handshake = ""
    while time.monotonic() < deadline:
        handshake = process.stdout.readline()
        if parse_ready_line(handshake) is not None:
            break
    else:  # pragma: no cover
        process.kill()
        pytest.fail("sidecar never became ready")

    port = parse_ready_line(handshake)
    assert port is not None
    Sidecar(process, port).get("/v1/ping", f"Host: 127.0.0.1:{port}")

    # Closing stdin is the clean stop, so the shutdown transitions are emitted
    # too - killing the process would prove nothing about them.
    process.stdin.close()
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:  # pragma: no cover
        process.kill()
        pytest.fail("sidecar outlived its parent")
    # Read after exit rather than via communicate(), which re-flushes the stdin
    # we just closed. Safe here only because the volume is small; a long-running
    # sidecar needs its stderr drained or the pipe buffer fills and it blocks.
    assert process.stderr is not None
    stderr = process.stderr.read()

    events = [json.loads(line) for line in stderr.splitlines() if line.startswith("{")]
    names = [item["event"] for item in events]

    assert "lifecycle.transition" in names
    assert "boundary.rejected" in names

    states = [item["to"] for item in events if item["event"] == "lifecycle.transition"]
    assert states[:4] == [
        "token_loaded",
        "environment_scrubbed",
        "middleware_installed",
        "socket_bound",
    ]
    assert "serving" in states

    rejections = [item for item in events if item["event"] == "boundary.rejected"]
    assert rejections[0]["reason"] == "bad_credential"

    # The credential was registered as a secret before the first line was
    # written, so it cannot appear even if some future field carries it.
    assert SECRET not in stderr
    # stdout carried the handshake and nothing else.
    assert handshake.startswith("SAIVIO_READY")


# --- A6/A7: the sidecar cannot outlive its supervisor ----------------------


def test_closing_stdin_stops_the_sidecar() -> None:
    """The portable watchdog, verified independently of any Job Object."""
    process = _spawn()
    assert process.stdout is not None and process.stdin is not None

    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        if parse_ready_line(process.stdout.readline()) is not None:
            break
    else:  # pragma: no cover
        process.kill()
        pytest.fail("sidecar never became ready")

    process.stdin.close()  # the parent going away

    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:  # pragma: no cover
        process.kill()
        pytest.fail("sidecar outlived its parent")

    assert process.poll() is not None
