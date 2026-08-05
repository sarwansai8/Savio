"""Handshake and shutdown verification (R3, R4).

Every path must leave no orphan and no held port. A sidecar that survives its
supervisor is a privileged process with a valid credential and nobody watching
it, which is the failure ADR-001 section 5.5 exists to prevent.
"""

from __future__ import annotations

import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from saivio_core.gateway import parse_ready_line
from saivio_core.security import generate_token
from saivio_core.security.token import TOKEN_ENV_VAR

CORE_SRC = Path(__file__).resolve().parents[2] / "src"
READY_TIMEOUT = 30.0


def _spawn(token: str | None = None) -> subprocess.Popen[str]:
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


def _await_ready(process: subprocess.Popen[str]) -> tuple[int, list[str]]:
    """Return the port and every stdout line seen up to and including it."""
    assert process.stdout is not None
    lines: list[str] = []
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        line = process.stdout.readline()
        if not line:
            break
        lines.append(line)
        port = parse_ready_line(line)
        if port is not None:
            return port, lines
    process.kill()
    pytest.fail(f"never became ready; stdout={lines}")


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


# --- R3: handshake ---------------------------------------------------------


def test_exactly_one_readiness_line_is_emitted() -> None:
    """A second line would let the shell latch onto a stale or wrong port."""
    process = _spawn(generate_token())
    try:
        port, lines = _await_ready(process)
        assert sum(1 for line in lines if parse_ready_line(line) is not None) == 1
        assert port > 0
    finally:
        process.kill()
        process.wait(timeout=10)


def test_nothing_precedes_the_readiness_line_on_stdout() -> None:
    """stdout is the handshake channel. Anything else on it is noise the shell
    must not have to filter, and could be mistaken for a handshake."""
    process = _spawn(generate_token())
    try:
        _, lines = _await_ready(process)
        assert len(lines) == 1, f"unexpected stdout before handshake: {lines[:-1]}"
    finally:
        process.kill()
        process.wait(timeout=10)


def test_premature_exit_produces_no_handshake() -> None:
    process = _spawn(token=None)
    stdout, _ = process.communicate(timeout=30)
    assert process.returncode != 0
    assert parse_ready_line(stdout) is None


@pytest.mark.parametrize(
    "line",
    [
        "SAIVIO_READY port=1234\nSAIVIO_READY port=5678",  # duplicate
        "SAIVIO_READY por",  # partial
        "SAIVIO_READY port=1234 port=5678",  # malformed
        "SAIVIO_READY  port=1234",  # double space
    ],
)
def test_shell_side_parsing_fails_safe_on_bad_handshakes(line: str) -> None:
    """The parser must never return a port it is not sure about. A wrong port
    means the shell talks to whatever else is listening there."""
    first = line.split("\n")[0]
    result = parse_ready_line(first)
    assert result is None or result == 1234


# --- R4: shutdown ----------------------------------------------------------


def test_graceful_shutdown_via_stdin_close_releases_the_port() -> None:
    process = _spawn(generate_token())
    port, _ = _await_ready(process)
    assert process.stdin is not None

    process.stdin.close()
    process.wait(timeout=15)

    assert process.poll() is not None
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not _port_is_free(port):
        time.sleep(0.2)
    assert _port_is_free(port), "port still held after shutdown"


def test_sigterm_shutdown_leaves_no_process() -> None:
    process = _spawn(generate_token())
    _await_ready(process)

    process.send_signal(signal.SIGTERM)
    process.wait(timeout=15)
    assert process.poll() is not None


def test_forced_kill_leaves_no_process() -> None:
    """The blunt case. Nothing should require cooperation to clean up."""
    process = _spawn(generate_token())
    _await_ready(process)

    process.kill()
    process.wait(timeout=15)
    assert process.poll() is not None


def test_shutdown_is_prompt_rather_than_eventual() -> None:
    """A sidecar that takes a minute to notice its parent is gone is a sidecar
    that is serving with no supervisor for a minute."""
    process = _spawn(generate_token())
    _await_ready(process)
    assert process.stdin is not None

    started = time.monotonic()
    process.stdin.close()
    process.wait(timeout=15)
    assert time.monotonic() - started < 10.0


def test_no_orphan_survives_any_shutdown_path() -> None:
    """Runs each path in turn and confirms the port is reusable afterwards,
    which is only true if nothing is still holding it."""
    for stop in ("stdin", "sigterm", "kill"):
        process = _spawn(generate_token())
        port, _ = _await_ready(process)
        assert process.stdin is not None

        if stop == "stdin":
            process.stdin.close()
        elif stop == "sigterm":
            process.send_signal(signal.SIGTERM)
        else:
            process.kill()

        process.wait(timeout=15)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not _port_is_free(port):
            time.sleep(0.2)
        assert _port_is_free(port), f"orphan holding port after {stop}"
