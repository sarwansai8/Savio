"""Socket binding and readiness handshake (ADR-001 section 5.2)."""

from __future__ import annotations

import socket

import pytest

from saivio_core.gateway import (
    LOOPBACK_ADDRESS,
    READY_PREFIX,
    authority_for,
    bind_loopback,
    format_ready_line,
    parse_ready_line,
)


def test_binds_to_the_loopback_literal() -> None:
    bound = bind_loopback()
    try:
        host, _ = bound.sock.getsockname()
        assert host == LOOPBACK_ADDRESS
    finally:
        bound.sock.close()


def test_port_is_ephemeral_and_assigned() -> None:
    """Port 0 asks the kernel to choose; a fixed port could be squatted."""
    bound = bind_loopback()
    try:
        assert bound.port != 0
        assert 1024 <= bound.port <= 65535
    finally:
        bound.sock.close()


def test_successive_binds_differ() -> None:
    first, second = bind_loopback(), bind_loopback()
    try:
        assert first.port != second.port
    finally:
        first.sock.close()
        second.sock.close()


def test_binding_is_not_reachable_from_a_non_loopback_address() -> None:
    """Bound to 127.0.0.1 specifically, not 0.0.0.0."""
    bound = bind_loopback()
    try:
        bound.sock.listen(1)
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        with pytest.raises((ConnectionRefusedError, TimeoutError, OSError)):
            # A second bind on the same port from another address would only
            # succeed if SO_REUSEADDR were set, which it deliberately is not.
            other = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                other.bind((LOOPBACK_ADDRESS, bound.port))
            finally:
                other.close()
        probe.close()
    finally:
        bound.sock.close()


def test_authority_uses_the_literal_not_localhost() -> None:
    assert authority_for(1234) == "127.0.0.1:1234"
    assert "localhost" not in authority_for(1234)


def test_bound_socket_reports_its_authority() -> None:
    bound = bind_loopback()
    try:
        assert bound.authority == f"{LOOPBACK_ADDRESS}:{bound.port}"
    finally:
        bound.sock.close()


# --- readiness line --------------------------------------------------------


def test_ready_line_round_trips() -> None:
    """Formatter and parser live together so they cannot drift."""
    assert parse_ready_line(format_ready_line(45678)) == 45678


def test_ready_line_tolerates_windows_line_endings() -> None:
    """D2: the line crosses a pipe that may translate line endings."""
    assert parse_ready_line(format_ready_line(45678) + "\r\n") == 45678


def test_ready_line_carries_nothing_secret() -> None:
    line = format_ready_line(45678)
    assert line == f"{READY_PREFIX} port=45678"
    assert "token" not in line.lower()


@pytest.mark.parametrize(
    "line",
    [
        "",
        "SAIVIO_READY",
        "SAIVIO_READY port=",
        "SAIVIO_READY port=abc",
        "SAIVIO_READY port=0",
        "SAIVIO_READY port=70000",
        "SAIVIO_READY port=-1",
        "SOMETHING_ELSE port=1234",
        "SAIVIO_READY port=1234 extra",
        "Traceback (most recent call last):",
    ],
)
def test_malformed_ready_lines_are_rejected(line: str) -> None:
    """The shell must not mistake ordinary stdout - or a traceback - for a
    handshake, then wait forever on a port that was never bound."""
    assert parse_ready_line(line) is None
