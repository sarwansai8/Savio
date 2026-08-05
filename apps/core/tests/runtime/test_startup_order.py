"""Startup ordering, enforced by test rather than by comment (R2).

ADR-001 section 5.2 makes the order a security property: no socket may exist
before authentication is installed. This records the actual sequence of
collaborator calls during a real ``run_sidecar`` and asserts it.
"""

from __future__ import annotations

import io
from typing import Any

import pytest

from saivio_core.runtime import serve
from saivio_core.security import generate_token
from saivio_core.security.token import TOKEN_ENV_VAR

REQUIRED_ORDER = [
    "token_loaded",
    "environment_scrubbed",
    "middleware_installed",
    "socket_bound",
    "listening",
    "ready_announced",
]


class _FakeServer:
    """Stands in for uvicorn so nothing actually serves."""

    def __init__(self, config: Any) -> None:
        self.config = config
        self.should_exit = False

    def run(self, sockets: list[Any] | None = None) -> None:
        return None


class _RecordingSocket:
    """Delegates to a real socket, recording the moment it starts listening.

    A wrapper rather than a monkeypatched method: ``socket.listen`` is a
    read-only C slot and cannot be replaced in place.
    """

    def __init__(self, sock: Any, recorded: list[str]) -> None:
        self._sock = sock
        self._recorded = recorded

    def listen(self, backlog: int = 0) -> None:
        self._recorded.append("listening")
        self._sock.listen(backlog)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _RecordingBound:
    def __init__(self, sock: Any, port: int) -> None:
        self.sock = sock
        self.port = port

    @property
    def authority(self) -> str:
        return f"127.0.0.1:{self.port}"


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    recorded: list[str] = []

    # Imported from their defining modules, not through `serve`, because
    # strict re-export rules make `serve.create_app` an attribute error.
    from saivio_core.gateway import bind_loopback, create_app, format_ready_line
    from saivio_core.security import bootstrap_session_token

    def bootstrap(*args: Any, **kwargs: Any) -> Any:
        token = bootstrap_session_token(*args, **kwargs)
        recorded.append("token_loaded")
        recorded.append("environment_scrubbed")
        return token

    def build_app(*args: Any, **kwargs: Any) -> Any:
        app = create_app(*args, **kwargs)
        recorded.append("middleware_installed")
        return app

    def bind(*args: Any, **kwargs: Any) -> Any:
        bound = bind_loopback(*args, **kwargs)
        recorded.append("socket_bound")
        return _RecordingBound(_RecordingSocket(bound.sock, recorded), bound.port)

    def ready(port: int) -> str:
        recorded.append("ready_announced")
        return format_ready_line(port)

    monkeypatch.setattr("saivio_core.runtime.serve.bootstrap_session_token", bootstrap)
    monkeypatch.setattr("saivio_core.runtime.serve.create_app", build_app)
    monkeypatch.setattr("saivio_core.runtime.serve.bind_loopback", bind)
    monkeypatch.setattr("saivio_core.runtime.serve.format_ready_line", ready)
    monkeypatch.setattr("saivio_core.runtime.serve.uvicorn.Server", _FakeServer)
    monkeypatch.setenv(TOKEN_ENV_VAR, generate_token())
    return recorded


def test_startup_follows_the_required_order(events: list[str]) -> None:
    serve.run_sidecar(ready_stream=io.StringIO())
    assert events == REQUIRED_ORDER


def test_socket_is_never_bound_before_middleware_is_installed(events: list[str]) -> None:
    """The single most important ordering constraint: an unauthenticated
    listener must never be reachable, not even briefly."""
    serve.run_sidecar(ready_stream=io.StringIO())
    assert events.index("middleware_installed") < events.index("socket_bound")


def test_readiness_is_announced_only_after_listening(events: list[str]) -> None:
    """The shell treats the line as permission to connect. Announcing earlier
    produces connection-refused errors that look like our bug."""
    serve.run_sidecar(ready_stream=io.StringIO())
    assert events.index("listening") < events.index("ready_announced")


def test_environment_is_scrubbed_before_anything_can_spawn_a_child(
    events: list[str],
) -> None:
    serve.run_sidecar(ready_stream=io.StringIO())
    assert events.index("environment_scrubbed") < events.index("middleware_installed")


def test_no_socket_is_bound_when_the_credential_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A1 at the unit level: startup aborts before bind_loopback is reached."""
    monkeypatch.delenv(TOKEN_ENV_VAR, raising=False)
    called = False

    def bind(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - must not run
        nonlocal called
        called = True
        raise AssertionError("bound a socket without a credential")

    monkeypatch.setattr("saivio_core.runtime.serve.bind_loopback", bind)

    from saivio_core.security import SecurityBootstrapError

    with pytest.raises(SecurityBootstrapError):
        serve.run_sidecar(ready_stream=io.StringIO())
    assert not called
