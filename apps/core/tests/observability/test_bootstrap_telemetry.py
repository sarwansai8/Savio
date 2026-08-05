"""Startup telemetry and credential protection at bootstrap (C2).

Two claims are worth testing here and nowhere else:

* the session token is registered as a secret *before* anything can log, so
  redaction does not depend on where in the codebase a leak happens;
* lifecycle transitions are recorded, so an ordering failure - the thing
  ``Lifecycle`` exists to catch - leaves evidence rather than only an exception
  in a process whose stderr nobody kept.
"""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

from saivio_core.observability import Journal, Level, SecretRegistry
from saivio_core.runtime.lifecycle import Lifecycle, LifecycleError, SidecarState
from saivio_core.security import SessionToken, generate_token


def _events(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


# --- SessionToken.protect_in ----------------------------------------------


def test_token_registers_itself_without_exposing_a_getter() -> None:
    secret = generate_token()
    registry = SecretRegistry()
    SessionToken(secret).protect_in(registry)
    assert registry.contains_any(f"...{secret}...")


def test_token_still_has_no_readable_secret() -> None:
    """``protect_in`` must not have become a getter by another name."""
    token = SessionToken(generate_token())
    public = {name for name in dir(token) if not name.startswith("_")}
    assert public == {"protect_in", "verify"}


def test_protected_token_is_redacted_from_every_field_name() -> None:
    """The point of the registry: the field is called something innocuous."""
    secret = generate_token()
    stream = io.StringIO()
    journal = Journal(stream=stream)
    SessionToken(secret).protect_in(journal.secrets)

    journal.info("something.happened", detail=f"while handling {secret}")
    assert secret not in stream.getvalue()
    assert _events(stream)[0]["detail"] == "[redacted]"


def test_repr_is_still_redacted() -> None:
    assert repr(SessionToken(generate_token())) == "<SessionToken redacted>"


# --- lifecycle observation ------------------------------------------------


def test_transitions_are_recorded_in_order() -> None:
    stream = io.StringIO()
    journal = Journal(stream=stream, min_level=Level.DEBUG)
    lifecycle = Lifecycle(
        observer=lambda previous, current: journal.info(
            "lifecycle.transition", **{"from": previous.value, "to": current.value}
        )
    )

    lifecycle.advance(SidecarState.TOKEN_LOADED)
    lifecycle.advance(SidecarState.ENVIRONMENT_SCRUBBED)
    lifecycle.advance(SidecarState.MIDDLEWARE_INSTALLED)

    events = _events(stream)
    assert [item["to"] for item in events] == [
        "token_loaded",
        "environment_scrubbed",
        "middleware_installed",
    ]
    assert [item["from"] for item in events] == [
        "boot",
        "token_loaded",
        "environment_scrubbed",
    ]


def test_the_observer_sees_the_state_after_the_change() -> None:
    """An observer reading ``lifecycle.state`` must not see the old value, or a
    transition record would name the state the sidecar just left."""
    seen: list[SidecarState] = []
    lifecycle = Lifecycle(observer=lambda _p, _c: seen.append(lifecycle.state))
    lifecycle.advance(SidecarState.TOKEN_LOADED)
    assert seen == [SidecarState.TOKEN_LOADED]


def test_a_refused_transition_is_never_observed() -> None:
    """The window that never opened must not appear to have opened."""
    seen: list[tuple[SidecarState, SidecarState]] = []
    lifecycle = Lifecycle(observer=lambda previous, current: seen.append((previous, current)))

    with pytest.raises(LifecycleError):
        lifecycle.advance(SidecarState.SOCKET_BOUND)

    assert seen == []
    assert lifecycle.state is SidecarState.BOOT


def test_shutdown_is_observed_from_wherever_it_happens() -> None:
    seen: list[str] = []
    lifecycle = Lifecycle(observer=lambda previous, current: seen.append(current.value))
    lifecycle.advance(SidecarState.TOKEN_LOADED)
    lifecycle.advance(SidecarState.SHUTTING_DOWN)
    lifecycle.advance(SidecarState.STOPPED)
    assert seen == ["token_loaded", "shutting_down", "stopped"]


def test_no_observer_is_the_default() -> None:
    """Every existing caller constructs ``Lifecycle()`` with no arguments."""
    lifecycle = Lifecycle()
    lifecycle.advance(SidecarState.TOKEN_LOADED)
    assert lifecycle.state is SidecarState.TOKEN_LOADED


def test_an_observer_failure_stops_startup() -> None:
    """Documented as fail-closed in ``advance``: an observer that cannot record
    a transition has failed the job that makes startup auditable. Asserting it
    here means the behaviour is a decision, not an oversight."""

    def explode(_previous: SidecarState, _current: SidecarState) -> None:
        raise RuntimeError("sink is gone")

    lifecycle = Lifecycle(observer=explode)
    with pytest.raises(RuntimeError):
        lifecycle.advance(SidecarState.TOKEN_LOADED)
