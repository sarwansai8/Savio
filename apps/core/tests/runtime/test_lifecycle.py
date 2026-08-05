"""Lifecycle state machine (R2, ADR-001 section 5.2)."""

from __future__ import annotations

import pytest

from saivio_core.runtime import Lifecycle, LifecycleError, SidecarState

_HAPPY_PATH = [
    SidecarState.TOKEN_LOADED,
    SidecarState.ENVIRONMENT_SCRUBBED,
    SidecarState.MIDDLEWARE_INSTALLED,
    SidecarState.SOCKET_BOUND,
    SidecarState.LISTENING,
    SidecarState.SERVING,
]


def _at(state: SidecarState) -> Lifecycle:
    life = Lifecycle()
    for step in _HAPPY_PATH:
        if life.state is state:
            break
        life.advance(step)
    return life


def test_starts_at_boot() -> None:
    assert Lifecycle().state is SidecarState.BOOT


def test_happy_path_completes() -> None:
    life = Lifecycle()
    for step in _HAPPY_PATH:
        life.advance(step)
    assert life.state is SidecarState.SERVING
    assert life.can_serve


def test_binding_before_middleware_is_refused() -> None:
    """The bug this class exists to catch: a listener without a boundary."""
    life = Lifecycle()
    with pytest.raises(LifecycleError, match="Illegal transition"):
        life.advance(SidecarState.SOCKET_BOUND)


def test_serving_before_binding_is_refused() -> None:
    life = _at(SidecarState.MIDDLEWARE_INSTALLED)
    with pytest.raises(LifecycleError):
        life.advance(SidecarState.SERVING)


def test_cannot_skip_the_scrub() -> None:
    life = _at(SidecarState.TOKEN_LOADED)
    with pytest.raises(LifecycleError):
        life.advance(SidecarState.MIDDLEWARE_INSTALLED)


@pytest.mark.parametrize("state", [*_HAPPY_PATH, SidecarState.BOOT])
def test_any_state_may_shut_down(state: SidecarState) -> None:
    """A failure path that must first reach a good state gets skipped."""
    life = _at(state)
    life.advance(SidecarState.SHUTTING_DOWN)
    assert life.state is SidecarState.SHUTTING_DOWN


def test_stopped_is_terminal() -> None:
    """Restart means a new process, so a restarted sidecar cannot reuse a
    credential the shell believes is dead."""
    life = Lifecycle()
    life.advance(SidecarState.SHUTTING_DOWN)
    life.advance(SidecarState.STOPPED)
    for state in SidecarState:
        with pytest.raises(LifecycleError):
            life.advance(state)


def test_cannot_serve_before_serving_state() -> None:
    for state in _HAPPY_PATH[:-1]:
        assert not _at(state).can_serve


def test_require_raises_rather_than_asserts() -> None:
    """`python -O` strips assertions; this project has shipped a false
    negative that way before."""
    life = Lifecycle()
    with pytest.raises(LifecycleError, match="Expected state"):
        life.require(SidecarState.SERVING)


def test_require_passes_on_match() -> None:
    Lifecycle().require(SidecarState.BOOT)
