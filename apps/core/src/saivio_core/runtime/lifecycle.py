"""Sidecar lifecycle state machine (R2, ADR-001 section 5.2).

Startup order is a security property, not a convenience: the socket must not
exist until authentication is installed. Expressing that as a state machine
makes the ordering testable and makes an out-of-order call a loud failure
rather than a silent window.

Permitted transitions::

    BOOT ─────────────► TOKEN_LOADED
                            │
                            ▼
                    ENVIRONMENT_SCRUBBED
                            │
                            ▼
                    MIDDLEWARE_INSTALLED
                            │
                            ▼
                       SOCKET_BOUND
                            │
                            ▼
                        LISTENING
                            │
                            ▼
                         SERVING
                            │
                            ▼
                     SHUTTING_DOWN ───► STOPPED

Two rules beyond the chain:

* **Any state may go directly to SHUTTING_DOWN.** Failure can happen at any
  point, and a failure path that must first reach a "good" state is a failure
  path that will be skipped.
* **Nothing leaves STOPPED.** Restart means a new process, so that a restarted
  sidecar cannot reuse a credential the shell believes is dead.

Skipping forward is refused. ``BOOT -> SOCKET_BOUND`` is the bug this class
exists to catch: it is exactly the window in which an unauthenticated listener
would be reachable.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import Enum

__all__ = ["Lifecycle", "LifecycleError", "SidecarState", "TransitionObserver"]

#: Notified after a transition is permitted and applied, with ``(from, to)``.
#:
#: A callback rather than a journal parameter: this module enforces an ordering
#: and has no business knowing what telemetry looks like. It also means the
#: observer sees only *legal* transitions - a refused one raises before the
#: observer runs, so nothing can report a window that never opened.
TransitionObserver = Callable[["SidecarState", "SidecarState"], None]


class SidecarState(Enum):
    BOOT = "boot"
    TOKEN_LOADED = "token_loaded"  # noqa: S105 - a state name, not a secret
    ENVIRONMENT_SCRUBBED = "environment_scrubbed"
    MIDDLEWARE_INSTALLED = "middleware_installed"
    SOCKET_BOUND = "socket_bound"
    LISTENING = "listening"
    SERVING = "serving"
    SHUTTING_DOWN = "shutting_down"
    STOPPED = "stopped"


_SEQUENCE = (
    SidecarState.BOOT,
    SidecarState.TOKEN_LOADED,
    SidecarState.ENVIRONMENT_SCRUBBED,
    SidecarState.MIDDLEWARE_INSTALLED,
    SidecarState.SOCKET_BOUND,
    SidecarState.LISTENING,
    SidecarState.SERVING,
)

#: The state from which serving traffic is permitted.
_SERVING_STATES = frozenset({SidecarState.SERVING})


def _build_transitions() -> dict[SidecarState, frozenset[SidecarState]]:
    table: dict[SidecarState, frozenset[SidecarState]] = {}
    for index, state in enumerate(_SEQUENCE):
        successors = {SidecarState.SHUTTING_DOWN}
        if index + 1 < len(_SEQUENCE):
            successors.add(_SEQUENCE[index + 1])
        table[state] = frozenset(successors)
    table[SidecarState.SHUTTING_DOWN] = frozenset({SidecarState.STOPPED})
    table[SidecarState.STOPPED] = frozenset()
    return table


_TRANSITIONS = _build_transitions()


class LifecycleError(RuntimeError):
    """An illegal state transition was attempted."""


class Lifecycle:
    """Tracks and enforces sidecar startup and shutdown ordering."""

    __slots__ = ("_observer", "_state")

    def __init__(self, *, observer: TransitionObserver | None = None) -> None:
        self._state = SidecarState.BOOT
        self._observer = observer

    @property
    def state(self) -> SidecarState:
        return self._state

    @property
    def can_serve(self) -> bool:
        return self._state in _SERVING_STATES

    def advance(self, to: SidecarState) -> None:
        """Move to ``to``, or raise if that transition is not permitted.

        The observer is called after the state has changed, and its exceptions
        are not caught: an observer that cannot record a transition has failed
        at the one job that makes startup auditable, and startup aborting is the
        fail-closed outcome. ``Journal`` never raises, which is why it is a safe
        observer.
        """
        if to not in _TRANSITIONS[self._state]:
            raise LifecycleError(
                f"Illegal transition {self._state.value} -> {to.value}. "
                f"Permitted: {sorted(s.value for s in _TRANSITIONS[self._state])}."
            )
        previous, self._state = self._state, to
        if self._observer is not None:
            self._observer(previous, to)

    def require(self, state: SidecarState) -> None:
        """Assert the current state, for callers that must not proceed early.

        A raise, not an ``assert``: ``python -O`` strips assertions, and this
        project has already shipped a false negative that way.
        """
        if self._state is not state:
            raise LifecycleError(
                f"Expected state {state.value}, but the sidecar is {self._state.value}."
            )
