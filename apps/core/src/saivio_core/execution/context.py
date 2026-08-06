"""What travels with one request, from the boundary to the vendor.

``ExecutionContext`` is the canonical per-request object. It is created once by
the gateway and passed down; nothing below the gateway constructs one, and
nothing modifies one.

Two departures from the proposed shape, both because an ADR already decided
otherwise
------------------------------------------------------------------------------

**No ``user_id`` and no ``principal``.** ADR-002 is explicit: *"There is no user
identity. ADR-001 authenticates a process; ADR-002 authorises a caller class.
Single-user local application."* Adding those fields would create a place for a
concept the authorization model deliberately does not have - and the first code
to read ``context.user_id`` would be making an authorization decision on a value
that is always ``None``. What exists instead is ``caller``, which is the thing
ADR-002 actually authorises.

**No ``cancel_token``.** anyio already carries cancellation through the task
scope; a second mechanism in the context would be a parallel truth, and the
interesting question ("was this cancelled?") would have two answers. ``deadline``
is here because it is a *value* that must reach a worker thread, which a task
scope cannot do - that was learned when the file-hash executor needed to check a
deadline inside a blocking read.

Immutable
---------
Frozen. A context that can be mutated mid-flight means the correlation ID in an
audit record may not be the one in the log line next to it, which defeats the
entire point.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace

from saivio_core.authz import CallerClass
from saivio_core.execution.correlation import CorrelationId, generate_correlation_id

__all__ = ["ExecutionContext"]


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    """Everything about *this request* that every layer may need.

    Deliberately narrow. It carries identity of the request, not of the
    operation: the capability, target and parameters live on ``ExecutionRequest``
    because an executor is entitled to those and to nothing else.
    """

    #: One per request, created at the boundary, never regenerated.
    correlation_id: CorrelationId = field(default_factory=generate_correlation_id)
    #: Which class of caller made the request (ADR-002 §5). Not a user - there
    #: is no user identity in this system.
    caller: CallerClass = CallerClass.RESTRICTED
    #: Absolute ``time.monotonic()`` deadline for the whole operation, or None.
    #:
    #: Monotonic, not wall clock, for the same reason confirmation tokens are: an
    #: NTP correction or a DST change must not extend or collapse a deadline.
    deadline: float | None = None
    #: When the boundary first saw the request. Monotonic, so it can only be used
    #: for durations - which is all anyone should use it for.
    started_at: float = field(default_factory=time.monotonic)
    #: True when the caller supplied a usable correlation ID rather than us
    #: minting one. Surfaced in telemetry: a client that believes it is
    #: propagating a trace while every request gets a fresh id is a silent
    #: failure worth seeing.
    correlation_supplied: bool = False

    @property
    def remaining_seconds(self) -> float | None:
        """Time left before the deadline, or ``None`` when unbounded.

        Never negative: a caller asking "how long do I have" after the deadline
        has passed should get zero, not a negative number that some arithmetic
        will quietly treat as a long time.
        """
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - time.monotonic())

    @property
    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    @property
    def elapsed_ms(self) -> float:
        return (time.monotonic() - self.started_at) * 1000

    def with_deadline(self, seconds: float) -> ExecutionContext:
        """A copy bounded by ``seconds`` from now, never extending an existing one.

        The clamp is the point. A capability declaring a 30s timeout must not be
        able to outlive a request that has 2s left, so the tighter of the two
        always wins - which makes this safe to call at every layer that has an
        opinion about time.
        """
        proposed = time.monotonic() + seconds
        tightest = proposed if self.deadline is None else min(self.deadline, proposed)
        return replace(self, deadline=tightest)

    def as_log_fields(self) -> dict[str, str | float | bool | None]:
        """Scalars for the journal.

        ``correlation_id`` first because it is the field every other line is
        joined on. Scalars only, matching the journal's own rule.
        """
        return {
            "correlation_id": str(self.correlation_id),
            "caller": self.caller.value,
        }
