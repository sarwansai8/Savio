"""Audit as a precondition for execution (ADR-002 §7, ADR-003 §7).

The intent record is written and synced *before* the operation runs. If that
write fails, the operation does not happen - which is only enforceable if the
write and the execution are bound together, rather than two calls a caller could
reorder or forget.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from saivio_core.audit.log import AuditLog

__all__ = ["Outcome", "audited_operation"]


@dataclass(slots=True)
class Outcome:
    """Set by the operation body; recorded in the outcome record."""

    detail: str = "succeeded"


@contextmanager
def audited_operation(
    log: AuditLog,
    *,
    caller: str,
    capability: str,
    tier: str,
    egress: str,
    target: str | None = None,
    decision: str = "allowed",
    confirmation_id: str | None = None,
) -> Iterator[Outcome]:
    """Run a block between an intent record and an outcome record.

    The intent write happens before the body. If it raises ``AuditWriteError``,
    the body never executes - the exception propagates out of the ``with``
    statement before entry.

    A failing body still produces an outcome record, then re-raises. An
    operation that failed is a thing that happened, and a log that only contains
    successes is a log that cannot be used to investigate anything.
    """
    log.append(
        event="intent",
        caller=caller,
        capability=capability,
        tier=tier,
        egress=egress,
        target=target,
        decision=decision,
        confirmation_id=confirmation_id,
    )

    outcome = Outcome()
    try:
        yield outcome
    except Exception as error:
        log.append(
            event="outcome",
            caller=caller,
            capability=capability,
            tier=tier,
            egress=egress,
            target=target,
            decision=decision,
            confirmation_id=confirmation_id,
            outcome="failed",
            reason=type(error).__name__,
        )
        raise
    else:
        log.append(
            event="outcome",
            caller=caller,
            capability=capability,
            tier=tier,
            egress=egress,
            target=target,
            decision=decision,
            confirmation_id=confirmation_id,
            outcome=outcome.detail,
        )
