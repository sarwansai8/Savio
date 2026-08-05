"""Confirmation tokens (ADR-002 section 6).

A mutating operation requires a fresh human act, bound to that exact operation.
The token is what carries that act from the on-screen prompt back to the
sidecar.

Why two secrets
---------------
``token_id`` is the handle: it identifies the record and may legitimately
appear in an audit entry or a metric as a correlation id. ``nonce`` is the
secret that *authenticates* the confirmation and is never recorded anywhere.

Splitting them means a leaked audit log is not a forged confirmation. A single
value would have to be either recordable or secret, and it would end up being
both.

Clock handling
--------------
Every record carries two expiries:

* ``expires_at`` - UTC wall clock, for the client to display and for audit;
* ``deadline`` - a ``time.monotonic`` reading, which is what the store actually
  enforces.

Wall clocks move. A laptop resuming from sleep, an NTP correction, or a user
changing the timezone can all shift ``datetime.now`` backwards, and a
backwards jump would extend a token's life exactly when the machine was
unattended. The monotonic clock cannot go backwards, so the enforced lifetime
cannot be lengthened by touching the system clock.
"""

from __future__ import annotations

import secrets
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from saivio_core.authz.caller import CallerClass

__all__ = [
    "CONFIRMATION_TTL",
    "AlreadyUsedError",
    "ConfirmationError",
    "ConfirmationToken",
    "ExpiredTokenError",
    "MismatchError",
    "UnknownTokenError",
    "WrongCallerError",
    "new_confirmation",
    "normalize_target",
]

#: ADR-002 section 6. Long enough to read a prompt, short enough that a token
#: left on screen while the user walks away is not a standing authorisation.
CONFIRMATION_TTL = timedelta(seconds=60)

_TOKEN_ID_BYTES = 16
_NONCE_BYTES = 32


class ConfirmationError(Exception):
    """A confirmation could not be honoured."""


class UnknownTokenError(ConfirmationError):
    """No such token. Also returned for a forged or guessed identifier."""


class ExpiredTokenError(ConfirmationError):
    """The token's 60 seconds elapsed before it was presented."""


class AlreadyUsedError(ConfirmationError):
    """Single use means single use. This is the replay case."""


class MismatchError(ConfirmationError):
    """The token does not authorise the operation being attempted."""


class WrongCallerError(ConfirmationError):
    """Confirmation was supplied by a caller that may never supply one."""


def normalize_target(raw: str) -> str:
    """Return a deterministic form of a target string.

    Unicode normalisation plus whitespace trimming, and deliberately nothing
    else. In particular there is **no case folding and no path resolution**.

    Normalisation must never *widen* equality. Case folding would make
    ``report.txt`` and ``REPORT.TXT`` the same target, which is wrong on any
    case-sensitive filesystem, and path resolution differs enough between
    platforms that two spellings could collapse into one on one machine and
    not another. Where two spellings might mean different things, they compare
    unequal and the confirmation is refused - a false mismatch costs the user
    one extra prompt, while a false match confirms an operation on something
    they did not look at.
    """
    normalized = unicodedata.normalize("NFC", raw).strip()
    if not normalized:
        raise ValueError("Confirmation target must not be empty.")
    return normalized


@dataclass(frozen=True, slots=True)
class ConfirmationToken:
    """An issued, not-yet-consumed confirmation.

    Frozen. Whether a token has been used is held by the store rather than on
    the record, so that "used" cannot be cleared by anything holding a
    reference, and so that the check and the mark can happen under one lock.
    """

    token_id: str
    nonce: str
    capability_id: str
    normalized_target: str
    caller_class: CallerClass
    issued_at: datetime
    expires_at: datetime
    deadline: float

    def has_expired(self, now: float | None = None) -> bool:
        return (time.monotonic() if now is None else now) >= self.deadline

    def matches(self, *, capability_id: str, normalized_target: str) -> bool:
        return self.capability_id == capability_id and self.normalized_target == normalized_target

    def __repr__(self) -> str:
        # The nonce must never reach a log line or a traceback frame.
        return (
            f"<ConfirmationToken {self.token_id} capability={self.capability_id!r} "
            f"target={self.normalized_target!r} nonce=redacted>"
        )

    __str__ = __repr__


def new_confirmation(
    *,
    capability_id: str,
    target: str,
    caller_class: CallerClass,
    ttl: timedelta = CONFIRMATION_TTL,
) -> ConfirmationToken:
    """Mint a confirmation. Both values come from the OS CSPRNG."""
    issued = datetime.now(timezone.utc)
    return ConfirmationToken(
        token_id=secrets.token_urlsafe(_TOKEN_ID_BYTES),
        nonce=secrets.token_urlsafe(_NONCE_BYTES),
        capability_id=capability_id,
        normalized_target=normalize_target(target),
        caller_class=caller_class,
        issued_at=issued,
        expires_at=issued + ttl,
        deadline=time.monotonic() + ttl.total_seconds(),
    )
