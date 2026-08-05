"""Issue, look up, and consume confirmations (ADR-002 section 6).

The store is the authority on whether a confirmation has been used, and the
check-and-mark happens under a single lock. Two requests presenting the same
token concurrently must not both succeed: FastAPI runs synchronous endpoints in
a threadpool, so this is a real race on a single machine, not a theoretical
distributed-systems concern.
"""

from __future__ import annotations

import hmac
import threading
from datetime import timedelta

from saivio_core.authz.caller import CallerClass
from saivio_core.authz.confirmation import (
    CONFIRMATION_TTL,
    AlreadyUsedError,
    ConfirmationToken,
    ExpiredTokenError,
    MismatchError,
    UnknownTokenError,
    WrongCallerError,
    new_confirmation,
    normalize_target,
)

__all__ = ["CONFIRMING_CALLERS", "ConfirmationStore"]

#: Only an on-screen act confirms. Voice may *request* a mutating operation but
#: can never authorise one - otherwise audio from a speaker, a video, or a
#: misheard phrase becomes an authorisation channel (ADR-002 section 6).
CONFIRMING_CALLERS = frozenset({CallerClass.UI})


class _Entry:
    __slots__ = ("token", "used")

    def __init__(self, token: ConfirmationToken) -> None:
        self.token = token
        self.used = False


class ConfirmationStore:
    def __init__(self) -> None:
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def issue(
        self,
        *,
        capability_id: str,
        target: str,
        caller_class: CallerClass,
        ttl: timedelta = CONFIRMATION_TTL,
    ) -> ConfirmationToken:
        token = new_confirmation(
            capability_id=capability_id,
            target=target,
            caller_class=caller_class,
            ttl=ttl,
        )
        with self._lock:
            self._entries[token.token_id] = _Entry(token)
        return token

    def lookup(self, token_id: str) -> ConfirmationToken | None:
        """Return the token if it exists, whether or not it is spent.

        Diagnostic only. Nothing in the authorisation path uses this - deciding
        on a lookup and then marking separately is exactly the race that
        ``consume`` exists to avoid.
        """
        with self._lock:
            entry = self._entries.get(token_id)
            return entry.token if entry else None

    def is_used(self, token_id: str) -> bool:
        with self._lock:
            entry = self._entries.get(token_id)
            return bool(entry and entry.used)

    def consume(
        self,
        *,
        token_id: str,
        nonce: str,
        capability_id: str,
        target: str,
        confirming_caller: CallerClass,
    ) -> ConfirmationToken:
        """Validate and spend a confirmation, atomically.

        Raises a specific ``ConfirmationError`` subclass on every failure; there
        is no boolean return, because a caller that ignores a returned ``False``
        still proceeds, whereas one that ignores an exception does not.

        Validation order follows ADR-002 section 6, with the caller check first:
        a voice confirmation is refused before anything else is examined, so no
        amount of guessing at other fields changes the outcome.
        """
        if confirming_caller not in CONFIRMING_CALLERS:
            raise WrongCallerError(
                f"{confirming_caller.value} may request a mutating operation but "
                "may never confirm one."
            )

        expected_target = normalize_target(target)

        with self._lock:
            entry = self._entries.get(token_id)
            if entry is None:
                # Unknown, forged, and guessed are the same case, and are
                # reported identically so that probing learns nothing.
                raise UnknownTokenError("No such confirmation.")

            if entry.used:
                raise AlreadyUsedError("This confirmation has already been used.")

            if entry.token.has_expired():
                # Dropped rather than left to linger: an expired token that
                # stays in the map is a token that a clock change could revive.
                del self._entries[token_id]
                raise ExpiredTokenError("This confirmation has expired.")

            if not hmac.compare_digest(entry.token.nonce, nonce):
                raise UnknownTokenError("No such confirmation.")

            if not entry.token.matches(
                capability_id=capability_id, normalized_target=expected_target
            ):
                raise MismatchError("This confirmation does not authorise that operation.")

            # Marked inside the lock, before returning. A caller that crashes
            # after this point has still spent the token, which is the safe
            # direction: the user re-confirms rather than the token surviving.
            entry.used = True
            return entry.token

    def cleanup_expired(self) -> int:
        """Drop expired entries and return how many were removed.

        Spent tokens are kept: forgetting one turns a replay - which must be
        reported as a conflict - into an unknown token, and the difference
        matters when reading an audit trail.
        """
        with self._lock:
            expired = [
                token_id
                for token_id, entry in self._entries.items()
                if entry.token.has_expired() and not entry.used
            ]
            for token_id in expired:
                del self._entries[token_id]
            return len(expired)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
