"""Keeping secrets out of the log (ADR-001 §5.3, ENGINEERING.md R8).

Two independent controls, because either alone fails in a way the other catches:

**Key denylist.** A field whose *name* suggests a secret is redacted regardless
of its value. Catches the case where someone logs the right thing under an
obvious name.

**Value registry.** Live secret values are registered at the moment they are
created, and any field containing one is redacted regardless of its name.
Catches the case where a secret arrives inside an innocuously-named field -
which is how secrets actually leak, since nobody writes ``token=`` on purpose.

The registry is the load-bearing one. A denylist only knows the names someone
thought of.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping

__all__ = [
    "DENY_KEY_FRAGMENTS",
    "MAX_VALUE_LENGTH",
    "MIN_REGISTERED_LENGTH",
    "REDACTED",
    "Scalar",
    "SecretRegistry",
    "redact_fields",
]

#: Log fields are scalars only. A nested structure is where a secret hides: a
#: dict dumped into a log line carries whatever its author forgot about, and no
#: redaction pass can be sure it looked everywhere.
Scalar = str | int | float | bool | None

REDACTED = "[redacted]"

#: Substring-matched, case-insensitively, against field names.
DENY_KEY_FRAGMENTS: frozenset[str] = frozenset(
    {
        "token",
        "nonce",
        "secret",
        "password",
        "passwd",
        "credential",
        "authorization",
        "auth",
        "cookie",
        "apikey",
        "api_key",
        "private",
        "session",
    }
)

#: Long values are truncated. An unbounded log field is a way to fill a disk,
#: and attacker-controlled input reaching a log is the common case.
MAX_VALUE_LENGTH = 512

#: Values shorter than this are refused by the registry. Registering "a" would
#: redact every field containing the letter a, which destroys the log while
#: appearing to protect it.
MIN_REGISTERED_LENGTH = 8


class SecretRegistry:
    """Values that must never appear in a log line.

    Registered at creation time - the session token at bootstrap, a confirmation
    nonce at issuance - so the check does not depend on anyone remembering to
    redact at the call site.
    """

    __slots__ = ("_lock", "_values")

    def __init__(self) -> None:
        self._values: set[str] = set()
        self._lock = threading.Lock()

    def register(self, value: str) -> None:
        """Add a secret. Silently ignores values too short to match safely."""
        if not isinstance(value, str) or len(value) < MIN_REGISTERED_LENGTH:
            return
        with self._lock:
            self._values.add(value)

    def forget(self, value: str) -> None:
        with self._lock:
            self._values.discard(value)

    def contains_any(self, text: str) -> bool:
        with self._lock:
            values = tuple(self._values)
        return any(secret in text for secret in values)

    def __len__(self) -> int:
        with self._lock:
            return len(self._values)


def _key_is_denied(key: str) -> bool:
    lowered = key.lower()
    return any(fragment in lowered for fragment in DENY_KEY_FRAGMENTS)


def redact_fields(
    fields: Mapping[str, Scalar],
    *,
    secrets: SecretRegistry | None = None,
) -> dict[str, Scalar]:
    """Return a copy safe to serialise into a log line.

    Order matters: the key check runs first and is unconditional, so a denied
    key is redacted even when its value is empty or absent from the registry.
    """
    safe: dict[str, Scalar] = {}
    for key, value in fields.items():
        if _key_is_denied(key):
            safe[key] = REDACTED
            continue

        if isinstance(value, str):
            if secrets is not None and value and secrets.contains_any(value):
                safe[key] = REDACTED
                continue
            if len(value) > MAX_VALUE_LENGTH:
                safe[key] = value[:MAX_VALUE_LENGTH] + "...[truncated]"
                continue

        safe[key] = value
    return safe
