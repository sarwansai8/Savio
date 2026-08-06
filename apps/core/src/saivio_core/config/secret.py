"""Configuration secrets that resist accidental disclosure.

Different from ``SessionToken`` on purpose
------------------------------------------
``SessionToken`` has no accessor at all: the sidecar only ever needs to answer
"does this presented value match?", so omitting the getter removes a whole class
of mistakes. A vendor API key is the opposite - its entire purpose is to be
*sent*, in an ``Authorization`` header. A no-getter design is not available.

So this type takes the next best position: reading the value is possible but
never accidental. ``__repr__``, ``__str__``, and ``__format__`` are all redacted,
so a secret cannot reach a log line, an f-string, a traceback frame, or a
``%``-format by accident. Getting the real value requires calling
``reveal_for_request()`` - deliberately long, deliberately greppable, and named
so that a reviewer seeing it outside an outbound request knows to ask why.

``__eq__`` returns ``NotImplemented`` and ``__hash__`` is ``None`` for the same
reason as ``SessionToken``: ``==`` on a credential is a non-constant-time
comparison that looks correct, and hashability invites use as a dict key, which
invites logging the key.
"""

from __future__ import annotations

import hmac

__all__ = ["REDACTED_SECRET", "Secret"]

# Suppressed on the constant, not the rule: this is the placeholder that
# *replaces* a secret, so S105 firing here is the linter working correctly on the
# wrong string. (The explanation cannot begin with the directive word, or ruff
# parses the comment itself as a blanket suppression - found by the gate.)
REDACTED_SECRET = "<redacted secret>"  # noqa: S105


class Secret:
    """A configuration value that must not appear in output.

    Holds the value. The protection is against *accident*, not against an
    attacker who already runs code in this process - that attacker is out of
    scope by ADR-001 §6.2, since they can equally attach a debugger.
    """

    __slots__ = ("_name", "_value")

    def __init__(self, value: str, *, name: str = "secret") -> None:
        if not isinstance(value, str):
            raise TypeError(f"{name} must be a string, not {type(value).__name__}")
        if not value:
            raise ValueError(f"{name} is empty; a blank credential is a configuration error")
        self._value = value
        self._name = name

    @property
    def name(self) -> str:
        """The setting's name. Safe to log - it identifies, it does not disclose."""
        return self._name

    def reveal_for_request(self) -> str:
        """The real value, for putting into an outbound request.

        Named at length on purpose. ``secret.value`` would read as innocuous at
        every call site; this one reads as a decision, and ``grep -r
        reveal_for_request`` enumerates every place a credential escapes.
        """
        return self._value

    def protect_in(self, sink: object) -> None:
        """Register with a ``SecretRegistry`` so the value is redacted from logs.

        Structurally typed rather than importing ``observability``: configuration
        should not depend on the logging layer. Mirrors
        ``SessionToken.protect_in``.
        """
        register = getattr(sink, "register", None)
        if callable(register):
            register(self._value)

    def matches(self, presented: str) -> bool:
        """Constant-time comparison, for the rare case one is checked rather than sent."""
        if not isinstance(presented, str):
            return False
        try:
            return hmac.compare_digest(self._value.encode("utf-8"), presented.encode("utf-8"))
        except UnicodeEncodeError:
            return False

    def __repr__(self) -> str:
        return f"<Secret {self._name} {REDACTED_SECRET}>"

    __str__ = __repr__

    def __format__(self, _spec: str) -> str:
        # Without this, f"{secret:>20}" bypasses __str__ on some paths.
        return self.__repr__()

    def __eq__(self, other: object) -> bool:
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]
