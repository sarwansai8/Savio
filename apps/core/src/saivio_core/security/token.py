"""Session token: generation, loading, and constant-time validation.

Implements ADR-001 section 5.1 (credential) and the authentication half of
section 5.3 (per-request checks). Transport-free by design - the boundary's
authentication decision is decided here and merely *applied* by middleware.

Token lifecycle (R2)
--------------------
1. **Generation** - the shell mints the token from an OS CSPRNG at spawn
   (ADR-001 section 5.1). ``generate_token`` here is the same construction, used
   by the development runner and tests; production never lets the sidecar mint
   its own credential, because a process that can authorise itself is not
   authenticated by anything.
2. **Transport** - passed to the sidecar through the environment only. Never
   argv, which is visible in process listings. Never a file, which would be a
   secret at rest.
3. **Loading** - ``load_token`` reads and validates it exactly once, at startup,
   before any listening socket exists (ADR-001 section 5.2).
4. **Validation** - format and entropy checked at load; value compared in
   constant time on every request thereafter.
5. **Destruction** - the variable is removed from the process environment
   immediately after loading, and never passed to a child process. See
   ``saivio_core.security.environment``.

   *Known limitation:* Python strings are immutable and are not securely
   zeroed. The in-memory copy persists until garbage collection and may appear
   in a core dump. This is accepted: an attacker able to read our process
   memory is out of scope by ADR-001 section 6.2, since they can equally attach
   a debugger.

Design notes
------------
``SessionToken`` exposes no accessor for the secret. The sidecar only ever
needs to answer "does this presented value match?", never "what is the value?".
Omitting the getter removes a whole class of accidental disclosure rather than
relying on reviewers to notice it.

``__repr__`` and ``__str__`` are redacted so the token cannot reach a log line,
an f-string, or a traceback frame by accident. That makes test A8 a property of
the type instead of a discipline nobody sustains.
"""

from __future__ import annotations

import hmac
import math
import secrets
import string
from collections.abc import Mapping
from typing import Protocol

__all__ = [
    "SecretSink",
    "SecurityBootstrapError",
    "SessionToken",
    "TokenFormatError",
    "TokenMissingError",
    "TokenWeakError",
    "generate_token",
    "load_token",
]


class SecretSink(Protocol):
    """Something that can be told a value must never be logged.

    Structural, so this module does not import the observability package: a
    security primitive should not depend on the logging layer, and inverting
    that would make the token type harder to test than the logger.
    """

    def register(self, value: str, /) -> None: ...


#: Environment variable carrying the per-launch credential. The shell sets it
#: at spawn; ``saivio_core.security.environment`` removes it from the process
#: environment immediately after loading, and never passes it to a child.
TOKEN_ENV_VAR = "SAIVIO_TOKEN"  # noqa: S105 - variable *name*, not a secret


# --- Encoding contract between shell and sidecar (R1) ----------------------
#
# The sidecar treats the token as an opaque string and does not assume any
# particular serialisation. What it requires is a *format contract*, so that
# the entropy floor can be derived rather than guessed:
#
#   * characters are drawn from TOKEN_ALPHABET below (64 symbols, the URL-safe
#     set), so the token needs no encoding in an HTTP header and cannot carry
#     control characters, whitespace, or delimiters;
#   * the value carries at least REQUIRED_ENTROPY_BITS of entropy.
#
# The minimum length is then computed from those two facts. A shell emitting
# hexadecimal (4 bits per character) satisfies the alphabet but would need to
# be longer; because the length floor is derived from the *alphabet in use*
# rather than from base64, changing the encoding changes the floor
# automatically instead of silently weakening it.

#: Permitted characters. The URL-safe alphabet: unreserved in a header value,
#: unambiguous in a log line, and free of whitespace and control characters.
TOKEN_ALPHABET = frozenset(string.ascii_letters + string.digits + "-_")

#: Entropy the credential must carry. 256 bits matches the generator below and
#: is far beyond brute force over a loopback socket.
REQUIRED_ENTROPY_BITS = 256

#: Bits carried per character by TOKEN_ALPHABET (6.0 for 64 symbols).
BITS_PER_CHARACTER = math.log2(len(TOKEN_ALPHABET))

#: Derived, not assumed: 43 characters for a 64-symbol alphabet at 256 bits.
MIN_TOKEN_LENGTH = math.ceil(REQUIRED_ENTROPY_BITS / BITS_PER_CHARACTER)

#: Upper bound. A credential far longer than the generator produces indicates a
#: confused caller, and an unbounded value is an unbounded comparison.
MAX_TOKEN_LENGTH = 512

#: Bytes of entropy requested from the OS CSPRNG when we generate a token.
TOKEN_ENTROPY_BYTES = 32


class SecurityBootstrapError(Exception):
    """The security boundary cannot be established.

    Callers must not catch this to continue in a degraded mode. There is no
    anonymous mode to fall back to (ADR-001 section 5.2); the process exits.
    """


class TokenMissingError(SecurityBootstrapError):
    """No credential was supplied, or it was empty."""


class TokenWeakError(SecurityBootstrapError):
    """A credential was supplied but does not meet the entropy floor."""


class TokenFormatError(SecurityBootstrapError):
    """A credential violates the encoding contract (see module docstring)."""


class SessionToken:
    """A per-launch credential that can be verified but never read back."""

    __slots__ = ("_secret", "_secret_bytes")

    def __init__(self, secret: str) -> None:
        if not secret:
            raise TokenMissingError("Session token is empty.")
        if len(secret) > MAX_TOKEN_LENGTH:
            raise TokenFormatError(
                f"Session token is {len(secret)} characters; "
                f"at most {MAX_TOKEN_LENGTH} are permitted."
            )
        # Format before entropy: a value containing a NUL, a Unicode space, or
        # a lone surrogate is malformed regardless of how long it is, and
        # reporting "too short" for it would be misleading.
        illegal = set(secret) - TOKEN_ALPHABET
        if illegal:
            raise TokenFormatError(
                f"Session token contains {len(illegal)} character(s) outside "
                "the permitted alphabet."
            )
        if len(secret) < MIN_TOKEN_LENGTH:
            raise TokenWeakError(
                f"Session token is {len(secret)} characters, carrying about "
                f"{len(secret) * BITS_PER_CHARACTER:.0f} bits; "
                f"{REQUIRED_ENTROPY_BITS} bits ({MIN_TOKEN_LENGTH} characters) "
                "are required."
            )
        self._secret = secret
        # Compared as bytes: hmac.compare_digest raises TypeError when given a
        # str containing non-ASCII characters, so a request carrying a
        # non-ASCII Authorization header would crash the boundary instead of
        # being rejected by it. The secret itself is ASCII by the alphabet
        # check above; only the presented value can be arbitrary.
        self._secret_bytes = secret.encode("ascii")

    def verify(self, presented: object) -> bool:
        """Return whether ``presented`` matches, in constant time.

        Non-string input returns ``False`` rather than raising: this is called
        with whatever arrived over the wire, and a malformed header is an
        authentication failure, not a server error. That check is on *type*,
        not on content, so it cannot leak anything about the secret.

        Every string - correct, wrong, or empty - reaches
        ``hmac.compare_digest``. There is deliberately no content-dependent
        early return and no ``==`` fallback anywhere on this path (R4).
        ``compare_digest`` does not short-circuit on the first differing byte.

        Timing analysis across a loopback ASGI stack against a 256-bit secret
        is not a practical attack, so this is cheap insurance rather than a
        load-bearing defence (ADR-001 section 8).
        """
        if not isinstance(presented, str):
            return False
        try:
            presented_bytes = presented.encode("utf-8")
        except UnicodeEncodeError:
            # Lone surrogates cannot be encoded. Malformed input is an
            # authentication failure, never an exception out of the boundary.
            return False
        return hmac.compare_digest(self._secret_bytes, presented_bytes)

    def protect_in(self, sink: SecretSink) -> None:
        """Tell ``sink`` that this secret must never appear in a log line.

        Push, not pull. The obvious alternative - a ``reveal()`` accessor the
        caller passes to the registry - would reintroduce exactly the getter
        this class exists without, and a getter added "only for logging" is
        available to every other call site forever. Here the secret's single
        outbound path terminates in something that can only be told to hide it.

        Redaction is therefore a property of the token's construction rather
        than of anyone remembering to redact at the call site (R8).
        """
        sink.register(self._secret)

    def __repr__(self) -> str:
        return "<SessionToken redacted>"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        """Equality is not defined for credentials.

        Comparing tokens with ``==`` would be a non-constant-time check that
        looks correct. ``verify`` is the only supported comparison.
        """
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]


def generate_token() -> str:
    """Return a fresh credential from the OS CSPRNG.

    Used by the development runner and tests. In production the shell mints the
    token (ADR-001 section 5.1) so that the sidecar never possesses the means
    to authorise itself.
    """
    return secrets.token_urlsafe(TOKEN_ENTROPY_BYTES)


def load_token(env: Mapping[str, str]) -> SessionToken:
    """Load and validate the credential from an environment mapping.

    The mapping is passed in rather than read from ``os.environ`` so this stays
    a pure function: it is the single decision point for "may this process
    serve at all", and it must be testable without mutating global state.

    A value with surrounding whitespace is refused rather than stripped. A
    stray newline means the spawning code is wrong, and silently repairing it
    would hide that defect until it surfaced as an authentication mismatch.
    """
    raw = env.get(TOKEN_ENV_VAR)
    if raw is None or not raw:
        raise TokenMissingError(
            f"{TOKEN_ENV_VAR} is not set. The sidecar has no anonymous mode and cannot start."
        )
    if raw != raw.strip():
        raise TokenMissingError(
            f"{TOKEN_ENV_VAR} has leading or trailing whitespace, which "
            "indicates a defect in the spawning process."
        )
    return SessionToken(raw)
