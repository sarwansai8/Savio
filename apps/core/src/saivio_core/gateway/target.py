"""Transport encoding for operation targets (closes N2).

The defect this module exists to fix
------------------------------------
``X-Saivio-Target`` carried a raw filesystem path, and header bytes were decoded
as latin-1. Every byte decodes as *something* in latin-1, so a UTF-8 path became
mojibake with no error anywhere::

    sent (utf-8)      b'C:/Users/sai/\\xe0\\xb2\\x95\\xe0\\xb2\\xa8...'
    decoded (latin-1) 'C:/Users/sai/à²\\x95à²¨...'
    round trips?      False

That corrupted value was what reached the audit log and what confirmations were
bound to - while ADR-003's own cross-platform fixture deliberately tests an
NFC-composed ``café`` and a Kannada string, because the audit log is *specified*
to carry Unicode targets. The transport could not.

It surfaced at ``file.hash`` because that is the first capability whose targets
are real paths. ``system.ping`` and ``system.confirm`` have no target worth
recording, so nothing had exercised it.

Why percent-encoding
--------------------
HTTP header values are bytes, and the only safe assumption about how an
intermediary or a client library treats them is "ASCII". Percent-encoded UTF-8
(RFC 3986) is ASCII on the wire, lossless, and - unlike base64 - still readable
in a log or an error message, which matters because a mis-encoded path is
something an operator has to be able to diagnose. This project has repeatedly
chosen the debuggable option.

Two rules make it a *boundary* concern rather than a convenience:

**Decoded exactly once, here.** Audit, confirmation, and the executor all see the
same decoded string. A second decode somewhere downstream would turn a literal
``%25`` in a filename into ``%``, which is a genuine path - decoding twice is how
a percent-encoding scheme becomes a vulnerability.

**Malformed input is refused, never repaired.** ``errors="strict"``: a truncated
escape or invalid UTF-8 means the caller is broken, and guessing produces a
target that differs from what the user looked at. A false rejection costs one
error message; a false repair audits an operation against the wrong file.

Stated limitation: encoding is mandatory, not optional
------------------------------------------------------
An ASCII path sent *unencoded* usually survives, because most paths are their own
percent-encoding. That is luck, not tolerance, and it fails silently for a real
class of filenames. Measured::

    'C:/plain/path.txt'   -> 'C:/plain/path.txt'   lossless
    'C:/50%.txt'          -> 'C:/50%.txt'          lossless
    'C:/100%20done.txt'   -> 'C:/100 done.txt'     LOSSY
    'C:/%zz.txt'          -> 'C:/%zz.txt'          lossless

A file genuinely named ``100%20done.txt`` is indistinguishable, after the fact,
from an encoded ``100 done.txt``. No decoder can tell those apart - the ambiguity
is inherent to sending an unencoded value through a decoder, which is why the
contract is that callers *always* call ``encode_target``. This cannot be enforced
by inspection here, so it is stated instead: a client that skips encoding is
wrong, and will be wrong in a way that only shows up on unusual filenames.

Every value above round-trips exactly when ``encode_target`` is used, including
NFC-composed ``café`` and Kannada text - verified in the tests.
"""

from __future__ import annotations

import unicodedata
from urllib.parse import quote, unquote

__all__ = [
    "TARGET_HEADER",
    "TargetEncodingError",
    "decode_target",
    "encode_target",
]

#: Header carrying the target of the requested operation, so a confirmation can
#: be bound to it and audit can record it. Absent for operations that act on
#: nothing in particular. The value is percent-encoded UTF-8 (see module
#: docstring); a raw path here is a defect in the caller.
TARGET_HEADER = b"x-saivio-target"

#: Bounded before decoding. Windows' extended-length limit is 32,767 characters,
#: which is ~98 KB once every character is percent-escaped; this ceiling accepts
#: any real path while refusing a header that exists to consume memory. It is a
#: policy bound, not a derived one - stated plainly rather than dressed up as a
#: calculation.
MAX_ENCODED_LENGTH = 8192


class TargetEncodingError(ValueError):
    """A target header could not be decoded and must not be guessed at."""


def encode_target(target: str) -> str:
    """Percent-encode a target for transport.

    ``safe=""`` deliberately escapes ``/`` and ``\\`` too. Leaving separators
    unescaped would read more nicely, but the value must survive any
    intermediary that thinks it is looking at a URL path, and a target is an
    opaque string to this layer - it is not this module's business which
    characters happen to be separators on the caller's platform.

    Provided so tests and the shell share one implementation with the decoder.
    Two implementations of an encoding eventually disagree, and the disagreement
    surfaces as a corrupted audit record - the same reasoning as ADR-003 §6.3's
    one-serialiser rule.
    """
    return quote(target, safe="", encoding="utf-8", errors="strict")


def decode_target(raw: bytes | None) -> str | None:
    """Decode a target header value, or ``None`` when absent.

    Raises ``TargetEncodingError`` for anything malformed. Callers turn that into
    a rejection; it must never fall back to the raw bytes, because that is the
    latin-1 behaviour this module replaced.
    """
    if raw is None:
        return None

    if len(raw) > MAX_ENCODED_LENGTH:
        raise TargetEncodingError(
            f"target header is {len(raw)} bytes; at most {MAX_ENCODED_LENGTH} are accepted"
        )

    # Header bytes must be ASCII. Anything else means the caller sent a raw
    # path instead of encoding it, and that is exactly the bug being fixed -
    # so it is reported rather than silently decoded as latin-1.
    try:
        ascii_value = raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise TargetEncodingError(
            "target header contains non-ASCII bytes; it must be percent-encoded UTF-8"
        ) from error

    try:
        decoded = unquote(ascii_value, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise TargetEncodingError("target header is not valid percent-encoded UTF-8") from error

    if not decoded.strip():
        raise TargetEncodingError("target header decodes to nothing")

    # NUL cannot appear in a path on any supported platform, and a NUL arriving
    # here means someone is attempting truncation: `safe.txt\x00.exe` reads as
    # one thing to a human and another to a C API underneath.
    if "\x00" in decoded:
        raise TargetEncodingError("target contains a NUL byte")

    # NFC to match `authz.confirmation.normalize_target`, so a confirmation
    # issued for a target compares equal to the same target presented again.
    # Two normalisation forms of one path would fail to match and refuse a
    # legitimate confirmation.
    normalized: str = unicodedata.normalize("NFC", decoded)
    return normalized
