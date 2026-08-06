"""Correlation identifiers.

One identifier per request, created once at the boundary and never regenerated.
It is what turns "something failed" into "this failed, here, after these three
other things" - and it must exist before a planner does, because retrofitting it
means every layer already built has to be revisited.

Generation is confined to this module
--------------------------------------
``tests/test_architecture.py`` fails the build if any package outside
``execution.correlation`` calls ``uuid.uuid4()``. A capability that minted its own
identifier would produce a second value for one request, and the two would
disagree in exactly the logs someone is reading to find out what happened.

Why v4 rather than v7
---------------------
UUIDv7 is time-ordered, which is genuinely better here - correlation IDs are
usually read in time order, and a sortable identifier makes a log grep cheaper.
``uuid.uuid7`` does not exist before Python 3.14, and this project's floor is
3.10 (enforced by CI). Hand-rolling the v7 layout was considered and rejected: a
bespoke identifier format is a thing to get subtly wrong for a benefit that is
convenience, not correctness.

Recorded as a migration, not a preference: when the floor reaches 3.14, swap
``uuid4`` for ``uuid7`` here and nothing else changes, because nothing else
generates one.

A tracing identifier, and nothing else
---------------------------------------
Ratified by Sai, 2026-08-06 (ADR-003 v4 proposal, open question 1). Because a
caller may supply this value, two requests can deliberately carry the same one.
It is therefore never:

* a unique security identifier,
* an audit identity,
* an authorization token,
* a primary or deduplication key in storage or analytics.

Authorization is decided from ``CallerClass`` and the capability's tier, never
from this value. Where uniqueness is genuinely required, generate an internal
immutable identifier that no caller can influence - the audit chain's
``sequence`` already does this within a chain.

The failure this prevents is a quiet one: code that groups or deduplicates by
correlation ID looks correct in every test, because tests do not supply colliding
headers. An attacker would.

An inbound identifier is caller-supplied data
----------------------------------------------
The shell is authenticated by the time we read this header, so accepting its
value is reasonable. But the value reaches the journal, and eventually the audit
log, and *anything that reaches a log is log-injection material* (R8). A
correlation ID containing a newline could forge a second log line.

So an inbound value must parse as a UUID and nothing else. Anything that does not
is replaced with a fresh one rather than refused: the request is otherwise valid,
and failing it would turn a malformed trace header into an outage. The
substitution is recorded in telemetry so it is visible rather than silent.
"""

from __future__ import annotations

import uuid
from typing import NewType

__all__ = [
    "CORRELATION_HEADER",
    "CorrelationId",
    "generate_correlation_id",
    "parse_correlation_id",
]

#: Inbound and outbound header. Lowercase because ASGI gives header names in
#: lowercase and comparing anything else is a bug waiting for a proxy that
#: normalises differently.
CORRELATION_HEADER = b"x-correlation-id"

#: Distinct from ``str`` so a function taking one cannot be handed a capability
#: id or a target by mistake. ``NewType`` costs nothing at runtime.
CorrelationId = NewType("CorrelationId", str)


def generate_correlation_id() -> CorrelationId:
    """Mint a new identifier.

    The only place in the codebase that creates one, enforced by an architecture
    test. See the module docstring for why v4 and not v7.
    """
    return CorrelationId(str(uuid.uuid4()))


def parse_correlation_id(raw: bytes | None) -> tuple[CorrelationId, bool]:
    """Return ``(identifier, was_supplied)`` for an inbound header value.

    ``was_supplied`` is ``False`` when the caller sent nothing usable and we
    generated one. Callers surface that in telemetry: a client that believes it
    is propagating a trace, while every request gets a fresh identifier, is a
    silent failure that would otherwise take a long afternoon to find.

    Normalised to canonical lowercase-hyphenated form, so ``ABC-...`` and
    ``abc-...`` are one identifier rather than two adjacent entries in a log.
    """
    if raw is None:
        return generate_correlation_id(), False

    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        # Non-ASCII in a header that reaches a log. Not a value we echo back.
        return generate_correlation_id(), False

    try:
        # `UUID` accepts braces, urn: prefixes and stray hyphens; `str()` of the
        # result is the canonical form, so this both validates and normalises.
        # Anything containing a newline, a quote, or a control character fails
        # here, which is the log-injection guard.
        parsed = uuid.UUID(text.strip())
    except (ValueError, AttributeError):
        return generate_correlation_id(), False

    return CorrelationId(str(parsed)), True
