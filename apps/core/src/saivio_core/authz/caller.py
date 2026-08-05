"""Caller classes and their ceilings (ADR-002 section 4.1).

The shell declares the caller class on each request. That is trustworthy
exactly as far as the shell is: only the shell holds the credential, so an
outside party cannot forge the header. A compromised shell defeats this, which
is consistent with ADR-001 section 6.2 treating same-user compromise as out of
scope.
"""

from __future__ import annotations

from enum import Enum

from saivio_core.authz.capability import RiskTier

__all__ = ["CALLER_HEADER", "CallerClass", "ceiling_for", "parse_caller"]

#: Header the shell uses to declare which of its paths originated the request.
CALLER_HEADER = "x-saivio-caller"


class CallerClass(Enum):
    UI = "ui"
    VOICE = "voice"
    SCHEDULER = "scheduler"
    WORKFLOW = "workflow"
    #: Assigned when the header is absent or unrecognised.
    RESTRICTED = "restricted"


_CEILINGS: dict[CallerClass, RiskTier] = {
    # A person is present and can confirm on screen.
    CallerClass.UI: RiskTier.MUTATING,
    # Hardcoded. Audio injected through a speaker, a video, or a misheard
    # phrase must never become an authorisation channel (ADR-002 section 6).
    CallerClass.VOICE: RiskTier.READ_ONLY,
    # Runs with nobody present, so nothing that needs confirming.
    CallerClass.SCHEDULER: RiskTier.ACTIVE_SCAN,
    # Bounded further by the tier granted for the individual run.
    CallerClass.WORKFLOW: RiskTier.ACTIVE_SCAN,
    # Unknown callers get the least privilege that is still useful. Defaulting
    # to UI would be fail-open: it carries the highest ceiling.
    CallerClass.RESTRICTED: RiskTier.READ_ONLY,
}


def ceiling_for(caller: CallerClass) -> RiskTier:
    return _CEILINGS[caller]


def parse_caller(raw: str | None) -> CallerClass:
    """Map a header value to a caller class, falling back to RESTRICTED.

    An unrecognised value is not an error. A future shell may declare a class
    this build does not know, and the safe response is to grant it the lowest
    ceiling rather than to refuse outright or to guess upward.
    """
    if raw is None:
        return CallerClass.RESTRICTED
    try:
        caller = CallerClass(raw.strip().lower())
    except ValueError:
        return CallerClass.RESTRICTED
    # RESTRICTED is an internal fallback, not something a caller may claim -
    # though claiming it would only lower its own ceiling.
    return caller
