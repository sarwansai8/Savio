"""Combining step outcomes into one assessment.

This module is where R1 either holds or quietly does not: **a failed operation is
inconclusive, never clean.**

The tempting implementation counts verdicts and takes the majority. It is wrong
in a specific, dangerous way: if two of three sources are unreachable and the
third says "clean", majority logic reports clean, and the user is told a site is
safe on the strength of one source while two were silently skipped. The user
cannot tell that from a genuine three-source clean. That is the failure this
whole project's error taxonomy exists to prevent, arriving at the last step.

So the precedence is fixed and ordered, not weighted:

1. **Any MALICIOUS wins.** A detection is actionable regardless of what else
   failed - a broken source cannot un-detect malware.
2. **Any SUSPICIOUS next**, for the same reason.
3. **Any step that did not complete makes the whole thing INCONCLUSIVE** (R1).
   This sits *below* detections and *above* clean, which is the entire point.
4. **CLEAN** requires every step to have completed and at least one to have
   said so.
5. **Everything else is INCONCLUSIVE** - notably "all sources completed and none
   had ever heard of this target", which is not the same as safe.

Rule 5 is worth its own sentence. ``Verdict.UNKNOWN`` means "nobody has reported
this", and a brand-new phishing domain is unknown to every feed for its first
hours - precisely when a user is most likely to be looking at one.
"""

from __future__ import annotations

from collections.abc import Iterable

from saivio_core.capabilities.adapter import Verdict

from .types import Assessment, Risk, StepOutcome

__all__ = ["assess"]

#: Reason categories. Short and closed, because this value reaches responses and
#: telemetry, where free text would be an R8 violation.
REASON_DETECTED = "source_reported_malicious"
REASON_SUSPICIOUS = "source_reported_suspicious"
REASON_INCOMPLETE = "not_all_sources_answered"
REASON_NO_REPORTS = "no_source_had_information"
REASON_ALL_CLEAN = "all_sources_answered_clean"


def assess(workflow_id: str, outcomes: Iterable[StepOutcome]) -> Assessment:
    """Reduce step outcomes to one assessment. Order-independent and total."""
    collected = tuple(outcomes)
    if not collected:
        raise ValueError(f"Cannot assess workflow {workflow_id!r} with no outcomes.")

    verdicts = {outcome.verdict for outcome in collected if outcome.verdict is not None}
    everyone_answered = all(outcome.completed for outcome in collected)

    if Verdict.MALICIOUS in verdicts:
        risk, reason = Risk.MALICIOUS, REASON_DETECTED
    elif Verdict.SUSPICIOUS in verdicts:
        risk, reason = Risk.SUSPICIOUS, REASON_SUSPICIOUS
    elif not everyone_answered:
        # R1. Deliberately below the two detection branches and above CLEAN.
        risk, reason = Risk.INCONCLUSIVE, REASON_INCOMPLETE
    elif Verdict.CLEAN in verdicts:
        risk, reason = Risk.CLEAN, REASON_ALL_CLEAN
    else:
        # Everything completed, nothing had an opinion. Not safe - unheard of.
        risk, reason = Risk.INCONCLUSIVE, REASON_NO_REPORTS

    return Assessment(
        workflow_id=workflow_id,
        risk=risk,
        outcomes=collected,
        reason=reason,
    )
