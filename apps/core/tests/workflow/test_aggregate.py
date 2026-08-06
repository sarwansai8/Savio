"""Aggregation, where R1 either holds or quietly does not.

The load-bearing test in this file is ``test_a_failed_source_can_never_produce_clean``.
Every other test supports it. If aggregation ever reports CLEAN while a source
was unreachable, Saivio tells a user a site is safe on the strength of fewer
sources than it claims - and the user cannot tell that from a real clean.
"""

from __future__ import annotations

import pytest

from saivio_core.capabilities.adapter import Verdict
from saivio_core.execution import ExecutionStatus
from saivio_core.workflow import Risk, StepOutcome, assess

WORKFLOW = "url.safety"


def _ok(name: str, verdict: str | None) -> StepOutcome:
    return StepOutcome(name, ExecutionStatus.SUCCEEDED, verdict=verdict)


def _broken(name: str, status: ExecutionStatus, detail: str = "no_api_key") -> StepOutcome:
    return StepOutcome(name, status, detail=detail)


# --- R1: a failed operation is inconclusive, never clean -------------------


@pytest.mark.parametrize(
    "status",
    [ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT, ExecutionStatus.UNAVAILABLE],
)
def test_a_failed_source_can_never_produce_clean(status: ExecutionStatus) -> None:
    """The whole point. Two sources say nothing is wrong, one never answered.

    Majority logic reports CLEAN here, and that is the dangerous answer: the user
    would be told the site is safe by three sources when only two looked.
    """
    outcomes = [
        _ok("a", Verdict.CLEAN),
        _ok("b", Verdict.CLEAN),
        _broken("c", status),
    ]
    assessment = assess(WORKFLOW, outcomes)
    assert assessment.risk is Risk.INCONCLUSIVE
    assert assessment.reason == "not_all_sources_answered"


def test_a_detection_survives_a_broken_sibling() -> None:
    """Above R1 in precedence: a source being down cannot un-detect malware."""
    assessment = assess(
        WORKFLOW,
        [_ok("a", Verdict.MALICIOUS), _broken("b", ExecutionStatus.UNAVAILABLE)],
    )
    assert assessment.risk is Risk.MALICIOUS


def test_suspicious_also_survives_a_broken_sibling() -> None:
    assessment = assess(
        WORKFLOW,
        [_ok("a", Verdict.SUSPICIOUS), _broken("b", ExecutionStatus.FAILED)],
    )
    assert assessment.risk is Risk.SUSPICIOUS


def test_malicious_outranks_clean() -> None:
    """One source saying malicious is not outvoted by two saying clean.

    Reputation feeds disagree constantly; the one that has seen the sample is
    more informative than two that have not.
    """
    assessment = assess(
        WORKFLOW,
        [_ok("a", Verdict.CLEAN), _ok("b", Verdict.CLEAN), _ok("c", Verdict.MALICIOUS)],
    )
    assert assessment.risk is Risk.MALICIOUS


def test_malicious_outranks_suspicious() -> None:
    assessment = assess(WORKFLOW, [_ok("a", Verdict.SUSPICIOUS), _ok("b", Verdict.MALICIOUS)])
    assert assessment.risk is Risk.MALICIOUS


# --- unknown is not safe ---------------------------------------------------


def test_all_sources_unknown_is_inconclusive_not_clean() -> None:
    """ "Nobody has reported this" is not "we checked and it is fine".

    A phishing domain registered an hour ago is unknown to every feed, which is
    exactly when a user is most likely to be looking at one.
    """
    assessment = assess(WORKFLOW, [_ok("a", Verdict.UNKNOWN), _ok("b", Verdict.UNKNOWN)])
    assert assessment.risk is Risk.INCONCLUSIVE
    assert assessment.reason == "no_source_had_information"


def test_one_clean_among_unknowns_is_clean() -> None:
    """A source that actively checked outweighs sources that had no record."""
    assessment = assess(WORKFLOW, [_ok("a", Verdict.UNKNOWN), _ok("b", Verdict.CLEAN)])
    assert assessment.risk is Risk.CLEAN


def test_a_completed_step_with_no_verdict_still_counts_as_answering() -> None:
    """Succeeding without an opinion is not a failure - it must not trip R1."""
    assessment = assess(WORKFLOW, [_ok("a", Verdict.CLEAN), _ok("b", None)])
    assert assessment.risk is Risk.CLEAN
    assert assessment.completed == 2
    assert assessment.reporting == 1, "a step with no verdict must not inflate reporting"


# --- properties ------------------------------------------------------------


def test_clean_requires_every_source() -> None:
    assessment = assess(WORKFLOW, [_ok("a", Verdict.CLEAN), _ok("b", Verdict.CLEAN)])
    assert assessment.risk is Risk.CLEAN
    assert assessment.trustworthy


def test_an_incomplete_assessment_is_not_trustworthy() -> None:
    assessment = assess(WORKFLOW, [_ok("a", Verdict.CLEAN), _broken("b", ExecutionStatus.FAILED)])
    assert not assessment.trustworthy


def test_the_result_does_not_depend_on_step_order() -> None:
    """Aggregation is a reduction, and a reduction that depends on ordering would
    make two identical runs disagree when providers respond at different speeds."""
    outcomes = [
        _ok("a", Verdict.CLEAN),
        _ok("b", Verdict.MALICIOUS),
        _broken("c", ExecutionStatus.TIMED_OUT),
    ]
    first = assess(WORKFLOW, outcomes)
    second = assess(WORKFLOW, list(reversed(outcomes)))
    assert first.risk is second.risk
    assert first.reason == second.reason


def test_counts_never_exceed_the_number_of_steps() -> None:
    assessment = assess(WORKFLOW, [_ok("a", Verdict.CLEAN), _broken("b", ExecutionStatus.FAILED)])
    assert assessment.total == 2
    assert assessment.completed == 1
    assert assessment.reporting == 1


def test_there_is_no_numeric_score() -> None:
    """Two categorical verdicts cannot honestly become a percentage.

    Asserted so nobody adds ``score: float`` later: it would have to be invented,
    and an invented number is the one thing a user would trust most.
    """
    assessment = assess(WORKFLOW, [_ok("a", Verdict.CLEAN)])
    fields = set(type(assessment).__dataclass_fields__)
    for forbidden in ("score", "confidence", "percentage", "probability"):
        assert forbidden not in fields


def test_assessing_nothing_is_a_programming_error() -> None:
    """An empty workflow cannot produce an honest answer, so it raises rather
    than returning INCONCLUSIVE - the caller has a bug, not a bad target."""
    with pytest.raises(ValueError):
        assess(WORKFLOW, [])
