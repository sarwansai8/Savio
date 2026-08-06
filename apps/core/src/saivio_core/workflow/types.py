"""What a workflow is, and what running one produces.

A workflow is **declared data**, not code: a question a user might ask, and the
capabilities that answer it. The same reasoning as ``capabilities/registry.py`` -
if a workflow were a function, adding one would mean editing the engine, and the
engine would slowly accumulate knowledge of specific security questions.

No model is involved at this layer. "Is this URL safe?" maps to a fixed set of
steps, and that mapping is a table. A language model, when one exists, chooses
*which* workflow to run; it does not decide what a workflow does. Keeping that
boundary means the security logic stays testable, deterministic and reviewable
even after natural language is added in front of it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from saivio_core.execution import ExecutionStatus

__all__ = [
    "Assessment",
    "Risk",
    "Step",
    "StepOutcome",
    "Workflow",
]


@dataclass(frozen=True, slots=True)
class Step:
    """One capability invocation within a workflow.

    ``consumes`` and ``produces`` name artifacts, and are used only to *order*
    declared steps and to refuse impossible declarations. They never cause a
    capability to be added to a workflow: see ``artifacts.py`` for why that
    distinction is a security boundary rather than a style choice.

    There is deliberately no ``optional`` flag. A step marked optional would be a
    trapdoor around R1: its failure would stop making the assessment
    inconclusive, and the first time an API key expired the system would start
    answering "clean" with one fewer source. If a step is not worth blocking on,
    it does not belong in a safety workflow.
    """

    capability_id: str
    #: Artifacts this step needs before it can run.
    consumes: frozenset[str] = frozenset()
    #: Artifacts this step contributes for later steps.
    produces: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class Workflow:
    """A question, and the capabilities that answer it."""

    id: str
    #: The user-facing question. Also what a future planner matches against.
    question: str
    steps: tuple[Step, ...]

    def __post_init__(self) -> None:
        if not self.steps:
            raise ValueError(f"Workflow {self.id!r} declares no steps.")
        seen = [step.capability_id for step in self.steps]
        if len(set(seen)) != len(seen):
            raise ValueError(f"Workflow {self.id!r} repeats a capability: {seen}")
        # Ordering is validated at declaration, so a workflow that cannot run is
        # a startup failure rather than a runtime one on a path nobody exercised.
        from .artifacts import stages

        stages(self.steps)

    @property
    def stages(self) -> tuple[tuple[Step, ...], ...]:
        """Steps grouped into concurrently-runnable stages."""
        from .artifacts import stages as _stages

        return _stages(self.steps)


@dataclass(frozen=True, slots=True)
class StepOutcome:
    """What one step produced.

    ``verdict`` is present only when the step both completed *and* reported one.
    A step can succeed without a verdict - a capability may return data that is
    not an opinion - and that is distinct from failing.
    """

    capability_id: str
    status: ExecutionStatus
    verdict: str | None = None
    detail: str | None = None
    #: Wall-clock time this step took. Present for failures too - "the timeout
    #: source took 15s" is the most useful number in a slow workflow, and
    #: recording it only on success would hide exactly that case.
    duration_ms: float = 0.0
    #: Which stage ran it. Makes the timeline show concurrency: two steps with
    #: the same stage ran together, and their durations overlap rather than sum.
    stage: int = 0

    @property
    def completed(self) -> bool:
        return self.status is ExecutionStatus.SUCCEEDED


class Risk(Enum):
    """The assessment a workflow produces.

    Four values, matching ``Verdict``, plus the one a single provider cannot
    express: ``INCONCLUSIVE`` means the system does not know, and says so.

    There is no numeric score. Two categorical verdicts cannot be combined into
    "73% risk" without inventing precision that neither source provided - the
    same reason ``NO_CONFIDENCE`` exists in the provider adapter. What a caller
    gets instead is the category plus the counts behind it, which is honest and
    is what a user acts on anyway.
    """

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class Assessment:
    """The answer, with the evidence that produced it."""

    workflow_id: str
    risk: Risk
    outcomes: tuple[StepOutcome, ...]
    #: Why this risk value, as a short category - never free text, because this
    #: reaches telemetry and responses (R8).
    reason: str

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def completed(self) -> int:
        """Steps that ran to completion, whatever they concluded."""
        return sum(1 for outcome in self.outcomes if outcome.completed)

    @property
    def reporting(self) -> int:
        """Steps that expressed an opinion. Never inflated by failures."""
        return sum(1 for outcome in self.outcomes if outcome.verdict is not None)

    @property
    def trustworthy(self) -> bool:
        """Whether every declared source actually answered.

        A caller rendering a CLEAN result should say so differently when this is
        false - though ``assess`` already refuses to return CLEAN in that case.
        """
        return self.completed == self.total
