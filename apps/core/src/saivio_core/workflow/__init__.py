"""Workflows: deterministic multi-capability answers to security questions.

No model. A workflow is a declared set of capabilities and a rule for combining
their verdicts. Natural language, when it arrives, selects a workflow; it does
not decide what one does.
"""

from .aggregate import assess
from .artifacts import ArtifactStore, WorkflowShapeError, stages
from .engine import evidence_of, run
from .executor import WorkflowExecutor
from .privilege import capability_for, privilege_of
from .registry import WORKFLOWS, route_for, workflow_for, workflows
from .types import Assessment, Risk, Step, StepOutcome, Workflow

__all__ = [
    "WORKFLOWS",
    "ArtifactStore",
    "Assessment",
    "Risk",
    "Step",
    "StepOutcome",
    "Workflow",
    "WorkflowExecutor",
    "WorkflowShapeError",
    "assess",
    "capability_for",
    "evidence_of",
    "privilege_of",
    "route_for",
    "run",
    "stages",
    "workflow_for",
    "workflows",
]
