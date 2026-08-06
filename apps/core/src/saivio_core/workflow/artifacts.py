"""Artifacts: what steps pass to each other, and how that orders them.

A workflow used to dispatch every step against the same target. ``dns.resolve``
broke that: ``ip.reputation`` needs an address that only exists *after* DNS has
answered. Rather than letting one capability call another - which would couple
them permanently and make the call graph a property of the code - steps read and
write a shared store of typed facts.

**Artifacts carry data. They never select steps.**

That sentence is the security boundary. The obvious next move is a resolver:
"need ``dns.ipv4``, find its producer, run it". That is a planner, and it would
quietly break the guarantee that a workflow's privilege is ``max`` over its
declared steps - a workflow authorised as ACTIVE_SCAN could pull in a MUTATING
producer that its disclosure never mentioned, and the derived-privilege test
would still pass because it only reads declarations.

So ``consumes``/``produces`` are used for exactly two things:

* **ordering** declared steps into stages, so a consumer runs after its producer;
* **refusing** declarations that cannot work - cycles, and consumers whose
  artifact nothing in the workflow produces.

Both happen at declaration time, which is where a workflow's shape should be
decided. Nothing is ever added to a workflow at runtime.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

__all__ = ["ArtifactStore", "WorkflowShapeError", "stages"]


class WorkflowShapeError(Exception):
    """A workflow whose steps cannot be ordered. Raised at declaration."""


@dataclass(slots=True)
class ArtifactStore:
    """Typed facts produced by steps, keyed by artifact name.

    Structured, not flattened. Evidence is scalars-only because it reaches logs
    and responses, but an artifact is consumed by code - joining a list of
    addresses into ``"1.2.3.4 | 5.6.7.8"`` only to have the next capability split
    it again introduces a parse step that can disagree with the producer.

    Mutable by design and confined to one workflow run: each run gets its own
    store, so there is no cross-request state to leak between users' requests.
    """

    _values: dict[str, Any] = field(default_factory=dict)

    def put(self, name: str, value: Any) -> None:
        """Record an artifact. A second write to the same name is refused.

        Overwriting would make the result depend on which of two concurrent
        steps finished last, which is exactly the nondeterminism the declaration
        ordering exists to remove.
        """
        if name in self._values:
            raise WorkflowShapeError(f"Artifact {name!r} was produced twice in one run.")
        self._values[name] = value

    def get(self, name: str, default: Any = None) -> Any:
        return self._values.get(name, default)

    def has(self, name: str) -> bool:
        return name in self._values

    @property
    def names(self) -> frozenset[str]:
        return frozenset(self._values)

    def snapshot(self) -> Mapping[str, Any]:
        """A read-only view, for tests and for the engine's own assertions."""
        return dict(self._values)


def stages(steps: Sequence[Any]) -> tuple[tuple[Any, ...], ...]:
    """Order declared steps into stages that may each run concurrently.

    Every step in a stage depends only on artifacts produced by earlier stages,
    so the engine keeps its parallelism: stage members still run together, and
    only the stages themselves are sequential.

    Refuses rather than guesses:

    * a cycle - two steps each waiting on the other - raises, because the
      alternative is an engine that deadlocks or silently drops a step;
    * a step consuming an artifact **no declared step produces** raises, because
      resolving it at runtime would mean adding an undeclared capability, which
      is the privilege hole this module exists to avoid.
    """
    produced_by: dict[str, str] = {}
    for step in steps:
        for artifact in getattr(step, "produces", frozenset()):
            if artifact in produced_by:
                raise WorkflowShapeError(
                    f"Artifact {artifact!r} is produced by both "
                    f"{produced_by[artifact]!r} and {step.capability_id!r}; "
                    "a workflow must not have two producers for one artifact."
                )
            produced_by[artifact] = step.capability_id

    for step in steps:
        for artifact in getattr(step, "consumes", frozenset()):
            if artifact not in produced_by:
                raise WorkflowShapeError(
                    f"{step.capability_id!r} consumes {artifact!r}, which no declared "
                    "step produces. Declare the producer - the engine will not add one."
                )

    remaining = list(steps)
    satisfied: set[str] = set()
    ordered: list[tuple[Any, ...]] = []

    while remaining:
        ready = tuple(
            step for step in remaining if set(getattr(step, "consumes", frozenset())) <= satisfied
        )
        if not ready:
            stuck = sorted(step.capability_id for step in remaining)
            raise WorkflowShapeError(
                f"These steps cannot be ordered - each waits on another: {stuck}."
            )
        ordered.append(ready)
        for step in ready:
            satisfied |= set(getattr(step, "produces", frozenset()))
        remaining = [step for step in remaining if step not in ready]

    return tuple(ordered)
