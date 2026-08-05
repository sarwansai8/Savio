"""The capability contract, and the single place capabilities are registered.

This is the executable form of the Capability Quality Standard. The alternative -
a checklist in a document - gets followed for three capabilities and then not,
which is the same reason this project has ``validate_complete()`` failing startup
for an undeclared route instead of a code-review convention about declaring them.

A ``CapabilityContract`` is one row: what the capability is, what implements it,
where it is reachable, how long it gets, and what its evidence looks like.
``CONTRACTS`` is the whole list. Two consequences follow, and they are the point:

* **Adding a capability means adding a row.** Registration, route declaration,
  and dispatcher wiring all read from ``CONTRACTS``, so a capability cannot be
  half-wired - reachable but unregistered, or registered but undeclared.
* **Every test over ``CONTRACTS`` applies to every future capability
  automatically.** ``tests/capabilities/test_contracts.py`` enumerates this tuple
  and asserts the standard against each entry. The fiftieth capability inherits
  every check the first one had to pass, without anyone remembering to add it.

What is validated here (at import, so a bad contract is a startup failure) versus
in the contract tests (which can actually run an executor) is split on that line:
anything checkable from the declaration is checked here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from saivio_core.authz import Capability, CapabilityRegistry, RiskTier
from saivio_core.capabilities.file_hash import FILE_HASH_CAPABILITY, FileHashExecutor
from saivio_core.execution import Dispatcher, Executor

if TYPE_CHECKING:
    from collections.abc import Iterable

__all__ = [
    "CONTRACTS",
    "MAX_CAPABILITY_TIMEOUT_SECONDS",
    "CapabilityContract",
    "CapabilityContractError",
    "build_dispatcher",
    "contracts",
    "declare_routes",
]

#: Ceiling on any capability's deadline.
#:
#: Deliberately not a new number: it is ``security.process.DEFAULT_TIMEOUT_SECONDS``,
#: because a capability that shells out must not be allowed to outlive the
#: subprocess it is waiting on. Note that the dispatcher's own default is 30s, so
#: two different timeout defaults already exist in this codebase - that
#: inconsistency is finding C3 and is not resolved by inventing a third value
#: here.
MAX_CAPABILITY_TIMEOUT_SECONDS = 120.0


class CapabilityContractError(ValueError):
    """A capability was declared in a way that violates the standard.

    Raised at import time. A capability that does not meet the standard must not
    be reachable, and the only way to guarantee that is to refuse to start.
    """


@dataclass(frozen=True, slots=True)
class CapabilityContract:
    """Everything that must be true about a capability before it can be served."""

    capability: Capability
    executor: Executor
    method: str
    path: str
    timeout: float
    #: The exact keys a successful result's evidence carries. Asserted against a
    #: real execution in the contract tests, so a capability cannot quietly
    #: change its output shape - a consumer reading ``digest`` should not have to
    #: discover by inspection that it became ``hash``.
    evidence_keys: frozenset[str]

    def __post_init__(self) -> None:
        if self.method != self.method.upper():
            raise CapabilityContractError(
                f"{self.capability.id!r}: method {self.method!r} must be uppercase, "
                "since route keys are compared exactly."
            )
        if not self.path.startswith("/"):
            raise CapabilityContractError(
                f"{self.capability.id!r}: path {self.path!r} must be absolute."
            )
        if not 0 < self.timeout <= MAX_CAPABILITY_TIMEOUT_SECONDS:
            raise CapabilityContractError(
                f"{self.capability.id!r}: timeout {self.timeout} must be in "
                f"(0, {MAX_CAPABILITY_TIMEOUT_SECONDS}]."
            )
        if not self.evidence_keys:
            raise CapabilityContractError(
                f"{self.capability.id!r}: declares no evidence keys. A capability "
                "whose output shape is undeclared cannot be consumed safely."
            )
        if not isinstance(self.executor, Executor):
            raise CapabilityContractError(
                f"{self.capability.id!r}: executor does not implement `async run`."
            )
        # ADR-002 §6. Restating the rule at the contract boundary rather than
        # trusting the descriptor: this is the layer that decides what becomes
        # reachable, so it is the layer that must not be able to expose a
        # mutating operation with no confirmation path.
        if self.capability.tier is RiskTier.MUTATING and not self.capability.needs_confirmation:
            raise CapabilityContractError(
                f"{self.capability.id!r}: mutating but does not require confirmation."
            )


#: Every capability Saivio serves. One row each.
CONTRACTS: tuple[CapabilityContract, ...] = (
    CapabilityContract(
        capability=FILE_HASH_CAPABILITY,
        executor=FileHashExecutor(),
        method="POST",
        path="/v1/file/hash",
        # Well under the ceiling. A local read that has not finished in 30s is
        # either an enormous file or a cloud placeholder still downloading, and
        # in both cases a timeout the user can retry beats an open request.
        timeout=30.0,
        evidence_keys=frozenset({"algorithm", "digest", "size_bytes", "path", "modified_at"}),
    ),
)


def _validate_collection(rows: Iterable[CapabilityContract]) -> tuple[CapabilityContract, ...]:
    """Check the properties that only exist across the whole set."""
    collected = tuple(rows)

    by_id: dict[str, CapabilityContract] = {}
    by_route: dict[tuple[str, str], str] = {}
    for row in collected:
        if row.capability.id in by_id:
            raise CapabilityContractError(
                f"{row.capability.id!r} is declared twice. Two contracts for one "
                "capability means the last import wins, silently."
            )
        by_id[row.capability.id] = row

        route = (row.method, row.path)
        if route in by_route:
            raise CapabilityContractError(
                f"{row.method} {row.path} is claimed by both {by_route[route]!r} "
                f"and {row.capability.id!r}. One route, one capability - otherwise "
                "the authorization decision depends on registration order."
            )
        by_route[route] = row.capability.id

    return collected


# Runs at import. A malformed set of contracts fails the process rather than
# producing an application that serves some of them.
CONTRACTS = _validate_collection(CONTRACTS)


def contracts() -> tuple[CapabilityContract, ...]:
    """The validated contracts. A function, so callers cannot rebind the tuple."""
    return CONTRACTS


def build_dispatcher(rows: Iterable[CapabilityContract] | None = None) -> Dispatcher:
    """A dispatcher with every contract's executor registered under its deadline."""
    dispatcher = Dispatcher()
    for row in rows if rows is not None else CONTRACTS:
        dispatcher.register(row.capability, row.executor, timeout=row.timeout)
    return dispatcher


def declare_routes(
    registry: CapabilityRegistry,
    rows: Iterable[CapabilityContract] | None = None,
) -> None:
    """Declare every contract's route on ``registry``.

    Paired with ``build_dispatcher`` and reading the same source, so a capability
    that is dispatchable is also declared, and vice versa. The startup check in
    ``validate_complete()`` then catches anything reachable that neither covers.
    """
    for row in rows if rows is not None else CONTRACTS:
        registry.declare(row.method, row.path, row.capability)
