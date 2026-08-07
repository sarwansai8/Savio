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

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from saivio_core.authz import Capability, CapabilityRegistry, RiskTier
from saivio_core.capabilities.app_launch import (
    APP_LAUNCH,
    AppLaunchExecutor,
    ProcessLauncher,
    SystemLauncher,
)
from saivio_core.capabilities.dns_resolve import (
    DNS_RESOLVE,
    RECORD_TYPES,
    DnsResolveExecutor,
)
from saivio_core.capabilities.file_find import (
    FILE_FIND,
    FileFindExecutor,
    FileIndex,
    FilesystemIndex,
)
from saivio_core.capabilities.file_hash import FILE_HASH_CAPABILITY, FileHashExecutor
from saivio_core.capabilities.file_open import (
    FILE_OPEN,
    FileOpener,
    FileOpenExecutor,
    SystemFileOpener,
)
from saivio_core.capabilities.ip_reputation import (
    IP_REPUTATION,
    IP_REPUTATION_PROVIDER,
    IpReputationExecutor,
)
from saivio_core.capabilities.project_open import (
    PROJECT_OPEN,
    FilesystemProjectIndex,
    ProjectIndex,
    ProjectOpener,
    ProjectOpenExecutor,
    SystemProjectOpener,
)
from saivio_core.capabilities.url_reputation import (
    REPUTATION_PROVIDER,
    URL_REPUTATION_DOMAIN,
    DomainReputationExecutor,
)
from saivio_core.capabilities.workspace_resume import (
    WORKSPACE_RESUME,
    FilesystemRecentFiles,
    RecentFiles,
    WorkspaceResumeExecutor,
)
from saivio_core.config import Settings
from saivio_core.egress import EgressClient, ProviderContract
from saivio_core.execution import Dispatcher, Executor

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

__all__ = [
    "CONTRACTS",
    "MAX_CAPABILITY_TIMEOUT_SECONDS",
    "PROVIDERS",
    "CapabilityContract",
    "CapabilityContractError",
    "CapabilityDependencies",
    "build_dispatcher",
    "contracts",
    "declare_routes",
    "providers",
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
class CapabilityDependencies:
    """What an executor may be given at construction.

    Introduced by the first capability that needed anything: ``file.hash`` holds
    no state, but a reputation lookup needs a connection pool and the
    configuration that supplies its key. Both are process-lifetime objects - the
    client owns a pool, the breaker inside it owns cross-request health - so
    building either per execution would discard both.

    A single struct rather than loose arguments so that adding a dependency later
    does not change every factory signature.
    """

    client: EgressClient
    settings: Settings
    #: How a mutating capability actually starts a program.
    #:
    #: Defaulted, unlike the others, because every existing caller predates it
    #: and a launcher is stateless - there is no pool to forget to close. The
    #: Capability Quality Standard overrides it with a recorder: it executes
    #: every registered capability and asserts the execution succeeds, which
    #: for a mutating capability would otherwise mean the test suite launches
    #: real applications.
    launcher: ProcessLauncher = field(default_factory=SystemLauncher)
    #: Where a search looks. Defaulted and overridden by the standard for the
    #: same reason as ``launcher``: a filesystem-backed index would make the
    #: standard's assertions depend on which folders exist on the test machine.
    index: FileIndex = field(default_factory=FilesystemIndex)
    #: How a found file is handed to its application. Same seam, same reason:
    #: the standard must exercise ``file.open`` without opening documents on
    #: the machine running the tests.
    opener: FileOpener = field(default_factory=SystemFileOpener)
    #: Where projects are looked for, and how one is handed to an editor.
    #: Same seam, same reason as ``index`` and ``opener``.
    projects: ProjectIndex = field(default_factory=FilesystemProjectIndex)
    project_opener: ProjectOpener = field(default_factory=SystemProjectOpener)
    #: The most recently touched files inside one project. Reported, never
    #: opened - see ``workspace_resume`` for why that restraint matters.
    recent_files: RecentFiles = field(default_factory=FilesystemRecentFiles)


@dataclass(frozen=True, slots=True)
class CapabilityContract:
    """Everything that must be true about a capability before it can be served."""

    capability: Capability
    #: Builds the executor, rather than being one.
    #:
    #: Changed when the first network capability arrived. An instance constructed
    #: at import cannot receive a connection pool that does not exist yet, and the
    #: alternatives were worse: a module-level client would be global mutable
    #: state, and a per-execution client would throw away connection reuse and
    #: breaker state on every call.
    executor_factory: Callable[[CapabilityDependencies], Executor]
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
        if not callable(self.executor_factory):
            raise CapabilityContractError(
                f"{self.capability.id!r}: executor_factory is not callable."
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
        # Ignores its dependencies: hashing a local file needs nothing but a path.
        executor_factory=lambda _deps: FileHashExecutor(),
        method="POST",
        path="/v1/file/hash",
        # Well under the ceiling. A local read that has not finished in 30s is
        # either an enormous file or a cloud placeholder still downloading, and
        # in both cases a timeout the user can retry beats an open request.
        timeout=30.0,
        evidence_keys=frozenset({"algorithm", "digest", "size_bytes", "path", "modified_at"}),
    ),
    CapabilityContract(
        capability=URL_REPUTATION_DOMAIN,
        executor_factory=lambda deps: DomainReputationExecutor(
            client=deps.client, settings=deps.settings
        ),
        method="POST",
        path="/v1/url/reputation/domain",
        # Shorter than file.hash. A reputation lookup is advisory, and a user
        # waiting on a page-safety answer is better served by a fast "could not
        # check" than a slow one. The provider's own retry budget is 8s, so this
        # leaves room for it plus the parse.
        timeout=15.0,
        evidence_keys=frozenset(
            {"verdict", "confidence", "domain", "provider", "sent", "withheld", "latency_ms"}
        ),
    ),
    CapabilityContract(
        capability=DNS_RESOLVE,
        executor_factory=lambda deps: DnsResolveExecutor(
            client=deps.client, settings=deps.settings
        ),
        method="POST",
        path="/v1/dns/resolve",
        # Six record types, one request each, so the ceiling is well above a
        # single lookup. Kept serial for now: the six share one provider, and a
        # burst of six is exactly what a circuit breaker is meant to notice.
        timeout=25.0,
        evidence_keys=frozenset(
            {
                *(name.lower() for name in RECORD_TYPES),
                "types_answered",
                "min_ttl_seconds",
                "types_queried",
                "types_failed",
            }
        ),
    ),
    CapabilityContract(
        capability=IP_REPUTATION,
        executor_factory=lambda deps: IpReputationExecutor(
            client=deps.client, settings=deps.settings
        ),
        method="POST",
        path="/v1/ip/reputation",
        timeout=20.0,
        evidence_keys=frozenset(
            {"verdict", "confidence", "address", "version", "provider", "latency_ms"}
        ),
    ),
    CapabilityContract(
        capability=APP_LAUNCH,
        executor_factory=lambda deps: AppLaunchExecutor(launcher=deps.launcher),
        method="POST",
        path="/v1/app/launch",
        # Resolution is a PATH lookup or a handful of stat calls, and the spawn
        # returns as soon as the process exists - it does not wait for a window.
        # A launch that has not returned in 15s is a machine in trouble, not a
        # slow application.
        timeout=15.0,
        evidence_keys=frozenset({"application", "executable", "pid", "platform", "launched_at"}),
    ),
    CapabilityContract(
        capability=FILE_FIND,
        executor_factory=lambda deps: FileFindExecutor(index=deps.index),
        method="POST",
        path="/v1/file/find",
        # A bounded walk of the declared roots. MAX_FILES_SCANNED caps the work
        # regardless, so this is the ceiling on a cold cache over a large
        # Documents folder rather than an expected duration.
        timeout=30.0,
        evidence_keys=frozenset(
            {
                "name",
                "path",
                "extension",
                "size_bytes",
                "modified_at",
                "matches",
                "truncated",
                "roots_searched",
                "searched_at",
            }
        ),
    ),
    CapabilityContract(
        capability=FILE_OPEN,
        executor_factory=lambda deps: FileOpenExecutor(index=deps.index, opener=deps.opener),
        method="POST",
        path="/v1/file/open",
        # The search dominates; handing the path to the platform handler returns
        # as soon as the handler process exists.
        timeout=30.0,
        evidence_keys=frozenset(
            {
                "name",
                "path",
                "extension",
                "size_bytes",
                "modified_at",
                "matches",
                "ambiguous",
                "pid",
                "handler",
                "opened_at",
            }
        ),
    ),
    CapabilityContract(
        capability=PROJECT_OPEN,
        executor_factory=lambda deps: ProjectOpenExecutor(
            index=deps.projects, opener=deps.project_opener
        ),
        method="POST",
        path="/v1/project/open",
        # Directory-only walk that stops at each marker, so it touches far fewer
        # entries than file.find over the same roots.
        timeout=30.0,
        evidence_keys=frozenset(
            {
                "project",
                "path",
                "marker",
                "modified_at",
                "matches",
                "ambiguous",
                "editor",
                "pid",
                "opened_at",
            }
        ),
    ),
    CapabilityContract(
        capability=WORKSPACE_RESUME,
        executor_factory=lambda deps: WorkspaceResumeExecutor(
            projects=deps.projects,
            opener=deps.project_opener,
            recent=deps.recent_files,
        ),
        method="POST",
        path="/v1/workspace/resume",
        # A project walk plus one bounded file walk inside the chosen project.
        timeout=30.0,
        evidence_keys=frozenset(
            {
                "project",
                "path",
                "marker",
                "modified_at",
                "matches",
                "chosen_by",
                "editor",
                "pid",
                "recent_files",
                "last_file",
                "last_file_at",
                "resumed_at",
            }
        ),
    ),
)


#: Every external provider Saivio talks to. One row each, like CONTRACTS.
#:
#: Declared here rather than discovered by import side effect, so the provider
#: standard in ``tests/capabilities/test_provider_standard.py`` can enumerate them.
#: A provider absent from this tuple is a provider nothing in that file checks.
PROVIDERS: tuple[ProviderContract, ...] = (
    REPUTATION_PROVIDER,
    IP_REPUTATION_PROVIDER,
)


def providers() -> tuple[ProviderContract, ...]:
    """The declared providers. A function, so callers cannot rebind the tuple."""
    return PROVIDERS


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


def build_dispatcher(
    dependencies: CapabilityDependencies,
    rows: Iterable[CapabilityContract] | None = None,
) -> Dispatcher:
    """A dispatcher with every contract's executor built and registered.

    ``dependencies`` is required rather than defaulted. A default would mean
    constructing a connection pool as a side effect of importing a module, and
    the first caller to forget it would get a client nobody closes.
    """
    dispatcher = Dispatcher()
    for row in rows if rows is not None else CONTRACTS:
        dispatcher.register(row.capability, row.executor_factory(dependencies), timeout=row.timeout)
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
