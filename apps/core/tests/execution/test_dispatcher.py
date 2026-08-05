"""Dispatcher acceptance tests (Milestone 2 Step 8)."""

from __future__ import annotations

import threading
from typing import Any

import anyio
import pytest

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.execution import (
    Dispatcher,
    DuplicateExecutorError,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
    Executor,
    UnknownCapabilityError,
)

SCAN = Capability(
    id="sys.scan",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.NONE,
    disclosure="Scan the selected file for known threats.",
)
LOOKUP = Capability(
    id="sys.lookup",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.METADATA,
    disclosure="Send a file fingerprint to a threat database for checking.",
)


class Echo:
    """Minimal executor: returns what it was asked about."""

    def __init__(self, capability_id: str = SCAN.id) -> None:
        self.capability_id = capability_id
        self.calls: list[ExecutionRequest] = []

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls.append(request)
        return ExecutionResult.success(
            self.capability_id, {"target": request.target, "seen": len(self.calls)}
        )


class Exploding:
    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        raise RuntimeError("secret-bearing message that must not be exposed")


class Sleeping:
    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.completed = False

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        await anyio.sleep(self.seconds)
        self.completed = True
        return ExecutionResult.success(request.capability_id, {})


class WrongCapability:
    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        return ExecutionResult.success("some.other.capability", {})


class NotAResult:
    async def run(self, request: ExecutionRequest) -> Any:
        return {"looks": "plausible"}


def _dispatch(dispatcher: Dispatcher, **kwargs: Any) -> ExecutionResult:
    request = ExecutionRequest(**kwargs)
    return anyio.run(lambda: dispatcher.dispatch(request))


# --- registration ----------------------------------------------------------


def test_registered_capability_is_listed() -> None:
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Echo())
    assert dispatcher.registered() == frozenset({SCAN.id})


def test_capability_metadata_is_retrievable() -> None:
    """The dispatcher preserves the declared tier and egress rather than
    re-deriving them, so authorization and execution cannot disagree."""
    dispatcher = Dispatcher()
    dispatcher.register(LOOKUP, Echo(LOOKUP.id))
    capability = dispatcher.capability_for(LOOKUP.id)
    assert capability.tier is RiskTier.ACTIVE_SCAN
    assert capability.egress is EgressClass.METADATA


def test_registering_the_identical_pair_twice_is_harmless() -> None:
    dispatcher = Dispatcher()
    executor = Echo()
    dispatcher.register(SCAN, executor)
    dispatcher.register(SCAN, executor)
    assert dispatcher.registered() == frozenset({SCAN.id})


def test_duplicate_capability_with_a_different_executor_is_refused() -> None:
    """Silently replacing would let the last import to run decide what a
    capability does."""
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Echo())
    with pytest.raises(DuplicateExecutorError, match="refusing to replace"):
        dispatcher.register(SCAN, Echo())


def test_two_capabilities_coexist() -> None:
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Echo())
    dispatcher.register(LOOKUP, Echo(LOOKUP.id))
    assert dispatcher.registered() == frozenset({SCAN.id, LOOKUP.id})


def test_object_without_run_is_refused() -> None:
    dispatcher = Dispatcher()
    with pytest.raises(TypeError, match="does not implement"):
        dispatcher.register(SCAN, object())  # type: ignore[arg-type]


@pytest.mark.parametrize("timeout", [0, -1, -0.5])
def test_non_positive_timeout_is_refused(timeout: float) -> None:
    dispatcher = Dispatcher()
    with pytest.raises(ValueError, match="must be positive"):
        dispatcher.register(SCAN, Echo(), timeout=timeout)


# --- routing ---------------------------------------------------------------


def test_dispatch_reaches_the_registered_executor() -> None:
    dispatcher = Dispatcher()
    executor = Echo()
    dispatcher.register(SCAN, executor)

    result = _dispatch(dispatcher, capability_id=SCAN.id, target="C:/a.txt")

    assert result.succeeded
    assert result.data == {"target": "C:/a.txt", "seen": 1}
    assert executor.calls[0].target == "C:/a.txt"


def test_dispatch_routes_to_the_correct_executor_of_several() -> None:
    dispatcher = Dispatcher()
    scan, lookup = Echo(SCAN.id), Echo(LOOKUP.id)
    dispatcher.register(SCAN, scan)
    dispatcher.register(LOOKUP, lookup)

    _dispatch(dispatcher, capability_id=LOOKUP.id, target="hash")

    assert lookup.calls and not scan.calls


def test_parameters_are_passed_through() -> None:
    dispatcher = Dispatcher()
    executor = Echo()
    dispatcher.register(SCAN, executor)
    _dispatch(dispatcher, capability_id=SCAN.id, parameters={"depth": 3})
    assert executor.calls[0].parameters == {"depth": 3}


def test_unknown_capability_raises_rather_than_returning_a_failure() -> None:
    """An unregistered capability is a wiring bug, not an operational outcome.
    Flattening it into FAILED would hide it inside ordinary failure statistics."""
    dispatcher = Dispatcher()
    with pytest.raises(UnknownCapabilityError, match="No executor"):
        _dispatch(dispatcher, capability_id="sys.nonexistent")


# --- exception isolation ---------------------------------------------------


def test_executor_exception_becomes_a_failed_status() -> None:
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Exploding())
    result = _dispatch(dispatcher, capability_id=SCAN.id)
    assert result.status is ExecutionStatus.FAILED
    assert not result.succeeded


def test_exception_message_is_not_exposed() -> None:
    """Executor output originates from attacker-controlled input and may echo a
    secret it found (R8). Only the exception type travels."""
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Exploding())
    result = _dispatch(dispatcher, capability_id=SCAN.id)
    assert result.detail == "RuntimeError"
    assert "secret-bearing" not in str(result.detail)


def test_failed_result_carries_no_data() -> None:
    """A caller reading `data` without checking `status` must not see an empty
    mapping and read it as 'nothing found'."""
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Exploding())
    assert _dispatch(dispatcher, capability_id=SCAN.id).data is None


def test_result_type_refuses_data_on_a_failure() -> None:
    with pytest.raises(ValueError, match="only SUCCEEDED may carry data"):
        ExecutionResult(SCAN.id, ExecutionStatus.FAILED, data={"any": "thing"})


def test_non_result_return_is_rejected() -> None:
    """A misbehaving executor must not inject an arbitrary object into the
    response path."""
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, NotAResult())
    result = _dispatch(dispatcher, capability_id=SCAN.id)
    assert result.detail == "executor_returned_non_result"


def test_answering_for_another_capability_is_rejected() -> None:
    """Otherwise one capability's grant would authorise another's work."""
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, WrongCapability())
    result = _dispatch(dispatcher, capability_id=SCAN.id)
    assert result.status is ExecutionStatus.FAILED
    assert result.detail == "capability_mismatch"


def test_cancellation_still_propagates() -> None:
    """BaseException is not caught: shutdown must keep working."""

    class Cancelling:
        async def run(self, request: ExecutionRequest) -> ExecutionResult:
            raise KeyboardInterrupt

    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Cancelling())
    with pytest.raises(KeyboardInterrupt):
        _dispatch(dispatcher, capability_id=SCAN.id)


# --- timeouts --------------------------------------------------------------


def test_slow_executor_times_out() -> None:
    dispatcher = Dispatcher()
    sleeper = Sleeping(5.0)
    dispatcher.register(SCAN, sleeper, timeout=0.2)

    result = _dispatch(dispatcher, capability_id=SCAN.id)

    assert result.status is ExecutionStatus.TIMED_OUT
    assert not sleeper.completed, "executor kept running past its deadline"


def test_timeout_detail_names_the_deadline() -> None:
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Sleeping(5.0), timeout=0.2)
    assert _dispatch(dispatcher, capability_id=SCAN.id).detail == "exceeded 0.2s"


def test_fast_executor_inside_its_deadline_succeeds() -> None:
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Sleeping(0.01), timeout=5.0)
    assert _dispatch(dispatcher, capability_id=SCAN.id).succeeded


def test_each_capability_has_its_own_deadline() -> None:
    dispatcher = Dispatcher()
    dispatcher.register(SCAN, Sleeping(0.01), timeout=5.0)
    dispatcher.register(LOOKUP, Sleeping(5.0), timeout=0.2)
    assert _dispatch(dispatcher, capability_id=SCAN.id).succeeded
    assert _dispatch(dispatcher, capability_id=LOOKUP.id).status is ExecutionStatus.TIMED_OUT


# --- thread safety --------------------------------------------------------


def test_concurrent_registration_admits_exactly_one_winner() -> None:
    """Registration mutates shared state; two threads racing must not both
    believe they installed their executor."""
    dispatcher = Dispatcher()
    barrier = threading.Barrier(8)
    wins: list[int] = []
    duplicates: list[int] = []

    def contend(index: int) -> None:
        barrier.wait()
        try:
            dispatcher.register(SCAN, Echo())
            wins.append(index)
        except DuplicateExecutorError:
            duplicates.append(index)

    threads = [threading.Thread(target=contend, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(wins) == 1
    assert len(duplicates) == 7


def test_registry_reads_are_safe_during_registration() -> None:
    """A reader must never see a partially-built registration, and must observe
    the completed set. Waits for the observation rather than assuming a thread
    interleaving, so the test is deterministic."""
    dispatcher = Dispatcher()
    stop = threading.Event()
    saw_both = threading.Event()
    errors: list[Exception] = []

    def reader() -> None:
        try:
            while not stop.is_set():
                names = dispatcher.registered()
                # Any snapshot must be a valid subset - never a half-written entry.
                assert names <= {SCAN.id, LOOKUP.id}
                if names == {SCAN.id, LOOKUP.id}:
                    saw_both.set()
        except Exception as error:  # pragma: no cover
            errors.append(error)

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        dispatcher.register(SCAN, Echo())
        dispatcher.register(LOOKUP, Echo(LOOKUP.id))
        assert saw_both.wait(timeout=30), "reader never observed both registrations"
    finally:
        stop.set()
        thread.join(timeout=30)

    assert not errors


def test_concurrent_dispatch_of_many_capabilities() -> None:
    """Dispatch itself holds no mutable state; this confirms it."""
    dispatcher = Dispatcher()
    executors = {}
    caps = []
    for index in range(6):
        capability = Capability(
            id=f"sys.op{index}",
            tier=RiskTier.ACTIVE_SCAN,
            egress=EgressClass.NONE,
            disclosure=f"Run operation number {index} on this computer.",
        )
        executor = Echo(capability.id)
        dispatcher.register(capability, executor)
        executors[capability.id] = executor
        caps.append(capability)

    async def drive() -> list[ExecutionResult]:
        async with anyio.create_task_group() as group:
            results: list[ExecutionResult] = []

            async def one(capability_id: str) -> None:
                results.append(await dispatcher.dispatch(ExecutionRequest(capability_id)))

            for capability in caps:
                group.start_soon(one, capability.id)
        return results

    results = anyio.run(drive)
    assert len(results) == 6
    assert all(result.succeeded for result in results)
    assert all(len(executor.calls) == 1 for executor in executors.values())


# --- protocol conformance -------------------------------------------------


def test_echo_satisfies_the_executor_protocol() -> None:
    assert isinstance(Echo(), Executor)
