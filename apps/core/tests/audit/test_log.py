"""Append, durability, concurrency — TESTPLAN F6, F7, F10, F11, F12."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

from saivio_core.audit import (
    GENESIS_HASH,
    AuditLog,
    AuditWriteError,
    Outcome,
    audited_operation,
    hash_target,
    verify_log,
)

CAPABILITY = "sys.delete"
TARGET = "C:/Users/sai/report.txt"


@pytest.fixture
def log(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "audit.jsonl", allow_unsafe_location=True)


def _append(log: AuditLog, **overrides: object) -> dict[str, object]:
    kwargs: dict[str, object] = {
        "event": "intent",
        "caller": "ui",
        "capability": CAPABILITY,
        "tier": "mutating",
        "egress": "none",
        "target": TARGET,
        "decision": "allowed",
    }
    kwargs.update(overrides)
    return log.append(**kwargs)  # type: ignore[arg-type]


# --- basic append ----------------------------------------------------------


def test_first_record_anchors_at_genesis(log: AuditLog) -> None:
    record = _append(log)
    assert record["sequence"] == 1
    assert record["previous_hash"] == GENESIS_HASH


def test_sequences_are_contiguous(log: AuditLog) -> None:
    for expected in range(1, 6):
        assert _append(log)["sequence"] == expected


def test_each_record_chains_to_the_previous(log: AuditLog) -> None:
    first = _append(log)
    second = _append(log)
    assert second["previous_hash"] == first["record_hash"]


def test_file_is_one_json_object_per_line(log: AuditLog) -> None:
    _append(log)
    _append(log)
    lines = log.path.read_bytes().splitlines()
    assert len(lines) == 2
    assert all(isinstance(json.loads(line), dict) for line in lines)


def test_written_log_verifies(log: AuditLog) -> None:
    for _ in range(5):
        _append(log)
    assert verify_log(log.path).ok


def test_chain_resumes_after_reopen(log: AuditLog) -> None:
    _append(log)
    _append(log)
    reopened = AuditLog(log.path, allow_unsafe_location=True)
    third = _append(reopened)
    assert third["sequence"] == 3
    assert verify_log(log.path).ok


def test_no_carriage_returns_on_disk(log: AuditLog) -> None:
    _append(log)
    assert b"\r" not in log.path.read_bytes()


# --- F10: genesis vs front truncation --------------------------------------


def test_genesis_is_distinguishable_from_front_truncation(log: AuditLog) -> None:
    for _ in range(3):
        _append(log)
    lines = log.path.read_bytes().splitlines(keepends=True)

    intact = verify_log(log.path)
    assert intact.ok

    # Drop the first record: the new first line no longer points at genesis.
    log.path.write_bytes(b"".join(lines[1:]))
    truncated = verify_log(log.path)
    assert not truncated.ok
    assert "bad_genesis" in {failure.kind.value for failure in truncated.failures}


# --- F11, F12: the log carries no secrets ----------------------------------


def test_target_appears_only_as_a_hash(log: AuditLog) -> None:
    _append(log)
    blob = log.path.read_text(encoding="utf-8")
    assert TARGET not in blob
    assert "report.txt" not in blob
    assert hash_target(TARGET) in blob


def test_confirmation_handle_is_recorded_but_never_a_nonce(log: AuditLog) -> None:
    """The two-value split in ADR-002 §6 exists for exactly this: a leaked
    audit log must not be a set of forged confirmations."""
    handle = "handle-abc"
    nonce = "secret-nonce-value-that-must-never-be-logged"
    _append(log, confirmation_id=handle)
    blob = log.path.read_text(encoding="utf-8")
    assert handle in blob
    assert nonce not in blob


def test_append_has_no_parameter_for_a_nonce() -> None:
    """Structural, not disciplinary: there is nowhere to pass one."""
    import inspect

    assert "nonce" not in inspect.signature(AuditLog.append).parameters


# --- F6: concurrent writers cannot fork the chain --------------------------


def test_concurrent_appends_produce_one_unforked_chain(log: AuditLog) -> None:
    """Each record's hash depends on its predecessor, so two unsynchronised
    writers would produce a fork rather than a chain."""
    writers = 12
    per_writer = 8
    barrier = threading.Barrier(writers)
    errors: list[Exception] = []

    def hammer() -> None:
        barrier.wait()
        try:
            for _ in range(per_writer):
                _append(log)
        except Exception as error:  # pragma: no cover - failure path
            errors.append(error)

    threads = [threading.Thread(target=hammer) for _ in range(writers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert not errors, errors

    records = log.read_all()
    assert len(records) == writers * per_writer

    sequences = [record["sequence"] for record in records]
    assert sequences == list(range(1, writers * per_writer + 1))

    previous = [record["previous_hash"] for record in records]
    assert len(set(previous)) == len(previous), "a previous_hash was reused: fork"

    assert verify_log(log.path).ok


# --- F7: fsync failure prevents execution ----------------------------------


def test_fsync_failure_raises_rather_than_returning(
    log: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "fsync", _boom)
    with pytest.raises(AuditWriteError):
        _append(log)


def test_fsync_failure_prevents_the_operation_from_running(
    log: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The body of the gated block must never execute."""
    executed: list[str] = []
    monkeypatch.setattr(os, "fsync", _boom)

    with pytest.raises(AuditWriteError):
        with audited_operation(
            log,
            caller="ui",
            capability=CAPABILITY,
            tier="mutating",
            egress="none",
            target=TARGET,
        ):
            executed.append("ran")  # pragma: no cover - must not be reached

    assert executed == [], "operation executed despite an unrecorded intent"


def test_failed_write_does_not_advance_the_chain(
    log: AuditLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed append must leave the chain untouched, or the next record points
    at a predecessor that was never written."""
    first = _append(log)

    monkeypatch.setattr(os, "fsync", _boom)
    with pytest.raises(AuditWriteError):
        _append(log)
    monkeypatch.undo()

    third = _append(log)
    assert third["sequence"] == 2
    assert third["previous_hash"] == first["record_hash"]
    assert verify_log(log.path).ok


def _boom(_fd: int) -> None:
    raise OSError("simulated fsync failure")


# --- the gate --------------------------------------------------------------


def test_successful_operation_records_intent_then_outcome(log: AuditLog) -> None:
    with audited_operation(
        log,
        caller="ui",
        capability=CAPABILITY,
        tier="mutating",
        egress="none",
        target=TARGET,
    ) as outcome:
        outcome.detail = "deleted"

    records = log.read_all()
    assert [record["event"] for record in records] == ["intent", "outcome"]
    assert records[1]["outcome"] == "deleted"
    assert verify_log(log.path).ok


def test_failed_operation_is_still_recorded(log: AuditLog) -> None:
    """An operation that failed is a thing that happened. A log of successes
    only cannot be used to investigate anything."""
    with pytest.raises(ZeroDivisionError):
        with audited_operation(
            log,
            caller="ui",
            capability=CAPABILITY,
            tier="mutating",
            egress="none",
            target=TARGET,
        ):
            raise ZeroDivisionError

    records = log.read_all()
    assert [record["event"] for record in records] == ["intent", "outcome"]
    assert records[1]["outcome"] == "failed"
    assert records[1]["reason"] == "ZeroDivisionError"


def test_outcome_defaults_to_succeeded(log: AuditLog) -> None:
    with audited_operation(
        log, caller="ui", capability=CAPABILITY, tier="read_only", egress="none"
    ) as outcome:
        assert isinstance(outcome, Outcome)
    assert log.read_all()[1]["outcome"] == "succeeded"
