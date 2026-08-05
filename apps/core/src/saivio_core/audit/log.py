"""The append-only audit log (ADR-003 §4, §5, §7).

Every privileged operation writes an ``intent`` record before it runs and an
``outcome`` record after. A failed write refuses the operation (ADR-002 §7), so
the durability sequence here is a security property, not a performance detail.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from saivio_core.audit.canonical import (
    FIELD_ORDER,
    FORMAT_V1,
    GENESIS_HASH,
    canonical_line,
    compute_record_hash,
    format_timestamp,
    hash_target,
)
from saivio_core.audit.location import assert_safe_log_dir, default_log_path

__all__ = ["AuditLog", "AuditWriteError", "EventKind"]

EventKind = Literal["intent", "outcome"]


class AuditWriteError(RuntimeError):
    """The record could not be durably written.

    Raised, not returned. A caller that ignores a returned ``False`` still
    proceeds; one that ignores an exception does not.
    """


class AuditLog:
    """Append-only JSON Lines log with a SHA-256 hash chain."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        chain_id: str = "default",
        allow_unsafe_location: bool = False,
    ) -> None:
        """
        ``allow_unsafe_location`` exists for tests only, which must write to
        ``tmp_path``. It is not exposed through any configuration surface, so a
        deployment cannot switch it on.
        """
        self._path = Path(path) if path is not None else default_log_path(chain_id)
        self._chain_id = chain_id
        self._lock = threading.Lock()

        if not allow_unsafe_location:
            assert_safe_log_dir(self._path.parent)

        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._sequence, self._previous_hash = self._recover_tail()

    # -- state ------------------------------------------------------------

    @property
    def path(self) -> Path:
        return self._path

    @property
    def chain_id(self) -> str:
        return self._chain_id

    @property
    def last_sequence(self) -> int:
        with self._lock:
            return self._sequence

    def _recover_tail(self) -> tuple[int, str]:
        """Resume an existing chain, or start a new one at the genesis anchor.

        Reads the last well-formed record. A trailing partial line - a write
        interrupted by power loss - is ignored for the purpose of resuming, and
        is reported by the verifier rather than silently repaired here.
        """
        if not self._path.exists():
            return 0, GENESIS_HASH

        last: dict[str, Any] | None = None
        with self._path.open("rb") as handle:
            for raw in handle:
                if not raw.endswith(b"\n"):
                    break  # partial trailing line; not part of the chain
                try:
                    candidate = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    break
                if isinstance(candidate, dict):
                    last = candidate

        if last is None:
            return 0, GENESIS_HASH
        return int(last["sequence"]), str(last["record_hash"])

    # -- writing ----------------------------------------------------------

    def append(
        self,
        *,
        event: EventKind,
        caller: str,
        capability: str,
        tier: str,
        egress: str,
        target: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        confirmation_id: str | None = None,
        outcome: str | None = None,
        moment: datetime | None = None,
    ) -> dict[str, Any]:
        """Append one record durably and return it.

        ``confirmation_id`` is the token **handle** only. The nonce never
        appears here - that separation is why the two values exist (ADR-002 §6).
        """
        with self._lock:
            record: dict[str, Any] = {
                "format": FORMAT_V1,
                "chain_id": self._chain_id,
                "sequence": self._sequence + 1,
                "timestamp": format_timestamp(moment or datetime.now(timezone.utc)),
                "event": event,
                "caller": caller,
                "capability": capability,
                "tier": tier,
                "egress": egress,
                "target_hash": hash_target(target) if target is not None else None,
                "decision": decision,
                "reason": reason,
                "confirmation_id": confirmation_id,
                "outcome": outcome,
                "previous_hash": self._previous_hash,
            }
            record["record_hash"] = compute_record_hash(record)

            self._write_durably(record)

            # Advanced only after the write is on disk. If the write raised, the
            # chain is unchanged and the next append reuses this sequence number.
            self._sequence = int(record["sequence"])
            self._previous_hash = str(record["record_hash"])
            return record

    def _write_durably(self, record: dict[str, Any]) -> None:
        """write -> flush -> fsync, each succeeding, before returning.

        Binary mode, explicit ``\\n``. Text mode on Windows translates newlines
        and would change the bytes on disk relative to POSIX, breaking
        cross-platform verification (TESTPLAN F14).
        """
        line = canonical_line(record)
        try:
            with self._path.open("ab") as handle:
                # Append mode positions at end of file, so this is the length
                # before our write and the point to roll back to.
                offset = handle.tell()
                try:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
                except OSError:
                    # A record that is not durable must not be visible. Without
                    # this rollback, a successful write followed by a failed
                    # fsync leaves a record on disk that this process has
                    # disowned - and the next append reuses its sequence number,
                    # forking the chain. Found by TESTPLAN F7.
                    handle.truncate(offset)
                    handle.flush()
                    raise
        except OSError as error:
            raise AuditWriteError(
                f"Audit record {record['sequence']} could not be durably "
                f"written: {error}. The operation it gates must not proceed."
            ) from error

    # -- reading ----------------------------------------------------------

    def read_all(self) -> list[dict[str, Any]]:
        """Every well-formed record, in file order. Diagnostic and verification
        use only; nothing in the write path reads the log back."""
        if not self._path.exists():
            return []
        records: list[dict[str, Any]] = []
        with self._path.open("rb") as handle:
            for raw in handle:
                if not raw.endswith(b"\n"):
                    break
                records.append(json.loads(raw.decode("utf-8")))
        return records


# Keep the declared field order importable from here too, so a caller writing a
# record by hand cannot drift from the serialiser.
FIELDS = FIELD_ORDER
