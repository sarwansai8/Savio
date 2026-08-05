"""Emit and verify an audit-log fixture across platforms (TESTPLAN F14).

F14 is the only acceptance criterion that cannot be satisfied on one machine: it
asks whether the canonical serialisation is genuinely platform-independent, which
requires a log written on one OS and verified on another.

CI closes it. One job writes a fixture and uploads it; a job on a different OS
downloads and verifies it. If the bytes differ - newline translation, locale,
Unicode normalisation, timestamp formatting - verification fails there.

Usage::

    python scripts/audit_fixture.py emit   <path>
    python scripts/audit_fixture.py verify <path>
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from saivio_core.audit import AuditLog, verify_log

#: Fixed instants, so the fixture is byte-identical on every run and any
#: difference is attributable to the platform rather than to the clock.
_MOMENTS = (
    datetime(2026, 8, 5, 14, 31, 9, 482913, tzinfo=timezone.utc),
    datetime(2026, 8, 5, 14, 31, 10, 0, tzinfo=timezone.utc),
    datetime(2026, 8, 5, 14, 31, 11, 999999, tzinfo=timezone.utc),
)

#: Targets chosen to exercise the failure modes F14 exists to catch: a Windows
#: path, a composed accent (NFC vs NFD), and a non-Latin script.
_TARGETS = ("C:/Users/sai/rapport.txt", "caf\u00e9.txt", "\u0c85\u0cb2\u0cbf.txt")

_EXPECTED_RECORDS = len(_MOMENTS)


def emit(path: Path) -> int:
    log = AuditLog(path, allow_unsafe_location=True)
    for moment, target in zip(_MOMENTS, _TARGETS, strict=True):
        log.append(
            event="intent",
            caller="ui",
            capability="fixture.crossplatform",
            tier="read_only",
            egress="none",
            target=target,
            decision="allowed",
            moment=moment,
        )
    written = path.read_bytes()
    print(f"emitted {len(written)} bytes, {_EXPECTED_RECORDS} records -> {path}")
    print(f"sha256-of-file: {_digest(written)}")
    return 0


def verify(path: Path) -> int:
    if not path.exists():
        print(f"fixture not found: {path}", file=sys.stderr)
        return 2

    blob = path.read_bytes()
    print(f"verifying {len(blob)} bytes from {path}")
    print(f"sha256-of-file: {_digest(blob)}")

    if b"\r" in blob:
        # The single most likely cross-platform defect: text-mode writing on
        # Windows translates \n to \r\n and every hash after it fails.
        print("FAIL: file contains carriage returns", file=sys.stderr)
        return 1

    result = verify_log(path, expected_last_sequence=_EXPECTED_RECORDS)
    if not result.ok:
        print(f"FAIL: {len(result.failures)} failure(s)", file=sys.stderr)
        for failure in result.failures:
            print(f"  line {failure.line}: {failure.kind.value}: {failure.detail}", file=sys.stderr)
        return 1

    print(f"OK: {result.records} records verified, chain intact")
    return 0


def _digest(blob: bytes) -> str:
    import hashlib

    return hashlib.sha256(blob).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("emit", "verify"))
    parser.add_argument("path", type=Path)
    arguments = parser.parse_args(argv)

    if arguments.action == "emit":
        return emit(arguments.path)
    return verify(arguments.path)


if __name__ == "__main__":
    raise SystemExit(main())
