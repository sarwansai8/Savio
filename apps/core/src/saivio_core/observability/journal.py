"""Structured logging (closes audit finding C2; implements ADR-001 §5.3).

ADR-001 §5.3 requires boundary rejections to be "logged by category and counter
only - never the supplied value." Until now the counter existed and nothing
emitted it, so the sidecar refused attacks silently and forgot them.

Three constraints shape this module.

**stderr, never stdout.** stdout carries the ``SAIVIO_READY port=`` handshake
(ADR-001 §5.2). A log line on stdout would be parsed by the shell as protocol,
or would push the handshake past the point where the shell stops reading. This
is not a preference; it is the reason `print()` to stdout appears exactly once in
this codebase.

**Injected, not global.** No module-level logger, no ``logging.getLogger``
singleton. A ``Journal`` is constructed at startup and passed to the components
that need it, matching how ``RejectionCounter``, ``AuditLog``, and ``Dispatcher``
are already wired. Global mutable state is banned, and a global logger is exactly
that - reconfigurable from anywhere, at any time, by any import.

**Scalars only, redacted.** Fields are scalars, passed through the redaction
pass. See ``redaction.py`` for why nested structures are refused.

This is *not* the audit log. The audit log is the tamper-evident record of
privileged operations (ADR-003); the journal is operational telemetry. They have
different retention, different integrity requirements, and different consumers.
Conflating them would mean either an audit trail full of debug noise or telemetry
that has to be hash-chained.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Protocol

from saivio_core.observability.redaction import Scalar, SecretRegistry, redact_fields

__all__ = ["Journal", "Level", "NullJournal", "Sink"]


class Level(Enum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class Sink(Protocol):
    """Anywhere a line can be written.

    Narrower than ``TextIO`` on purpose: the journal needs exactly two methods,
    and demanding the full file protocol would exclude legitimate sinks - an
    in-memory buffer in a test, a discard sink, a future ring buffer.
    """

    def write(self, text: str, /) -> int: ...

    def flush(self) -> None: ...


#: Module-level so it is not a mutable class attribute (RUF012) and cannot be
#: reassigned per instance.
_LEVEL_ORDER: Mapping[Level, int] = MappingProxyType(
    {Level.DEBUG: 0, Level.INFO: 1, Level.WARNING: 2, Level.ERROR: 3}
)


class Journal:
    """Emits one JSON object per line to a stream, with secrets removed."""

    __slots__ = ("_lock", "_min_level", "_secrets", "_stream")

    def __init__(
        self,
        *,
        stream: Sink | None = None,
        secrets: SecretRegistry | None = None,
        min_level: Level = Level.INFO,
    ) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._secrets = secrets if secrets is not None else SecretRegistry()
        self._min_level = min_level
        # Serialised so two threads cannot interleave halves of a line. A
        # partially-written JSON object is worse than a missing one: it breaks
        # every downstream parser rather than losing one event.
        self._lock = threading.Lock()

    @property
    def secrets(self) -> SecretRegistry:
        """The registry, so callers can register a secret at creation time."""
        return self._secrets

    def event(self, name: str, /, *, level: Level = Level.INFO, **fields: Scalar) -> None:
        """Emit one event.

        The event name is positional-only: a caller legitimately logging a field
        called ``name`` must not collide with it. Found by test.

        Never raises. A logging failure must not become an application failure -
        the sidecar's job is not to log, and a full disk should degrade
        observability rather than stop the boundary from refusing requests.
        """
        if _LEVEL_ORDER[level] < _LEVEL_ORDER[self._min_level]:
            return

        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "level": level.value,
            "event": name,
            **redact_fields(fields, secrets=self._secrets),
        }

        try:
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            # A field that will not serialise is a bug, but not one worth
            # crashing a request over. Report the event name and move on.
            line = json.dumps(
                {
                    "ts": record["ts"],
                    "level": "error",
                    "event": "journal.unserialisable",
                    "original": name,
                }
            )

        try:
            with self._lock:
                self._stream.write(line + "\n")
                self._stream.flush()
        except (OSError, ValueError):
            return

    # Convenience wrappers. Named rather than positional level, so a call site
    # reads as an intent rather than an integer.

    def info(self, name: str, /, **fields: Scalar) -> None:
        self.event(name, level=Level.INFO, **fields)

    def warning(self, name: str, /, **fields: Scalar) -> None:
        self.event(name, level=Level.WARNING, **fields)

    def error(self, name: str, /, **fields: Scalar) -> None:
        self.event(name, level=Level.ERROR, **fields)


class NullJournal(Journal):
    """Discards everything.

    A real type rather than ``None``, so call sites never need a null check and
    cannot forget one. Used by tests that do not assert on telemetry, and as the
    default where a journal has not been injected.
    """

    __slots__ = ()

    def __init__(self) -> None:
        super().__init__(stream=_Discard(), min_level=Level.ERROR)

    def event(self, name: str, /, *, level: Level = Level.INFO, **fields: Scalar) -> None:
        return


class _Discard:
    """Minimal write sink. Avoids opening os.devnull for a no-op."""

    def write(self, _text: str) -> int:
        return 0

    def flush(self) -> None:
        return
