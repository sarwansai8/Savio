"""Local file hashing — the first real capability (Milestone 2 Step 9).

``READ_ONLY`` + ``EgressClass.NONE``. Nothing leaves the machine, nothing is
modified. Chosen as the first capability precisely because it needs nothing that
does not already exist: no network, no API key, no configuration system. What it
does exercise is the whole vertical slice, for the first time with a real
executor at the end of it::

    Request -> Boundary -> Authorization -> Audit(intent)
            -> Dispatcher -> FileHashExecutor
            -> Audit(outcome) -> Response

Reputation lookup is deliberately *not* here. It is ``ACTIVE_SCAN`` +
``METADATA`` - ``Capability.__post_init__`` refuses ``READ_ONLY`` with any
egress, because a read-only capability that phones home is mislabelled and the
mislabelling is what would let it past a read-only ceiling. Sending a hash to a
third party is a different capability with a different consent story, and it
arrives in Step 10.


Why the file is opened exactly once
----------------------------------
Every check happens on the *open handle*, never on the path:

    open(path) -> fstat(handle) -> read(handle)

Checking the path and then opening it is a time-of-check-to-time-of-use race: a
symlink swapped between the two calls means the answer describes one file and the
digest describes another. Since the handle is what gets read, the handle is what
gets inspected.

``S_ISREG`` on that handle is doing more work than it looks like. It rejects
directories, sockets, FIFOs, and - on Windows - the reserved device names. ``NUL``
is the one that matters: opening it succeeds and reads empty, so without this
check the capability would cheerfully report the SHA-256 of zero bytes as though
it had hashed a file. *(Windows behaviour is reasoned from the documented API and
is UNVERIFIED here; the development sandbox is Linux. Tracked with B1.)*

The open itself must not block either, which is a separate problem from the
deadline and is solved by ``O_NONBLOCK`` - see the comment in ``_hash_file``.
That was found by a test that hung the suite, not by reading the code.


Why there is no maximum file size
---------------------------------
The obvious guard - refuse files over N bytes - was measured and then dropped.

The read is streamed, so a large file is not a memory risk. Time is already
bounded, both by the dispatcher's deadline and by the per-chunk deadline check
below. That leaves a byte ceiling protecting nothing, at the cost of a constant
whose only honest derivation is throughput, and throughput here is not knowable
from this machine.

Measured in the development sandbox (SSD): SHA-256 runs at 1.8-2.1 GB/s CPU-bound
and 0.8-1.35 GB/s reading from disk. Deriving a ceiling from those numbers would
be tuning a constant against the one input I have. A OneDrive cloud placeholder
is a plausible real target for this capability and materialises at network speed
- three orders of magnitude slower - which would make any ceiling derived here
wrong by that margin in the direction that refuses legitimate work.

So the deadline bounds the operation and the evidence reports how many bytes were
actually hashed. A ceiling is recorded in FUTURE-RESEARCH as MEASUREMENT-GATED:
it needs a real user's file-size distribution, not an estimate.

``CHUNK_BYTES`` *is* measured, and is the one constant here that a benchmark can
legitimately settle - see below.
"""

from __future__ import annotations

import hashlib
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio.to_thread

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

__all__ = [
    "CHUNK_BYTES",
    "FILE_HASH_CAPABILITY",
    "HASH_ALGORITHM",
    "FileHashExecutor",
    "HashOutcome",
]

FILE_HASH_CAPABILITY = Capability(
    id="file.hash",
    tier=RiskTier.READ_ONLY,
    egress=EgressClass.NONE,
    disclosure=(
        "Read a file on this computer and calculate its SHA-256 fingerprint. "
        "Nothing is sent anywhere and nothing is changed."
    ),
    reversible=True,
)

#: One algorithm. Adding md5 and sha1 in the same pass is nearly free and Step 10
#: will want them, because reputation services key on different digests - but
#: building for that now would be implementing a future idea early, and the read
#: loop is four lines to revisit when a caller actually needs it.
HASH_ALGORITHM = "sha256"

#: Measured, not guessed. SHA-256 throughput reading a 512 MiB file in the
#: development sandbox:
#:
#:     chunk     warm        cold
#:      64 KiB   1800 MB/s    807 MB/s
#:       1 MiB   1951 MB/s   1347 MB/s
#:       4 MiB   1854 MB/s   1200 MB/s
#:
#: 64 KiB costs 40% of cold-read throughput; 4 MiB gives none of it back. The
#: hash function itself is flat from 4 KiB to 4 MiB (~1.9 GB/s), so this is a
#: read-path choice, not a digest one.
CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class HashOutcome:
    """What was hashed, as opposed to what was asked for.

    ``resolved_path`` is reported separately from the requested target because
    they can differ: a symlink is followed, and the user is entitled to see that
    the digest describes a file somewhere else. Reporting only the request would
    make a symlink into a way to get an answer about a file the user never named.
    """

    algorithm: str
    digest: str
    size_bytes: int
    resolved_path: str
    modified_at: float

    def as_evidence(self) -> dict[str, Any]:
        """The shape a caller sees.

        First evidence format in the project, so it sets a precedent: flat,
        scalar, self-describing. ``algorithm`` travels with ``digest`` because a
        bare hex string is ambiguous, and a consumer that guesses the algorithm
        from the length will guess wrong the first time two algorithms share one.
        """
        return {
            "algorithm": self.algorithm,
            "digest": self.digest,
            "size_bytes": self.size_bytes,
            "path": self.resolved_path,
            "modified_at": self.modified_at,
        }


class FileHashExecutor:
    """Implements ``Executor`` for ``file.hash``.

    Holds no state and no configuration. An executor that can be constructed
    without arguments cannot be mis-constructed, and there is nothing here worth
    injecting.
    """

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        """Hash the requested file, off the event loop.

        File reads block. Running one inline would stall every other request for
        the duration - which on a cloud-placeholder file could be a network
        round trip - so the whole read happens on a worker thread, the same way
        audit's ``fsync`` does.

        Returns statuses rather than raising. The dispatcher would convert an
        exception into ``FAILED`` with only its type name, which is correct but
        loses the distinction between "the file is not there" and "the read
        broke". ``UNAVAILABLE`` is used for a precondition the caller can fix by
        naming a different file; ``FAILED`` means the read itself went wrong.
        """
        target = request.target
        if target is None or not target.strip():
            return ExecutionResult.failure(
                request.capability_id,
                ExecutionStatus.UNAVAILABLE,
                detail="no_target",
            )

        deadline = request.parameters.get("deadline")
        try:
            outcome = await anyio.to_thread.run_sync(lambda: _hash_file(target, deadline=deadline))
        except FileNotFoundError:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_found"
            )
        except PermissionError:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="permission_denied"
            )
        except IsADirectoryError:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_a_regular_file"
            )
        except _NotRegularFileError:
            # Directories, FIFOs, sockets, Windows device names. Separated from
            # IsADirectoryError because that one is only raised on some platforms
            # and only for directories.
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_a_regular_file"
            )
        except _DeadlineExceededError:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.TIMED_OUT, detail="read_deadline"
            )
        except OSError:
            # Type withheld deliberately: an OSError's message can quote the path
            # it failed on, and the path is caller-supplied (R8).
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.FAILED, detail="read_error"
            )

        return ExecutionResult.success(request.capability_id, outcome.as_evidence())


class _NotRegularFileError(OSError):
    """The open handle does not refer to a regular file."""


class _DeadlineExceededError(OSError):
    """The read did not finish inside the time it was given."""


def _hash_file(target: str, *, deadline: float | None = None) -> HashOutcome:
    """Hash one file. Blocking; call from a worker thread.

    ``deadline`` is an absolute ``time.monotonic()`` value. It is checked once per
    chunk, so overshoot is bounded by the time one chunk takes - about 0.8s on a
    1.25 MB/s cloud-placeholder read, and unmeasurably small on local disk.

    Checking it here at all is the point: the dispatcher's ``fail_after`` cancels
    the *await*, but a thread already inside a blocking ``read`` cannot be
    interrupted. Without this, a timed-out request would return while the thread
    kept burning I/O until the file ended.
    """
    digest = hashlib.new(HASH_ALGORITHM)
    total = 0

    # O_NONBLOCK is load-bearing, and was added after a test hung the suite.
    #
    # Opening a FIFO for reading blocks until a writer appears - before fstat,
    # before the loop, before any deadline can be checked. The dispatcher's
    # `fail_after` would still return TIMED_OUT to the caller, but the worker
    # thread would be stuck in `open` forever. anyio's thread pool is bounded, so
    # a handful of FIFO targets would exhaust it and wedge every other offloaded
    # operation in the process - including audit writes. Local denial of service
    # from a crafted path.
    #
    # For a regular file O_NONBLOCK changes nothing about the reads below; it only
    # stops the open itself from waiting. O_BINARY matters on Windows, where the
    # descriptor would otherwise translate newlines and change the digest.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(target, flags)

    with open(descriptor, "rb", buffering=0, closefd=True) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _NotRegularFileError(f"not a regular file: mode {stat.S_IFMT(info.st_mode):#o}")

        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise _DeadlineExceededError("read deadline reached")
            block = handle.read(CHUNK_BYTES)
            if not block:
                break
            digest.update(block)
            total += len(block)

    # Reported from the handle's fstat, not from a second stat() of the path.
    # Two stats can disagree, and the one that matters is the file that was
    # actually read.
    return HashOutcome(
        algorithm=HASH_ALGORITHM,
        digest=digest.hexdigest(),
        size_bytes=total,
        resolved_path=str(Path(target).resolve()),
        modified_at=info.st_mtime,
    )
