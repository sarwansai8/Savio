"""``file.hash`` behaviour, including the cases that make it safe.

The interesting tests here are not "does sha256 work". They are the ones that
distinguish *could not look* from *looked and found nothing* (R1), and the ones
covering inputs that are not ordinary files.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from saivio_core.capabilities import FILE_HASH_CAPABILITY, FileHashExecutor
from saivio_core.capabilities.file_hash import CHUNK_BYTES, HASH_ALGORITHM, _hash_file
from saivio_core.execution import ExecutionRequest, ExecutionResult, ExecutionStatus

CAPABILITY_ID = FILE_HASH_CAPABILITY.id


def _run(target: str | None, **parameters: object) -> ExecutionResult:
    request = ExecutionRequest(CAPABILITY_ID, target=target, parameters=parameters)
    return asyncio.run(FileHashExecutor().run(request))


# --- correctness -----------------------------------------------------------


def test_digest_matches_hashlib(tmp_path: Path) -> None:
    payload = b"the quick brown fox"
    target = tmp_path / "f.bin"
    target.write_bytes(payload)

    result = _run(str(target))
    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["digest"] == hashlib.sha256(payload).hexdigest()
    assert result.data["size_bytes"] == len(payload)
    assert result.data["algorithm"] == HASH_ALGORITHM


def test_empty_file_hashes_to_the_empty_digest(tmp_path: Path) -> None:
    """An empty file is a legitimate success, and must be distinguishable from a
    failed read - both would otherwise "return nothing"."""
    target = tmp_path / "empty.bin"
    target.write_bytes(b"")

    result = _run(str(target))
    assert result.status is ExecutionStatus.SUCCEEDED
    assert result.data is not None
    assert result.data["digest"] == hashlib.sha256(b"").hexdigest()
    assert result.data["size_bytes"] == 0


def test_file_spanning_many_chunks_is_hashed_whole(tmp_path: Path) -> None:
    """The chunk loop is where an off-by-one would silently produce a wrong
    digest for large files only - the case least likely to be noticed."""
    payload = os.urandom(CHUNK_BYTES * 2 + 12345)
    target = tmp_path / "big.bin"
    target.write_bytes(payload)

    result = _run(str(target))
    assert result.data is not None
    assert result.data["digest"] == hashlib.sha256(payload).hexdigest()
    assert result.data["size_bytes"] == len(payload)


def test_size_is_reported_from_bytes_actually_read(tmp_path: Path) -> None:
    payload = b"x" * (CHUNK_BYTES + 1)
    target = tmp_path / "one-over.bin"
    target.write_bytes(payload)

    result = _run(str(target))
    assert result.data is not None
    assert result.data["size_bytes"] == CHUNK_BYTES + 1


def test_binary_content_with_newlines_is_not_translated(tmp_path: Path) -> None:
    """Opened in binary mode. Text mode on Windows would rewrite CRLF and change
    the digest - the same hazard the audit fixture guards against."""
    payload = b"line one\r\nline two\r\n\x00\x1a"
    target = tmp_path / "crlf.bin"
    target.write_bytes(payload)

    result = _run(str(target))
    assert result.data is not None
    assert result.data["digest"] == hashlib.sha256(payload).hexdigest()


# --- evidence describes what was hashed, not what was asked ---------------


def test_symlink_reports_the_resolved_path(tmp_path: Path) -> None:
    """A symlink is followed, so the user is entitled to see where the digest
    actually came from. Reporting only the requested name would make a symlink a
    way to get an answer about a file nobody named."""
    real = tmp_path / "real.bin"
    real.write_bytes(b"real content")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):  # pragma: no cover - Windows w/o privilege
        pytest.skip("symlink creation not permitted on this platform")

    result = _run(str(link))
    assert result.data is not None
    assert result.data["digest"] == hashlib.sha256(b"real content").hexdigest()
    assert Path(result.data["path"]) == real.resolve()


def test_relative_path_is_reported_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "rel.bin"
    target.write_bytes(b"rel")
    monkeypatch.chdir(tmp_path)

    result = _run("rel.bin")
    assert result.data is not None
    assert Path(result.data["path"]).is_absolute()


def test_mtime_comes_from_the_open_handle(tmp_path: Path) -> None:
    target = tmp_path / "m.bin"
    target.write_bytes(b"m")
    expected = os.stat(target).st_mtime

    result = _run(str(target))
    assert result.data is not None
    assert result.data["modified_at"] == pytest.approx(expected)


# --- "could not look" is never "found nothing" (R1) -----------------------


def test_missing_file_is_unavailable(tmp_path: Path) -> None:
    result = _run(str(tmp_path / "nope.bin"))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_found"
    assert result.data is None


def test_directory_is_refused(tmp_path: Path) -> None:
    result = _run(str(tmp_path))
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_a_regular_file"
    assert result.data is None


@pytest.mark.parametrize("target", ["", "   ", None])
def test_absent_target_is_unavailable(target: str | None) -> None:
    result = _run(target)
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "no_target"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_unreadable_file_is_unavailable(tmp_path: Path) -> None:
    target = tmp_path / "secret.bin"
    target.write_bytes(b"secret")
    target.chmod(0o000)
    if os.geteuid() == 0:  # pragma: no cover - root ignores mode bits
        pytest.skip("running as root; mode bits are not enforced")
    try:
        result = _run(str(target))
    finally:
        target.chmod(0o600)
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "permission_denied"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
@pytest.mark.timeout(20)
def test_fifo_is_refused_rather_than_blocking(tmp_path: Path) -> None:
    """The test that found a real defect: this hung the whole suite.

    Opening a FIFO with no writer blocks *inside open*, before fstat and before
    any deadline check. The dispatcher would have returned TIMED_OUT while the
    worker thread stayed stuck forever, and anyio's thread pool is bounded - so a
    few crafted paths would wedge every offloaded operation in the process,
    audit writes included.

    Fixed with O_NONBLOCK on the open. This test is the regression guard, and it
    carries an explicit timeout so a reintroduction fails loudly in seconds
    instead of hanging CI.
    """
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    result = _run(str(fifo), deadline=time.monotonic() + 2.0)
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_a_regular_file"
    assert result.data is None


@pytest.mark.skipif(sys.platform == "win32", reason="/dev/zero is POSIX")
def test_character_device_is_refused() -> None:
    """``/dev/zero`` reads forever. On Windows the equivalent is ``NUL``, which
    reads *empty* - so without the S_ISREG check the capability would report the
    digest of zero bytes as a successful answer about a file."""
    result = _run("/dev/zero", deadline=time.monotonic() + 2.0)
    assert result.status is ExecutionStatus.UNAVAILABLE
    assert result.detail == "not_a_regular_file"


def test_regular_file_check_is_on_the_handle(tmp_path: Path) -> None:
    """Asserts the mechanism, not just the outcome.

    The check must read ``fstat`` on the open descriptor, because checking the
    path first and opening it second is a race: a symlink swapped in between
    means the verdict describes one file and the digest another.
    """
    target = tmp_path / "handle.bin"
    target.write_bytes(b"handle")
    seen: list[int] = []
    real_fstat = os.fstat

    def recording_fstat(fd: int) -> os.stat_result:
        seen.append(fd)
        return real_fstat(fd)

    monkey = pytest.MonkeyPatch()
    monkey.setattr(os, "fstat", recording_fstat)
    try:
        result = _run(str(target))
    finally:
        monkey.undo()

    assert result.status is ExecutionStatus.SUCCEEDED
    assert seen, "no descriptor was inspected; the type check cannot be race-free"


# --- deadline -------------------------------------------------------------


def test_expired_deadline_stops_the_read(tmp_path: Path) -> None:
    """The dispatcher's ``fail_after`` cancels the await, but a thread already
    inside a blocking read cannot be interrupted. Without this check a timed-out
    request would return while the thread kept reading."""
    target = tmp_path / "slow.bin"
    target.write_bytes(b"y" * (CHUNK_BYTES * 3))

    result = _run(str(target), deadline=time.monotonic() - 1.0)
    assert result.status is ExecutionStatus.TIMED_OUT
    assert result.detail == "read_deadline"
    assert result.data is None


def test_generous_deadline_succeeds(tmp_path: Path) -> None:
    target = tmp_path / "fast.bin"
    target.write_bytes(b"fast")

    result = _run(str(target), deadline=time.monotonic() + 60.0)
    assert result.status is ExecutionStatus.SUCCEEDED


def test_no_deadline_is_permitted(tmp_path: Path) -> None:
    """The dispatcher always supplies one in production, but the executor must not
    require it - a unit caller with no clock should still work."""
    target = tmp_path / "nodl.bin"
    target.write_bytes(b"nodl")
    assert _hash_file(str(target)).size_bytes == 4


def test_deadline_is_checked_before_the_first_read(tmp_path: Path) -> None:
    """Otherwise a large file always costs at least one chunk, even when the
    deadline passed before the executor was reached.

    Counts real reads. An earlier version of this test initialised a counter,
    never incremented it, and asserted it was zero - which passed regardless of
    what the code did.
    """
    target = tmp_path / "pre.bin"
    target.write_bytes(b"z" * CHUNK_BYTES * 2)

    reads: list[int] = []
    real_read = os.read

    def counting_read(fd: int, length: int, /) -> bytes:
        reads.append(length)
        return real_read(fd, length)

    monkey = pytest.MonkeyPatch()
    monkey.setattr(os, "read", counting_read)
    try:
        result = _run(str(target), deadline=time.monotonic() - 5.0)
    finally:
        monkey.undo()

    assert result.status is ExecutionStatus.TIMED_OUT
    assert reads == [], f"read {len(reads)} block(s) after the deadline had passed"


# --- failures are categories, never messages (R8) ------------------------


def test_read_failure_does_not_leak_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An OSError message can quote the path it failed on, and the path is
    caller-supplied. Only a category travels."""
    target = tmp_path / "boom.bin"
    target.write_bytes(b"boom")
    secret_marker = "SUPER-SECRET-PATH-FRAGMENT"  # noqa: S105 - the string we assert is absent

    def exploding_fstat(_fd: int) -> os.stat_result:
        raise OSError(f"failed reading {secret_marker}")

    monkeypatch.setattr(os, "fstat", exploding_fstat)
    result = _run(str(target))

    assert result.status is ExecutionStatus.FAILED
    assert result.detail == "read_error"
    assert secret_marker not in str(result.detail)


def test_details_are_short_stable_categories(tmp_path: Path) -> None:
    """A consumer branches on these, so they must not read like prose."""
    details = {
        _run(None).detail,
        _run(str(tmp_path / "missing")).detail,
        _run(str(tmp_path)).detail,
    }
    for detail in details:
        assert detail is not None
        assert detail == detail.lower()
        assert " " not in detail
        assert len(detail) <= 32


# --- the declaration ----------------------------------------------------


def test_capability_is_read_only_with_no_egress() -> None:
    """The whole reason this capability was chosen to go first. If either axis
    ever changes, the consent story changes with it."""
    assert FILE_HASH_CAPABILITY.tier.name == "READ_ONLY"
    assert FILE_HASH_CAPABILITY.egress.name == "NONE"
    assert FILE_HASH_CAPABILITY.reversible


def test_chunk_size_is_a_whole_number_of_pages() -> None:
    """Measured as the read-path optimum; asserting page alignment catches an
    edit that changes it to something the kernel has to split."""
    assert CHUNK_BYTES % 4096 == 0
    assert stat.S_IRUSR  # keeps the stat import honest
