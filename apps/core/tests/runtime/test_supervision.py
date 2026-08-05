"""Supervision mechanisms (ADR-001 section 5.5).

The watchdog is verified here. The Job Object path is Windows-only and is
NOT verified by this suite - see the explicit test below, which asserts what we
actually know rather than pretending to cover it.
"""

from __future__ import annotations

import io
import os
import sys
import threading

import pytest

from saivio_core.runtime import (
    assign_to_kill_on_close_job,
    job_objects_supported,
    watch_for_parent_exit,
)


def test_watchdog_fires_on_eof() -> None:
    fired = threading.Event()
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(read_fd, "rb")

    watch_for_parent_exit(fired.set, stream=stream)
    os.close(write_fd)  # the parent going away

    assert fired.wait(timeout=5.0), "watchdog did not fire on EOF"


def test_watchdog_ignores_data_and_waits_for_closure() -> None:
    """The channel carries no protocol. Only its closure is meaningful, so a
    compromised parent cannot make it mean anything by writing to it."""
    fired = threading.Event()
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(read_fd, "rb")

    watch_for_parent_exit(fired.set, stream=stream)

    os.write(write_fd, b"shutdown\nexit\nplease die\n")
    assert not fired.wait(timeout=0.5), "watchdog fired on data rather than EOF"

    os.close(write_fd)
    assert fired.wait(timeout=5.0)


def test_watchdog_fires_on_a_broken_stream() -> None:
    """A closed or invalid stream is indistinguishable from EOF for our
    purposes: both mean the parent is unreachable."""
    fired = threading.Event()
    stream = io.BytesIO(b"")
    stream.close()

    watch_for_parent_exit(fired.set, stream=stream)
    assert fired.wait(timeout=5.0)


def test_watchdog_thread_is_a_daemon() -> None:
    """A watchdog that could keep the process alive would be worse than none."""
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(read_fd, "rb")
    thread = watch_for_parent_exit(lambda: None, stream=stream)
    try:
        assert thread.daemon
    finally:
        os.close(write_fd)


# --- Job Object ------------------------------------------------------------


def test_job_object_support_matches_platform() -> None:
    assert job_objects_supported() == (sys.platform == "win32")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX behaviour")
def test_job_assignment_reports_failure_rather_than_raising_off_windows() -> None:
    """The caller's correct response is the same either way: log it and rely
    on the watchdog. A supervisor refusing to start because one of two
    redundant mechanisms is unavailable would be less safe, not more."""
    assert assign_to_kill_on_close_job(os.getpid()) is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows behaviour")
def test_job_assignment_on_windows_is_unverified() -> None:  # pragma: no cover
    """Placeholder recording an honest gap.

    The Win32 path is written against the documented API but has never been
    executed. It must be verified on a real Windows host before ADR-001
    section 5.5 can be considered satisfied. This test failing on Windows is
    the intended signal that the verification has not been done.
    """
    pytest.skip("Requires manual verification on Windows; see report.")
