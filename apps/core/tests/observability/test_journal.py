"""Structured logging (C2, ADR-001 §5.3)."""

from __future__ import annotations

import io
import json
import sys
import threading

import pytest

from saivio_core.observability import Journal, Level, NullJournal, SecretRegistry


def _journal(**kwargs: object) -> tuple[Journal, io.StringIO]:
    stream = io.StringIO()
    return Journal(stream=stream, **kwargs), stream  # type: ignore[arg-type]


def _lines(stream: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


# --- shape -----------------------------------------------------------------


def test_one_json_object_per_line() -> None:
    journal, stream = _journal()
    journal.info("boundary.rejected", reason="host_mismatch")
    journal.info("boundary.rejected", reason="origin_present")
    assert len(_lines(stream)) == 2


def test_record_carries_timestamp_level_and_event() -> None:
    journal, stream = _journal()
    journal.warning("audit.write_failed", capability="sys.delete")
    record = _lines(stream)[0]
    assert record["event"] == "audit.write_failed"
    assert record["level"] == "warning"
    assert str(record["ts"]).endswith("+00:00")
    assert record["capability"] == "sys.delete"


def test_timestamp_is_utc() -> None:
    journal, stream = _journal()
    journal.info("x")
    assert "+00:00" in str(_lines(stream)[0]["ts"])


def test_scalar_field_types_survive() -> None:
    journal, stream = _journal()
    journal.info("x", count=3, ratio=0.5, flag=True, absent=None, name="ui")
    record = _lines(stream)[0]
    assert record["count"] == 3
    assert record["ratio"] == 0.5
    assert record["flag"] is True
    assert record["absent"] is None
    assert record["name"] == "ui"


def test_non_ascii_is_not_escaped() -> None:
    journal, stream = _journal()
    journal.info("x", note="café ಅಲಿ")
    assert "café" in stream.getvalue()


# --- stdout must stay clean ------------------------------------------------


def test_default_stream_is_stderr_not_stdout() -> None:
    """stdout carries the SAIVIO_READY handshake. A log line there is either
    parsed as protocol or pushes the handshake out of reach."""
    journal = Journal()
    assert journal._stream is sys.stderr


def test_writing_to_a_journal_does_not_touch_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    Journal().error("boundary.rejected", reason="bad_credential")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "boundary.rejected" in captured.err


# --- level filtering -------------------------------------------------------


def test_below_minimum_level_is_dropped() -> None:
    journal, stream = _journal(min_level=Level.WARNING)
    journal.info("dropped")
    journal.warning("kept")
    assert [record["event"] for record in _lines(stream)] == ["kept"]


def test_error_is_never_dropped() -> None:
    journal, stream = _journal(min_level=Level.ERROR)
    journal.error("kept")
    assert len(_lines(stream)) == 1


# --- secrets -----------------------------------------------------------------


def test_registered_secret_is_redacted_even_under_an_innocent_key() -> None:
    """The case that actually happens: nobody writes `token=` on purpose."""
    secrets = SecretRegistry()
    secrets.register("s3cret-session-value-long-enough")
    journal, stream = _journal(secrets=secrets)

    journal.info("x", detail="failed while handling s3cret-session-value-long-enough")

    assert "s3cret" not in stream.getvalue()
    assert _lines(stream)[0]["detail"] == "[redacted]"


def test_denied_key_is_redacted_regardless_of_value() -> None:
    journal, stream = _journal()
    journal.info("x", authorization="Bearer abc", nonce="whatever")
    record = _lines(stream)[0]
    assert record["authorization"] == "[redacted]"
    assert record["nonce"] == "[redacted]"


def test_journal_exposes_its_registry_for_startup_registration() -> None:
    journal, _ = _journal()
    journal.secrets.register("a-secret-long-enough-to-register")
    assert len(journal.secrets) == 1


# --- never raises ----------------------------------------------------------


def test_unserialisable_field_does_not_raise() -> None:
    """A logging failure must not become an application failure."""
    journal, stream = _journal()
    journal.info("x", weird=object())  # type: ignore[arg-type]
    assert stream.getvalue()  # something was written


def test_broken_stream_does_not_raise() -> None:
    class Broken(io.StringIO):
        def write(self, _s: str) -> int:
            raise OSError("disk full")

    journal = Journal(stream=Broken())
    journal.error("boundary.rejected", reason="bad_credential")  # must not raise


def test_closed_stream_does_not_raise() -> None:
    stream = io.StringIO()
    stream.close()
    Journal(stream=stream).error("x")


# --- concurrency -----------------------------------------------------------


def test_concurrent_writers_never_interleave_a_line() -> None:
    """A half-written JSON object breaks every downstream parser, which is worse
    than losing one event."""
    journal, stream = _journal()
    barrier = threading.Barrier(8)

    def hammer(index: int) -> None:
        barrier.wait()
        for _ in range(50):
            journal.info("concurrent", worker=index, filler="x" * 200)

    threads = [threading.Thread(target=hammer, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    raw = stream.getvalue().splitlines()
    assert len(raw) == 400
    for line in raw:
        json.loads(line)  # every line parses on its own


# --- NullJournal -----------------------------------------------------------


def test_null_journal_discards_everything() -> None:
    journal = NullJournal()
    journal.info("x", a=1)
    journal.error("y", b=2)  # no assertion possible: that is the point


def test_null_journal_is_a_journal() -> None:
    """A real type, not None, so call sites need no null check."""
    assert isinstance(NullJournal(), Journal)
