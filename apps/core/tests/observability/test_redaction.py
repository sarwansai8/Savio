"""Redaction (ENGINEERING.md R8)."""

from __future__ import annotations

import threading

import pytest

from saivio_core.observability import (
    DENY_KEY_FRAGMENTS,
    MAX_VALUE_LENGTH,
    REDACTED,
    SecretRegistry,
    redact_fields,
)
from saivio_core.observability.redaction import MIN_REGISTERED_LENGTH

SECRET = "kR3v-a-long-enough-session-value"  # noqa: S105 - test fixture


# --- key denylist ----------------------------------------------------------


@pytest.mark.parametrize("fragment", sorted(DENY_KEY_FRAGMENTS))
def test_every_denied_fragment_is_enforced(fragment: str) -> None:
    """The list is only worth having if each entry actually fires."""
    assert redact_fields({fragment: "value"})[fragment] == REDACTED


def test_denied_fragment_matches_as_a_substring() -> None:
    assert redact_fields({"session_token_id": "x"})["session_token_id"] == REDACTED


def test_denied_key_matching_is_case_insensitive() -> None:
    assert redact_fields({"Authorization": "x"})["Authorization"] == REDACTED


def test_denied_key_is_redacted_even_when_empty() -> None:
    """The key check is unconditional, so an empty secret still reads as one."""
    assert redact_fields({"nonce": ""})["nonce"] == REDACTED


def test_ordinary_key_survives() -> None:
    assert redact_fields({"capability": "sys.ping"})["capability"] == "sys.ping"


# --- value registry --------------------------------------------------------


def test_exact_secret_value_is_redacted() -> None:
    secrets = SecretRegistry()
    secrets.register(SECRET)
    assert redact_fields({"detail": SECRET}, secrets=secrets)["detail"] == REDACTED


def test_embedded_secret_redacts_the_whole_value() -> None:
    """Partial redaction would leak length and position; the field goes."""
    secrets = SecretRegistry()
    secrets.register(SECRET)
    fields = {"message": f"failed handling {SECRET} at step 3"}
    assert redact_fields(fields, secrets=secrets)["message"] == REDACTED


def test_unregistered_value_survives() -> None:
    secrets = SecretRegistry()
    secrets.register(SECRET)
    assert redact_fields({"detail": "harmless"}, secrets=secrets)["detail"] == "harmless"


def test_forgotten_secret_stops_being_redacted() -> None:
    secrets = SecretRegistry()
    secrets.register(SECRET)
    secrets.forget(SECRET)
    assert redact_fields({"detail": SECRET}, secrets=secrets)["detail"] == SECRET


def test_short_values_are_refused_by_the_registry() -> None:
    """Registering "a" would redact every field containing the letter a -
    destroying the log while appearing to protect it."""
    secrets = SecretRegistry()
    secrets.register("short")
    assert len(secrets) == 0
    assert redact_fields({"detail": "short"}, secrets=secrets)["detail"] == "short"


def test_boundary_length_is_accepted() -> None:
    secrets = SecretRegistry()
    secrets.register("x" * MIN_REGISTERED_LENGTH)
    assert len(secrets) == 1


def test_registry_ignores_non_strings() -> None:
    secrets = SecretRegistry()
    secrets.register(12345678)  # type: ignore[arg-type]
    assert len(secrets) == 0


def test_registry_is_thread_safe() -> None:
    secrets = SecretRegistry()
    barrier = threading.Barrier(8)

    def add(index: int) -> None:
        barrier.wait()
        for offset in range(50):
            secrets.register(f"secret-value-{index}-{offset}")

    threads = [threading.Thread(target=add, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(secrets) == 400


def test_lookup_during_registration_does_not_raise() -> None:
    secrets = SecretRegistry()
    stop = threading.Event()
    errors: list[Exception] = []

    def reader() -> None:
        try:
            while not stop.is_set():
                secrets.contains_any("some text to scan")
        except Exception as error:  # pragma: no cover
            errors.append(error)

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        for index in range(200):
            secrets.register(f"registered-secret-{index}")
    finally:
        stop.set()
        thread.join(timeout=30)
    assert not errors


# --- truncation ------------------------------------------------------------


def test_long_value_is_truncated() -> None:
    """An unbounded log field is a way to fill a disk, and attacker-controlled
    input reaching a log is the common case."""
    result = redact_fields({"detail": "y" * (MAX_VALUE_LENGTH + 100)})["detail"]
    assert isinstance(result, str)
    assert result.endswith("...[truncated]")
    assert len(result) == MAX_VALUE_LENGTH + len("...[truncated]")


def test_value_at_the_limit_is_not_truncated() -> None:
    value = "y" * MAX_VALUE_LENGTH
    assert redact_fields({"detail": value})["detail"] == value


def test_secret_check_precedes_truncation() -> None:
    """Otherwise a long value containing a secret would be truncated to a prefix
    that still contains it."""
    secrets = SecretRegistry()
    secrets.register(SECRET)
    fields = {"detail": SECRET + "z" * (MAX_VALUE_LENGTH + 100)}
    assert redact_fields(fields, secrets=secrets)["detail"] == REDACTED


# --- non-strings -----------------------------------------------------------


def test_non_string_scalars_pass_through() -> None:
    fields = {"count": 7, "ratio": 1.5, "flag": False, "absent": None}
    assert redact_fields(fields) == fields
