"""Confirmation tokens and store (ADR-002 section 6)."""

from __future__ import annotations

import threading
import time
from datetime import timedelta, timezone

import pytest

from saivio_core.authz import (
    AlreadyUsedError,
    CallerClass,
    ConfirmationStore,
    ExpiredTokenError,
    MismatchError,
    UnknownTokenError,
    WrongCallerError,
    new_confirmation,
    normalize_target,
)
from saivio_core.authz.confirmation import CONFIRMATION_TTL

CAPABILITY = "sys.delete"
TARGET = "C:/Users/sai/report.txt"


@pytest.fixture
def store() -> ConfirmationStore:
    return ConfirmationStore()


def _issue(store: ConfirmationStore, **overrides: object) -> object:
    kwargs: dict[str, object] = {
        "capability_id": CAPABILITY,
        "target": TARGET,
        "caller_class": CallerClass.UI,
    }
    kwargs.update(overrides)
    return store.issue(**kwargs)  # type: ignore[arg-type]


def _consume(store: ConfirmationStore, token: object, **overrides: object) -> object:
    kwargs: dict[str, object] = {
        "token_id": token.token_id,  # type: ignore[attr-defined]
        "nonce": token.nonce,  # type: ignore[attr-defined]
        "capability_id": CAPABILITY,
        "target": TARGET,
        "confirming_caller": CallerClass.UI,
    }
    kwargs.update(overrides)
    return store.consume(**kwargs)  # type: ignore[arg-type]


# --- token model -----------------------------------------------------------


def test_token_values_are_random_and_distinct() -> None:
    tokens = [
        new_confirmation(capability_id=CAPABILITY, target=TARGET, caller_class=CallerClass.UI)
        for _ in range(50)
    ]
    assert len({t.token_id for t in tokens}) == 50
    assert len({t.nonce for t in tokens}) == 50
    # Handle and secret are separate values, not one repeated.
    assert all(t.token_id != t.nonce for t in tokens)


def test_token_is_immutable() -> None:
    token = new_confirmation(capability_id=CAPABILITY, target=TARGET, caller_class=CallerClass.UI)
    with pytest.raises((AttributeError, TypeError)):
        token.capability_id = "something.else"  # type: ignore[misc]


def test_expiry_is_utc_and_sixty_seconds() -> None:
    token = new_confirmation(capability_id=CAPABILITY, target=TARGET, caller_class=CallerClass.UI)
    assert token.issued_at.tzinfo is timezone.utc
    assert token.expires_at.tzinfo is timezone.utc
    assert token.expires_at - token.issued_at == CONFIRMATION_TTL


def test_repr_never_leaks_the_nonce() -> None:
    token = new_confirmation(capability_id=CAPABILITY, target=TARGET, caller_class=CallerClass.UI)
    assert token.nonce not in repr(token)
    assert token.nonce not in str(token)
    assert token.nonce not in f"{token}"


def test_expiry_is_enforced_on_the_monotonic_clock() -> None:
    """A backwards wall-clock jump - sleep resume, NTP correction, timezone
    change - must not extend a token's life while the machine is unattended."""
    token = new_confirmation(
        capability_id=CAPABILITY,
        target=TARGET,
        caller_class=CallerClass.UI,
        ttl=timedelta(seconds=0),
    )
    assert token.has_expired()
    assert token.deadline <= time.monotonic()


# --- target normalisation --------------------------------------------------


def test_normalisation_is_deterministic() -> None:
    assert normalize_target("  a/b.txt  ") == normalize_target("a/b.txt")


def test_normalisation_is_unicode_stable() -> None:
    """The same filename typed two ways must not be two different targets."""
    assert normalize_target("cafe\u0301.txt") == normalize_target("caf\u00e9.txt")


def test_normalisation_does_not_fold_case() -> None:
    """Folding would make two distinct files on a case-sensitive filesystem
    compare equal. Normalisation must never widen equality."""
    assert normalize_target("Report.txt") != normalize_target("report.txt")


def test_empty_target_is_refused() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        normalize_target("   ")


# --- the happy path --------------------------------------------------------


def test_valid_confirmation_is_accepted(store: ConfirmationStore) -> None:
    token = _issue(store)
    consumed = _consume(store, token)
    assert consumed.capability_id == CAPABILITY  # type: ignore[attr-defined]


def test_target_is_matched_after_normalisation(store: ConfirmationStore) -> None:
    token = _issue(store)
    assert _consume(store, token, target=f"  {TARGET}  ")


# --- replay ----------------------------------------------------------------


def test_reuse_is_refused(store: ConfirmationStore) -> None:
    token = _issue(store)
    _consume(store, token)
    with pytest.raises(AlreadyUsedError):
        _consume(store, token)


def test_used_flag_is_observable(store: ConfirmationStore) -> None:
    token = _issue(store)
    assert not store.is_used(token.token_id)  # type: ignore[attr-defined]
    _consume(store, token)
    assert store.is_used(token.token_id)  # type: ignore[attr-defined]


def test_concurrent_double_confirmation_admits_exactly_one(
    store: ConfirmationStore,
) -> None:
    """FastAPI runs sync endpoints in a threadpool, so this is a real race on
    one machine, not a distributed-systems hypothetical."""
    token = _issue(store)
    successes: list[object] = []
    conflicts: list[Exception] = []
    barrier = threading.Barrier(8)

    def attempt() -> None:
        barrier.wait()
        try:
            successes.append(_consume(store, token))
        except AlreadyUsedError as error:
            conflicts.append(error)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(successes) == 1, f"{len(successes)} threads spent the same token"
    assert len(conflicts) == 7


# --- rejection cases -------------------------------------------------------


def test_unknown_token_is_refused(store: ConfirmationStore) -> None:
    token = _issue(store)
    with pytest.raises(UnknownTokenError):
        _consume(store, token, token_id="not-a-real-token")  # noqa: S106


def test_forged_nonce_is_refused(store: ConfirmationStore) -> None:
    """A leaked token_id - from an audit record, say - is useless alone."""
    token = _issue(store)
    with pytest.raises(UnknownTokenError):
        _consume(store, token, nonce="forged-nonce-value")


def test_forged_nonce_does_not_spend_the_token(store: ConfirmationStore) -> None:
    """A failed guess must not consume the user's confirmation, or guessing
    becomes a denial-of-service against the person trying to approve."""
    token = _issue(store)
    with pytest.raises(UnknownTokenError):
        _consume(store, token, nonce="wrong")
    assert _consume(store, token)


def test_wrong_capability_is_refused(store: ConfirmationStore) -> None:
    token = _issue(store)
    with pytest.raises(MismatchError):
        _consume(store, token, capability_id="sys.something.else")


def test_wrong_target_is_refused(store: ConfirmationStore) -> None:
    """The token authorises deleting one file, not another."""
    token = _issue(store)
    with pytest.raises(MismatchError):
        _consume(store, token, target="C:/Users/sai/other.txt")


def test_expired_token_is_refused(store: ConfirmationStore) -> None:
    token = _issue(store, ttl=timedelta(seconds=0))
    with pytest.raises(ExpiredTokenError):
        _consume(store, token)


def test_expired_token_is_dropped_not_left_to_linger(store: ConfirmationStore) -> None:
    token = _issue(store, ttl=timedelta(seconds=0))
    with pytest.raises(ExpiredTokenError):
        _consume(store, token)
    assert store.lookup(token.token_id) is None  # type: ignore[attr-defined]


def test_token_valid_just_before_expiry(store: ConfirmationStore) -> None:
    token = _issue(store, ttl=timedelta(seconds=30))
    assert _consume(store, token)


# --- voice can never confirm ------------------------------------------------


@pytest.mark.parametrize(
    "caller",
    [c for c in CallerClass if c is not CallerClass.UI],
)
def test_only_the_ui_may_confirm(store: ConfirmationStore, caller: CallerClass) -> None:
    """Exhaustive over the enum: adding a caller class later cannot silently
    gain the ability to confirm."""
    token = _issue(store)
    with pytest.raises(WrongCallerError):
        _consume(store, token, confirming_caller=caller)


def test_refused_caller_does_not_spend_the_token(store: ConfirmationStore) -> None:
    token = _issue(store)
    with pytest.raises(WrongCallerError):
        _consume(store, token, confirming_caller=CallerClass.VOICE)
    assert _consume(store, token)


def test_caller_is_checked_before_anything_else(store: ConfirmationStore) -> None:
    """A voice confirmation is refused before other fields are examined, so no
    amount of guessing at them changes the outcome."""
    with pytest.raises(WrongCallerError):
        store.consume(
            token_id="nonexistent",  # noqa: S106
            nonce="nonsense",
            capability_id="whatever",
            target="anything",
            confirming_caller=CallerClass.VOICE,
        )


# --- cleanup ---------------------------------------------------------------


def test_cleanup_removes_expired_tokens(store: ConfirmationStore) -> None:
    _issue(store, ttl=timedelta(seconds=0))
    _issue(store, ttl=timedelta(seconds=0))
    live = _issue(store)

    assert store.cleanup_expired() == 2
    assert len(store) == 1
    assert store.lookup(live.token_id) is not None  # type: ignore[attr-defined]


def test_cleanup_keeps_spent_tokens(store: ConfirmationStore) -> None:
    """Forgetting a spent token turns a replay - which must be a conflict -
    into an unknown token, and the difference matters in an audit trail."""
    token = _issue(store)
    _consume(store, token)
    store.cleanup_expired()
    with pytest.raises(AlreadyUsedError):
        _consume(store, token)


def test_cleanup_on_an_empty_store_is_harmless(store: ConfirmationStore) -> None:
    assert store.cleanup_expired() == 0
