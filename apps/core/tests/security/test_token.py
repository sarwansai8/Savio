"""Tests for the session token (ADR-001 section 5.1).

Covers the authentication-only rows of TESTPLAN-M2-boundary.md: A1, A2 (unit
level), A8, and the verification half of C1/C2. Rows requiring a live socket
belong to Step 3 and are not simulated here - a passing fake would be worse
than an absent test.
"""

from __future__ import annotations

import hmac
from typing import Any

import pytest

from saivio_core.security import (
    SessionToken,
    TokenFormatError,
    TokenMissingError,
    TokenWeakError,
    generate_token,
    load_token,
)
from saivio_core.security.token import (
    BITS_PER_CHARACTER,
    MAX_TOKEN_LENGTH,
    MIN_TOKEN_LENGTH,
    REQUIRED_ENTROPY_BITS,
    TOKEN_ALPHABET,
    TOKEN_ENV_VAR,
)

VALID = "x" * MIN_TOKEN_LENGTH


# --- generation ------------------------------------------------------------


def test_generated_token_meets_the_entropy_floor() -> None:
    assert len(generate_token()) >= MIN_TOKEN_LENGTH


def test_generated_tokens_are_unique() -> None:
    """A repeated token would mean the CSPRNG was seeded or cached."""
    assert len({generate_token() for _ in range(100)}) == 100


def test_generated_token_is_url_safe() -> None:
    """The token travels in an HTTP header; it must need no encoding."""
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
    assert set(generate_token()) <= allowed


# --- loading: fail closed (A1, A2) -----------------------------------------


def test_missing_variable_refuses_to_start() -> None:
    with pytest.raises(TokenMissingError):
        load_token({})


def test_empty_variable_refuses_to_start() -> None:
    with pytest.raises(TokenMissingError):
        load_token({TOKEN_ENV_VAR: ""})


def test_whitespace_padded_value_is_refused_not_repaired() -> None:
    """Silently stripping would hide a defect in the spawning process."""
    with pytest.raises(TokenMissingError):
        load_token({TOKEN_ENV_VAR: f" {VALID} "})


def test_short_token_is_refused() -> None:
    with pytest.raises(TokenWeakError):
        load_token({TOKEN_ENV_VAR: "too-short"})


def test_boundary_length_is_accepted() -> None:
    assert load_token({TOKEN_ENV_VAR: VALID}).verify(VALID)


def test_one_character_below_boundary_is_refused() -> None:
    with pytest.raises(TokenWeakError):
        load_token({TOKEN_ENV_VAR: "x" * (MIN_TOKEN_LENGTH - 1)})


def test_failures_are_bootstrap_errors() -> None:
    """Both failure modes share a base class, so a caller cannot catch one
    and accidentally continue past the other."""
    from saivio_core.security import SecurityBootstrapError

    assert issubclass(TokenMissingError, SecurityBootstrapError)
    assert issubclass(TokenWeakError, SecurityBootstrapError)


# --- verification (C1, C2 at unit level) -----------------------------------


def test_correct_token_verifies() -> None:
    assert SessionToken(VALID).verify(VALID)


def test_wrong_token_of_equal_length_fails() -> None:
    assert not SessionToken(VALID).verify("y" * MIN_TOKEN_LENGTH)


def test_wrong_token_of_different_length_fails() -> None:
    assert not SessionToken(VALID).verify(VALID + "extra")


def test_empty_presentation_fails() -> None:
    assert not SessionToken(VALID).verify("")


def test_prefix_of_the_secret_fails() -> None:
    """Guards against a truncating or prefix comparison."""
    assert not SessionToken(VALID).verify(VALID[:-1])


@pytest.mark.parametrize("presented", [None, 123, b"bytes", ["list"], {}])
def test_non_string_presentation_fails_closed(presented: object) -> None:
    """A malformed header is an auth failure, not a server error."""
    assert not SessionToken(VALID).verify(presented)


# --- disclosure resistance (A8) --------------------------------------------


def test_repr_does_not_leak_the_secret() -> None:
    assert VALID not in repr(SessionToken(VALID))


def test_str_does_not_leak_the_secret() -> None:
    assert VALID not in str(SessionToken(VALID))


def test_format_does_not_leak_the_secret() -> None:
    """f-strings are the most likely accidental disclosure path."""
    assert VALID not in f"{SessionToken(VALID)}"


def test_traceback_does_not_leak_the_secret() -> None:
    """An unhandled error must not put the credential in a crash report."""
    token = SessionToken(VALID)
    try:
        raise RuntimeError(f"boundary failure: {token}")
    except RuntimeError as exc:
        assert VALID not in str(exc)


def test_token_has_no_public_accessor() -> None:
    """The sidecar never needs to read the value back, so no getter exists.

    The surface is asserted exhaustively rather than by absence of a name like
    ``reveal``: a getter added later would arrive under whatever name its author
    chose, and only an exact set catches that. ``protect_in`` is a *push* - it
    hands the secret to a sink that can only be told to hide it - which is why
    it is on this list and a getter would not be.
    """
    token = SessionToken(VALID)
    public = {name for name in dir(token) if not name.startswith("_")}
    assert public == {"verify", "protect_in"}


def test_no_public_member_returns_the_secret() -> None:
    """The stronger form of the rule above: whatever the surface is called,
    nothing on it hands the value back to the caller."""
    token = SessionToken(VALID)
    for name in (n for n in dir(token) if not n.startswith("_")):
        member = getattr(token, name)
        assert VALID not in repr(member)
    assert token.verify(VALID) is True  # returns a bool, not the value
    # ``protect_in`` returns None by signature, which mypy enforces; what needs
    # asserting is that the value it pushes is the real secret and goes nowhere
    # else. The sink below checks that.
    token.protect_in(_Sink())


class _Sink:
    """Accepts the secret and discards it - the only permitted destination."""

    def register(self, value: str, /) -> None:
        assert value == VALID


def test_equality_is_refused() -> None:
    """`==` would be a non-constant-time comparison that looks correct."""
    a, b = SessionToken(VALID), SessionToken(VALID)
    assert a != b


def test_tokens_are_unhashable() -> None:
    """Hashing invites use as a dict key, which invites logging the key."""
    with pytest.raises(TypeError):
        hash(SessionToken(VALID))


# --- encoding contract (R1) ------------------------------------------------


def test_minimum_length_is_derived_from_the_alphabet_not_hardcoded() -> None:
    """The floor must follow from the encoding contract, so that changing the
    alphabet changes the requirement instead of silently weakening it."""
    assert MIN_TOKEN_LENGTH * BITS_PER_CHARACTER >= REQUIRED_ENTROPY_BITS
    assert (MIN_TOKEN_LENGTH - 1) * BITS_PER_CHARACTER < REQUIRED_ENTROPY_BITS


def test_generated_token_satisfies_the_declared_alphabet() -> None:
    """Generator and validator must agree, or startup fails on a valid token."""
    assert set(generate_token()) <= TOKEN_ALPHABET


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("plus and slash", "+" * MIN_TOKEN_LENGTH),
        ("equals padding", "=" * MIN_TOKEN_LENGTH),
        ("space", "x" * (MIN_TOKEN_LENGTH - 1) + " "),
        # Escapes, not literals: these characters are invisible in a diff,
        # which is precisely why they are worth a test.
        ("no-break space", "x" * (MIN_TOKEN_LENGTH - 1) + "\u00a0"),
        ("line separator", "x" * (MIN_TOKEN_LENGTH - 1) + "\u2028"),
        ("ideographic space", "x" * (MIN_TOKEN_LENGTH - 1) + "\u3000"),
        ("zero width space", "x" * (MIN_TOKEN_LENGTH - 1) + "\u200b"),
        ("embedded null", "x" * (MIN_TOKEN_LENGTH - 1) + "\x00"),
        ("newline", "x" * (MIN_TOKEN_LENGTH - 1) + "\n"),
        ("lone surrogate", "x" * (MIN_TOKEN_LENGTH - 1) + "\udcff"),
        ("non-ascii letter", "x" * (MIN_TOKEN_LENGTH - 1) + "é"),
        ("emoji", "x" * (MIN_TOKEN_LENGTH - 1) + "🔐"),
    ],
)
def test_characters_outside_the_alphabet_are_refused(name: str, value: str) -> None:
    with pytest.raises(TokenFormatError):
        SessionToken(value)


def test_oversized_token_is_refused() -> None:
    """An unbounded credential is an unbounded comparison."""
    with pytest.raises(TokenFormatError):
        SessionToken("x" * (MAX_TOKEN_LENGTH + 1))


def test_maximum_length_is_accepted() -> None:
    assert SessionToken("x" * MAX_TOKEN_LENGTH).verify("x" * MAX_TOKEN_LENGTH)


def test_format_is_checked_before_entropy() -> None:
    """A short token full of illegal characters is malformed, not merely weak;
    reporting 'too short' would misdirect whoever is debugging it."""
    with pytest.raises(TokenFormatError):
        SessionToken("\x00\x00\x00")


def test_non_ascii_presentation_does_not_raise() -> None:
    """hmac.compare_digest raises TypeError on non-ASCII str. A header full of
    emoji must be an authentication failure, not a 500."""
    assert not SessionToken(VALID).verify("🔐" * MIN_TOKEN_LENGTH)


def test_lone_surrogate_presentation_does_not_raise() -> None:
    assert not SessionToken(VALID).verify("\udcff")


# --- constant-time routing (R4) --------------------------------------------


def _spy_on_compare(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []
    real = hmac.compare_digest

    def counting(a: Any, b: Any) -> bool:
        calls.append(1)
        return bool(real(a, b))

    monkeypatch.setattr("saivio_core.security.token.hmac.compare_digest", counting, raising=True)
    return calls


def test_successful_comparison_goes_through_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _spy_on_compare(monkeypatch)
    assert SessionToken(VALID).verify(VALID)
    assert len(calls) == 1


def test_failed_comparison_goes_through_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The failure path must not short-circuit before the constant-time
    routine, or timing would distinguish 'wrong' from 'malformed'."""
    calls = _spy_on_compare(monkeypatch)
    assert not SessionToken(VALID).verify("y" * MIN_TOKEN_LENGTH)
    assert len(calls) == 1


def test_empty_presentation_still_goes_through_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An early return on empty would be a content-dependent branch."""
    calls = _spy_on_compare(monkeypatch)
    assert not SessionToken(VALID).verify("")
    assert len(calls) == 1


def test_different_length_presentation_still_goes_through_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guards against a length pre-check being reintroduced as an optimisation."""
    calls = _spy_on_compare(monkeypatch)
    assert not SessionToken(VALID).verify("y")
    assert len(calls) == 1


def test_non_string_is_rejected_on_type_before_comparison(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A type check reveals nothing about the secret, so it may precede the
    comparison - but it must be the only thing that does."""
    calls = _spy_on_compare(monkeypatch)
    assert not SessionToken(VALID).verify(None)
    assert len(calls) == 0
