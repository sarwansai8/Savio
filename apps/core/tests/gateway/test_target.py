"""Target transport encoding (N2).

The defect being fixed was silent, so most of these tests assert *losslessness*
rather than a particular representation: the value that comes out must be the
value that went in, for the inputs that previously came out mangled.
"""

from __future__ import annotations

import unicodedata

import pytest

from saivio_core.gateway.target import (
    MAX_ENCODED_LENGTH,
    TargetEncodingError,
    decode_target,
    encode_target,
)

#: The strings ADR-003's cross-platform audit fixture already uses. Reused
#: deliberately: the audit log is specified to carry these, so the transport in
#: front of it must be tested against the same values.
KANNADA = "C:/Users/sai/ಕನ್ನಡ/report.txt"
ACCENTED = "C:/Users/sai/café/résumé.pdf"

ROUND_TRIP_CASES = [
    "C:/plain/path.txt",
    "/home/sai/notes.md",
    r"C:\Users\sai\Documents\file.txt",
    "C:/50%.txt",
    "C:/100%20done.txt",
    "C:/%zz.txt",
    "C:/with space/and+plus.txt",
    "C:/quote'and\"double.txt",
    "C:/emoji/🔒.bin",
    "//server/share/file.txt",
    "C:/Users/sai/ρусский/файл.txt",
    KANNADA,
    ACCENTED,
]


@pytest.mark.parametrize("original", ROUND_TRIP_CASES)
def test_round_trip_is_lossless(original: str) -> None:
    assert decode_target(encode_target(original).encode("ascii")) == original


@pytest.mark.parametrize("original", ROUND_TRIP_CASES)
def test_encoded_form_is_ascii(original: str) -> None:
    """The whole point: header bytes are ASCII, so no intermediary can reinterpret
    them."""
    encode_target(original).encode("ascii")  # raises if not


def test_the_original_defect_is_fixed() -> None:
    """The exact case that produced mojibake: UTF-8 bytes read as latin-1."""
    mangled = KANNADA.encode("utf-8").decode("latin-1")
    assert mangled != KANNADA  # the old behaviour

    assert decode_target(encode_target(KANNADA).encode("ascii")) == KANNADA


def test_separators_are_escaped() -> None:
    """A target is opaque here. Escaping ``/`` means the value survives anything
    that thinks it is looking at a URL path."""
    assert "/" not in encode_target("a/b")
    assert "%2F" in encode_target("a/b")


# --- absence, not emptiness ------------------------------------------------


def test_absent_header_is_none() -> None:
    """Distinct from empty: an operation acting on nothing in particular has no
    target, and that is not an error."""
    assert decode_target(None) is None


@pytest.mark.parametrize("raw", [b"", b"   ", b"%20%20"])
def test_present_but_empty_is_refused(raw: bytes) -> None:
    """A header that was sent but says nothing is a caller defect. Treating it as
    absent would let a bug look like a legitimate no-target operation."""
    with pytest.raises(TargetEncodingError):
        decode_target(raw)


# --- malformed input is refused, never repaired ----------------------------


def test_raw_non_ascii_bytes_are_refused() -> None:
    """This is the old bug arriving on the wire. Decoding it as latin-1 is what
    produced a corrupted audit record, so it is reported instead."""
    with pytest.raises(TargetEncodingError):
        decode_target(KANNADA.encode("utf-8"))


def test_invalid_utf8_escapes_are_refused() -> None:
    """``%FF`` is not valid UTF-8. Repairing it with a replacement character would
    audit an operation against a path the user never named."""
    with pytest.raises(TargetEncodingError):
        decode_target(b"%FF%FE")


def test_nul_byte_is_refused() -> None:
    """``safe.txt\\x00.exe`` reads as one thing to a human and another to a C API
    underneath. No supported platform permits NUL in a path."""
    with pytest.raises(TargetEncodingError):
        decode_target(b"safe.txt%00.exe")


def test_oversized_header_is_refused() -> None:
    with pytest.raises(TargetEncodingError):
        decode_target(b"a" * (MAX_ENCODED_LENGTH + 1))


def test_header_at_the_limit_is_accepted() -> None:
    assert decode_target(b"a" * MAX_ENCODED_LENGTH) == "a" * MAX_ENCODED_LENGTH


def test_a_windows_extended_length_path_fits() -> None:
    """The bound has to accept any real path. Windows' extended-length limit is
    32,767 characters, but a path that long made entirely of escaped characters
    is not a real path - a deep realistic one is."""
    deep = "C:/" + "/".join(f"directory-level-{i}" for i in range(100)) + "/file.txt"
    assert decode_target(encode_target(deep).encode("ascii")) == deep


# --- normalisation ---------------------------------------------------------


def test_decoded_target_is_nfc() -> None:
    """Matches ``authz.confirmation.normalize_target``. Two normalisation forms of
    one path would compare unequal and refuse a legitimate confirmation."""
    decomposed = "cafe\u0301.txt"  # e + combining acute
    composed = "caf\u00e9.txt"
    assert decomposed != composed

    decoded = decode_target(encode_target(decomposed).encode("ascii"))
    assert decoded == composed
    assert decoded is not None
    assert unicodedata.is_normalized("NFC", decoded)


def test_both_normalisation_forms_decode_to_one_target() -> None:
    """The property that matters for confirmation binding: the same file named two
    ways produces one target."""
    a = decode_target(encode_target("cafe\u0301.txt").encode("ascii"))
    b = decode_target(encode_target("caf\u00e9.txt").encode("ascii"))
    assert a == b


def test_surrounding_whitespace_survives_but_content_is_required() -> None:
    """Trimming is left to ``normalize_target``; this layer refuses only a target
    that is *entirely* whitespace, so a filename with a trailing space - legal on
    POSIX - is not silently altered."""
    assert decode_target(encode_target("file .txt").encode("ascii")) == "file .txt"


# --- the double-decode hazard --------------------------------------------


def test_decoding_is_not_idempotent_by_accident() -> None:
    """Guards the rule that the middleware decodes exactly once.

    ``%2520`` is the encoding of the literal text ``%20``. One decode yields
    ``%20``; a second would yield a space. If this ever equals a space, something
    has started decoding twice.
    """
    once = decode_target(b"%2520")
    assert once == "%20"
    assert decode_target(encode_target("%20").encode("ascii")) == "%20"
