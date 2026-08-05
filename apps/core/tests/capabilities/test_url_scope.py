"""What may leave the machine for a URL lookup.

Most of these are leak tests. The property under test is not "the URL is
shortened" but "this specific secret is absent from what would be sent", asserted
against the kinds of URL that actually carry credentials.
"""

from __future__ import annotations

import pytest

from saivio_core.capabilities.url_scope import (
    MAX_URL_LENGTH,
    StrippedUrl,
    UrlRefusedError,
    strip_for_egress,
)

#: Real-world shapes that carry a live secret in the URL.
SECRET_BEARING = [
    ("https://app.example.com/reset?token=SEKRIT", "SEKRIT"),
    ("https://example.com/d/file?X-Amz-Signature=SEKRIT", "SEKRIT"),
    ("https://zoom.us/j/123456?pwd=SEKRIT", "SEKRIT"),
    ("https://example.com/login#access_token=SEKRIT", "SEKRIT"),
    ("https://alice:SEKRIT@example.com/private", "SEKRIT"),
    ("https://example.com/invite?code=SEKRIT&ref=x", "SEKRIT"),
    ("https://example.com/page?a=1&b=2#SEKRIT", "SEKRIT"),
]


@pytest.mark.parametrize(("raw", "secret"), SECRET_BEARING)
def test_secrets_never_reach_the_wire(raw: str, secret: str) -> None:
    """The reason this module exists. A URL sent to a reputation service must not
    take a password reset token or a signed-URL signature with it."""
    assert secret not in strip_for_egress(raw).for_egress()


@pytest.mark.parametrize(("raw", "secret"), SECRET_BEARING)
def test_secrets_are_absent_from_the_whole_object(raw: str, secret: str) -> None:
    """Not just from ``for_egress``. The object is what reaches evidence and may
    reach a log, so the secret must not be retained anywhere on it."""
    stripped = strip_for_egress(raw)
    assert secret not in repr(stripped)


def test_userinfo_is_removed_entirely() -> None:
    stripped = strip_for_egress("https://alice:hunter2@example.com/x")
    assert stripped.for_egress() == "https://example.com/x"
    assert stripped.had_userinfo


def test_the_username_is_removed_too() -> None:
    """A username alone is still personal data, and it is not a derived
    identifier under ADR-002 §3.2."""
    assert "alice" not in strip_for_egress("https://alice@example.com/x").for_egress()


# --- what survives --------------------------------------------------------


def test_scheme_host_and_path_survive() -> None:
    """The reason to send more than a domain: one bad page on a legitimate host."""
    stripped = strip_for_egress("https://example.com/wp-content/evil.php?x=1")
    assert stripped.for_egress() == "https://example.com/wp-content/evil.php"


def test_host_is_lowercased() -> None:
    """Two spellings of one host must produce one lookup, or cached answers and
    audit records fragment by capitalisation."""
    assert strip_for_egress("https://EXAMPLE.com/x").host == "example.com"


def test_scheme_is_lowercased() -> None:
    assert strip_for_egress("HTTPS://example.com/x").scheme == "https"


def test_root_path_is_preserved() -> None:
    assert strip_for_egress("https://example.com/").for_egress() == "https://example.com/"


def test_missing_path_stays_missing() -> None:
    assert strip_for_egress("https://example.com").for_egress() == "https://example.com"


def test_path_case_is_preserved() -> None:
    """Hosts are case-insensitive; paths are not. Lowercasing a path would produce
    a lookup for a different resource."""
    assert strip_for_egress("https://example.com/CaseSensitive").path == "/CaseSensitive"


def test_percent_encoded_path_is_not_decoded() -> None:
    """Decoding here would be a second decode of caller input - the N2 mistake in
    a new place - and would change which resource is named."""
    assert strip_for_egress("https://example.com/a%2Fb").path == "/a%2Fb"


def test_unicode_host_is_preserved() -> None:
    stripped = strip_for_egress("https://ドメイン.example/x")
    assert stripped.host == "ドメイン.example"


def test_ipv4_host_is_allowed() -> None:
    assert strip_for_egress("http://192.0.2.1/x").host == "192.0.2.1"


def test_ipv6_host_keeps_its_brackets() -> None:
    """Without brackets the result is not a valid authority and would not
    reassemble into a usable URL."""
    stripped = strip_for_egress("http://[2001:db8::1]/x")
    assert stripped.host == "[2001:db8::1]"
    assert stripped.for_egress() == "http://[2001:db8::1]/x"


# --- the port is withheld -------------------------------------------------


def test_port_is_dropped() -> None:
    """A non-standard port describes the user's local network topology when the
    host is internal, and adds nothing a reputation service can use."""
    stripped = strip_for_egress("https://example.com:8443/x")
    assert stripped.for_egress() == "https://example.com/x"
    assert stripped.had_port


# --- withholding is visible ----------------------------------------------


def test_withholding_is_reported() -> None:
    """Surfaced in evidence so a user can tell why a page they know is malicious
    came back unrated."""
    assert strip_for_egress("https://example.com/x?y=1").withheld_anything


def test_nothing_withheld_is_reported_as_such() -> None:
    assert not strip_for_egress("https://example.com/x").withheld_anything


def test_flags_record_presence_not_content() -> None:
    """Booleans, deliberately. A field holding "what was removed" would be a field
    holding the secret."""
    stripped = strip_for_egress("https://a:b@example.com:9/p?q=1#f")
    assert (
        stripped.had_query,
        stripped.had_fragment,
        stripped.had_userinfo,
        stripped.had_port,
    ) == (True, True, True, True)
    for value in vars(StrippedUrl).get("__annotations__", {}):
        assert "value" not in value  # no field named to hold removed content


# --- refusals -------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "file:///C:/Users/sai/secrets.txt",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "javascript:alert(1)",
        "ftp://example.com/x",
        "mailto:someone@example.com",
        "about:blank",
    ],
)
def test_non_web_schemes_are_refused(raw: str) -> None:
    """``file:`` is the one that matters: it names a local path, and sending it
    would leak the user's filesystem layout under a capability whose disclosure
    says it checks a web address."""
    with pytest.raises(UrlRefusedError):
        strip_for_egress(raw)


@pytest.mark.parametrize("raw", ["", "   ", "https://", "https:///path", "not a url"])
def test_unusable_input_is_refused(raw: str) -> None:
    with pytest.raises(UrlRefusedError):
        strip_for_egress(raw)


def test_oversized_url_is_refused() -> None:
    with pytest.raises(UrlRefusedError):
        strip_for_egress("https://example.com/" + "a" * MAX_URL_LENGTH)


def test_url_at_the_limit_is_accepted() -> None:
    prefix = "https://example.com/"
    raw = prefix + "a" * (MAX_URL_LENGTH - len(prefix))
    assert len(raw) == MAX_URL_LENGTH
    assert strip_for_egress(raw).host == "example.com"


@pytest.mark.parametrize(
    "raw",
    [
        "https://example.com/x\nHost: evil.com",
        "https://example.com/x\r\nX: y",
        "https://example.com/\tx",
        "https://example.com/x\x00",
    ],
)
def test_control_characters_are_refused(raw: str) -> None:
    """This value ends up in an outbound HTTP request, so a newline in it is
    request-splitting material."""
    with pytest.raises(UrlRefusedError):
        strip_for_egress(raw)


def test_invalid_port_is_refused() -> None:
    with pytest.raises(UrlRefusedError):
        strip_for_egress("https://example.com:notaport/x")


def test_malformed_ipv6_is_refused() -> None:
    with pytest.raises(UrlRefusedError):
        strip_for_egress("http://[2001:db8::/x")


def test_surrounding_whitespace_is_tolerated() -> None:
    """A pasted link often carries whitespace. Trimming is safe - it cannot change
    which resource is named - unlike the repairs this module refuses."""
    assert strip_for_egress("  https://example.com/x  ").for_egress() == "https://example.com/x"
