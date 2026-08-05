"""What may leave the machine when a URL is looked up.

Why this module exists
----------------------
ADR-002 §3.2 defines ``metadata`` egress as "derived identifiers only — a hash, a
domain." A full URL is not a derived identifier, and treating it as one would be
a credential-exfiltration path wearing a compliant label: the audit record would
show ``egress=metadata`` while a live secret left the machine.

Secrets live in real URLs constantly:

* ``https://app.example.com/reset?token=abc123`` — a password reset, valid now
* ``https://example.com/d/abc?X-Amz-Signature=...`` — a signed URL, bearer-equivalent
* ``https://zoom.us/j/123?pwd=secret`` — a meeting passcode
* ``https://user:password@host/path`` — credentials in userinfo
* ``https://example.com/doc#section-with-private-id`` — fragments carry state too

So the rule is: **scheme, host, and path leave; query, fragment, userinfo, and
port do not.** That keeps the ability to flag one malicious page on an otherwise
legitimate host - which is the whole reason to send more than a domain - while
removing the places secrets are actually found.

The tradeoff, stated because it is real: a malicious URL that encodes its payload
entirely in the query string is indistinguishable, after stripping, from the clean
page at the same path. That is accepted. A missed detection is a worse outcome
than a leaked password reset token only if you assume the reputation service is
more trustworthy than the user's own credentials, which is not an assumption this
project makes.

Path is not sanitised beyond percent-normalisation
--------------------------------------------------
A path *can* carry a secret - ``/reset/abc123`` is as sensitive as
``?token=abc123``. There is no way to tell a secret path segment from an ordinary
one, so this module does not pretend to. What it does instead is bound the damage:
callers see exactly what will be sent (``for_egress`` returns it), so the
disclosure can show the user the real string before they grant. Consent over
guesswork.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

__all__ = [
    "ALLOWED_SCHEMES",
    "MAX_URL_LENGTH",
    "StrippedUrl",
    "UrlRefusedError",
    "strip_for_egress",
]

#: Only schemes a reputation lookup can meaningfully answer for.
#:
#: ``file:`` is refused because it names a local path, and sending one to a remote
#: service would leak the user's filesystem layout under a capability whose
#: disclosure says it checks a *web* address. ``data:`` is refused because the URL
#: *is* the content.
ALLOWED_SCHEMES = frozenset({"http", "https"})

#: Bound before parsing. Browsers cap around 2 KB in practice; this accepts any
#: real link while refusing a value that exists to be expensive. A policy bound,
#: stated as one.
MAX_URL_LENGTH = 4096


class UrlRefusedError(ValueError):
    """The URL cannot be reduced to something safe to send.

    Refused, never repaired. A guessed correction produces a lookup for an address
    the user did not name, and the answer would be attributed to the one they did.
    """


@dataclass(frozen=True, slots=True)
class StrippedUrl:
    """A URL split into the part that may leave and the parts that may not.

    Both halves are kept so a caller can prove what was withheld. ``had_query``
    and ``had_userinfo`` are booleans, never the values - the point is to record
    that something was removed without recording the secret that was in it.
    """

    scheme: str
    host: str
    path: str
    had_query: bool
    had_fragment: bool
    had_userinfo: bool
    had_port: bool

    def for_egress(self) -> str:
        """Exactly the string that leaves the machine.

        Named for what it does rather than ``__str__``, so that a stray f-string
        cannot send a URL by accident. The same reasoning as ``SessionToken``'s
        redacted ``__repr__``: make the unsafe thing hard to do casually.
        """
        return urlunsplit((self.scheme, self.host, self.path, "", ""))

    @property
    def withheld_anything(self) -> bool:
        """Whether stripping actually removed something.

        Reported in evidence so a user can see that the lookup was performed on a
        reduced address - which also explains why a page they know is malicious
        might come back unrated.
        """
        return self.had_query or self.had_fragment or self.had_userinfo or self.had_port


def strip_for_egress(raw: str) -> StrippedUrl:
    """Reduce ``raw`` to scheme + host + path, or refuse it."""
    if not raw or not raw.strip():
        raise UrlRefusedError("empty URL")
    if len(raw) > MAX_URL_LENGTH:
        raise UrlRefusedError(f"URL is {len(raw)} characters; at most {MAX_URL_LENGTH} accepted")
    if any(character in raw for character in ("\n", "\r", "\t", "\x00")):
        # A newline in a URL is request-splitting material, and this value ends up
        # in an outbound HTTP request.
        raise UrlRefusedError("URL contains a control character")

    try:
        parts = urlsplit(raw.strip())
    except ValueError as error:  # pragma: no cover - urlsplit is permissive
        raise UrlRefusedError("URL could not be parsed") from error

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UrlRefusedError(f"scheme {scheme!r} is not one this capability can answer for")

    # `parts.hostname` is lowercased and strips userinfo and port for us, which is
    # exactly the reduction wanted - but it returning None means there was no
    # authority at all, and a reputation lookup for a hostless URL is meaningless.
    # `hostname` and `port` both parse the authority and both can raise, and
    # `port` raises for cases `hostname` accepts - `example.com:notaport` yields a
    # host and then explodes. Found by test: the port was read during dataclass
    # construction, outside this guard, so a ValueError escaped as itself instead
    # of becoming a refusal.
    try:
        host = parts.hostname
        had_port = parts.port is not None
    except ValueError as error:
        raise UrlRefusedError("URL has an invalid host or port") from error
    if not host:
        raise UrlRefusedError("URL has no host")

    if ":" in host:
        # IPv6 literals must keep their brackets to remain a valid authority.
        host = f"[{host}]"

    return StrippedUrl(
        scheme=scheme,
        host=host,
        path=parts.path,
        had_query=bool(parts.query),
        had_fragment=bool(parts.fragment),
        had_userinfo=bool(parts.username or parts.password),
        had_port=had_port,
    )
