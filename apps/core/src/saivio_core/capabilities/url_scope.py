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

Three levels, one rule each
---------------------------
======== ============================================ ================
Level    What leaves                                  ADR-002 egress
======== ============================================ ================
DOMAIN   ``example.com``                              ``metadata``
PATH     ``https://example.com/login``                ``metadata``
FULL     the complete URL, query and fragment         ``content``
======== ============================================ ================

``DOMAIN`` is the default. Forgetting the argument must send *less* than
intended, never more, and a default of ``PATH`` would make an omission a silent
disclosure.

**Userinfo and port are removed at every level, including FULL.** A reputation
service has no use for HTTP credentials, so sending them is pure leak with no
corresponding capability - there is no level at which it is the right answer. The
port is dropped because a non-standard port describes the user's internal network
topology when the host is internal. So ``FULL`` means "query and fragment
included", not "the raw string untouched".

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

from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlsplit, urlunsplit

__all__ = [
    "ALLOWED_SCHEMES",
    "MAX_URL_LENGTH",
    "EgressLevel",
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


class EgressLevel(Enum):
    """How much of a URL a lookup is permitted to send.

    Three levels, and they must be carried by **three separate capabilities**
    rather than one capability with a level parameter. ADR-002 grants are per
    capability and egress is granted separately from tier, so a level parameter
    would mean a user who granted domain lookups had implicitly granted full-URL
    analysis - "requires explicit consent" would be unenforceable by anything
    except the caller's good manners.

    ``DOMAIN`` is the default because it is the only level that is unambiguously
    ``metadata`` under ADR-002 §3.2 ("a hash, a domain") and the only one that
    cannot leak a path.
    """

    #: ``example.com``. Catches phishing hosts and typosquats - most of the
    #: real-world threat - and cannot carry a secret.
    DOMAIN = "domain"
    #: ``https://example.com/login``. Adds the ability to flag one malicious page
    #: on an otherwise legitimate host. Still metadata: no query, no fragment.
    PATH = "path"
    #: The complete URL, query and fragment included. This is ``content`` egress,
    #: not metadata, and it is where reset tokens and signed-URL signatures live.
    #: Never a default; a capability declaring it must say so in its disclosure.
    FULL = "full"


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
    level: EgressLevel
    had_query: bool
    had_fragment: bool
    had_userinfo: bool
    had_port: bool
    #: Retained only at ``FULL``, and empty at every other level. Kept off
    #: ``__repr__`` so a debug print cannot leak what the level was chosen to
    #: protect; ``for_egress`` is the only way it reaches a caller.
    _query: str = field(default="", repr=False)
    _fragment: str = field(default="", repr=False)

    def for_egress(self) -> str:
        """Exactly the string that leaves the machine.

        Named for what it does rather than ``__str__``, so that a stray f-string
        cannot send a URL by accident. The same reasoning as ``SessionToken``'s
        redacted ``__repr__``: make the unsafe thing hard to do casually.
        """
        if self.level is EgressLevel.DOMAIN:
            return urlunsplit((self.scheme, self.host, "", "", ""))
        if self.level is EgressLevel.PATH:
            return urlunsplit((self.scheme, self.host, self.path, "", ""))
        return urlunsplit((self.scheme, self.host, self.path, self._query, self._fragment))

    @property
    def withheld_anything(self) -> bool:
        """Whether anything was removed at this level.

        Reported in evidence so a user can see that the lookup was performed on a
        reduced address - which also explains why a page they know is malicious
        might come back unrated.
        """
        if self.level is EgressLevel.FULL:
            # Userinfo is stripped at every level, so FULL still withholds when
            # credentials were present.
            return self.had_userinfo or self.had_port
        if self.level is EgressLevel.PATH:
            return self.had_query or self.had_fragment or self.had_userinfo or self.had_port
        return (
            bool(self.path.strip("/")) or self.had_query or self.had_fragment or self.had_userinfo
        )


def strip_for_egress(raw: str, level: EgressLevel = EgressLevel.DOMAIN) -> StrippedUrl:
    """Reduce ``raw`` to what ``level`` permits, or refuse it.

    Defaults to ``DOMAIN``. A default of anything else would mean that forgetting
    the argument sends more than intended, and the failure would be silent.
    """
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
        level=level,
        had_query=bool(parts.query),
        had_fragment=bool(parts.fragment),
        had_userinfo=bool(parts.username or parts.password),
        had_port=had_port,
        # Retained only where the level permits sending them. Carrying them
        # regardless and filtering at render time would leave the secret sitting
        # on an object that reaches evidence and may reach a log.
        _query=parts.query if level is EgressLevel.FULL else "",
        _fragment=parts.fragment if level is EgressLevel.FULL else "",
    )
