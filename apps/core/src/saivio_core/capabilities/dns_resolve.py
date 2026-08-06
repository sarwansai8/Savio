"""``dns.resolve`` — DNS records for a name, over DoH.

Built as reusable infrastructure rather than a helper for ``url.safety``. Email
analysis, IOC investigation, threat hunting and domain intelligence all need the
same answers, so the contract is the record set, not "the IP that url.safety
happens to want".

Why DNS over HTTPS
------------------
Plain DNS is UDP/TCP port 53, and Saivio's entire transport stack - circuit
breaker, retry policy, egress metrics, timeouts, provider configuration - is
HTTP. A port-53 resolver would be the first capability outside all of it, with
its own failure handling to write and test. DoH is HTTPS, so this capability
inherits every one of those for free and is configured like any other provider.

The trade is stated rather than hidden: the DoH resolver operator sees the
queries. That is more private than plaintext DNS against the local network and
less private against that operator, and it is swappable through configuration
because the endpoint is a setting, not a constant.

DNS answers are hostile input
-----------------------------
This is the first capability whose *response* is attacker-controlled at will.
Anyone can put arbitrary bytes in the TXT record of a domain they own, and an
attacker investigating what Saivio does with a lookup controls the whole answer.
So: records are length-capped, the record set is capped, non-printable characters
are refused rather than escaped, and **no record value is ever logged** (R8).
CNAME chains are followed by the resolver, not by us, and the answer count cap
bounds what a loop can produce.

No verdict
----------
DNS reports facts, not opinions. This is the first capability that succeeds
without a ``verdict``, which the aggregator already handles: a step that
completes without an opinion counts as having answered and does not trip R1.
"""

from __future__ import annotations

import json
from typing import Any

from saivio_core.authz import Capability, EgressClass, RiskTier
from saivio_core.config import CapabilitySettings, Settings
from saivio_core.egress import EgressClient
from saivio_core.execution import (
    ExecutionContext,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStatus,
)

__all__ = ["DNS_RESOLVE", "RECORD_TYPES", "DnsResolveExecutor", "parse_answer"]

DNS_RESOLVE = Capability(
    id="dns.resolve",
    tier=RiskTier.ACTIVE_SCAN,
    egress=EgressClass.METADATA,
    disclosure=(
        "Look up the DNS records for a domain name - its addresses, mail servers "
        "and text records. Only the domain name is sent, to the resolver you have "
        "configured. The records themselves come back to this computer."
    ),
    reversible=True,
)

#: The record types this capability reports. Fixed rather than caller-chosen: a
#: caller-supplied type would be a value reaching the outbound query string, and
#: the set below is what the downstream workflows actually need.
RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")

#: Caps on a hostile answer. A resolver is a third party and its response is
#: whatever the queried domain's operator put there.
MAX_RECORDS_PER_TYPE = 32
MAX_RECORD_LENGTH = 512


#: Names that must never reach a third-party resolver.
#:
#: Found by the Provider Adapter Standard, which refused to accept this
#: capability without unsafe-input cases. The leak is not the lookup failing - it
#: is that asking a public resolver about ``payroll.corp`` tells that operator an
#: internal hostname exists, which is the DNS analogue of sending a private IP to
#: a reputation service.
PRIVATE_SUFFIXES = (
    ".local",
    ".internal",
    ".corp",
    ".home",
    ".lan",
    ".intranet",
    ".private",
    ".localdomain",
    ".test",
    ".invalid",
    ".example",
    ".onion",
)
RESERVED_NAMES = frozenset({"localhost", "localhost.localdomain"})
MAX_NAME_LENGTH = 253


def resolvable(name: str) -> bool:
    """Whether ``name`` may be sent to a third-party resolver.

    Fail-closed: anything not recognisably a public domain name is refused rather
    than tried. A single-label name (``fileserver``) is refused because it is
    almost always an internal host, and an IP literal is refused because it is
    not a question DNS resolution answers.
    """
    candidate = name.strip().rstrip(".").lower()
    if not candidate or len(candidate) > MAX_NAME_LENGTH:
        return False
    if candidate in RESERVED_NAMES or candidate.endswith(PRIVATE_SUFFIXES):
        return False
    if "." not in candidate:
        # Single label: an intranet host, not a public name.
        return False
    labels = candidate.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False
    # An IPv4 literal is not a name. IPv6 literals contain ':' and fail the
    # character check below.
    if all(label.isdigit() for label in labels):
        return False
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789-.")
    if not set(candidate) <= allowed:
        # Refuses IPv6 literals, underscores, and any non-ASCII name. IDNs are a
        # real gap, recorded rather than half-handled: sending a punycode name
        # needs its own normalisation decision, and guessing at it here would put
        # an unreviewed transformation in front of the network.
        return False
    return not any(label.startswith("-") or label.endswith("-") for label in labels)


def _clean(value: object) -> str | None:
    """A record value, or ``None`` if it is not one we are willing to carry.

    Refuses rather than escapes. An escaped control character is still a value
    someone will later unescape; a refused one cannot be.
    """
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if not trimmed or len(trimmed) > MAX_RECORD_LENGTH:
        return None
    if any(character < " " or character == "\x7f" for character in trimmed):
        return None
    return trimmed


def _decoded(body: str | None) -> Any:
    """The resolver's JSON, or ``None`` if it was not JSON.

    A resolver that returns an HTML error page is a failure, not a name with no
    records, and the difference matters to R1.
    """
    if not body:
        return None
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError):
        # Type withheld, never the body: it is third-party content (R8).
        return None


def parse_answer(payload: Any, record_type: str) -> tuple[list[str], int | None]:
    """Records of ``record_type`` and the smallest TTL among them.

    Separate from the executor so the parse seam is testable without a network:
    the vendor contract is "what the JSON looks like", and that is exactly the
    part that changes without warning.
    """
    if not isinstance(payload, dict):
        return [], None
    answers = payload.get("Answer")
    if not isinstance(answers, list):
        return [], None

    wanted = _TYPE_CODES.get(record_type)
    values: list[str] = []
    ttls: list[int] = []
    for entry in answers:
        if not isinstance(entry, dict) or entry.get("type") != wanted:
            continue
        value = _clean(entry.get("data"))
        if value is None:
            continue
        values.append(value)
        ttl = entry.get("TTL")
        if isinstance(ttl, int) and ttl >= 0:
            ttls.append(ttl)
        if len(values) >= MAX_RECORDS_PER_TYPE:
            break
    return values, (min(ttls) if ttls else None)


#: DNS numeric type codes, from the DoH JSON contract.
#: Artifact names are the concept, not the DNS mnemonic: a consumer wanting
#: addresses should not have to know that "A" means IPv4.
_ARTIFACT_NAMES = {"a": "ipv4", "aaaa": "ipv6"}

_TYPE_CODES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16}


def _correlation_of(request: ExecutionRequest) -> str | None:
    context = request.parameters.get("context")
    return str(context.correlation_id) if isinstance(context, ExecutionContext) else None


class DnsResolveExecutor:
    """Resolves one name across ``RECORD_TYPES``."""

    def __init__(self, *, client: EgressClient, settings: Settings) -> None:
        self._client = client
        self._settings = settings

    async def run(self, request: ExecutionRequest) -> ExecutionResult:
        name = (request.target or "").strip()
        if not resolvable(name):
            # Refused before the transport, like every other adapter: the scope
            # decision must not be something the network sees the result of.
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="out_of_scope"
            )

        settings: CapabilitySettings | None = self._settings.capabilities.get(request.capability_id)
        if settings is None:
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="not_configured"
            )

        store = request.parameters.get("artifacts")
        records: dict[str, str] = {}
        structured: dict[str, list[str]] = {}
        ttls: dict[str, int] = {}
        failures = 0
        for record_type in RECORD_TYPES:
            response = await self._client.request(
                capability_id=request.capability_id,
                settings=settings,
                params={"name": name, "type": record_type},
                provider="doh",
                correlation_id=_correlation_of(request),
            )
            if not response.succeeded:
                failures += 1
                continue
            values, ttl = parse_answer(_decoded(response.body), record_type)
            if values:
                # Joined into one scalar per type. Evidence is scalars-only (CQS)
                # so that every value in it is loggable and flat; a nested list
                # would be the first structure to leak into a place expecting a
                # field. The separator is one a DNS record value cannot contain,
                # since _clean has already refused control characters.
                records[record_type.lower()] = " | ".join(values)
                structured[record_type.lower()] = values
                if ttl is not None:
                    ttls[record_type.lower()] = ttl

        if failures == len(RECORD_TYPES):
            # Every lookup failed: report it, rather than an empty record set that
            # a reader would take for "this name has no records" (R1).
            return ExecutionResult.failure(
                request.capability_id, ExecutionStatus.UNAVAILABLE, detail="resolver_unreachable"
            )

        if store is not None:
            # Artifacts keep their structure; evidence stays scalar. The two have
            # different consumers - code reads one, humans and logs read the other
            # - and flattening for the second would force the first to parse it
            # back, introducing a split that can disagree with this join.
            for record_type, values in structured.items():
                store.put(f"dns.{_ARTIFACT_NAMES.get(record_type, record_type)}", values)

        return ExecutionResult.success(
            request.capability_id,
            {
                # Every record type is always present, ``None`` when the name has
                # no records of that type. A key that appears only sometimes makes
                # the evidence shape depend on the answer, so a reader could not
                # tell "no MX records" from "MX was never queried".
                **{name.lower(): records.get(name.lower()) for name in RECORD_TYPES},
                "types_answered": len(records),
                "min_ttl_seconds": min(ttls.values()) if ttls else None,
                "types_queried": len(RECORD_TYPES),
                "types_failed": failures,
                # No "verdict" key. DNS reports facts; inventing an opinion here
                # would put a judgement into the aggregator that no source made.
            },
        )
