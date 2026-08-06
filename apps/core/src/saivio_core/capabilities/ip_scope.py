"""Which IP addresses may be sent to a third party.

A different problem from ``url_scope``
---------------------------------------
A URL leaks secrets in its *query string*, and the fix is to send less of it. An
IP address has no parts to strip - it either leaves or it does not. The question
is which addresses are safe to disclose at all, and that is a different question
with a different answer.

Private addresses must never leave
-----------------------------------
``192.168.1.47`` tells a reputation service nothing useful - it describes a device
on the user's LAN, and every LAN has one. What it *does* disclose is the user's
internal network layout: how they subnet, whether they run 10/8 or 192.168/16,
which addresses are live. Aggregated across users that is a map of home and
corporate networks, and it is being sent to answer a question the vendor cannot
answer anyway.

Loopback is worse. ``127.0.0.1`` is where Saivio's own sidecar listens (ADR-001),
so a capability that reports on loopback addresses is describing Saivio's own
attack surface to an outside party.

Link-local ``169.254.169.254`` is cloud instance metadata. Carrier-grade NAT,
multicast, reserved and unspecified ranges are all refused for the same reason:
no useful answer exists, and asking discloses something about the asker.

So this module refuses far more than it accepts, which is the correct shape for
a control whose failure mode is silent disclosure.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

__all__ = ["MAX_ADDRESS_LENGTH", "IpRefusedError", "ScopedAddress", "scope_for_egress"]

#: Bound before parsing. The longest legitimate textual IPv6 address with a zone
#: identifier is well under this; anything longer exists to be expensive.
MAX_ADDRESS_LENGTH = 64


class IpRefusedError(ValueError):
    """This address must not be sent, or is not an address at all.

    Refused, never repaired. Guessing what a malformed address meant would produce
    a lookup about a host the user did not name, and the answer would be
    attributed to the one they did.
    """


@dataclass(frozen=True, slots=True)
class ScopedAddress:
    """An address that has been checked and may be disclosed."""

    address: str
    version: int

    def for_egress(self) -> str:
        """Exactly the string that leaves the machine.

        Named like ``StrippedUrl.for_egress`` so both capabilities have one
        obvious place where disclosure happens, and so a stray f-string cannot
        send an address by accident.
        """
        return self.address


def scope_for_egress(raw: str) -> ScopedAddress:
    """Validate ``raw`` as a publicly-routable address, or refuse it."""
    if not raw or not raw.strip():
        raise IpRefusedError("empty address")
    if len(raw) > MAX_ADDRESS_LENGTH:
        raise IpRefusedError(f"address is {len(raw)} characters; at most {MAX_ADDRESS_LENGTH}")

    candidate = raw.strip()
    # A zone identifier (`fe80::1%eth0`) names a local interface - the interface
    # name alone discloses the user's hardware configuration.
    if "%" in candidate:
        raise IpRefusedError("address carries a zone identifier")

    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError as error:
        raise IpRefusedError("not an IP address") from error

    # Ordered most-specific first, so the refusal reason names the actual reason.
    if parsed.is_loopback:
        raise IpRefusedError("loopback")
    if parsed.is_link_local:
        raise IpRefusedError("link_local")
    if parsed.is_private:
        raise IpRefusedError("private")
    if parsed.is_multicast:
        raise IpRefusedError("multicast")
    if parsed.is_reserved or parsed.is_unspecified:
        raise IpRefusedError("reserved")
    if _is_carrier_grade_nat(parsed):
        # Checked explicitly because `is_private` does not cover it, which I
        # discovered by measuring rather than by reading: 100.64.0.1 was accepted
        # while this module's own docstring claimed carrier-grade NAT was refused.
        # A docstring that disagrees with the code is worse than no docstring.
        raise IpRefusedError("carrier_grade_nat")

    # `ip_address` accepts several spellings of one address - leading zeros in
    # IPv4 are rejected by Python, but IPv6 has genuine alternatives
    # (`2001:DB8::1` vs `2001:db8::1`). Emitting the parsed form means one address
    # produces one lookup and one cache entry rather than several.
    return ScopedAddress(address=str(parsed), version=parsed.version)


#: RFC 6598 shared address space. Addresses here belong to an ISP's NAT pool and
#: are shared among its customers, so a reputation answer about one says nothing
#: about the user - while the question still discloses their ISP.
_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")


def _is_carrier_grade_nat(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return address.version == 4 and address in _CGNAT_V4
