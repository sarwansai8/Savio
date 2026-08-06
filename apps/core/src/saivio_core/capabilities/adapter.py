"""Vocabulary shared by every provider adapter.

Extracted when the second provider arrived, and the extraction was prompted by a
type error rather than by taste: ``ip_reputation`` was importing a private
function from ``url_reputation``, which mypy correctly refused. One capability
reaching into a sibling for its failure mapping is a smell whether or not the
type checker notices - the mapping belongs to neither of them.

Two things live here, and they are the two things every adapter must agree on:

**The verdict vocabulary.** One service answers with a label, another with a
confidence score. A caller must not have to know which it asked. Mapping is the
adapter's job; the words are shared.

**The failure vocabulary.** Two independent mappings would eventually disagree
about what a 429 means, and the disagreement would surface as a caller handling
one provider's rate limit and not another's.
"""

from __future__ import annotations

from saivio_core.egress import EgressOutcome, EgressResponse

__all__ = ["EVIDENCE_KEYS", "Verdict", "reason_for"]


class Verdict:
    """The only verdicts any provider may report.

    Strings rather than an enum because they cross into evidence, which is
    scalars-only. Declared here so an adapter cannot invent a fifth value that
    consumers have never seen.
    """

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    #: The provider answered but expressed no opinion. Distinct from CLEAN:
    #: "nobody has reported this" is not "we checked and it is fine", and the two
    #: lead to different user decisions.
    UNKNOWN = "unknown"

    ALL = frozenset({MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN})


def reason_for(response: EgressResponse) -> str:
    """A stable category for a lookup that produced no verdict.

    Distinct reasons rather than one "failed", because they lead to different
    user actions: configure a key, wait for a quota window, check the network, or
    try again later. None of them is ever a verdict (R1).
    """
    if response.outcome is EgressOutcome.NOT_CONFIGURED:
        return "not_configured"
    if response.outcome is EgressOutcome.CIRCUIT_OPEN:
        return "provider_unhealthy"
    if response.outcome is EgressOutcome.RATE_LIMITED:
        return "rate_limited"
    if response.outcome is EgressOutcome.TIMED_OUT:
        return "provider_timeout"
    if response.outcome is EgressOutcome.CLIENT_ERROR:
        # Almost always our key or our request, not the thing being looked up.
        return "lookup_rejected"
    return "provider_unavailable"


#: Fields every reputation-style capability reports, whatever it asked.
#:
#: Declared here so a fourth provider inherits the shape rather than inventing
#: one, and so a consumer can read two providers' answers without branching on
#: which it called.
EVIDENCE_KEYS = frozenset({"verdict", "confidence", "provider", "latency_ms"})

#: A provider that expresses no confidence reports ``None``, not zero.
#:
#: This distinction was a defect before it was a decision: ``ip.reputation``
#: received an abuse score, mapped it to a verdict, and discarded the number - so
#: a user asking "how sure?" got nothing, and a caller could not tell a
#: barely-suspicious address from an overwhelmingly reported one.
#:
#: Zero would have been worse than dropping it. Zero means "measured, and it is
#: zero"; a provider that answers with a label has not measured anything, and
#: reporting 0 would read as maximum confidence in the opposite direction.
NO_CONFIDENCE: int | None = None
