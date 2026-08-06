"""The shape every outbound call returns, whatever the provider.

Why this exists before the first request is made
------------------------------------------------
Without it, each provider adapter invents its own failure vocabulary and the
caller ends up parsing provider-specific exceptions to decide what happened. The
orchestrator that eventually reasons over these results should not need to know
that one vendor signals rate limiting with a 429 and another with a 200 carrying
``{"error": "quota"}``.

The distinction the whole model exists to preserve is R1: **a failed call is
inconclusive, never clean.** ``UNAVAILABLE`` and a successful lookup that found
nothing must never be the same value, because "we could not check this URL" and
"we checked and it is fine" lead to opposite user decisions.

Outcomes are separated by *what the caller should do about them*, not by where in
the stack they arose:

* ``RATE_LIMITED`` and ``SERVER_ERROR`` are both HTTP failures, but the first is
  worth retrying later and the second may not be.
* ``TIMED_OUT`` and ``NETWORK_ERROR`` both mean no answer, but a timeout says the
  provider may be alive and slow, while a connection failure says it is not
  reachable at all.
* ``REFUSED`` is ours, not theirs: the request never left the machine because a
  policy check rejected it. Grouping that with ``NETWORK_ERROR`` would hide our
  own misconfiguration inside someone else's outage statistics.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

__all__ = ["EgressOutcome", "EgressResponse"]


class EgressOutcome(Enum):
    """What happened, in terms of what a caller should do next."""

    SUCCEEDED = "succeeded"
    #: The provider is not configured, or configuration is incomplete. Fixable by
    #: the user, and never a reason to fail the whole process (C3).
    NOT_CONFIGURED = "not_configured"
    #: A policy check rejected the request before it left the machine. Ours, not
    #: theirs - see the module docstring.
    REFUSED = "refused"
    #: The provider's circuit breaker is open, so nothing was sent. Distinct from
    #: REFUSED because the two tell a user different things: REFUSED means "check
    #: what you sent", CIRCUIT_OPEN means "this provider has been failing, wait or
    #: use another". Same reasoning that keeps NOT_CONFIGURED out of NETWORK_ERROR.
    CIRCUIT_OPEN = "circuit_open"
    #: Deadline reached. The provider may be alive and slow.
    TIMED_OUT = "timed_out"
    #: Could not connect, DNS failed, TLS failed. The provider is not reachable.
    NETWORK_ERROR = "network_error"
    #: 429, or a provider-specific quota signal an adapter normalised into one.
    RATE_LIMITED = "rate_limited"
    #: 5xx. The provider is reachable and broken.
    SERVER_ERROR = "server_error"
    #: 4xx other than 429. Usually our request is wrong - a bad key, a malformed
    #: path - so retrying unchanged will not help.
    CLIENT_ERROR = "client_error"

    @property
    def is_success(self) -> bool:
        return self is EgressOutcome.SUCCEEDED

    @property
    def is_retryable(self) -> bool:
        """Whether repeating the identical request could plausibly succeed.

        Consumed by retry and circuit-breaker logic, which do not exist yet.
        Declared here anyway because the classification belongs with the outcome
        it describes - putting it in the retry module would mean the retry module
        decides what a rate limit means, and a second implementation would
        eventually disagree.

        ``CLIENT_ERROR`` is excluded deliberately: a bad API key does not become
        good on the third attempt, and retrying it burns quota while looking like
        a network problem.
        """
        return self in {
            EgressOutcome.TIMED_OUT,
            EgressOutcome.NETWORK_ERROR,
            EgressOutcome.RATE_LIMITED,
            EgressOutcome.SERVER_ERROR,
        }


@dataclass(frozen=True, slots=True)
class EgressResponse:
    """One outbound call's result.

    ``body`` is only populated on success, for the same reason
    ``ExecutionResult`` refuses ``data`` on a non-succeeded status: a response
    object that can carry a body alongside a failure invites a caller to read the
    body and ignore the outcome.
    """

    capability_id: str
    outcome: EgressOutcome
    #: Absent when the request never reached a server.
    status_code: int | None = None
    #: Wall-clock, including connection setup. Measured even on failure, because
    #: "the timeout took 30s" and "the connection was refused in 2ms" are
    #: different operational facts.
    latency_ms: float = 0.0
    attempts: int = 1
    provider: str | None = None
    body: str | None = None
    #: Short, stable category. Never an exception message and never the response
    #: text: both can quote attacker-influenced input or echo a credential (R8).
    detail: str | None = None
    #: The provider's own ``Retry-After``, in seconds, when it sent one. Retrying
    #: before a provider said to is how a client earns a longer ban than the one
    #: it was avoiding, so its instruction outranks computed backoff.
    retry_after_seconds: float | None = None

    def __post_init__(self) -> None:
        if self.outcome is not EgressOutcome.SUCCEEDED and self.body is not None:
            raise ValueError(
                f"EgressResponse for {self.capability_id!r} carries a body with "
                f"outcome {self.outcome.value}; only SUCCEEDED may carry one."
            )
        if self.attempts < 1:
            raise ValueError("attempts counts the first try, so it is at least 1")

    @property
    def succeeded(self) -> bool:
        return self.outcome.is_success
