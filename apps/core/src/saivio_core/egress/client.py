"""Policy-aware outbound HTTP.

The API shape is a security decision
------------------------------------
There is deliberately **no** ``request(url=...)``. A capability supplies a path
and parameters; the destination comes from configuration and nowhere else.

An egress client that fetches a caller-supplied URL is a server-side request
forgery primitive, and this process is an unusually bad place to have one:

* Saivio's own sidecar listens on ``127.0.0.1``. An egress client pointable at
  loopback could be used to call Saivio's authenticated API *from inside the
  trust boundary*, with the request originating from the process that holds the
  session token.
* ``169.254.169.254`` is cloud instance metadata, and ``10/8``, ``172.16/12``,
  ``192.168/16`` are whatever else is on the user's network.

The relevant capability, ``url.reputation``, *sends a URL as data* to a vendor -
it never fetches that URL. Those are different operations, and only one of them
is safe. Keeping the destination out of the caller's hands makes the unsafe one
unexpressible rather than merely discouraged.

Redirects are not followed for the same reason: a vendor that redirects to
``http://127.0.0.1:PORT`` would otherwise reopen the hole from the far side.

What is deliberately absent
---------------------------
Retry, backoff, and circuit breaking. They are separate steps with their own
policy questions - how many attempts, what jitter, what opens the breaker - and
guessing those now would produce constants nobody measured. ``attempts`` exists
on ``EgressResponse`` and ``EgressOutcome.is_retryable`` already classifies, so
the seams are here; the policy is not invented yet.
"""

from __future__ import annotations

import time
from dataclasses import replace
from types import TracebackType
from typing import TYPE_CHECKING

import anyio
import httpx

from saivio_core.config import CapabilitySettings
from saivio_core.egress.breaker import CircuitBreaker
from saivio_core.egress.metrics import ProviderMetrics
from saivio_core.egress.result import EgressOutcome, EgressResponse
from saivio_core.egress.retry import RetryPolicy, next_delay_seconds, should_retry
from saivio_core.observability import Journal, NullJournal

if TYPE_CHECKING:
    from collections.abc import Mapping

__all__ = ["DEFAULT_TIMEOUT_SECONDS", "MAX_RESPONSE_BYTES", "EgressClient"]

#: Deadline for one outbound call when configuration does not set one.
#:
#: Shorter than the dispatcher's 30s because a network call that has not answered
#: in ten seconds is not going to be useful inside an interactive request, and the
#: capability's own deadline still bounds the whole operation.
DEFAULT_TIMEOUT_SECONDS = 10.0

#: Responses larger than this are refused rather than read.
#:
#: A reputation verdict is a few kilobytes. Reading an unbounded body from a
#: remote server - compromised, misconfigured, or merely wrong - is a memory
#: exhaustion path with no upside, and this is the one place where the remote end
#: controls how many bytes we handle.
MAX_RESPONSE_BYTES = 1024 * 1024


class EgressClient:
    """Makes outbound calls on behalf of capabilities, under policy.

    One client for the process. It owns a connection pool, so constructing one
    per request would discard connection reuse and make every lookup pay a fresh
    TLS handshake.
    """

    __slots__ = ("_breaker", "_client", "_journal", "_metrics", "_owns_client")

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        journal: Journal | None = None,
        breaker: CircuitBreaker | None = None,
        metrics: ProviderMetrics | None = None,
    ) -> None:
        self._journal = journal if journal is not None else NullJournal()
        # One breaker for the process, keyed by provider inside. Constructing one
        # per client would reset every provider's health on each new client.
        self._breaker = breaker if breaker is not None else CircuitBreaker()
        self._metrics = metrics if metrics is not None else ProviderMetrics()
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else httpx.AsyncClient(
                # Never follow redirects: a vendor redirecting to loopback would
                # reopen the SSRF this class is shaped to prevent.
                follow_redirects=False,
                # `trust_env=False` is load-bearing, and was added because a test
                # failed against a machine with proxy variables set.
                #
                # httpx honours HTTP_PROXY / HTTPS_PROXY / ALL_PROXY from the
                # environment by default. That would silently route every
                # credentialed outbound call through whatever address those
                # variables name - a corporate proxy the user never consented to,
                # or one set by anything that can write the environment.
                #
                # `security.environment.CHILD_ENV_DENYLIST` already strips these
                # before spawning a child, with the stated reason that "a scanner
                # inheriting them may route traffic through a corporate proxy the
                # user did not consent to". The sidecar's own egress had the same
                # exposure and no equivalent control. It does now: a proxy must be
                # configured deliberately, never inherited.
                trust_env=False,
                # Bound the pool. Unbounded connections to one host is a way to be
                # mistaken for an attacker by the provider.
                limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
            )
        )

    async def __aenter__(self) -> EgressClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    @property
    def metrics(self) -> ProviderMetrics:
        """Operational counters. Read-only snapshots; deliberately no HTTP surface."""
        return self._metrics

    async def aclose(self) -> None:
        """Close the pool, but only if we made it.

        A client passed in belongs to the caller. Closing someone else's
        connection pool because we happened to be handed it is the kind of
        ownership confusion that produces "connection closed" errors in
        unrelated code.
        """
        if self._owns_client:
            await self._client.aclose()

    async def request(
        self,
        *,
        capability_id: str,
        settings: CapabilitySettings,
        method: str = "GET",
        path: str = "",
        params: Mapping[str, str] | None = None,
        provider: str | None = None,
        retry: RetryPolicy | None = None,
        correlation_id: str | None = None,
    ) -> EgressResponse:
        """Perform one outbound call, retrying under ``retry`` if given.

        Never raises for network conditions. Every failure is an outcome, because
        a caller that has to distinguish "the lookup found nothing" from "the
        lookup did not happen" cannot do that with an exception that may or may
        not have been caught somewhere in between (R1).

        Cancellation is *not* caught. ``anyio``'s cancellation arrives as
        ``BaseException``, and swallowing it here would keep retrying a request
        whose caller has already gone away - the failure mode that turns a
        cancelled page load into a minute of wasted quota.
        """
        policy = retry if retry is not None else RetryPolicy(max_attempts=1)

        # The breaker is consulted *before* retry, not inside it. Retrying against
        # a provider already known to be failing is exactly what it exists to
        # stop, so checking after the first attempt would defeat the purpose.
        if provider is not None and not self._breaker.allows(provider):
            self._journal.info(
                "egress.circuit_open",
                capability=capability_id,
                provider=provider,
                state=self._breaker.state_of(provider).value,
            )
            refused = EgressResponse(
                capability_id=capability_id,
                outcome=EgressOutcome.CIRCUIT_OPEN,
                provider=provider,
                detail="circuit_open",
            )
            # Counted like any other request. A refusal the caller never got an
            # answer from is still a request from their side, and leaving it out
            # would make an open circuit look like an idle provider.
            self._metrics.record(refused)
            return refused

        started_total = time.monotonic()
        response = await self._attempt(
            capability_id=capability_id,
            settings=settings,
            method=method,
            path=path,
            params=params,
            provider=provider,
            correlation_id=correlation_id,
        )

        attempt = 1
        while attempt < policy.max_attempts and should_retry(response):
            delay = next_delay_seconds(policy, attempt + 1, _retry_after_of(response))
            elapsed = time.monotonic() - started_total

            if not self._budget_allows(policy, elapsed, delay, response.latency_ms / 1000):
                self._journal.info(
                    "egress.retry_abandoned",
                    capability=capability_id,
                    provider=provider,
                    attempts=attempt,
                    reason="budget_exhausted",
                )
                break

            self._journal.info(
                "egress.retrying",
                capability=capability_id,
                provider=provider,
                attempt=attempt,
                outcome=response.outcome.value,
                delay_ms=round(delay * 1000, 1),
            )
            await anyio.sleep(delay)

            attempt += 1
            # The same identifier on every attempt. A retry is one request from
            # the caller's side, so a vendor correlating three inbound calls
            # should see one trace, not three.
            response = await self._attempt(
                capability_id=capability_id,
                settings=settings,
                method=method,
                path=path,
                params=params,
                provider=provider,
                correlation_id=correlation_id,
            )

        if provider is not None:
            # Only transient failures count toward the breaker. Feeding it a 401
            # would open the circuit on a configuration mistake and then report
            # the provider as down, sending the user to debug a network problem
            # they do not have. `should_retry` is the single definition of
            # transient, so the two cannot drift.
            if response.succeeded:
                self._breaker.record_success(provider)
            elif should_retry(response):
                self._breaker.record_failure(provider)

        final = replace(response, attempts=attempt) if attempt > 1 else response
        # Recorded once per request, not once per attempt: `attempts` on the
        # response already carries how many tries it took, so counting each
        # attempt as a request would inflate the denominator of every rate.
        self._metrics.record(final)
        return final

    @staticmethod
    def _budget_allows(
        policy: RetryPolicy,
        elapsed_seconds: float,
        delay_seconds: float,
        last_attempt_seconds: float,
    ) -> bool:
        """Whether another attempt fits in the remaining budget.

        The estimate uses the previous attempt's duration, which is the only
        evidence available about how long the next one will take. Being wrong here
        costs one attempt that gets cancelled by the deadline - the same outcome
        as not having a budget at all, so the check cannot make things worse.
        """
        if policy.total_budget_seconds is None:
            return True
        remaining = policy.total_budget_seconds - elapsed_seconds
        return remaining > delay_seconds + last_attempt_seconds

    async def _attempt(
        self,
        *,
        capability_id: str,
        settings: CapabilitySettings,
        method: str,
        path: str,
        params: Mapping[str, str] | None,
        provider: str | None,
        correlation_id: str | None = None,
    ) -> EgressResponse:
        """One try. Retry policy lives entirely in ``request``."""
        if not settings.available or settings.secret is None:
            # Not an error. Most users will not have configured most providers.
            return EgressResponse(
                capability_id=capability_id,
                outcome=EgressOutcome.NOT_CONFIGURED,
                provider=provider,
                detail=settings.unavailable_reason,
            )

        if not settings.endpoint:
            return EgressResponse(
                capability_id=capability_id,
                outcome=EgressOutcome.NOT_CONFIGURED,
                provider=provider,
                detail="no_endpoint",
            )

        url = settings.endpoint.rstrip("/") + "/" + path.lstrip("/") if path else settings.endpoint
        timeout = settings.timeout_seconds or DEFAULT_TIMEOUT_SECONDS
        started = time.monotonic()

        try:
            response = await self._client.request(
                method,
                url,
                params=dict(params) if params else None,
                headers=_headers_for(settings, correlation_id),
                timeout=timeout,
            )
        except httpx.TimeoutException:
            return self._failure(
                capability_id, EgressOutcome.TIMED_OUT, started, provider, "deadline"
            )
        except httpx.HTTPError:
            # Type withheld: httpx exception messages embed the URL, and the URL
            # carries the caller's query parameters (R8).
            return self._failure(
                capability_id, EgressOutcome.NETWORK_ERROR, started, provider, "unreachable"
            )

        return self._from_response(capability_id, response, started, provider)

    def _from_response(
        self,
        capability_id: str,
        response: httpx.Response,
        started: float,
        provider: str | None,
    ) -> EgressResponse:
        latency = (time.monotonic() - started) * 1000
        status = response.status_code

        retry_after = _parse_retry_after(response.headers.get("Retry-After"))

        if status == 429:
            outcome, detail = EgressOutcome.RATE_LIMITED, "quota"
        elif status >= 500:
            outcome, detail = EgressOutcome.SERVER_ERROR, "provider_error"
        elif status >= 400:
            outcome, detail = EgressOutcome.CLIENT_ERROR, "request_rejected"
        elif 300 <= status < 400:
            # Redirects are not followed, so one arriving here is a refusal, not
            # a success with an empty body.
            outcome, detail = EgressOutcome.REFUSED, "redirect_refused"
        else:
            outcome, detail = EgressOutcome.SUCCEEDED, None

        body: str | None = None
        if outcome is EgressOutcome.SUCCEEDED:
            raw = response.content
            if len(raw) > MAX_RESPONSE_BYTES:
                return EgressResponse(
                    capability_id=capability_id,
                    outcome=EgressOutcome.REFUSED,
                    status_code=status,
                    latency_ms=latency,
                    provider=provider,
                    detail="response_too_large",
                )
            body = raw.decode("utf-8", errors="replace")

        self._journal.info(
            "egress.completed",
            capability=capability_id,
            provider=provider,
            outcome=outcome.value,
            status=status,
            latency_ms=round(latency, 1),
        )
        return EgressResponse(
            capability_id=capability_id,
            outcome=outcome,
            status_code=status,
            latency_ms=latency,
            provider=provider,
            body=body,
            detail=detail,
            retry_after_seconds=retry_after,
        )

    def _failure(
        self,
        capability_id: str,
        outcome: EgressOutcome,
        started: float,
        provider: str | None,
        detail: str,
    ) -> EgressResponse:
        latency = (time.monotonic() - started) * 1000
        self._journal.warning(
            "egress.failed",
            capability=capability_id,
            provider=provider,
            outcome=outcome.value,
            latency_ms=round(latency, 1),
            reason=detail,
        )
        return EgressResponse(
            capability_id=capability_id,
            outcome=outcome,
            latency_ms=latency,
            provider=provider,
            detail=detail,
        )


def _retry_after_of(response: EgressResponse) -> float | None:
    return response.retry_after_seconds


def _parse_retry_after(raw: str | None) -> float | None:
    """Seconds from a ``Retry-After`` header, or ``None``.

    Only the delta-seconds form is honoured. The HTTP-date form exists, but
    parsing it means trusting the provider's clock against ours, and a skewed
    clock produces either an instant retry or a very long sleep. Ignoring it falls
    back to computed backoff, which is bounded and ours.
    """
    if not raw:
        return None
    try:
        seconds = float(raw.strip())
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


def _headers_for(settings: CapabilitySettings, correlation_id: str | None) -> dict[str, str]:
    """Outbound headers.

    The correlation id goes out too. Most vendors ignore it; the ones that echo it
    back turn "our logs say X, what do yours say" into a single lookup instead of
    a timestamp-matching exercise. It is a UUID by construction, so it cannot
    carry anything a header should not.
    """
    assert settings.secret is not None  # noqa: S101 - caller checked availability
    headers = {
        # The one place a credential leaves this process. `grep -r
        # reveal_for_request` finds it.
        "Authorization": f"Bearer {settings.secret.reveal_for_request()}",
        "Accept": "application/json",
    }
    if correlation_id is not None:
        headers["X-Correlation-ID"] = correlation_id
    return headers
