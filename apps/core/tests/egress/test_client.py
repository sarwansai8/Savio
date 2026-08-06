"""Outbound HTTP, verified against a real local server.

Real sockets, real timeouts, real connection failures. A mocked transport would
prove the code calls the mock the way the test expects, which is the failure mode
this project has already been bitten by twice - a wire-contract defect that only
a live run caught, and a thread that blocked inside ``open()`` where no unit test
was looking.

The vendor adapter is the one thing not verified here, because it needs a key.
Everything the adapter will sit on top of is.
"""

from __future__ import annotations

import asyncio
import io
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from saivio_core.config import CapabilitySettings, Secret
from saivio_core.egress import EgressClient, EgressOutcome, EgressResponse
from saivio_core.egress.client import MAX_RESPONSE_BYTES
from saivio_core.observability import Journal, Level

CAPABILITY = "url.reputation.domain"
KEY = "vendor-key-do-not-log-me"

#: Set per-test to steer the handler. A module global rather than a fixture
#: attribute because BaseHTTPRequestHandler is instantiated per request by the
#: server, so there is nowhere else to hang it.
_BEHAVIOUR: dict[str, Any] = {}


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode = _BEHAVIOUR.get("mode", "ok")
        _BEHAVIOUR.setdefault("seen", []).append({"path": self.path, "headers": dict(self.headers)})

        if mode == "slow":
            time.sleep(_BEHAVIOUR.get("delay", 5.0))

        status = _BEHAVIOUR.get("status", 200)
        if mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/internal")
            self.end_headers()
            return

        payload = _BEHAVIOUR.get("body", json.dumps({"verdict": "clean"})).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: Any) -> None:
        """Silence. The server's own stderr logging would interleave with the
        journal output these tests assert on."""


@pytest.fixture
def server() -> Iterator[str]:
    _BEHAVIOUR.clear()
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{httpd.server_port}".replace("https://", "http://")
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _settings(
    endpoint: str, *, timeout: float | None = None, key: str | None = KEY
) -> CapabilitySettings:
    return CapabilitySettings(
        capability_id=CAPABILITY,
        secret=Secret(key, name="SAIVIO_TEST_API_KEY") if key else None,
        endpoint=endpoint,
        timeout_seconds=timeout,
    )


async def _call(settings: CapabilitySettings, **kwargs: Any) -> EgressResponse:
    async with EgressClient(**kwargs) as client:
        return await client.request(
            capability_id=CAPABILITY, settings=settings, provider="testvendor"
        )


# --- the happy path -------------------------------------------------------


def test_successful_call_returns_the_body(server: str) -> None:
    result = asyncio.run(_call(_settings(server)))
    assert result.outcome is EgressOutcome.SUCCEEDED
    assert result.status_code == 200
    assert result.body is not None
    assert json.loads(result.body)["verdict"] == "clean"


def test_latency_is_measured(server: str) -> None:
    assert asyncio.run(_call(_settings(server))).latency_ms > 0


def test_provider_is_carried_through(server: str) -> None:
    """The orchestrator needs to attribute a failure to a vendor without parsing
    a message to find out which one."""
    assert asyncio.run(_call(_settings(server))).provider == "testvendor"


def test_the_credential_is_sent_as_a_bearer_token(server: str) -> None:
    asyncio.run(_call(_settings(server)))
    sent = _BEHAVIOUR["seen"][0]["headers"]
    assert sent["Authorization"] == f"Bearer {KEY}"


# --- absent configuration is not an error --------------------------------


def test_missing_key_reports_not_configured(server: str) -> None:
    """No request is made. Most users will not have configured most providers."""
    result = asyncio.run(_call(_settings(server, key=None)))
    assert result.outcome is EgressOutcome.NOT_CONFIGURED
    assert result.detail == "not_configured"
    assert _BEHAVIOUR.get("seen") is None, "a request was sent without a credential"


def test_missing_endpoint_reports_not_configured() -> None:
    result = asyncio.run(_call(_settings("")))
    assert result.outcome is EgressOutcome.NOT_CONFIGURED
    assert result.detail == "no_endpoint"


def test_not_configured_is_distinct_from_a_failure() -> None:
    """R1 at the egress layer: "not set up" and "tried and failed" lead to
    different user actions, so they cannot be one value."""
    distinct = {EgressOutcome.NOT_CONFIGURED, EgressOutcome.NETWORK_ERROR}
    assert len(distinct) == 2
    assert not EgressOutcome.NOT_CONFIGURED.is_retryable


# --- HTTP status mapping --------------------------------------------------


@pytest.mark.parametrize(
    ("status", "expected", "detail"),
    [
        (429, EgressOutcome.RATE_LIMITED, "quota"),
        (500, EgressOutcome.SERVER_ERROR, "provider_error"),
        (503, EgressOutcome.SERVER_ERROR, "provider_error"),
        (401, EgressOutcome.CLIENT_ERROR, "request_rejected"),
        (403, EgressOutcome.CLIENT_ERROR, "request_rejected"),
        (404, EgressOutcome.CLIENT_ERROR, "request_rejected"),
    ],
)
def test_status_codes_map_to_outcomes(
    server: str, status: int, expected: EgressOutcome, detail: str
) -> None:
    _BEHAVIOUR.update(status=status)
    result = asyncio.run(_call(_settings(server)))
    assert result.outcome is expected
    assert result.detail == detail
    assert result.status_code == status


def test_a_failure_never_carries_a_body(server: str) -> None:
    """The dataclass refuses it, and this proves the client honours that rather
    than constructing a response that would raise."""
    _BEHAVIOUR.update(status=500)
    assert asyncio.run(_call(_settings(server))).body is None


def test_client_errors_are_not_retryable() -> None:
    """A bad API key does not become good on the third attempt, and retrying it
    burns quota while looking like a network problem."""
    assert not EgressOutcome.CLIENT_ERROR.is_retryable
    assert EgressOutcome.RATE_LIMITED.is_retryable
    assert EgressOutcome.SERVER_ERROR.is_retryable


# --- redirects are refused, not followed ---------------------------------


def test_redirect_is_refused(server: str) -> None:
    """A vendor redirecting to loopback would otherwise reopen the SSRF this
    client's whole API shape exists to prevent - from the far side."""
    _BEHAVIOUR.update(mode="redirect")
    result = asyncio.run(_call(_settings(server)))
    assert result.outcome is EgressOutcome.REFUSED
    assert result.detail == "redirect_refused"
    assert result.body is None


def test_refused_is_ours_not_theirs() -> None:
    """Grouping a policy refusal with NETWORK_ERROR would hide our own
    misconfiguration inside someone else's outage statistics."""
    assert not EgressOutcome.REFUSED.is_retryable


# --- network conditions ---------------------------------------------------


def test_timeout_is_reported_as_such(server: str) -> None:
    _BEHAVIOUR.update(mode="slow", delay=3.0)
    result = asyncio.run(_call(_settings(server, timeout=0.3)))
    assert result.outcome is EgressOutcome.TIMED_OUT
    assert result.detail == "deadline"
    assert result.status_code is None


def test_unreachable_host_is_a_network_error() -> None:
    """Port 1 on loopback: nothing listens, so the connection is refused
    immediately. A real socket failure, not a simulated one."""
    result = asyncio.run(_call(_settings("http://127.0.0.1:1")))
    assert result.outcome is EgressOutcome.NETWORK_ERROR
    assert result.detail == "unreachable"


def test_network_failures_never_raise() -> None:
    """A caller that must distinguish "found nothing" from "did not happen"
    cannot do it with an exception that may have been caught in between."""
    result = asyncio.run(_call(_settings("http://127.0.0.1:1")))
    assert isinstance(result, EgressResponse)


# --- the response size bound ---------------------------------------------


def test_oversized_response_is_refused(server: str) -> None:
    """The one place the remote end controls how many bytes we handle."""
    _BEHAVIOUR.update(body="x" * (MAX_RESPONSE_BYTES + 1))
    result = asyncio.run(_call(_settings(server)))
    assert result.outcome is EgressOutcome.REFUSED
    assert result.detail == "response_too_large"
    assert result.body is None


def test_response_at_the_limit_is_accepted(server: str) -> None:
    _BEHAVIOUR.update(body="x" * MAX_RESPONSE_BYTES)
    assert asyncio.run(_call(_settings(server))).outcome is EgressOutcome.SUCCEEDED


# --- the credential never reaches telemetry ------------------------------


def test_the_key_is_not_logged(server: str) -> None:
    stream = io.StringIO()
    journal = Journal(stream=stream, min_level=Level.DEBUG)
    settings = _settings(server)
    assert settings.secret is not None
    settings.secret.protect_in(journal.secrets)

    asyncio.run(_call(settings, journal=journal))
    assert KEY not in stream.getvalue()


def test_success_is_logged_with_its_latency(server: str) -> None:
    stream = io.StringIO()
    asyncio.run(_call(_settings(server), journal=Journal(stream=stream, min_level=Level.DEBUG)))
    events = [json.loads(line) for line in stream.getvalue().splitlines() if line]
    completed = [event for event in events if event["event"] == "egress.completed"]
    assert completed
    assert completed[0]["outcome"] == "succeeded"
    assert completed[0]["latency_ms"] >= 0


def test_failure_is_logged_as_a_warning() -> None:
    stream = io.StringIO()
    asyncio.run(
        _call(
            _settings("http://127.0.0.1:1"), journal=Journal(stream=stream, min_level=Level.DEBUG)
        )
    )
    events = [json.loads(line) for line in stream.getvalue().splitlines() if line]
    failed = [event for event in events if event["event"] == "egress.failed"]
    assert failed
    assert failed[0]["level"] == "warning"


def test_no_journal_means_no_output(server: str, capsys: pytest.CaptureFixture[str]) -> None:
    asyncio.run(_call(_settings(server)))
    assert capsys.readouterr().err == ""


# --- the API cannot express a caller-supplied destination ----------------


def test_request_takes_no_url_parameter() -> None:
    """The SSRF property, asserted structurally rather than by convention.

    If someone adds a ``url`` parameter, this fails - which is the point. Saivio's
    own sidecar listens on loopback, so an egress client that could be pointed at
    an arbitrary address would be able to call Saivio's authenticated API from
    inside its own trust boundary.
    """
    import inspect

    parameters = set(inspect.signature(EgressClient.request).parameters)
    assert "url" not in parameters
    assert "endpoint" not in parameters
    assert {"capability_id", "settings", "path"} <= parameters


def test_the_destination_comes_only_from_settings(server: str) -> None:
    """Behavioural counterpart to the signature check: the host contacted is the
    configured one, and there is no argument that could change it."""
    asyncio.run(_call(_settings(server)))
    assert _BEHAVIOUR["seen"], "the configured endpoint was not contacted"


# --- ownership of the connection pool ------------------------------------


def test_a_supplied_client_is_not_closed(server: str) -> None:
    """Closing a pool we were handed is the ownership confusion that produces
    "connection closed" errors in unrelated code."""
    import httpx

    async def scenario() -> bool:
        supplied = httpx.AsyncClient(follow_redirects=False, trust_env=False)
        async with EgressClient(client=supplied) as client:
            await client.request(capability_id=CAPABILITY, settings=_settings(server))
        closed = supplied.is_closed
        await supplied.aclose()
        return closed

    assert asyncio.run(scenario()) is False


# --- ambient proxy configuration is not honoured -------------------------


def test_the_default_client_ignores_proxy_environment_variables() -> None:
    """Found by these tests failing on a machine with HTTP_PROXY set.

    httpx honours HTTP_PROXY / HTTPS_PROXY / ALL_PROXY by default, which would
    route every credentialed call through an address the user never chose.
    ``security.environment.CHILD_ENV_DENYLIST`` already strips those before
    spawning a child, with exactly that reasoning; the sidecar's own egress had
    the same exposure and no equivalent control.
    """

    async def scenario() -> bool:
        async with EgressClient() as client:
            trusts: bool = client._client.trust_env
            return trusts

    assert asyncio.run(scenario()) is False


def test_a_supplied_client_owns_its_own_proxy_policy(server: str) -> None:
    """Stated rather than defended against.

    ``client=`` exists so tests can inject a transport. A caller passing their
    own client has taken responsibility for how it is configured, and silently
    rewriting someone else's client would be a worse surprise than the one it
    prevents. The default path - what production uses - is covered above.
    """
    import inspect

    source = inspect.getsource(EgressClient.__init__)
    assert "trust_env=False" in source, "the default client must not inherit proxy settings"
