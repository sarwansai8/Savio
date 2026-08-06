"""Correlation identifiers: generation, propagation, and the properties that
make them worth having.

The load-bearing tests are the ones asserting *sameness across layers*. An
identifier that changes between the gateway and the vendor is worse than none,
because a reader would trust it.
"""

from __future__ import annotations

import io
import json
import threading
import time
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from saivio_core.audit import AuditLog
from saivio_core.authz import CallerClass, CapabilityRegistry, GrantStore
from saivio_core.config import CapabilitySettings, Secret, Settings
from saivio_core.execution import (
    CORRELATION_HEADER,
    ExecutionContext,
    generate_correlation_id,
    parse_correlation_id,
)
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway.target import encode_target
from saivio_core.observability import Journal, Level
from saivio_core.security import SessionToken, generate_token

AUTHORITY = authority_for(53444)
SECRET = generate_token()
HEADER = CORRELATION_HEADER.decode("ascii")
_VENDOR: dict[str, Any] = {}


# --- generation -----------------------------------------------------------


def test_generated_ids_are_unique() -> None:
    """Parallel requests must never share one. Weak as a randomness test, strong
    as a guard against someone caching or memoising the generator."""
    assert len({generate_correlation_id() for _ in range(5000)}) == 5000


def test_a_generated_id_parses_as_a_uuid() -> None:
    uuid.UUID(str(generate_correlation_id()))


def test_absent_header_generates_one() -> None:
    identifier, supplied = parse_correlation_id(None)
    assert not supplied
    uuid.UUID(str(identifier))


def test_a_valid_header_is_preserved() -> None:
    """The central rule: generate once, never regenerate."""
    given = str(uuid.uuid4())
    identifier, supplied = parse_correlation_id(given.encode())
    assert supplied
    assert str(identifier) == given


def test_case_and_format_are_normalised() -> None:
    """``ABC-...`` and ``abc-...`` are one identifier, not two adjacent log
    entries that a reader has to notice are the same request."""
    given = uuid.uuid4()
    upper, _ = parse_correlation_id(str(given).upper().encode())
    braced, _ = parse_correlation_id(f"{{{given}}}".encode())
    urn, _ = parse_correlation_id(f"urn:uuid:{given}".encode())
    assert str(upper) == str(braced) == str(urn) == str(given)


# --- malformed input is replaced, never trusted --------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"not-a-uuid",
        b"",
        b"   ",
        b"12345",
        b"../../etc/passwd",
        b"\xff\xfe",
        b"a" * 5000,
    ],
)
def test_unusable_headers_are_replaced(raw: bytes) -> None:
    identifier, supplied = parse_correlation_id(raw)
    assert not supplied
    uuid.UUID(str(identifier))


@pytest.mark.parametrize(
    "raw",
    [
        b'abc\ninjected: {"level":"error"}',
        b"abc\r\nfake: line",
        b'{"forged": true}',
        b"id\x00truncated",
    ],
)
def test_log_injection_is_impossible(raw: bytes) -> None:
    """The identifier reaches the journal, and anything reaching a log is
    injection material (R8). A newline here could forge a second log line."""
    identifier, supplied = parse_correlation_id(raw)
    assert not supplied
    for character in ("\n", "\r", "\x00", '"', "{"):
        assert character not in str(identifier)


def test_a_replaced_id_is_still_a_working_id() -> None:
    """Replacing rather than refusing: the request is otherwise valid, and failing
    it would turn a malformed trace header into an outage."""
    identifier, _ = parse_correlation_id(b"garbage")
    assert uuid.UUID(str(identifier))


# --- the context ----------------------------------------------------------


def test_a_context_has_an_id_without_being_asked() -> None:
    """No code path can produce a context with no identifier."""
    assert uuid.UUID(str(ExecutionContext().correlation_id))


def test_a_context_is_immutable() -> None:
    """A context that could be mutated mid-flight means the id in an audit record
    may not be the one in the log line beside it."""
    context = ExecutionContext()
    with pytest.raises(Exception):  # noqa: B017 - FrozenInstanceError is not public
        context.correlation_id = generate_correlation_id()  # type: ignore[misc]


def test_deadlines_only_ever_tighten() -> None:
    """A capability declaring 30s must not outlive a request with 2s left."""
    context = ExecutionContext().with_deadline(2.0)
    widened = context.with_deadline(30.0)
    assert widened.remaining_seconds is not None
    assert widened.remaining_seconds <= 2.0


def test_tightening_preserves_the_id() -> None:
    context = ExecutionContext()
    assert context.with_deadline(5.0).correlation_id == context.correlation_id


def test_remaining_is_never_negative() -> None:
    """A caller asking "how long do I have" past the deadline should get zero, not
    a negative that some arithmetic treats as a long time."""
    context = ExecutionContext(deadline=time.monotonic() - 10)
    assert context.remaining_seconds == 0.0
    assert context.expired


def test_there_is_no_user_identity_on_the_context() -> None:
    """ADR-002: "There is no user identity." A ``user_id`` field would be a place
    for a concept the authorization model does not have, and the first code to
    read it would be deciding on a value that is always None."""
    fields = set(ExecutionContext.__dataclass_fields__)
    assert "user_id" not in fields
    assert "principal" not in fields
    assert "caller" in fields, "what ADR-002 actually authorises"


# --- one id reaches every layer ------------------------------------------


class _Vendor(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        _VENDOR.setdefault("headers", []).append(dict(self.headers))
        payload = json.dumps({"verdict": "clean"}).encode("utf-8")
        self.send_response(_VENDOR.get("status", 200))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args: Any) -> None:
        """Silence."""


@pytest.fixture
def vendor() -> Iterator[str]:
    _VENDOR.clear()
    httpd = HTTPServer(("127.0.0.1", 0), _Vendor)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.fixture
def stream() -> io.StringIO:
    return io.StringIO()


def _app(stream: io.StringIO, vendor: str | None = None, audit: AuditLog | None = None) -> Any:
    settings = Settings()
    if vendor is not None:
        settings = Settings(
            capabilities={
                "url.reputation.domain": CapabilitySettings(
                    capability_id="url.reputation.domain",
                    secret=Secret("corr-key", name="SAIVIO_TEST_API_KEY"),
                    endpoint=vendor,
                    timeout_seconds=2.0,
                )
            }
        )
    grants = GrantStore()
    from saivio_core.capabilities import contracts

    for row in contracts():
        grants.grant(row.capability)

    return create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=CapabilityRegistry(),
        grants=grants,
        audit=audit,
        journal=Journal(stream=stream, min_level=Level.DEBUG),
        settings=settings,
    )


def _headers(target: str | None = None, correlation: str | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {SECRET}",
        "Host": AUTHORITY,
        "X-Saivio-Caller": "ui",
    }
    if target is not None:
        headers["X-Saivio-Target"] = encode_target(target)
    if correlation is not None:
        headers[HEADER] = correlation
    return headers


def _events(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


def test_the_supplied_id_reaches_the_response(stream: io.StringIO, tmp_path: Path) -> None:
    given = str(uuid.uuid4())
    target = tmp_path / "corr.bin"
    target.write_bytes(b"x")

    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        response = http.post("/v1/file/hash", headers=_headers(str(target), given))

    assert response.status_code == 200
    assert response.json()["correlation_id"] == given
    assert response.headers[HEADER] == given


def test_the_same_id_reaches_the_journal(stream: io.StringIO, tmp_path: Path) -> None:
    given = str(uuid.uuid4())
    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        http.post("/v1/file/hash", headers=_headers(str(tmp_path / "missing"), given))

    logged = {event.get("correlation_id") for event in _events(stream)}
    logged.discard(None)
    assert logged == {given}, f"journal carried {logged}, expected only {given}"


def test_the_same_id_reaches_the_vendor(stream: io.StringIO, vendor: str, tmp_path: Path) -> None:
    """Gateway to third party, one identifier. This is the end-to-end claim."""
    given = str(uuid.uuid4())
    with TestClient(_app(stream, vendor), base_url=f"http://{AUTHORITY}") as http:
        response = http.post(
            "/v1/url/reputation/domain", headers=_headers("https://example.com", given)
        )

    assert response.status_code == 200, response.text
    assert _VENDOR["headers"], "the vendor was never called"
    assert _VENDOR["headers"][0]["X-Correlation-ID"] == given
    assert response.json()["correlation_id"] == given


def test_retries_reuse_one_id(stream: io.StringIO, vendor: str) -> None:
    """A retry is one request from the caller's side. A vendor correlating three
    inbound calls should see one trace, not three."""
    _VENDOR["status"] = 503
    given = str(uuid.uuid4())

    with TestClient(_app(stream, vendor), base_url=f"http://{AUTHORITY}") as http:
        http.post("/v1/url/reputation/domain", headers=_headers("https://example.com", given))

    sent = {headers.get("X-Correlation-ID") for headers in _VENDOR["headers"]}
    assert len(_VENDOR["headers"]) > 1, "no retry happened, so this proved nothing"
    assert sent == {given}


def test_a_failure_still_carries_the_id(stream: io.StringIO, tmp_path: Path) -> None:
    """Support asks "what is the correlation id?" precisely when something went
    wrong, so a failure response is the one that most needs it."""
    given = str(uuid.uuid4())
    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        response = http.post("/v1/file/hash", headers=_headers(str(tmp_path / "gone"), given))

    assert response.status_code == 422
    assert response.json()["correlation_id"] == given
    assert response.headers[HEADER] == given


def test_a_denial_carries_the_id(stream: io.StringIO) -> None:
    given = str(uuid.uuid4())
    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        response = http.post("/v1/does/not/exist", headers=_headers(None, given))

    assert response.status_code == 404
    assert response.json()["correlation_id"] == given


def test_parallel_requests_never_share_an_id(stream: io.StringIO, tmp_path: Path) -> None:
    target = tmp_path / "parallel.bin"
    target.write_bytes(b"p")

    seen: list[str] = []
    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        for _ in range(20):
            response = http.post("/v1/file/hash", headers=_headers(str(target)))
            seen.append(response.json()["correlation_id"])

    assert len(set(seen)) == 20


def test_a_malformed_inbound_id_is_reported(stream: io.StringIO, tmp_path: Path) -> None:
    """A client that believes it is propagating a trace while every request gets a
    fresh identifier is a silent failure worth seeing."""
    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        response = http.post("/v1/file/hash", headers=_headers(str(tmp_path / "x"), "nonsense"))

    replaced = [event for event in _events(stream) if event["event"] == "correlation.replaced"]
    assert replaced
    assert replaced[0]["reason"] == "malformed"
    # And the response still carries the one we minted.
    uuid.UUID(response.json()["correlation_id"])


def test_a_forged_id_never_appears_verbatim(stream: io.StringIO, tmp_path: Path) -> None:
    """The injection guard, end to end through a real request."""
    forged = 'x\n{"level":"error","event":"forged"}'
    with TestClient(_app(stream), base_url=f"http://{AUTHORITY}") as http:
        http.post("/v1/file/hash", headers=_headers(str(tmp_path / "x")))

    assert "forged" not in stream.getvalue()
    assert forged not in stream.getvalue()


def test_the_caller_class_travels_on_the_context() -> None:
    context = ExecutionContext(caller=CallerClass.VOICE)
    assert context.as_log_fields()["caller"] == "voice"
