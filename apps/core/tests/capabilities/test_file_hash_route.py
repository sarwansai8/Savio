"""``POST /v1/file/hash`` end to end — the first capability reachable over HTTP.

This is the first test in the project that exercises the whole slice::

    Request -> Boundary -> Authorization -> Audit(intent)
            -> Dispatcher -> FileHashExecutor -> Audit(outcome) -> Response

The Unicode cases are the regression guard for N2, and they use the same strings
ADR-003's cross-platform audit fixture uses. Before the fix, a Kannada path
reached the audit log as mojibake with no error anywhere.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from saivio_core.audit import AuditLog, hash_target, verify_log
from saivio_core.authz import CapabilityRegistry, GrantStore
from saivio_core.capabilities import FILE_HASH_CAPABILITY
from saivio_core.gateway import authority_for, create_app
from saivio_core.gateway.target import encode_target
from saivio_core.security import SessionToken, generate_token

AUTHORITY = authority_for(53333)
SECRET = generate_token()
ROUTE = "/v1/file/hash"

#: Same strings as the ADR-003 fixture. The audit log is specified to carry these.
KANNADA_NAME = "ಕನ್ನಡ-report.txt"
ACCENTED_NAME = "café-résumé.pdf"


@pytest.fixture
def audit(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "audit.jsonl", allow_unsafe_location=True)


@pytest.fixture
def client(audit: AuditLog) -> Iterator[TestClient]:
    registry = CapabilityRegistry()
    grants = GrantStore()
    # file.hash is READ_ONLY, so no grant is required - asserted below, because
    # "works because it was granted" and "works because it needs no grant" are
    # different claims.
    app = create_app(
        token=SessionToken(SECRET),
        authority=lambda: AUTHORITY,
        registry=registry,
        grants=grants,
        audit=audit,
    )
    with TestClient(app, base_url=f"http://{AUTHORITY}") as http:
        yield http


def _headers(target: str | None = None, *, caller: str = "ui") -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {SECRET}",
        "Host": AUTHORITY,
        "X-Saivio-Caller": caller,
    }
    if target is not None:
        headers["X-Saivio-Target"] = encode_target(target)
    return headers


def _records(audit: AuditLog) -> list[dict[str, Any]]:
    """Records written so far, or none.

    An audit log with nothing in it has no file - the log is created on first
    append. That is a legitimate state, and the assertion "no records" must be
    able to observe it rather than erroring.
    """
    if not audit.path.exists():
        return []
    text = audit.path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line]


# --- the happy path -------------------------------------------------------


def test_hash_over_http(client: TestClient, tmp_path: Path) -> None:
    payload = b"end to end"
    target = tmp_path / "plain.bin"
    target.write_bytes(payload)

    response = client.post(ROUTE, headers=_headers(str(target)))
    assert response.status_code == 200

    body = response.json()
    assert body["capability"] == "file.hash"
    assert body["status"] == "succeeded"
    assert body["evidence"]["digest"] == hashlib.sha256(payload).hexdigest()
    assert body["evidence"]["size_bytes"] == len(payload)


def test_evidence_shape_matches_the_declared_contract(client: TestClient, tmp_path: Path) -> None:
    target = tmp_path / "shape.bin"
    target.write_bytes(b"shape")

    body = client.post(ROUTE, headers=_headers(str(target))).json()
    from saivio_core.capabilities.registry import contracts

    declared = next(row for row in contracts() if row.capability.id == "file.hash")
    assert frozenset(body["evidence"]) == declared.evidence_keys


def test_read_only_needs_no_grant(client: TestClient, tmp_path: Path) -> None:
    """The grant store in the fixture is empty. ADR-002 §4 exempts READ_ONLY, and
    this asserts the exemption rather than assuming it."""
    target = tmp_path / "nogrant.bin"
    target.write_bytes(b"x")
    assert client.post(ROUTE, headers=_headers(str(target))).status_code == 200


def test_voice_may_hash(client: TestClient, tmp_path: Path) -> None:
    """Voice is capped at READ_ONLY, and this capability is READ_ONLY - so voice is
    allowed. Worth asserting: the ceiling should restrict, not block everything."""
    target = tmp_path / "voice.bin"
    target.write_bytes(b"v")
    assert client.post(ROUTE, headers=_headers(str(target), caller="voice")).status_code == 200


# --- N2: Unicode paths survive the round trip ----------------------------


@pytest.mark.parametrize("name", [KANNADA_NAME, ACCENTED_NAME, "файл.txt", "🔒.bin"])
def test_non_ascii_path_is_hashed_and_reported(
    client: TestClient, tmp_path: Path, name: str
) -> None:
    """The core N2 regression. Under the old latin-1 decode the executor received a
    mangled path and the request failed with ``not_found``."""
    payload = b"unicode content"
    target = tmp_path / name
    target.write_bytes(payload)

    response = client.post(ROUTE, headers=_headers(str(target)))
    assert response.status_code == 200, response.text

    evidence = response.json()["evidence"]
    assert evidence["digest"] == hashlib.sha256(payload).hexdigest()
    assert Path(evidence["path"]).name == name


def test_kannada_path_reaches_the_audit_log_intact(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    """The assertion N2 exists for.

    The audit log stores ``target_hash``, never the path itself - paths are user
    data and the log must not become an index of the user's disk (ADR-003 §4).
    That makes the correctness condition sharper, not weaker: the recorded hash
    must equal ``hash_target`` of the *correct* path.

    Under the old latin-1 decode it was the hash of the mangled bytes. Nothing
    looked wrong - a hex digest is a hex digest - but the same file would produce
    two different target hashes depending on how it was named, so audit records
    could not be correlated at all for any non-ASCII path.
    """
    target = tmp_path / KANNADA_NAME
    target.write_bytes(b"audited")

    client.post(ROUTE, headers=_headers(str(target)))

    recorded = [record["target_hash"] for record in _records(audit)]
    assert recorded, "no audit records were written"
    assert all(value == hash_target(str(target)) for value in recorded), recorded

    # And the failure mode is genuinely detectable: the mangled form hashes
    # differently, so this test cannot pass by accident.
    mangled = str(target).encode("utf-8").decode("latin-1")
    assert hash_target(mangled) != hash_target(str(target))


def test_the_audit_log_does_not_contain_the_path(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    """The privacy property that makes the hashing worth the inconvenience above
    (ADR-003 §4). Asserted here because ``file.hash`` is the first capability whose
    targets are real paths, so it is the first chance for one to leak."""
    target = tmp_path / KANNADA_NAME
    target.write_bytes(b"private")

    client.post(ROUTE, headers=_headers(str(target)))

    raw = audit.path.read_text(encoding="utf-8")
    assert KANNADA_NAME not in raw
    assert str(tmp_path) not in raw


def test_audit_chain_still_verifies_with_a_unicode_target(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    """A non-ASCII target must not break the hash chain - the canonical serialiser
    has to handle it identically on write and on verify (ADR-003 §6.3)."""
    target = tmp_path / KANNADA_NAME
    target.write_bytes(b"chained")

    client.post(ROUTE, headers=_headers(str(target)))
    result = verify_log(audit.path)
    assert result.ok, result.failures
    assert result.records == 2


# --- audit records intent and outcome ------------------------------------


def test_intent_and_outcome_are_both_recorded(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    target = tmp_path / "audited.bin"
    target.write_bytes(b"a")

    client.post(ROUTE, headers=_headers(str(target)))

    events = [record["event"] for record in _records(audit)]
    assert events == ["intent", "outcome"]


def test_a_failed_read_is_still_audited(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    """A capability that ran and could not answer must leave the same trail as one
    that succeeded, or the log only records the cases nobody needs to review."""
    response = client.post(ROUTE, headers=_headers(str(tmp_path / "missing.bin")))
    assert response.status_code == 422

    records = _records(audit)
    assert [record["event"] for record in records] == ["intent", "outcome"]


def test_the_audited_target_is_what_the_executor_used(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    """Decoded once, in the middleware. If the route re-read the header these two
    could differ, and the audit record would attest to a different file than the
    one that was hashed."""
    target = tmp_path / "single-decode.bin"
    target.write_bytes(b"s")

    response = client.post(ROUTE, headers=_headers(str(target)))
    assert response.status_code == 200
    assert _records(audit)[0]["target_hash"] == hash_target(str(target))


def test_a_literal_percent_in_a_filename_survives(
    client: TestClient, audit: AuditLog, tmp_path: Path
) -> None:
    """``100%20done.bin`` is the case that proves there is exactly one decode.

    Decoding twice would turn this into ``100 done.bin`` - a different file, or
    none. This filename was measured as the lossy case for unencoded transport.
    """
    name = "100%20done.bin"
    target = tmp_path / name
    target.write_bytes(b"percent")

    response = client.post(ROUTE, headers=_headers(str(target)))
    assert response.status_code == 200, response.text
    assert Path(response.json()["evidence"]["path"]).name == name
    assert _records(audit)[0]["target_hash"] == hash_target(str(target))

    # A second decode would have produced "100 done.bin", which hashes differently.
    assert hash_target(str(target).replace("%20", " ")) != hash_target(str(target))


# --- failures are not results (R1) ---------------------------------------


def test_missing_file_is_422_not_200(client: TestClient, tmp_path: Path) -> None:
    response = client.post(ROUTE, headers=_headers(str(tmp_path / "nope.bin")))
    assert response.status_code == 422
    body = response.json()
    assert body["status"] == "unavailable"
    assert body["reason"] == "not_found"
    assert "evidence" not in body, "a failure must not carry an evidence key at all"


def test_directory_is_422(client: TestClient, tmp_path: Path) -> None:
    response = client.post(ROUTE, headers=_headers(str(tmp_path)))
    assert response.status_code == 422
    assert response.json()["reason"] == "not_a_regular_file"


def test_no_target_is_422(client: TestClient) -> None:
    response = client.post(ROUTE, headers=_headers())
    assert response.status_code == 422
    assert response.json()["reason"] == "no_target"


def test_malformed_target_is_400(client: TestClient) -> None:
    """Distinct from 422: the request never became an authorised operation."""
    headers = _headers()
    headers["X-Saivio-Target"] = "%FF%FE"
    response = client.post(ROUTE, headers=headers)
    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "malformed_target"
    # Every refusal carries the identifier, so "it said malformed" is traceable.
    assert body["correlation_id"]


def test_unavailable_is_not_confusable_with_a_missing_route(
    client: TestClient, tmp_path: Path
) -> None:
    """422 rather than 404. A missing *file* and a missing *capability* must not
    return the same status, or a caller cannot tell "you cannot do this" from
    "that file is not there"."""
    missing_file = client.post(ROUTE, headers=_headers(str(tmp_path / "gone.bin")))
    missing_route = client.post("/v1/does/not/exist", headers=_headers())
    assert missing_file.status_code == 422
    assert missing_route.status_code == 404


# --- the boundary still applies ------------------------------------------


def test_unauthenticated_request_is_401(client: TestClient, tmp_path: Path) -> None:
    """The capability route is inside the boundary like everything else."""
    target = tmp_path / "unauth.bin"
    target.write_bytes(b"u")
    response = client.post(ROUTE, headers={"Host": AUTHORITY})
    assert response.status_code == 401


def test_unauthenticated_request_writes_no_audit_record(
    client: TestClient, audit: AuditLog
) -> None:
    """Middleware order: the boundary answers before authorization, so a request
    with no credential must not appear in the audit trail at all."""
    client.post(ROUTE, headers={"Host": AUTHORITY})
    assert _records(audit) == []


def test_rebound_host_is_refused(client: TestClient, tmp_path: Path) -> None:
    target = tmp_path / "host.bin"
    target.write_bytes(b"h")
    headers = _headers(str(target))
    headers["Host"] = "attacker.example"
    assert client.post(ROUTE, headers=headers).status_code == 401


def test_response_carries_no_cors_headers(client: TestClient, tmp_path: Path) -> None:
    """ADR-001's standing CORS prohibition, asserted on the new route rather than
    assumed to be inherited."""
    target = tmp_path / "cors.bin"
    target.write_bytes(b"c")
    response = client.post(ROUTE, headers=_headers(str(target)))
    assert not [name for name in response.headers if name.lower().startswith("access-control-")]


def test_capability_declares_itself_local(client: TestClient) -> None:
    """The disclosure is what a user consents to, and this capability's claim -
    that nothing leaves the machine - is only true while egress stays NONE."""
    assert FILE_HASH_CAPABILITY.egress.name == "NONE"
    assert "nothing is sent anywhere" in FILE_HASH_CAPABILITY.disclosure.lower()
