# Test Plan — Milestone 2: Security Boundary and Authorization

**Covers:** [ADR-001 v2](../adr/ADR-001-security-sidecar-boundary.md) · [ADR-002](../adr/ADR-002-authorization-model.md)
**Rule:** every normative requirement in both ADRs maps to at least one test. A requirement with no test is not implemented, however much code exists.

Tests are ordered by the priority in `ENGINEERING.md` §5: enforced security properties first, contract parity second, boundary self-attack third.

---

## A. Enforced security properties

These are the product's guarantees expressed as tests. They fail the build.

| # | Property | Test | ADR |
|---|---|---|---|
| A1 | Missing token → no service | Start with env var unset; assert non-zero exit **and** that no socket ever listened (probe the port range, assert connection refused) | 001 §5.2 |
| A2 | Empty token → same as missing | As A1 with `""` | 001 §5.2 |
| A3 | Token absent from own environment after startup | Query the running sidecar's own `os.environ` via a test-only introspection hook; assert the key is gone | 001 §5.1 |
| A4 | **Token never reaches a child process** | Spawn a subprocess through the real spawn helper; child prints its environment; assert no key and no value match | 001 §5.1 |
| A5 | Bind happens after auth install | Instrument ordering; assert middleware registered before `bind()`. Ordering assertion, not timing | 001 §5.2 |
| A6 | Orphan cannot survive | Force-kill the parent (`TerminateProcess` / `SIGKILL`); assert the child exits within N seconds | 001 §5.5 |
| A7 | stdin-EOF watchdog works independently | Close stdin with the job object disabled; assert exit | 001 §5.5 |
| A8 | Token never appears in any log | Run the full suite capturing all log output; assert the token value appears zero times | 001 §5.3 |
| A9 | **No CORS header on any response** | Sweep every registered route × {success, 401, 403, 404, 500}; assert `Access-Control-Allow-Origin` absent everywhere | 001 §5.3 |
| A10 | `OPTIONS` is rejected | Every route | 001 §5.3 |
| A11 | Undeclared capability fails startup | Register a route without a descriptor; assert startup raises | 002 §3.4 |
| A12 | Voice can never reach mutating | Attempt every mutating route as caller class `voice`; assert `403` for all | 002 §4.1, §6 |
| A13 | Voice cannot supply confirmation | Present a valid confirmation token with caller class `voice`; assert refusal | 002 §6 |
| A14 | Default deny | With no grants, assert every non-`read_only` route returns `403` | 002 §4.2 |
| A15 | Egress requires its own grant | Grant the tier but not egress; assert refusal, and assert the result is `inconclusive`, never `clean` | 002 §4.3, R1 |
| A16 | Audit write failure blocks mutation | Make the audit sink fail; assert mutating operations refuse and nothing executed | 002 §7 |
| A17 | Audit never contains secrets or content | Run a scan producing findings; assert no file content, transcript, or token in the log | 002 §7, R8 |
| A18 | Confirmation is single-use | Replay a used token; assert refusal | 002 §6 |
| A19 | Confirmation is target-bound | Use a token issued for target A against target B; assert refusal | 002 §6 |
| A20 | Confirmation expires | Advance the clock past 60s; assert refusal | 002 §6 |
| A21 | Workflow cannot exceed granted tier | Declare `mutating`, grant `active_scan`; assert refusal **to start**, and that no step executed | 002 §5.3 |
| A22 | Scope is enforced | Target outside declared scope; assert refusal | 002 §3.3 |

## B. Contract parity (R3)

| # | Property | Test |
|---|---|---|
| B1 | Success and failure payloads share keys | For every route, capture a success and each failure payload; assert identical key sets |
| B2 | `401`/`403`/`429` carry no diagnostic detail | Assert bodies contain no token, no header echo, no internal path |
| B3 | Denials carry a machine-readable reason and disclosure text | Assert `403` includes both, so the UI can offer the grant |

## C. Boundary self-attack

Run against a live sidecar, not a test client — v1 of this project shipped a wire-contract bug that every unit test missed because none ran the real transport.

| # | Attack | Expected |
|---|---|---|
| C1 | No `Authorization` header | `401` |
| C2 | Wrong token, correct length | `401` |
| C3 | Correct token, `Host: attacker.example` | `401` |
| C4 | Correct token, `Origin: https://evil.test` | `401` |
| C5 | No token, `Host` correct (simple-GET simulation) | `401` |
| C6 | `X-Forwarded-For` present | `401` |
| C7 | `localhost:<port>` as Host where it resolves to `::1` | `401` |
| C8 | Rate limit exceeded | `429`, not a queue |
| C9 | Port probing across the ephemeral range | Only our port responds, and only with `401` |

## D. Platform (R9 — Windows is primary and hostile)

| # | Check |
|---|---|
| D1 | Job Object assignment succeeds on Windows; failure is logged, not silent |
| D2 | Ready-line parsing works with Windows line endings |
| D3 | Sidecar path containing spaces spawns correctly |
| D4 | No SQLite database is created on a OneDrive-synced path |
| D5 | Loopback traffic ignores proxy environment variables (`trust_env=False` / `no_proxy`) |
| D6 | Async teardown does not raise `RuntimeError: Event loop is closed` on ProactorEventLoop |

## E. Failure paths (R1 — failure is never safety)

| # | Condition | Expected |
|---|---|---|
| E1 | External lookup times out | `inconclusive`, never `clean` |
| E2 | Scanner subprocess crashes | `inconclusive`, error surfaced |
| E3 | Permission denied reading a target | `inconclusive`, named cause |
| E4 | Sensor unavailable | `inconclusive`, not "nothing found" |

---

## F. Audit log (Step 7 — ADR-003)

Acceptance criteria for Step 7. Agreed 2026-08-05; these decide whether the
implementation is correct, not the ADR.

| # | Property | Note |
|---|---|---|
| F1 | Canonical serialisation is deterministic | Same logical record produces byte-identical output across runs, dict insertion orders, and process restarts |
| F2 | Verifier detects single-record corruption | Flip one byte in the middle of the log; verification fails at that record and names it |
| F3 | Truncation is detected | Cut the file short mid-chain and at a record boundary; both fail |
| F4 | Reordered records fail verification | Swap two adjacent lines; `previous_hash` no longer matches |
| F5 | Sequence gaps are detected | Delete a record entirely; both the gap and the broken chain are reported |
| F6 | Concurrent writers cannot fork the chain | N threads appending simultaneously produce one chain with contiguous sequence numbers and no duplicate `previous_hash` |
| F7 | `fsync` failure prevents execution | Inject a failing `fsync`; assert the mutating operation is refused and nothing ran |

Additional properties implied by ADR-003 and enforced here:

| # | Property |
|---|---|
| F8 | A record's `format` change breaks its own hash — no downgrade to a weaker verifier |
| F9 | A record moved between `chain_id`s fails verification |
| F10 | Genesis record is distinguishable from a front-truncated log |
| F11 | No secret, file content, transcript, or confirmation **nonce** ever appears in the log — only the token handle |
| F12 | Targets appear hashed, never in clear |
| F13 | The log is not written inside the repository or any synced path |
| F14 | **Verification is deterministic across platforms.** A log written on one supported platform verifies byte-for-byte on another, given identical records |

**On F14.** The whole design rests on canonical serialisation, and canonical
means nothing if it is canonical only per-platform. Four ways this breaks, each
plausible:

- **Line endings.** Opening the log in Python's default text mode on Windows
  translates `\n` to `\r\n` on write. The record bytes then differ from the same
  record written on POSIX, and every hash with them. The file must be opened in
  binary mode, or with `newline=""`. This is the most likely of the four and the
  easiest to introduce by accident.
- **Locale.** Any formatting that consults the locale — number separators,
  casing — produces different bytes under a different `LANG`.
- **Unicode normalisation.** A target composed differently (NFC vs NFD, as macOS
  filesystems produce) must normalise to the same form before hashing, or the
  same file yields two different `target_hash` values.
- **Timestamps.** Precision and offset formatting must be fixed, not
  platform-default. `+00:00` and `Z` are the same instant and different bytes.

F14 cannot be satisfied on one machine. It requires a log produced on Linux and
verified on Windows, or the reverse — the verification is the point, not the
generation.

## Coverage rule

Coverage percentage is a proxy and not a target (`ENGINEERING.md` §4). The gate for this milestone is **every row above green**, not a number. A test that would still pass with the feature deleted does not count toward it.
