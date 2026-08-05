# Saivio — Status

Living state of the repository. Updated when work completes, not in batches
(`docs/02_architecture/ENGINEERING.md` §7).

**Last updated:** 2026-08-06

---

## Current position

**Milestone 2 — Security Boundary and Authorization.** Steps 1–8 complete, C2
complete, Step 9 **partially complete and blocked on N2**. All work through C2 is
committed (8 commits); nothing is pushed.

Verified (Linux, Python 3.10):

```
RUFF             All checks passed!
RUFF FORMAT      67 files already formatted
MYPY STRICT      Success: no issues found in 67 source files
PYTEST+COVERAGE  559 passed, 2 skipped — total coverage 97.72% (gate 90%)
```

Baselines: Step 8 + CI = 425 passed / 93.29%. C2 = 507 passed / 97.89%.

**Step 9 — first real capability. Done and verified:** `file.hash`
(`READ_ONLY` + `EgressClass.NONE`), the first `Executor` implementation, the
capability contract registry, and 52 tests. **Not done:** the HTTP route, because
it cannot carry a real filesystem path — see N2.

**CI is UNVERIFIED** until it runs on GitHub. Four jobs: Ubuntu × 3.10/3.12/3.13,
Windows gates, and a cross-platform audit fixture that closes TESTPLAN F14.

## Completed

| Milestone / Step | State |
|---|---|
| M1 — Repository foundation | Approved |
| M2 Step 1 — Authentication bootstrap | Approved |
| M2 Step 2 — Environment security | Approved |
| M2 Step 3 — Transport boundary | Approved |
| M2 Step 4 — Lifecycle management | Approved, one blocker open (B1) |
| M2 Step 5 — Authorization framework | Approved, one deferral (D1) |
| M2 Step 6 — Confirmation tokens | Approved, two deferrals (D4, D5) |
| M2 Step 7 — Audit subsystem | Complete. F1–F13 pass; F14 closed by CI |
| M2 Step 8 — Execution dispatcher | Complete, 28 tests |
| C2 — Structured logging | Complete, 82 tests. ADR-001 §5.3 now emitted |
| M2 Step 9 — First capability | Executor + contract registry done, 52 tests. Route blocked on N2 |
| CQS — Capability Quality Standard | Executable, not a document: `registry.py` refuses bad contracts at import; `test_contracts.py` parametrises over every row |
| CI/CD | Written, unverified until first GitHub run |

## Agreed next sequence (2026-08-05)

Ordering settled in discussion: **audit before dispatcher**, because audit
retrofitted onto a working dispatcher becomes something added *around*
behaviour rather than a precondition for it - the failure mode this project is
structured to avoid.

| Step | Scope |
|---|---|
| 7 — Audit subsystem | Per **ADR-003 (ratified 2026-08-05)**. Acceptance criteria: TESTPLAN §F |
| 8 — Execution dispatcher | Executor interface, registry keyed by capability, dispatch, error propagation, timeouts. Closes D4 |
| 9 — First real capability | File hash **or** URL reputation lookup. `active_scan` + `metadata`, keyless, no active scanning |

Completing these gives the first end-to-end vertical slice:

    Request -> Boundary -> Authorization -> Confirmation
            -> Audit(intent) -> Dispatcher -> Executor
            -> Audit(outcome) -> Response

Orchestration, agents, memory, and the plugin framework are **not** designed
until that slice exists. Every prior defect in this project was found by
running something, not by describing it.

### Architecture corrections adopted in the same discussion

- Confirmation is an **on-screen act**, never a reply in the conversation
  stream. A spoken or typed "YES" travels the same channel as the request and
  is injectable. Already enforced: `CONFIRMING_CALLERS = {UI}`.
- There is **no user identity**. ADR-001 authenticates a process; ADR-002
  authorises a *caller class*. Single-user local application.
- The boundary is transport defence, not schema validation. Field validation
  belongs at the route, inside the boundary.
- Shell/terminal execution is not "another tool" - it fires the ADR-001 §11
  named-pipe migration trigger.

## Blocked — external

**B1 — Windows Job Object validation.** `runtime/supervision.py` implements
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` against the documented Win32 API but has
**never executed**; the development sandbox is Linux. The portable stdin
watchdog *is* verified and covers parent death on all platforms, so supervision
is not absent — it is single-mechanism where ADR-001 §5.5 requires two.

Owner: Sai. Procedure: launch the sidecar, confirm job assignment, kill the
parent from Task Manager, confirm the child exits, repeat, capture logs.

**ADR-001 §5.5 stays open until this is done.**

## Deferred — recorded, not forgotten

**D1 — ADR-002 §5.3 workflow tier ceilings.** `CallerClass.WORKFLOW` exists with
an `ACTIVE_SCAN` ceiling, but per-run tier limits and refuse-to-start-rather-
than-partially-execute semantics are not implemented. Scheduled for Step 11.

**D2 — `declared_routes()` HEAD/OPTIONS filter is unproven.** FastAPI does not
currently generate those methods, so the test asserting their absence would
still pass if the filter were deleted. Defensive code without a real test
behind it. Revisit when a route first declares HEAD.

**D4 — Confirmed actions are not executed.** `POST /v1/confirm` validates and
spends the token, then returns `{"executed": false}`. It does not run the
operation, because **no mutating capability exists yet** — an executor would be
untested scaffolding for a call site that does not exist. Wire it when the
first real mutating capability lands, not before.

**D5 — `ConfirmationStore` is in memory.** Tokens do not survive a sidecar
restart. Correct for a 60-second lifetime, and the failure mode is a user
re-confirming rather than an action escaping. Revisit only if TTLs lengthen.

**D3 — Rate limiting.** Deferred, and my own audit over-ranked it: the abuse
case requires an attacker holding the session token, who is out of scope by
ADR-001 §6.2. Its real driver is a planner calling an executor in a loop, which
does not exist. Revisit when it does.

**C2 — Structured logging. CLOSED 2026-08-06.** `saivio_core.observability`:
`Journal` (injected, never a global logger; JSON lines to stderr) and a two-layer
redaction pass (key denylist + live-value `SecretRegistry`). Wired into the
boundary (`boundary.rejected`), authorization (`authz.denied`,
`audit.write_failed`), and the lifecycle (`lifecycle.transition` via a
`TransitionObserver`). The session token registers itself as a secret at
bootstrap through `SessionToken.protect_in`, which pushes rather than exposing a
getter. 82 tests; verified end-to-end against a real child process.

No longer a contradiction of a ratified ADR. §5.3 is emitted.

**C3 — No configuration system.** Tunables are module constants with one consumer
each; two different `DEFAULT_TIMEOUT_SECONDS` exist (`process.py` 120,
`dispatcher.py` 30). Deliberately deferred until one real capability shows which
knobs need to be knobs.

**C4 — Fragmented exception hierarchy.** Five independent roots, inconsistent
base classes. No common `SaivioError`. Cheap to fix, easier once capability
error mapping exists.

## Blocked — needs your decision before the route can be wired

**N2 — `X-Saivio-Target` cannot carry a non-ASCII path.** Measured, not
suspected:

```
sent (utf-8)      b'C:/Users/sai/\xe0\xb2\x95\xe0\xb2\xa8...'
decoded (latin-1) 'C:/Users/sai/à²à²¨à³à²¨à²¡/c...'
round trips?      False
```

`AuthorizationMiddleware._header()` decodes header bytes as latin-1, so a path
containing Kannada, an accented character, or any non-ASCII byte reaches the
audit log as mojibake — **silently, with no error**. ADR-003's own cross-platform
fixture deliberately tests NFC-composed `café` and Kannada targets, so the audit
log is explicitly specified to carry Unicode targets. The transport carrying them
cannot.

`file.hash` is the first capability whose targets are real filesystem paths, which
is why this surfaces now rather than earlier: `system.ping` and `system.confirm`
have no target worth recording.

This is not fixable inside Step 9 without touching how audit records targets and
how confirmations bind to them — ADR-002 §6 and ADR-003 territory. Three options,
and the choice is yours:

1. **Percent-encode the target header.** ASCII-safe, reversible, one decode at the
   boundary. Audit records the decoded form. Smallest change; needs an ADR-003
   changelog row stating the encoding, because the hashed payload's target field
   changes meaning.
2. **Carry the target in the request body.** Correct UTF-8 by construction, but
   middleware does not read bodies — so the audit *intent* record would carry
   `target=None`, and ADR-002 §4.3 requires intent to be durable *before*
   execution. That trades a correctness bug for an audit gap; I do not recommend
   it.
3. **Restrict `file.hash` to ASCII paths.** Refuses legitimate work on any
   machine with a non-English username. Not viable for a product aimed at
   everyone.

I have implemented and verified everything that does not depend on this. The
route is not wired.

**N3 — `Capability.scope` is a latent no-op.** `authorize()` accepts `target=` and
enforces `scope` against it (`decision.py:70`), but
`AuthorizationMiddleware` calls `authorize(capability, caller=..., grants=...)`
with no `target`. So `DenialReason.OUT_OF_SCOPE` is unreachable and every
capability's `scope` is ignored. Harmless today — no capability declares a scope —
and load-bearing the moment one wants "only inside this folder". Same class of
defect as D2: code that looks like a control and is not. Found while designing
Step 9; not fixed inside it.

## New — introduced by C2, needs your decision

**N1 — The parent must drain the sidecar's stderr.** Telemetry now goes to
stderr. If the shell captures it as a pipe and never reads it, the OS buffer
fills — 4 KB for a Windows anonymous pipe, roughly twenty lines — and the next
write **blocks** rather than raising, while the journal lock is held. That stalls
every request on the loop.

Rejection logging is reachable *without a credential*, so before mitigation an
unauthenticated local process could have driven this deliberately. Note this is
**not** covered by the reasoning that retired D3: that abuse required a token
holder, and this did not.

Mitigated in code by sampling: the first 10 rejections per category are emitted
in full, then one line per 100, with the exact count on every line so §5.3's
"category and counter" stays precise. Sampling bounds the *rate*, not the total —
a long-lived sidecar whose stderr is never read will still fill the pipe
eventually. Documented as a contract in `runtime/serve.py`.

**Your call:** this is an implementation obligation of ADR-001 §5.2, not a change
to the decision, so I have not touched the ratified ADR. If you want the drain
requirement stated in §5.2 itself, that is a changelog row on ADR-001 and yours
to approve.

## Open decisions

- **Repository location.** Currently under OneDrive, which has already broken
  SQLite twice (mypy's cache, and application databases before it). Git's index
  relies on the same locking. Recommendation stands: move off OneDrive before
  `git init`.
- **Steps 6–8, CI, and C2 are uncommitted.** One commit exists in the repository.
  Measured at Step 8: 6 modified, 10 untracked; CI, Future Research, and now the
  observability package on top. Still the highest expected-loss item in the
  project, and it has grown every session it stayed open.
- **Repository name.** Remote is `sarwansai8/Savio`; the project is `Saivio`.
  Cheapest to rename now while docs and CI are minimal.

## Governance

- Vision: `docs/01_product/VISION.md`
- Parking lot: `docs/01_product/FUTURE-RESEARCH.md` (nothing leaves it by enthusiasm)
- Working agreement: `docs/02_architecture/ENGINEERING.md` (ratified)
- Decisions: `docs/adr/ADR-001`, `docs/adr/ADR-002`, `docs/adr/ADR-003`
- Plan: `docs/02_architecture/M2-IMPLEMENTATION-CHECKLIST.md`
- Tests: `docs/08_testing/TESTPLAN-M2-boundary.md`
- Reviews: `docs/reviews/`
