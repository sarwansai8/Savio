# Saivio — Status

Living state of the repository. Updated when work completes, not in batches
(`docs/02_architecture/ENGINEERING.md` §7).

**Last updated:** 2026-08-06

---

## Current position

**Milestone 2 complete, plus the transport stack, three capabilities, and
correlation identifiers.** Nothing is pushed: 25 commits local-only, on OneDrive.

Verified (Linux, Python 3.10):

```
RUFF             All checks passed!
RUFF FORMAT      98 files already formatted
MYPY STRICT      Success: no issues found in 98 source files
PYTEST           1121 passed, 3 skipped (83s)
```

Baselines: Step 8 + CI = 425 / 93.29%. C2 = 507 / 97.89%. Step 9 = 559 / 97.72%.
N2+N3 = 640 / 97.97%. Transport stack = 890 / 98.28%. Provider #1 = 942 / 98.37%.
Provider #2 = 979 / 98.15%. Correlation IDs = 1036 / (coverage unmeasured
this run).

**Suite runtime, measured by area** against the agreed targets:

| Area | Measured | Target | |
|---|---|---|---|
| Architecture fitness | **4.2s** | < 10s | pass |
| Capabilities | 25.0s | - | |
| Egress | 26.7s | - | |
| Whole suite | 102s | - | rising with each socket-binding test |

Architecture tests are the ones that must stay fast, and they are: a boundary
violation is reported in four seconds. The whole-suite figure is worth watching
rather than acting on - the fix, when it is needed, is marking socket-binding
tests and running them as a separate CI stage, not deleting them.

**Two capabilities run end to end over a real socket:**

    Request -> Boundary -> Authorization -> Audit(intent)
            -> Dispatcher -> Executor -> Audit(outcome) -> Response

| Capability | Tier | Egress | Route |
|---|---|---|---|
| `file.hash` | READ_ONLY | NONE | `POST /v1/file/hash` |
| `url.reputation.domain` | ACTIVE_SCAN | METADATA | `POST /v1/url/reputation/domain` |
| `ip.reputation` | ACTIVE_SCAN | METADATA | `POST /v1/ip/reputation` |

Confirmation is the one stage still not in that path, because neither capability
is MUTATING - D4 stays open by design.

**Transport stack (steps 14-17), all verified against real sockets:**

    config -> policy-aware egress -> circuit breaker -> retry -> metrics

- `config` - typed, env-only, secrets that resist accidental disclosure (C3 closed)
- `egress` - no caller-supplied URLs (SSRF unexpressible), redirects refused,
  `trust_env=False` so proxy variables cannot capture credentialed calls
- `breaker` - per provider, transient failures only, one half-open probe
- `retry` - full jitter, total budget, `Retry-After` honoured, 500 not retried
- `metrics` - in-memory counters, stable names, deliberately no HTTP endpoint

`ProviderContract` carries per-provider policy; `CapabilityContract` now holds an
executor *factory*, since a network executor needs a connection pool that does not
exist at import time.

**One unverified seam:** `url_reputation._verdict_from` has never run against a
live vendor, because that needs an API key. Everything underneath it is verified.
An unrecognised schema degrades to `UNAVAILABLE`, never to a verdict, which is
what makes deferring it safe.


**CI is UNVERIFIED** until it runs on GitHub. Four jobs: Ubuntu × 3.10/3.12/3.13,
Windows gates, and a cross-platform audit fixture that closes TESTPLAN F14.

## Architecture health

Tracked over time. Everything marked *enforced* fails the build rather than being
re-measured by hand.

| Metric | Current | Goal | How |
|---|---|---|---|
| Pass rate, applicable tests | **100%** (1000/1000) | 100% | — |
| Skipped tests | 3 | see below | platform-gated, not failures |
| Architecture fitness runtime | 4.2s | < 10s | measured |
| Whole suite runtime | 107s | < 120s | measured |
| Changes outside `capabilities/` per provider | 0 | 0 | **enforced** by `test_architecture.py` |
| Substrate never imports upward | clean | clean | **enforced** |
| ADR index matches ADR files | consistent | consistent | **enforced** by `test_docs.py` |
| Overview stays a map | 190 lines | < 250 | **enforced** |
| Every capability meets the CQS | 3/3 | all | **enforced** |
| Every provider meets the adapter standard | 2/2 | all | **enforced** |

**On the pass rate: it is already 100%, and "1003/1003" would be the wrong
target.** The three skips are platform gates, not gaps:

```
tests/audit/test_location.py       Windows layout
tests/runtime/test_supervision.py  Windows behaviour
tests/config/test_settings.py      empty-timeout case, covered separately
```

Two of the three would *execute* on Windows. So the skip count is not a pass-rate
deficiency - it is a **platform coverage signal**, and it measures the same thing
B1 does: this suite has never run on the target operating system. Chasing the
number by deleting the guards would remove the tests that exist precisely because
Windows behaves differently.

The honest reading: **skips will drop to 1 the first time CI runs on Windows**,
and that is the metric worth watching.

## Extensibility record

The architectural KPI, measured per provider. The "outside `capabilities/`"
columns are the ones that matter: if either becomes non-zero, the abstraction is
leaking before it becomes debt.

| Provider | Files added | Files changed outside `capabilities/` | LOC outside | Contract rows | Notes |
|---|---|---|---|---|---|
| #1 `url.reputation.domain` | 2 | 2 (`gateway/app.py`, `registry.py`) | ~40 | 1 | Forced the executor **factory** change - an instance built at import cannot receive a connection pool |
| #2 `ip.reputation` | 3 | **0** | **0** | 1 | Reused transport, retry, breaker, metrics, config unmodified |

Provider #1's non-zero column is the honest number: it is the provider that
*discovered* the boundary. #2 is the one that tested it.

**The zero is enforced, not recorded.** `tests/test_architecture.py` asserts the
invariant underneath it - nothing outside `capabilities/` may import a specific
capability, and no substrate layer may import upward. Both guards were verified by
planting a violation and confirming they fail. A number in a document is a number
nobody re-measures; a failing test is noticed on the commit that causes it.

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
| M2 Step 9 — First capability | Complete. `file.hash` reachable end to end, 77 tests |
| Transport stack | Complete. config, egress, breaker, retry, metrics - all verified against real sockets |
| Step 18 — `url.reputation.domain` | Complete. First egress capability. Vendor parse is the one unverified seam |
| Step 19 — `ip.reputation` | Complete. Second provider, zero infrastructure change. Validated the abstraction |
| Provider Adapter Standard | Executable, parametrised over `PROVIDERS` |
| Architecture boundaries | Enforced by `tests/test_architecture.py`, both guards verified by planted violations |
| N2 — Target transport | Fixed. Percent-encoded UTF-8, decoded once. **ADR-003 v3 row awaits ratification** |
| N3 — Scope enforcement | Fixed, and it exposed a fail-open branch in `authorize()` |
| CQS — Capability Quality Standard | Executable, not a document: `registry.py` refuses bad contracts at import; `test_contracts.py` parametrises over every row |
| ADR-004 — Capability and transport architecture | Written, **awaiting ratification**. Claims verified against code |
| Architecture overview | `docs/02_architecture/ARCHITECTURE.md` — a map, not a second copy. Index checked against the ADR files by test |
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

## Closed this session

**N2 - target transport. FIXED.** `X-Saivio-Target` now carries percent-encoded
UTF-8, decoded exactly once in `gateway/target.py`. Malformed input is a 400,
never repaired. `POST /v1/file/hash` is wired, a Kannada path round-trips into the
audit log, and the chain still verifies.

One correction to my earlier report. I said the mangled path reached the audit log
"as mojibake". More precisely: the log stores `target_hash` and never the path
itself (ADR-003 section 4), so it recorded a valid-looking digest **over the wrong
bytes**. The consequence was worse than cosmetic - the same file produced
different target hashes depending on how it was named, so records about one file
could not be correlated at all. Nothing looked wrong, because a hex digest is a
hex digest.

Stated limitation, measured: an *unencoded* ASCII path usually survives, because
most paths are their own percent-encoding. But `100%20done.txt` decodes to
`100 done.txt`. That ambiguity is inherent - no decoder can distinguish the two
after the fact - so encoding is mandatory for callers rather than optional.
Documented in `gateway/target.py`, with a test proving a literal `%20` filename
survives end to end.

**N3 - scope enforcement. FIXED, and it uncovered a fail-open defect.** The
middleware now passes `target` to `authorize()`, so `Capability.scope` and
`DenialReason.OUT_OF_SCOPE` are reachable.

Making it reachable is what exposed the real bug. The guard read:

```python
if capability.scope and target is not None and target not in capability.scope:
```

A scoped capability invoked **with no target was allowed** - the restriction was
bypassable by omitting the header. It reads as a null-safety check and is actually
a fail-open branch, which is why it survived review, and it was unreachable so
nothing had ever exercised it. Now:

```python
if capability.scope and (target is None or target not in capability.scope):
```

Having no target to check is not "nothing to restrict"; it is "cannot verify", and
those are refused. Verified by reverting the fix and confirming the test fails.

Also asserted by test, because a reader would otherwise assume the opposite:
**scope is exact string membership, not prefix matching.** "Everything under this
folder" is not expressible today. That matters directly for a `network.scan`-style
capability, which is the first thing that would want it.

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

## Awaiting your ratification

**ADR-001 and ADR-002 say "awaiting ratification" in their own files.**

Surfaced by building the ADR index. Both are cited throughout the code as binding
rules - `security/token.py` cites "ADR-001 section 5.1", `authorization.py` cites
"ADR-002 §4.3" - and the C2 finding was escalated specifically on the grounds that
it *contradicted a ratified ADR*. STATUS.md has treated them as constraints
throughout.

So the project has been operating as though they are ratified while the documents
say otherwise. That is a record-keeping defect rather than a design one, and the
fix is yours: ratify them, or say what is outstanding. I have not edited the
status lines, because marking someone else's decision as ratified is not a thing I
should do on your behalf.

A test now asserts the index and the ADR files agree, so this cannot drift back
silently.

**ADR-004 — Capability and Transport Architecture.** Written after the second
provider validated the abstraction rather than before, so it documents decisions
that have been exercised. Every factual claim in it was checked against the code
rather than recalled: 15 assertions verified, 0 wrong.

Its central principle, which you named and I would put at the top of any summary:
**operational failures are values, programming failures are exceptions.**

Section 10 is the honest half - correlation IDs, capability-level telemetry, D1
workflow ceilings, exact-match-only scope, the unverified vendor seam, and
reputation thresholds that are policy rather than measurement.

**ADR-003 v2 → v3, row 5.** `target_hash` is now defined as SHA-256 over the
NFC-normalised UTF-8 encoding of the decoded target, and the transport is
specified as percent-encoded UTF-8 decoded once at the boundary. Written into
`docs/adr/ADR-003-audit-log-integrity.md` as a **proposed, NOT RATIFIED** section;
the ADR stays at v2 until you accept it.

The implementation is already in place because the defect it fixes is a live
correctness bug, not a preference. No existing digest changes — every target
recorded so far was ASCII, which is identical under both NFC and UTF-8 — so v2
logs remain valid and verifiable. That is why it is a clarification row rather
than a format version bump.

## Correlation identifiers — D1 foundation, complete 2026-08-06

One identifier is minted per request and never regenerated. Where it now appears:

| Layer | Carries it |
|---|---|
| Response | `correlation_id` in the body and the `X-Correlation-ID` header, on success, failure and denial |
| Journal | every gateway event, and now every capability outcome |
| Egress | `X-Correlation-ID` outbound, unchanged across all retry attempts |
| Errors | 400 malformed-target and 403 denials both echo it |

Design decisions worth keeping:

- **UUIDv4, not v7.** `uuid.uuid7` does not exist before Python 3.14 and the floor
  is 3.10. Hand-rolling v7 was rejected: a bespoke identifier format is a
  maintenance liability for a sortability property nothing currently needs.
- **An inbound header is caller data, not a trusted value.** It reaches the
  journal, so it is parsed as a UUID and replaced if it is not one (R8). A newline
  in that header would otherwise forge a log line.
- **Malformed is replaced, never refused.** Failing a valid request because its
  trace header was bad would turn an observability nicety into an outage.
- **No `user_id` or `principal` on `ExecutionContext`.** ADR-002 says there is no
  user identity; a field that is always `None` invites code to start depending on
  it. `caller` is what ADR-002 actually authorises.
- **No `cancel_token`.** anyio already carries cancellation. A second mechanism
  would be a parallel truth, and the two would eventually disagree.

Enforced, not documented: `test_only_one_module_mints_correlation_ids` fails the
build if any package outside `execution/correlation.py` calls a `uuid` generator.
Verified by planting `uuid.uuid4()` in `capabilities/ip_reputation.py` and
confirming the failure names the file, then restoring it.

A gap the tests found rather than review: a purely local capability emitted **no
journal events at all** — only egress and refusals were reporting. That was the
open item in ADR-004 §10 and is now closed by `capability.completed`.

### Correlation IDs are a tracing value only — ratified 2026-08-06

Because a caller may supply one, two requests can deliberately carry the same
identifier. It is therefore never a unique security identifier, an audit
identity, an authorization token, or a deduplication key. Where uniqueness is
required, an internal value no caller can influence is generated instead; the
audit chain's `sequence` already does this. Recorded in
`execution/correlation.py`, where a reader looks before misusing it.

### Architecture fitness rules — 4 of 4 gaps, 2 now closed

| Rule | State |
|---|---|
| R8 — no caller/vendor value in telemetry | **enforced**, verified by planting `path=raw` in `gateway/authorization.py` |
| Audit has one writer | **enforced**, verified by planting an `audit` import in `file_hash.py` |
| Journal lifecycle completeness | not yet enforced |
| Correlation across breakers and async | retries covered; breaker and offloaded paths not yet |

**Verification procedure for any new guard here** (recorded in the test module's
own docstring): plant a real violation in `src/`, *assert the plant landed*, run
the guard, confirm the failure names the planted file, restore, confirm green.
Step 1 exists because it already caught a false positive in itself — a string
replace that matched nothing left the file unchanged and the suite passed. A
no-op plant and a caught violation look identical.

Windows CI now covers **3.10 and 3.12**. 3.10 is the floor *on the target
platform*, the one cell neither Linux 3.10 nor Windows 3.12 exercises.

R8's check is a name-and-shape rule, not taint analysis — stated in the test,
because a check that pretends to be complete stops people looking. It catches
the shape the violation actually takes: a raw value passed straight into a log
line.

### Open — needs your ratification, not my edit

The spec asked that audit records include `correlation_id`. Recorded as a
proposed **ADR-003 v3 → v4** row rather than implemented.

I first wrote here that adding the field "changes the hashed payload and
therefore every chain after it". That was imprecise, and the imprecision mattered.
Measured against the real `canonical_payload`, which requires every declared
field to be present:

```
old record, v2 verifier: ValueError: missing required field(s): ['correlation_id']
```

Historical records do not hash *differently* — they become **unverifiable**, which
is indistinguishable from tampering. The migration therefore needs the format-tag
dispatch that §6.1 was designed for (`AUDITv1` and `AUDITv2` field orders selected
by the record's own tag), not a field append.

My recommendation in the ADR: accept the intent, defer the cutover until a second
format-affecting change makes the version bump worth spending. Correlation stays
traceable through the journal meanwhile, which is not hash-chained.

## ENGINE FROZEN — 2026-08-06 (Sai, as project lead)

The workflow engine, artifact store and capability contract are **stable**. No
new infrastructure unless a capability proves it is needed. From here the work is
capabilities, workflows and user experience.

## The metric that matters from here

Not "did we change the engine?" but **how many capabilities and workflows were
added without changing it?** A growing number is the only real evidence the
architecture is doing its job.

Computable, so it cannot drift into a feeling. From the freeze commit onward:

```bash
# Commits that added a capability or workflow
git log --oneline <freeze>..HEAD -- apps/core/src/saivio_core/capabilities \
                                     apps/core/src/saivio_core/workflow/registry.py

# Of those, any that also touched the frozen engine — should stay empty
git log --oneline <freeze>..HEAD -- apps/core/src/saivio_core/workflow/engine.py \
                                     apps/core/src/saivio_core/workflow/artifacts.py \
                                     apps/core/src/saivio_core/workflow/aggregate.py \
                                     apps/core/src/saivio_core/workflow/privilege.py
```

Baseline at the freeze: 4 capabilities, 2 workflows. The second command should
return nothing until a production defect says otherwise.

Note that `workflow/registry.py` is deliberately in the *first* list and not the
second: adding a workflow is a row in a table, which is the whole point of the
design. Editing the engine beside it is what the freeze forbids.

## The six principles — the architecture phase's real deliverable

Frozen contracts will be replaced eventually. These are what survive them.

1. **Measure before you modify.** If a claim cannot survive measurement, fix the
   claim, not the measurement.
2. **A green result is a claim, not a fact.** Distrusting a pass is what caught
   the no-op planted violation.
3. **Every value has provenance** — provider fact, Saivio inference, or user
   input. A value fitting none of the three probably does not belong.
4. **Every answer has a timestamp that gives it meaning.** A capability that
   cannot name that timestamp does not yet know what its answer means.
5. **Executable checks are assets; they pay for themselves the first time they
   prove you wrong.** Five did today, and each payment felt like a setback.
6. **Capabilities collect evidence. The engine interprets evidence.** This is
   why DNS, GeoIP and RDAP have no verdict key, why threat intel carries
   verdicts *and* their timestamps, and why only the aggregator produces
   Saivio's assessment. Reasoning lives in one place; collection in another.

## ARCHITECTURE PHASE COMPLETE — 2026-08-06

Frozen until production evidence says otherwise: workflow engine, stage
scheduler, artifact store, aggregation precedence, timeline; capability,
workflow and provider contracts; privilege derivation, correlation IDs, R8
enforcement, audit boundary, Provider Standard, CQS.

**The invariant to guard hardest:** privilege derivation must never become
configurable. `workflow.tier = max(step.tier)` is a security guarantee;
`workflow.tier = READ_ONLY` is the same line of code with the guarantee removed,
and it will look like a reasonable simplification to whoever writes it.

### Response model — one naming correction

The agreed shape separates provenance correctly, but reuses one key across two
vocabularies:

```json
{"assessment": {"source": "saivio", "verdict": "inconclusive"},
 "provider_results": [{"provider": "VirusTotal", "verdict": "clean"}]}
```

`Verdict` is the closed provider vocabulary — `malicious`, `suspicious`,
`clean`, `unknown`. `Risk` is Saivio's aggregate and includes `inconclusive`,
which **no provider can ever express**: it means "we could not establish this",
which is a statement about the investigation rather than the target.

Using `verdict` for both collapses the distinction the provenance rule exists to
draw, and does it at the exact point a client parses the response. Recommendation:
`assessment.risk` for Saivio's conclusion, `verdict` reserved for providers. Two
sources, two vocabularies, two key names.

## Provenance rule — project-wide, adopted 2026-08-06 (Sai)

**Every value in the system must answer: who says this?** Three valid answers,
and a value that fits none of them probably does not belong in the model.

| Source | Examples |
|---|---|
| **Provider fact** | ASN, country, MX records, database build date, a vendor's verdict |
| **Saivio inference** | risk assessment, "database appears stale", "hosting provider", any threshold |
| **User input** | target, requested workflow, voice transcript |

### First application, which finds an existing gap

Applying the rule to today's own output: the response says

```json
{"risk": "inconclusive", "reason": "not_all_sources_answered"}
```

with no source marker. `risk` is **Saivio's inference** — it is the aggregator's
conclusion, not anything a provider said — and a reader could reasonably take
`risk: malicious` for a provider verdict. The per-step `verdict` values *are*
provider facts and sit in the same payload, undifferentiated.

That is the rule doing its job on its first use. The fix is a response-shape
change, not an engine change, so it can land in Sprint 1 against the frozen
contracts: attribute the aggregate to Saivio, leave step verdicts attributed to
their providers.

### Outcome states — a third category, decided 2026-08-06 (Sai)

A capability outcome is one of three things, not two:

1. **Failed** — timeout, unavailable, parse error. R1 applies: inconclusive.
2. **Succeeded with fresh evidence.**
3. **Succeeded with stale evidence.** New. Introduced by local GeoIP.

Category 3 is the dangerous one precisely because it is a success. R1 cannot see
it, the workflow does not fail, and the answer is confident and possibly wrong.
So the *age* of the evidence travels with it, and policy can act on it later
without the engine changing.

**One consistency point, applying decision 3 to itself.** In the proposed shape:

```json
{"database_age_days": 47, "database_build_date": "2026-06-20", "freshness": "stale"}
```

`database_age_days` and `database_build_date` are **facts** — the file says so.
`freshness: "stale"` is a **derived judgement**: it is a threshold applied to the
age, and nothing in the database asserts it. That is the same category as
`hosting_provider`, which we just agreed must be attributed rather than presented
as raw provider data.

Two consequences. The threshold is Saivio's opinion and should say so. And it is
a tuned constant, so it does not get shipped without being measured against real
GeoLite2 release cadence — the project has been bitten by an unmeasured threshold
before. Recommendation: emit the facts unconditionally, and treat any
`freshness` label as a separate, attributed, measured classification.

### Sprint 1 backlog — user questions, not components

Reframed by Sai, and this is how the sprint should be planned. Each question
names its own acceptance test; the capabilities are implementation detail behind
it.

| # | Question | Done when |
|---|---|---|
| 1 | **"Who owns this domain?"** | registrar, registration date, expiry, name servers, age — with a timeline |
| 2 | **"Is this URL safe?"** | DNS + domain reputation + IP reputation + threat intel, one Saivio assessment with provenance |
| 3 | **"What infrastructure is behind this website?"** | DNS + GeoIP + ASN + organisation + RDAP context — the first genuinely multi-capability investigation |
| 4 | **"Has this file been seen before?"** | hash + reputation providers + first-seen/last-analysis timestamps + assessment |
| 5 | **"What do we know about this IP?"** | reputation + GeoIP + ASN + threat intel + timeline |

**KPI:** *can Saivio investigate something today that it could not yesterday?*
Adding a capability or workflow → yes. Polishing architecture without increasing
investigative ability → no. That is the behaviour an engine freeze is supposed to
produce.

**Deferred, and it is not a capability.** "What changed between two
investigations?" needs persisted history, investigation snapshots, versioned
evidence and a comparison engine. The platform answers *state now*; that question
is *state over time*, which is a different problem and belongs in Phase 3 beside
memory. Recorded here so it is not mistaken for one more row in the registry.

### Task triage — adopted 2026-08-06 (Sai)

External dependencies stop *a task*, never *the sprint*.

| | Meaning | Currently |
|---|---|---|
| **Green** | start now | **RDAP**, threat intel, file-hash reputation, dashboard/timeline UI |
| **Yellow** | needs credentials — build interfaces, contracts and tests, integrate when the key arrives | GeoIP (MaxMind), VirusTotal, AbuseIPDB |
| **Red** | blocked on Sai, must not stall other work | push to GitHub, Windows CI, MaxMind account |

**Sprint 1 Task 1 is now RDAP**, not GeoIP. GeoIP moves to Sprint 1.5 and slots
into the already-frozen contracts once a database exists.

**GeoIP's blocker, measured 2026-08-06:** no `maxminddb` or `geoip2` installed and
no `.mmdb` anywhere in the tree. GeoLite2 needs a MaxMind account and licence key;
the database is ~60MB and cannot live in git. So its location is configuration and
its refresh is an operational task — the first capability whose *deployment* has
moving parts, which is worth designing rather than discovering.

### Sprint 1 — decided 2026-08-06 (Sai)

All three findings below were raised before implementation and **ratified**. They
are decisions now, not options.

| # | Decision |
|---|---|
| 1 | **GeoIP is local.** MaxMind GeoLite2 database file, no egress. |
| 2 | **WHOIS is RDAP.** HTTPS + JSON, through the existing transport stack. |
| 3 | **GeoIP exposes facts only.** Any `hosting_provider` classification is derived, attributed, and separate. |

**Consequence of decision 1 worth designing for.** A local GeoIP lookup sends
nothing, so `geoip` becomes the first capability that is `READ_ONLY` /
`EgressClass.NONE` *and* useful. Two things follow:

* A workflow containing only local capabilities is `READ_ONLY`, which means
  **voice can run it** — the first genuinely voice-reachable investigation.
* A stale database does not fail; it answers *confidently and wrongly*. That is
  the shape R1 exists to catch, but R1 cannot see it: the step succeeds. So the
  database's age is itself evidence, and `geoip` should report it rather than
  leaving a reader to assume the data is current.

The original findings, for the reasoning behind each:

**1. WHOIS should almost certainly be RDAP.** Classic WHOIS is a plaintext
protocol on port 43 — the same problem DNS had, and the same answer applies.
RDAP is its HTTPS successor, returns JSON rather than free text that has to be
scraped per-registrar, and would inherit the whole transport stack (breaker,
retry, metrics, timeouts) exactly as DoH did. Registry WHOIS output is also
unstructured and varies by TLD, so an RDAP client is *less* code, not more.

**2. GeoIP may not need egress at all.** MaxMind GeoLite2 ships as a local
database file. A local lookup would make `geoip` the first capability that is
genuinely `READ_ONLY` / `EgressClass.NONE` while still being useful — nothing
leaves the machine, which is the strongest possible fit for the local-first
claim. The trade is a database file to distribute and refresh. An API version
would be `ACTIVE_SCAN` / `METADATA` like the others. **This is a decision for
Sai, not a default to pick.**

**3. `geo.hosting_provider` is a judgement, not a fact.** Every other proposed
artifact (country, city, ASN, organisation) is something the database states.
"Is this a hosting provider?" is a classification derived from the ASN, and the
facts/opinions split has been load-bearing all session. Either it comes from a
provider that asserts it — in which case it is that provider's opinion and
belongs in evidence with attribution — or Saivio derives it, in which case
Saivio is the source and should say so.

### Merge checklist for a new capability

Recorded with an honest column, because a checklist whose items are all "trust
the reviewer" decays into a formality:

| Requirement | Enforced by |
|---|---|
| Implements the capability contract | `CapabilityContract` validation, at startup |
| Produces scalar evidence only | CQS (`test_contracts.py`) — refused DNS twice |
| Declared evidence keys match what is emitted | CQS |
| Has a representative input | CQS — fails if the standard is not told how to exercise it |
| Unsafe input never reaches the network | Provider Standard — this is what found the DNS internal-hostname leak |
| Declares `consumes`/`produces` | `stages()`, at declaration |
| Timeline data present | engine, for every step automatically |
| No engine changes | **review only** |

The last row is the one with no machine behind it. The nearest thing to a test is
that `workflow/` has no reason to appear in a capability's diff — worth watching
in review rather than pretending a check exists.

**Burden of proof for an engine change:** the engine *cannot express* the
capability. "It would be easier with a new feature" is not sufficient.

### Product metric (better than commits or test count)

Measured 2026-08-06, not estimated:

| Milestone | Current | Target |
|---|---|---|
| Workflow engine | frozen | frozen |
| Security capabilities | **4** (`file.hash`, `url.reputation.domain`, `ip.reputation`, `dns.resolve`) | 15+ |
| Workflows | **2** (`url.safety`, `ip.safety`) | 8+ |
| Providers | **2** | 10+ |
| End-user integrations | **0** | 5+ |

What "frozen" covers: `workflow/` (engine, artifacts, privilege, aggregation),
`capabilities/registry.py`'s contract shape, and the gateway's workflow route.
Adding a capability or a workflow is a row, not a change to any of these.

Next, in order: `geoip` (second consumer of `dns.ipv4` — validates the model),
WHOIS, threat intelligence (first source of *conflicting* opinions, which is
where the aggregator's precedence rules finally earn their keep), then more
workflows, then a rule-based intent router, then optionally a local LLM.

## Phase 2 — the workflow engine (started 2026-08-06)

Sai's call: 20% architecture, 80% product. Reasoning layer chosen as
**deterministic workflows first** — no model. A workflow is declared data; a
language model, when one exists, selects *which* workflow runs and never decides
what one does. That keeps the security logic testable and reviewable after
natural language is added in front of it.

**Roadmap corrected against the repository.** Phase 2A listed URL Reputation and
IP Reputation as work to start; both already ship, and `url.reputation.domain`
*is* domain reputation. `file.hash` computes a hash — file hash *reputation* is a
different capability needing a provider.

**Measured finding that reorders the roadmap.** "Is this URL safe?" wants domain
reputation plus the reputation of the IP it resolves to. Both capabilities exist;
there is no DNS capability to connect them. So `url.safety` currently declares
one step, and **`dns.resolve` is the highest-value capability to add next** —
ahead of malware analysis or threat intel — because it is the missing edge that
turns the flagship workflow from one source into three. A workflow engine
consulting a single source is not yet earning its existence.

### The risk engine, and why it has no score

Precedence is fixed and ordered, never weighted:

| # | Rule |
|---|---|
| 1 | Any `MALICIOUS` wins — a broken source cannot un-detect malware |
| 2 | Any `SUSPICIOUS` next |
| 3 | **Any step that did not complete ⇒ `INCONCLUSIVE` (R1)** |
| 4 | `CLEAN` requires every step to have completed and one to have said so |
| 5 | All completed, none had information ⇒ `INCONCLUSIVE` |

Rule 3 sitting below detections and above clean is the whole design. The obvious
implementation — count verdicts, take the majority — reports CLEAN when two of
three sources are unreachable and the third says clean. The user cannot tell that
from a genuine three-source clean.

Rule 5 matters as much: a phishing domain registered an hour ago is unknown to
every feed, which is exactly when someone is most likely to be looking at one.

**No numeric score, asserted by a test.** Two categorical verdicts cannot become
"73% risk" without inventing precision neither source provided — the same reason
`NO_CONFIDENCE` exists. Callers get the category plus the counts behind it.

Engine properties, each a test: steps run concurrently (measured, not inferred
from the use of a task group); one correlation ID across the fan-out; one shared
deadline; **a raising step does not cancel its siblings** — the task-group default
would turn one flaky provider into a total outage.

### Workflow privilege — derived, never declared

A workflow's tier and egress are the **maximum over its steps** ("lowest
privilege wins"). Derivation rather than a written constant because the failure
mode of a constant is silent: add a MUTATING step to a workflow still declaring
READ_ONLY and it becomes a privileged capability reachable through an
unprivileged door, with every test still passing.

Both enums are `IntEnum` and documented as ordered, so `max` is meaningful
rather than incidental.

Consequence that matters: a voice caller, hardcoded READ_ONLY by ADR-002, cannot
run a workflow containing an ACTIVE_SCAN step — even though it could run every
READ_ONLY step in that workflow individually.

The derived capability's disclosure is composed from its steps' disclosures.
Consent to a workflow is consent to everything it does; a generic "runs a safety
check" would be consent to something unspecified.

**Audit decision, corrected during implementation.** Sai chose "one record per
step, as it does today". Measurement showed that description was wrong: the only
audit writer is the gateway middleware, and a step dispatched inside the engine
never reaches it, so a step writes *nothing* today. Per-step auditing would need
an audit writer outside the gateway, writing before each dispatch to preserve
ADR-003 §7 ordering. The workflow-as-capability decision resolves it instead —
**the workflow is the operation the user authorised, so it gets exactly one
record**: one target_hash, one decision, no FIELD_ORDER change, no second writer.
Provider-level detail stays in the journal, tied together by correlation ID.

### The route — live, verified end to end

`POST /v1/workflows/url.safety`, measured against the real app:

```
HTTP 200 | X-Correlation-ID: 15665246...
{"capability": "url.safety", "status": "succeeded",
 "evidence": {"workflow": "url.safety", "risk": "inconclusive",
   "reason": "not_all_sources_answered",
   "sources": {"total": 1, "completed": 0, "reporting": 0},
   "steps": [{"capability": "url.reputation.domain",
              "status": "unavailable", "verdict": null,
              "reason": "not_configured"}]}}
```

No API key is configured, so the one source is unavailable — and the answer is
`inconclusive`, not `clean`. R1 holding over HTTP, not just in a unit test.

**Target stays in `X-Saivio-Target`.** The JSON-body plan was reversed once the
consequence was traced: the authorization middleware decodes the target *before*
routing, and uses it for scope enforcement (N3) and the audit record's
`target_hash` (ADR-003 §4). A body-borne target would be invisible to it, so a
workflow would be audited with no target and would silently escape scope checks.
The earlier "a body is fine, JSON is UTF-8" analysis was right about encoding and
wrong about *who needs the target and when*.

**Nothing new in the request path.** A workflow is authorised, audited, routed
and timed by the same code as any other capability. The gateway does not know it
is running a workflow.

**Audit, measured.** Two records per workflow — `intent` before, `outcome` after
— because that is what §7 already does for every capability. Both name
`url.safety`; no step writes a record, because steps dispatched inside the engine
never reach the middleware. One authorization decision, one audited operation.

**Nesting is forbidden** (Sai's rule): a workflow step may name a capability,
never another workflow. Enforced against the declaration, so a nested workflow
fails at startup rather than at runtime on a path that may never be exercised.

## Next — agreed 2026-08-06

Sequencing settled: **build a diverse set of capabilities before Memory, Planner,
or Learning**, so those are designed against real traffic instead of assumptions.

Correction adopted in the same discussion: the target is *diversity*, not a count.
Ten `READ_ONLY`/`NONE` file capabilities would teach nothing the framework has not
already survived. What is unproven: `EgressClass.METADATA` and `.CONTENT` have
never been constructed in `src`, no executor has ever returned `UNAVAILABLE` for a
network reason, and `MUTATING` → confirmation → execution has never run (D4).

| Step | Scope |
|---|---|
| 10 — `url.reputation` | `ACTIVE_SCAN` + `METADATA`. Forces real egress, a config system for the API key (closes C3), and network failure modes. Needs a third-party API key from Sai |
| 11+ | Capabilities chosen to span the remaining tier × egress combinations, including one genuinely mutating one to close D4 |

Two items from the proposed capability list carry more than a tier:

- **`network.scan`** against networks the user does not own has legal exposure,
  not merely a risk tier. It needs a real scope control, and scope is currently
  exact-match only — "everything on this subnet" is not expressible.
- **`memory.inspect`** reading another process's address space is mechanically
  what a debugger and a credential stealer both do, needs OS privileges Saivio
  does not currently request, and should be scoped very deliberately rather than
  added as one more row. `process.inspect` limited to metadata is a different and
  much smaller thing.

## Open decisions

- **Repository location.** Currently under OneDrive, which has already broken
  SQLite twice (mypy's cache, and application databases before it). Git's index
  relies on the same locking. Recommendation stands: move off OneDrive before
  `git init`.
- **25 commits are unpushed.** They exist only in a working tree on OneDrive,
  whose file locking has already broken SQLite twice. `git push origin main` is
  one command and remains the highest expected-loss item in the project. It has
  grown every session it stayed open.
- **Repository name.** Remote is `sarwansai8/Savio`; the project is `Saivio`.
  Cheapest to rename now while docs and CI are minimal.

## Governance

- Vision: `docs/01_product/VISION.md`
- Parking lot: `docs/01_product/FUTURE-RESEARCH.md` (nothing leaves it by enthusiasm)
- Working agreement: `docs/02_architecture/ENGINEERING.md` (ratified)
- Decisions: `docs/adr/ADR-001`, `docs/adr/ADR-002`, `docs/adr/ADR-003`, `docs/adr/ADR-004`
- Plan: `docs/02_architecture/M2-IMPLEMENTATION-CHECKLIST.md`
- Tests: `docs/08_testing/TESTPLAN-M2-boundary.md`
- Reviews: `docs/reviews/`
