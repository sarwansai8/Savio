# ADR-004 — Capability and Transport Architecture

**Status:** Proposed — awaiting Sai's ratification
**Date:** 2026-08-06
**Tier:** T3 (`docs/02_architecture/ENGINEERING.md` §1)
**Related:** [ADR-001 — Security Sidecar Boundary](ADR-001-security-sidecar-boundary.md), [ADR-002 — Authorization Model](ADR-002-authorization-model.md), [ADR-003 — Audit Log Integrity](ADR-003-audit-log-integrity.md)

> **Scope split.** ADR-001 authenticates the caller. ADR-002 authorizes the operation.
> ADR-003 records that it happened. ADR-004 covers what happens *between* the
> authorization decision and the audit outcome record: how a capability is
> declared, how it is built, how it reaches the outside world, and what it is
> allowed to say when it cannot answer.

> **This ADR documents decisions that have already been exercised.** Every rule
> below is enforced by a test that has been observed to fail when the rule is
> removed. Where something is a stated intention rather than an enforced
> invariant, it says so.

---

## 1. Problem Statement

By Milestone 2 the boundary, authorization, confirmation, audit, and dispatcher
existed, and nothing had ever executed. Adding real capabilities raised four
questions that the earlier ADRs do not answer:

1. How does a capability become reachable, and what stops one from being
   half-wired — reachable but unregistered, or registered but undeclared?
2. What owns a connection pool and circuit-breaker state, given that a capability
   is constructed once and invoked many times?
3. When an external service is slow, wrong, or absent, what may a capability
   report? This is the question with the worst failure mode: a reputation lookup
   that answers "clean" because it could not reach the vendor is more dangerous
   than having no capability at all.
4. What prevents the transport from growing tendrils into every capability, so
   that the fiftieth provider costs the same as the second?

## 2. Requirements

1. Adding a capability must be a declaration, not a wiring exercise.
2. A capability that does not meet the standard must be unreachable, not merely
   discouraged.
3. Resilience mechanisms must survive across requests, or they do nothing.
4. An inconclusive result must be impossible to mistake for a clean one (R1).
5. Nothing a capability sends may exceed what its `EgressClass` declares (ADR-002 §3.2).
6. The architecture's boundaries must be checkable by machine, because
   documentation drifts and code review is not a control.

---

## 3. Capability Registration — static, validated at import

`CONTRACTS` is a module-level tuple of `CapabilityContract` rows. Routes,
dispatcher registrations, and capability declarations all derive from it.

**Rejected: decorator registration.** `@register` makes import order decide what
exists. A capability in a module nobody imports is silently absent; a capability
imported twice is silently present. For a security boundary, "what can this
process do?" must be answerable by reading one list.

**Rejected: filesystem/plugin discovery.** A file dropped into a directory
becoming a reachable, authorized operation is the wrong default for a local
security product. Discovery may return when a plugin system exists, and that
fires the ADR-001 §11 named-pipe migration trigger anyway.

**Consequences, all enforced:**

* `CapabilityContract.__post_init__` refuses a malformed row at import, so the
  process fails to start rather than serving a capability that does not meet the
  standard.
* `_validate_collection` refuses duplicate ids and duplicate routes. Two contracts
  for one capability would mean the last import wins, silently.
* `CapabilityRegistry.validate_complete(declared_routes(app))` fails startup if the
  app serves a route with no capability. This has fired twice in real development —
  when `/v1/confirm` was added, and when the first capability route was added.

## 4. Executor Construction — factories, not instances

`CapabilityContract` holds `executor_factory: Callable[[CapabilityDependencies], Executor]`.

This changed when the first network capability arrived, and the change is the
record of what was learned: an executor instance constructed at import cannot
receive a connection pool that does not exist yet.

**Rejected: module-level client.** Global mutable state, reconfigurable by any
import, which this project bans for the same reason it has no global logger.

**Rejected: per-execution client.** Discards connection reuse *and* breaker
state. A breaker rebuilt every request never opens, so the resilience layer would
be decorative.

**Adopted:** one `EgressClient` per process, built in `create_app`, injected
through `CapabilityDependencies`. Providers are therefore **process-lifetime
singletons** sharing one pool and one breaker.

A test asserts every declared contract's factory produces something satisfying
the `Executor` protocol. That check used to live in `__post_init__` and could not
stay there once contracts held factories; moving it rather than dropping it is
the point.

## 5. Failure Model — operational failures are values, programming failures are exceptions

This is the principle the rest of the document depends on.

| Category | Examples | Representation |
|---|---|---|
| **Operational** | timeout, provider unreachable, rate limited, not configured, policy refusal, circuit open, unparseable answer | **Values**: `ExecutionStatus`, `EgressOutcome` |
| **Programming / configuration** | undeclared capability, duplicate executor, malformed contract, incoherent policy | **Exceptions** |

An exception can be caught somewhere in between. If "the vendor was unreachable"
travelled as an exception, some intermediate `except` would eventually turn it
into a missing result — and a caller cannot distinguish *found nothing* from *did
not run* once that has happened. As values, both are present in the type and a
caller that ignores the status is visibly ignoring it.

Concretely enforced:

* `ExecutionResult.__post_init__` refuses `data` on any status other than
  `SUCCEEDED`. A result object that could carry a payload alongside a failure
  invites reading the payload and ignoring the status.
* `EgressResponse.__post_init__` refuses `body` on a non-succeeded outcome.
* The HTTP status mapping is a table, not an if-chain, so adding an
  `ExecutionStatus` without deciding its HTTP meaning fails the lookup instead of
  defaulting.
* `UNAVAILABLE` maps to **422, not 404**, so a missing *file* cannot be confused
  with a missing *capability*.
* A failed response carries no `evidence` key at all — not an empty one. "Found
  nothing" and "did not run" must not be one byte apart.

**Outcomes are separated by what the caller should do, not by where they arose.**
`NOT_CONFIGURED` is not an error — most users will not have configured most
providers. `REFUSED` and `CIRCUIT_OPEN` are ours, not the provider's; grouping
them with `NETWORK_ERROR` would hide our own misconfiguration inside someone
else's outage statistics.

**C4 remains open and is deliberately not resolved here.** The exception
hierarchy for programming errors is fragmented — five independent roots, no
common `SaivioError`. That is a real gap, but it is a gap in the *exception*
category and merging it with the value category would undo this section.

## 6. Transport Layer

### 6.1 The API shape is a security decision

`EgressClient.request` takes a capability, settings, and a **path**. It takes no
URL. The destination comes from configuration and nowhere else.

An egress client that fetches a caller-supplied URL is an SSRF primitive, and this
process is a bad place to have one: Saivio's own sidecar listens on `127.0.0.1`,
so a pointable client could call Saivio's authenticated API from inside its own
trust boundary, originating from the process that holds the session token.
`169.254.169.254` is cloud metadata; RFC1918 is whatever else is on the user's
network.

`url.reputation` *sends a URL as data* to a vendor — it never fetches it. Those
are different operations and only one is safe, so the unsafe one is made
unexpressible. A test asserts the signature has no `url` parameter.

Redirects are refused rather than followed: a vendor redirecting to loopback would
reopen the hole from the far side.

### 6.2 Ambient proxy configuration is not honoured

`trust_env=False`. httpx honours `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` by
default, which would route every credentialed call through an address the user
never chose. `security.environment.CHILD_ENV_DENYLIST` already strips these before
spawning a child with exactly that reasoning; the sidecar's own egress had the
same exposure and no equivalent control until a test failed on a machine with
those variables set.

### 6.3 Stack ordering is execution semantics, not middleware

    breaker → retry → transport

The breaker is consulted **before** retry, not inside it. Retrying against a
provider already known to be failing is precisely what the breaker exists to
stop.

**Rejected: a wrapper stack** (`Metrics(CircuitBreaker(Retry(Egress)))`). Retry
needs per-attempt telemetry and a budget measured *across* attempts, which a
wrapper cannot see without being handed them. Single responsibility is preserved
by module — classification in `retry.py`, health in `breaker.py`, policy in
`provider.py`, transport in `client.py` — without allocating an object per call.

### 6.4 Policy belongs to the provider

`ProviderContract` carries retry, breaker, and timeout. "Three attempts" is not an
architectural rule: a metered LLM endpoint, a best-effort public WHOIS server, and
an internal service have different economics. A test asserts the declared
providers do **not** all share one policy — if they did, the abstraction would be
unused and a global constant would have been honest.

Two policy details worth recording because they are easy to get wrong:

* **502/503/504 are retried; 500 is not.** A 502 is a load balancer reporting
  something briefly unavailable — the condition that clears. A 500 is usually a
  bug in the provider's handler, still a bug 200ms later, and retrying burns quota
  to reach the same answer. This is the one case `EgressOutcome.is_retryable`
  cannot decide alone, which is why `should_retry` reads the whole response.
* **Retry needs a total budget, not just per-attempt timeouts.** Three attempts at
  10s each is 30s before backoff, against a 30s capability deadline: without a
  budget the dispatcher cancels mid-retry and the user waits the full deadline for
  a timeout that stopping earlier would have avoided.

Backoff uses **full jitter**, drawn from the whole interval. Partial jitter leaves
clients clustered near the top of each window, so a recovering provider gets a
second thundering herd. `Retry-After` outranks computed backoff when longer, but
is still capped — a provider asking for an hour inside an interactive request is
answered by giving up.

### 6.5 The breaker is per provider

State is keyed by provider name. A single global breaker would let the first flaky
vendor disable every network capability — turning partial degradation into total,
which is backwards for a system whose premise is that local-first work continues
when the network does not. Making the breaker global fails three tests.

Only *transient* failures count toward it, using `should_retry` as the single
definition. Feeding it a 401 would open the circuit on a configuration mistake and
then report the provider as down.

Half-open admits exactly one probe, and claiming the slot is part of the check
rather than a separate step.

## 7. Provider Adapter Standard

Every adapter has the same lifecycle:

    input → scoper → transport → parser → verdict → evidence

The stages are not asserted by name — that would test the shape of the code. What
is asserted is the observable consequence of each, parametrised over every
declared provider so a fourth inherits them by existing.

### 7.1 An answer we could not understand is never a verdict

The single most important rule in this document. A reputation lookup informs a
trust decision, so reporting "clean" on the strength of an answer we could not
read is worse than not having the capability, because the user would act on it.

Every parser returns `None` on anything unexpected — malformed JSON, wrong shape,
an unrecognised verdict string, a score outside its range — and `None` becomes
`UNAVAILABLE`. Membership, never a fallback: a vendor adding "compromised" must
read as "we do not understand this answer".

This is what makes the unverified vendor seam safe to defer (§10).

### 7.2 Input is scoped before it reaches the network

What may leave is decided per input type, and the two implemented scopers solve
genuinely different problems:

* **URLs** leak secrets in the query string — reset tokens, signed-URL signatures,
  meeting passcodes. Three levels exist (`DOMAIN`, `PATH`, `FULL`), and they must
  be **three separate capabilities**, not one with a parameter: ADR-002 grants are
  per capability, so a parameter would mean granting domain lookups implicitly
  granted full-URL analysis. `DOMAIN` is the default because forgetting the
  argument must send *less* than intended. Userinfo and port are stripped at every
  level including `FULL` — a reputation service has no use for HTTP credentials.
* **IP addresses** have no parts to strip; the question is which may be disclosed
  at all. Private addresses describe the user's LAN, loopback is where Saivio's own
  sidecar listens, link-local includes cloud metadata, and CGNAT
  (`100.64.0.0/10` — *not* covered by `is_private`) discloses their ISP while
  answering nothing.

### 7.3 Shared vocabulary, per-provider mapping

`Verdict` and `reason_for` live in `capabilities/adapter.py`. One service answers
with a label and another with a confidence score; a caller must not have to know
which it asked. Two independent failure mappings would eventually disagree about
what a 429 means.

**Confidence is preserved, and its absence is meaningful.** A provider that
measures reports the number; one that answers with a label reports `None`, never
`0`. Zero means "measured, and it is zero"; a label provider has measured nothing,
and `0` would read as certainty in the opposite direction. This was a defect
before it was a rule — `ip.reputation` discarded its score, so a user asking "how
sure?" got nothing.

`UNKNOWN` is never `CLEAN`. "Nobody has reported this" and "we checked and it is
fine" lead to different decisions.

## 8. Observability

Two layers answering different questions, neither replacing the other:

* **Journal** — one structured event per attempt, enough to reconstruct a specific
  failure. stderr only; stdout carries the readiness handshake (ADR-001 §5.2).
* **Counters** — per provider, constant space, so "is this provider healthy right
  now" does not require replaying a log.

**No `/v1/metrics`, and its absence is asserted structurally.** Request counts,
failure rates, latency and breaker state are reconnaissance: they reveal which
providers are configured, when the machine is in use, and whether a probe is
landing. Same reasoning that keeps `RejectionCounter` off the HTTP surface.

**Percentiles are not computed.** Sum and max give a mean, and a mean is the
statistic most likely to mislead about a provider — 95% at 40ms and 5% at nine
seconds has a healthy-looking mean and an unusable service. Real percentiles need
a histogram with chosen buckets, and choosing buckets without a measured
distribution is the tuned-constant mistake. `latency_max` is kept because it is
the one tail statistic that is exact and free.

Provider tracking is bounded at 256 entries: `provider` is a plain string on the
request path, and an unbounded dict keyed by caller-influenced values is a slow
leak.

## 9. Architecture Fitness Tests

Two invariants, enforced by parsing imports rather than grepping text, and both
verified by planting a real violation and confirming the failure:

1. **Nothing outside `capabilities/` may import a specific capability** — only the
   package or the registry. If the gateway imported `url_reputation` directly,
   adding a provider would mean editing the gateway.
2. **No substrate layer imports upward.** `egress`, `authz`, `audit`, `security`,
   `observability`, `execution` and `config` are the foundation; one import into
   `capabilities` or `gateway` would make the foundation depend on its consumers.

The reason these parse rather than grep: an earlier check of a different rule
flagged two modules that only *mentioned* `os.environ` in prose explaining why
they did not use it. A check with false positives gets weakened until it catches
nothing.

**Measured result:** adding the second provider changed **zero lines outside
`capabilities/`**. The first provider changed two files — it is the one that
*discovered* the boundary by forcing the factory change in §4.

Architecture tests run in **4.2s**, which matters: a boundary violation should be
reported fast enough that developers run the check.

## 10. Known Gaps

Recorded because an ADR that lists only what works is a sales document.

**No correlation identifier.** Nothing ties a boundary rejection, an authz denial,
an audit record, and an egress call to one request. Harmless while a request is
one capability; load-bearing the moment a planner chains several, at which point
"which capability failed?" and "which provider caused the retry?" become
unanswerable. Should be threaded through gateway → authz → capability → provider →
transport → audit → metrics. **This is the next architectural milestone.**

**No capability-level telemetry.** Only `egress.*` events are emitted. A local
capability like `file.hash` produces no journal record of its own.

**D1 — workflow tier ceilings unimplemented.** `CallerClass.WORKFLOW` exists with
an `ACTIVE_SCAN` ceiling, but per-run limits are not enforced. This becomes
security-critical with a planner: a chain's effective privilege must be bounded by
the *lowest* ceiling in it, or "voice asks the planner" is privilege escalation
with a compliant audit trail.

**`Capability.scope` is exact string membership, not prefix matching.** "Everything
under this folder" is not expressible. Asserted by test so nobody assumes
otherwise.

**One unverified seam.** `_verdict_from` and `_score_and_verdict` have never run
against a live vendor, because that needs an API key. Everything underneath them
is verified against real sockets. §7.1 is what makes deferring this safe: an
unexpected schema degrades to `UNAVAILABLE`, never to a wrong answer.

**Reputation thresholds are policy, not measurement.** `MALICIOUS_CONFIDENCE = 75`
and `SUSPICIOUS_CONFIDENCE = 25` are not derived from any observed distribution.
Named constants so revisiting them is a one-line edit with visible history.

**C3 partially closed, C4 open.** Configuration exists but is environment-only.
The exception hierarchy remains fragmented (§5).

---

## 11. Decision Summary

Adopt a **static capability registry** validated at import; **factory-constructed
executors** with process-lifetime transport resources; **operational failures as
values and programming failures as exceptions**; a **transport layer whose
destination cannot come from a caller**, ordered breaker-before-retry with
per-provider policy; a **provider adapter standard** whose central rule is that an
unreadable answer is never a verdict; **two-layer observability with no HTTP
surface**; and **architecture fitness tests** enforcing the capability boundary
and layer direction.

Every rule above has been observed to fail when removed. The abstraction has been
exercised by two providers of different shapes, and the second cost zero
infrastructure change.

---

## Change Log

| # | Change | Origin |
|---|---|---|
| 1 | Initial version | Written after the second provider validated the abstraction, at Sai's direction — deliberately not before, so the document describes an implementation that has been exercised rather than anticipated |
