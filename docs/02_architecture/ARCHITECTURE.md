# Saivio — Architecture Overview

**Last updated:** 2026-08-06
**Purpose:** the entry point. A map, not a description.

> **This document deliberately does not explain the architecture.** The ADRs do
> that, and they were written after the decisions were exercised. Anything
> restated here would be a second copy that drifts from the first — the failure
> this project has spent considerable effort avoiding elsewhere.
>
> What this gives you: where things are, what talks to what, which document
> answers which question, and what to read before changing anything.

---

## 1. What Saivio is

A local-first assistant whose privileged operations run in a separate sidecar
process, behind an authenticated loopback boundary, with every capability
declared, authorized, and audited.

The premise that shapes everything: **local work continues when the network does
not.** A missing API key makes one capability unavailable, never the process.

## 2. Request lifecycle

    shell
      │  loopback HTTP + session token          ADR-001
      ▼
    BoundaryMiddleware ── rejects ──► 401       ADR-001 §5.3
      │  authenticated
      ▼
    AuthorizationMiddleware ── denies ──► 403   ADR-002
      │  allowed          (or 400 malformed target)
      ▼
    Audit(intent)  ── write fails ──► 503       ADR-003 §7
      │  durable before execution
      ▼
    Dispatcher ──► Executor                     ADR-004 §3-4
      │              │
      │              ├─ local  (file.hash)
      │              └─ egress (reputation) ──► breaker → retry → transport
      │                                           ADR-004 §6
      ▼
    Audit(outcome)
      │
      ▼
    response: 200 evidence │ 422 unavailable │ 500 failed │ 504 timeout

Confirmation sits between authorization and execution for `MUTATING`
capabilities. None exist yet, so that branch is unexercised — recorded as D4.

## 3. Component map

| Package | Owns | Never does |
|---|---|---|
| `security/` | Session token, environment scrubbing, child spawning | Know about transport |
| `gateway/` | Boundary, authorization middleware, routes, app assembly | Import a specific capability |
| `authz/` | Capabilities, grants, decisions, confirmation tokens | Know about HTTP |
| `audit/` | Append-only hash-chained log, canonical serialisation | Learn from what it records |
| `execution/` | Executor protocol, dispatcher, deadlines | Know which capability matters |
| `config/` | Typed settings, secrets | Get read from anywhere else |
| `egress/` | Outbound HTTP, retry, breaker, metrics, provider policy | Accept a caller-supplied destination |
| `observability/` | Journal, redaction | Be a global logger |
| `capabilities/` | Capability declarations, executors, provider adapters | Import the gateway |
| `runtime/` | Lifecycle state machine, supervision, startup ordering | Skip a state |

**Direction of dependency is enforced, not documented.** `tests/test_architecture.py`
fails the build if a substrate package imports upward, or if anything outside
`capabilities/` imports a specific capability.

## 4. Directory structure

    apps/core/
      src/saivio_core/     the packages above
      tests/               mirrors src, plus test_architecture.py
      scripts/             audit fixture, used by CI
    docs/
      01_product/          VISION.md, FUTURE-RESEARCH.md
      02_architecture/     this file, ENGINEERING.md
      08_testing/          TESTPLAN-M2-boundary.md
      adr/                 the decisions
      reviews/             board review records
    STATUS.md              living state, updated when work completes

## 5. ADR index

| ADR | Status *(as recorded in the file)* | Answers |
|---|---|---|
| [ADR-001](../adr/ADR-001-security-sidecar-boundary.md) | Revised (v2) — **awaiting ratification** | How does the shell prove a request is its own? Transport, credential, startup ordering, supervision |
| [ADR-002](../adr/ADR-002-authorization-model.md) | Proposed — **awaiting ratification** | May this operation run? Risk tier × egress class, grants, caller ceilings, confirmation |
| [ADR-003](../adr/ADR-003-audit-log-integrity.md) | **Ratified 2026-08-05** (v2). A v3 row is proposed | What happened, provably? Hash chain, canonical serialisation, durability, storage location |
| [ADR-004](../adr/ADR-004-capability-and-transport-architecture.md) | Proposed — **awaiting ratification** | How is a capability declared, built, and connected to the outside world? Failure philosophy, provider policy, fitness tests |

> **Discrepancy worth resolving.** ADR-001 and ADR-002 are treated throughout the
> codebase and in STATUS.md as binding constraints — code comments cite
> "ADR-001 §5.3" and "ADR-002 §6" as rules, and a C2 finding was escalated
> specifically because it *contradicted a ratified ADR*. But both files still say
> "awaiting Sai's ratification".
>
> The documents disagree with how the project has been operating. That is a
> record-keeping defect, not a design one, and resolving it is Sai's act: either
> ratify them or say what is outstanding. It is recorded here rather than quietly
> corrected, because marking someone else's decision as ratified is not a thing an
> engineer should do on their behalf.

## 6. Extension guide

**Adding a capability** — one row in `capabilities/registry.py::CONTRACTS`, plus a
module holding its `Capability` descriptor and executor. Routes, dispatcher
registration and declaration all derive from that row, so there is nowhere to
half-wire it.

Expect the Capability Quality Standard to fail your first attempt. That is what it
is for: it has caught a missing representative input, a wrong assumption about
documentation IP ranges, and a capability added without telling the standard how
to exercise it.

**Adding a provider** — an input scoper, a response parser, and a
`ProviderContract` carrying its retry and breaker policy. Measured cost of the
second provider: **zero lines outside `capabilities/`**. If that stops being true,
the fitness tests will say so.

The rules your adapter must satisfy live in
`tests/capabilities/test_provider_standard.py`, parametrised over every declared
provider. The central one: **an answer you could not understand is never a
verdict.**

## 7. Development rules

Full text in [ENGINEERING.md](ENGINEERING.md). The ones that come up most:

- **R1 — a failed operation is inconclusive, never clean.** The single most
  important rule in the codebase.
- **R8 — attacker-controlled values never reach telemetry.** Categories and
  counters, not the supplied host, path, or credential.
- **R9 — Windows is hostile.** SQLite fails on OneDrive paths, WDAC blocks
  unsigned console shims, text mode rewrites newlines, proxy variables capture
  loopback. Every one of those has bitten this project.
- **Never claim something works without executing it.** Verification means running
  it; a passing type-check is not a passing test.
- **Never ship a tuned constant without plotting it against real input.** Where a
  constant could not be measured, it says so — see `MALICIOUS_CONFIDENCE`.

## 8. Known architectural debt

Recorded in full in ADR-004 §10 and STATUS.md. The two that shape what comes next:

- **No correlation identifier.** Nothing ties a boundary rejection, an authz
  denial, an audit record and an egress call to one request. Harmless while a
  request is one capability; load-bearing the moment a planner chains several.
- **D1 — workflow tier ceilings unimplemented.** A chain's effective privilege
  must be bounded by the lowest ceiling in it, or "voice asks the planner" becomes
  privilege escalation with a compliant audit trail.

Neither blocks current work. Both block orchestration.
