# Milestone 2 — Implementation Checklist

**Governs:** [ADR-001 v2](../adr/ADR-001-security-sidecar-boundary.md) · [ADR-002](../adr/ADR-002-authorization-model.md) · [Test plan](../08_testing/TESTPLAN-M2-boundary.md)
**Status:** awaiting approval. No implementation begins until this checklist is approved.

Each step is independently reviewable and ends with all four gates green. No step begins before the previous one is green — the point of the ordering is that each step's security property is verified before the next depends on it.

---

### Step 1 — Token validation
Read token from env → scrub → constant-time compare → `401` on failure.
**Not yet:** no socket, no routes. Pure function plus middleware, tested in isolation.
**Tests:** A1, A2, A3, A8, C1, C2 · **Gates:** all four

### Step 2 — Subprocess environment helper
Single choke point for spawning children with a constructed environment. Every future subprocess goes through it; direct `subprocess.*` calls are banned by lint rule.
**Tests:** A4 · **Gates:** all four
> Deliberately before any transport. The critical escalation path from the review closes first.

### Step 3 — Startup ordering and bind
Validate → scrub → install middleware → bind `127.0.0.1:0` → emit `SAIVIO_READY port=<n>`.
**Tests:** A5, D2, D3 · **Gates:** all four

### Step 4 — Header validation
Host allowlist, Origin rejection, `X-Forwarded-*` rejection, CORS prohibition, `OPTIONS` rejection, categorised rejection logging.
**Tests:** A9, A10, C3–C7 · **Gates:** all four

### Step 5 — Lifecycle
Job Object with `KILL_ON_JOB_CLOSE` (Windows) plus stdin-EOF watchdog, both active. Job assignment failure logged, never silent.
**Tests:** A6, A7, D1 · **Gates:** all four

### Step 6 — Capability descriptors
Descriptor type, registry, startup validation that every route declares one.
**Tests:** A11 · **Gates:** all four

### Step 7 — Authorization middleware
Caller ceilings, grant lookup, tier check, egress check, scope check. Default deny. Runs immediately after authentication.
**Tests:** A12, A14, A15, A22, B3 · **Gates:** all four

### Step 8 — Confirmation tokens
Single-use, target-bound, nonce, 60s expiry. Voice cannot supply one.
**Tests:** A13, A18, A19, A20 · **Gates:** all four

### Step 9 — Audit log
Append-only, pre- and post-execution records, hashed targets, no secrets or content. Write failure refuses mutating operations.
**Tests:** A16, A17 · **Gates:** all four

### Step 10 — Rate limiting
Token bucket per caller class, `429` on exceed.
**Tests:** C8 · **Gates:** all four

### Step 11 — Workflow tier ceiling
Declared maximum, refuse-to-start rather than partial execution.
**Tests:** A21 · **Gates:** all four

### Step 12 — Live self-attack drive script
Boots a real sidecar and runs the full C-series against the real transport, plus the E-series failure paths and B-series contract parity.
**Tests:** B1, B2, C1–C9, E1–E4, D4, D5, D6 · **Gates:** all four
> Not optional and not a prototype. Per R4, exploratory drive scripts have caught four defects in this project's history that unit tests missed — including a wire-contract bug every unit test passed through.

---

## Definition of done

- [ ] All twelve steps complete, each having passed gates independently
- [ ] Every row of the test plan green
- [ ] `run.ps1 -Check` green on Sai's Windows machine, not only in CI
- [ ] Step 12 drive script run live against a real sidecar
- [ ] No `TODO` comments; anything deferred is a backlog item with an owner
- [ ] ADR-001 and ADR-002 accurately describe what was built — if implementation forced a divergence, the ADR is amended and re-ratified, not quietly outgrown

## Out of scope for Milestone 2

Named-pipe transport (ADR-001 §11 trigger not fired) · token rotation · audit UI · plugin capabilities · any AI, voice, sensor, or OS-control functionality.

The boundary ships with **no capabilities behind it**. That is intentional: the permission model is proven before anything valuable depends on it.
