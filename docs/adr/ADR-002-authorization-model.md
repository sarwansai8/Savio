# ADR-002 — Authorization Model for Privileged Operations

**Status:** Proposed — awaiting Sai's ratification
**Date:** 2026-08-05
**Tier:** T3 (`docs/02_architecture/ENGINEERING.md` §1)
**Related:** [ADR-001 — Security Sidecar Boundary](ADR-001-security-sidecar-boundary.md)

> **Scope split.** ADR-001 authenticates the *caller* — it proves a request came from the shell.
> ADR-002 authorizes the *operation* — it decides whether that request is permitted.
> A valid token proves identity and nothing else. Authorization runs at the same boundary, immediately after authentication, and cannot be bypassed by any handler.

---

## 1. Problem Statement

Once a caller is authenticated, it can reach every route. That is acceptable while every route is a read-only lookup. It stops being acceptable the moment one route can delete a file, kill a process, or send a hash to a third party.

Saivio needs a permission model that is in place *before* the first dangerous capability exists — because retrofitting one is far harder, and because a boundary that ships without tiers teaches every caller that tiers are optional.

## 2. Requirements

1. Every operation declares what it can do; undeclared operations cannot run.
2. Default deny. Absence of a grant is refusal, never permission.
3. Mutating operations require a fresh, specific human confirmation — never a remembered preference.
4. Voice can never reach a mutating operation, by construction rather than by policy.
5. Privacy-relevant egress is governed independently of blast radius.
6. Every privileged decision is auditable.
7. Enforcement is at the boundary. Handlers cannot opt out, and forgetting to opt in fails closed.

## 3. Capability Classification

Every route and tool carries a **capability descriptor**. Two orthogonal axes, deliberately not collapsed into one ladder.

### 3.1 Risk tier — blast radius

| Tier | Meaning | Examples |
|---|---|---|
| `read_only` | Observes local state. No mutation, no egress. | List processes, read file metadata, recall memory, query consent state |
| `active_scan` | Intrusive local inspection, or contact with an external service. Observable side effects; no persistent change to user state. | Repository scan, port enumeration, reputation lookup |
| `mutating` | Changes user or system state. | Quarantine a file, kill a process, write a setting, execute a command |

### 3.2 Egress class — what leaves the machine

| Class | Meaning |
|---|---|
| `none` | Nothing leaves. |
| `metadata` | Derived identifiers only — a hash, a domain. |
| `content` | User data itself — file contents, transcript text, document body. |

**Why separate.** A VirusTotal hash lookup is `active_scan` + `metadata`: low blast radius, real privacy consequence. A local `semgrep` run is `active_scan` + `none`: identical tier, no privacy consequence. Collapsing these into one ladder would force a choice between over-restricting local scans and under-disclosing external lookups. Under `VISION.md` Principle 2, egress is a first-class decision, so it gets its own axis.

### 3.3 Additional descriptor fields

- `reversible: bool` — used in confirmation wording; irreversible operations say so.
- `scope` — what the operation may touch (path prefix, process, host). Enforced, not advisory.
- `disclosure` — the plain-English sentence shown when consent is requested. **A capability with no disclosure text cannot be granted**; an operation the user cannot have explained to them cannot be permitted.

### 3.4 Declaration is mandatory

Routes and tools register with a descriptor at import time. **Startup fails if any registered route lacks one.** Forgetting to classify an operation is a startup failure, not a silent default — the failure mode of a default is that the most dangerous new capability inherits the safest tier.

## 4. Permission Model

**Effective permission = min(caller ceiling, user grant), evaluated per request.**

### 4.1 Caller ceilings

The shell declares the caller class on each request. This is trustworthy exactly as far as the shell is: only the shell holds the token (ADR-001 §5.4), so a header it sets cannot be forged by an outside party. A compromised shell defeats this, consistent with ADR-001 §6.2.

| Caller class | Ceiling | Rationale |
|---|---|---|
| `ui` | `mutating` | User is present and can confirm on screen |
| `voice` | `read_only` | **Hardcoded.** See §6 |
| `scheduler` | `active_scan` | No human present at execution time |
| `workflow` | Granted tier of the run, never above | See §5.3 |

### 4.2 User grants

Per capability class, never global. Default deny. Each grant carries an expiry and is revocable at any time. Granting requires the disclosure text to be displayed. Egress classes are granted separately from tiers: permitting a local scan does not permit sending anything off the machine.

### 4.3 Decision sequence

Executed at the boundary, in order, before any handler runs:

1. **Authenticate** (ADR-001). Failure → `401`.
2. Resolve caller class → ceiling.
3. Look up the route's descriptor. Missing → `500`, and startup should already have prevented this.
4. `required_tier > min(ceiling, grant)` → `403` with a machine-readable reason and the disclosure text needed to grant it.
5. `egress != none` and no matching egress grant → refuse. Never silently degrade to a local-only result presented as complete — a partial answer is `inconclusive`, never `clean` (R1).
6. `tier == mutating` → require a valid confirmation token (§6).
7. Verify the target falls within `scope`.
8. Write the audit intent record (§7). **Write failure → refuse** for mutating operations.
9. Execute. Write the outcome record.

## 5. Authorization Workflow

### 5.1 Read-only
Token + ceiling check. No prompting. This is the common path and stays fast.

### 5.2 Active scan
Requires a standing grant for the capability class. If it carries egress, requires the egress grant too, and the response states what was sent.

### 5.3 Workflows
A workflow declares its maximum tier up front. It **cannot exceed the tier granted for the run**, and it **refuses to start rather than executing a safe prefix and stopping at the first denied step** — partial execution of a multi-step operation leaves the system in a state no one designed. Each mutating step still requires its own confirmation; a workflow-level approval is not a blanket one.

## 6. User Confirmation Policy

Mutating operations require a **single-use confirmation token** issued by the shell after an on-screen prompt.

The token is bound to the exact operation: capability, normalised target, a nonce, and an expiry (60 seconds). It cannot be reused, cannot be transferred to a different target, and cannot be pre-issued.

The prompt states: **what** will happen, **to what**, whether it is **reversible**, and **which caller** requested it.

**Two prohibitions, both structural:**

- **No "don't ask again" for mutating operations.** Ever. Reversing this requires a superseding ADR, not a settings toggle.
- **Voice can never supply a confirmation.** Confirmation requires an on-screen act. Voice may *request* an operation, but a spoken "yes" can never authorise mutation — otherwise audio injected through a speaker, a video, or a misheard phrase becomes an authorisation channel. Combined with the `voice` ceiling of `read_only`, mutation is unreachable by voice through two independent mechanisms.

## 7. Audit Requirements

Append-only, local, written before and after execution:

`timestamp · caller class · capability id · tier · egress class · target hash · decision · reason · confirmation id · outcome`

**Never recorded:** secret values, file contents, transcripts, or the token (R8). Targets are hashed, not stored in clear.

Audit failure refuses mutating operations. If we cannot record that something happened, it does not happen.

## 8. Denial of Service

A token-bucket rate limit sits at the boundary, applied per caller class. This closes the residual accepted in ADR-001 v1 at trivial cost. Exceeding it returns `429`, which is a refusal — not a queue.

## 9. Future Extensibility

- **Plugins** carry descriptors like any other capability, and can never declare a tier above their grant. Plugin capability grants are separate from first-party ones. Gated on the WASM sandbox.
- **Autonomy** — any relaxation of §6 requires a superseding ADR supported by an approval-gate track record, per `VISION.md` §7.
- **Tier 4 OS control** — fires the ADR-001 §11 named-pipe migration trigger.
- **Audit UI** — surfacing the log to the user is a product decision, not a security one; the record is designed to support it.

## 10. Decision Summary

Adopt a two-axis capability model — risk tier for blast radius, egress class for privacy — with mandatory declaration enforced at startup, default-deny grants, caller ceilings that hardcode voice to `read_only`, per-invocation confirmation for all mutating operations that voice can never supply, and append-only audit that gates execution.

Enforcement lives at the ADR-001 boundary, immediately after authentication, where no handler can bypass it and where omission fails closed.

**Implemented in Milestone 2, alongside ADR-001** — not deferred. A boundary that ships without tiers teaches its callers that tiers do not exist.
