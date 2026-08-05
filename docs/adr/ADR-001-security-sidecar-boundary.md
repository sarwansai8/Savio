# ADR-001 — Security Sidecar Boundary

**Status:** Revised (v2) — implementation-ready, awaiting Sai's ratification
**Date:** 2026-08-05 (v1), revised 2026-08-05 (v2)
**Tier:** T3 (`docs/02_architecture/ENGINEERING.md` §1)
**Related:** [ADR-002 — Authorization Model](ADR-002-authorization-model.md) · review: [REVIEW-2026-08-05c](../reviews/REVIEW-2026-08-05c-ADR-001.md)

> **Scope split.** ADR-001 answers *who is allowed to talk to the sidecar* — authentication and transport.
> ADR-002 answers *what a caller is allowed to ask for* — authorization and consent.
> Neither is sufficient alone. A caller that passes ADR-001 has proven it is the shell; it has proven nothing about whether the requested operation is permitted.

---

## 1. Problem Statement

Saivio's privileged work — investigation, scanning, sensor access, later OS control — runs in a Python sidecar process spawned by the desktop shell. Any transport that lets the shell call the sidecar is also reachable by other software on the machine.

Who may call the sidecar, and how is that enforced?

This boundary is the application's root of trust. Every future capability sits behind it, so a weakness here is not a bug in one feature — it is an escalation path for all of them.

## 2. Background

The sidecar is spawned by the shell, lives for the session, has no accounts, and must require zero configuration. It runs as the user, with no network exposure by design.

Three adversaries, requiring different defences:

- **A local process** running as the same user — reaches loopback freely.
- **A web page** in the user's browser — cannot read our memory, but can issue requests to `127.0.0.1` and, via DNS rebinding, make them appear same-origin. The browser is a confused deputy.
- **A subprocess we spawn ourselves** — scanners consume hostile input by design. This adversary was missed in v1 and is the single most important addition in this revision.

## 3. Requirements

1. Only the shell instance that spawned the sidecar can invoke it.
2. No secret at rest — nothing on disk to leak into sync, backup, or forensic recovery.
3. Resistant to DNS rebinding and browser-originated requests.
4. Fail closed: absent or invalid credentials mean no service, never degraded service.
5. Zero user configuration.
6. The webview never holds the credential.
7. **The credential is never inherited by any child process.**
8. **The sidecar cannot outlive its supervisor**, including on abnormal termination.
9. **Saivio never requires elevation.**

## 4. Architecture Options Considered

| Option | Assessment |
|---|---|
| **A. Loopback TCP, no auth** | Any local process gains full access. Rejected. |
| **B. Windows named pipe / Unix domain socket** | Strongest: OS ACLs, no port, not browser-reachable at all. But uvicorn has no Windows named-pipe support, requiring custom framing or dropping the ASGI stack. Rejected for v1; recorded as migration target with an explicit trigger (§11). |
| **C. mTLS on loopback** | Reintroduces a secret at rest (certificate + key) and a rotation burden, to defend a threat the token already covers. Rejected. |
| **D. Peer credentials (SO_PEERCRED)** | Not portable to Windows TCP. Rejected. |
| **E. Loopback TCP + ephemeral env-passed token + header validation** | Portable, no secret at rest, debuggable, defends the browser adversary. **Selected.** |

**Why not the stronger transport?** Because against a same-user attacker *no* transport helps — process injection and debugger attach defeat a named pipe exactly as thoroughly as a socket. Transport choice is therefore optimised against the browser adversary, where Option E is adequate. That reasoning has an expiry date; see §11.

## 5. Selected Design

### 5.1 Credential

The shell generates **32 bytes from an OS CSPRNG** per launch (`getrandom` in Rust; never a language-default PRNG) and passes it to the sidecar **through the environment only** — never argv, which is visible in process listings, and never a file.

**The sidecar removes the variable from its own environment immediately after reading it, before any other initialisation.** From that point the token exists only in process memory.

**Every subprocess is spawned with an explicit, constructed environment.** Inheritance is never relied upon, even after scrubbing — defence in depth, because a future code path may read the token into a variable that is then passed onward carelessly.

*Rationale (v2 addition).* The sidecar's purpose is to spawn scanners — semgrep, trivy, gitleaks, Whisper — whose entire input is attacker-controlled. Child processes inherit the parent environment by default on Windows and POSIX alike. Without this control, RCE inside any scanner yields the root-of-trust credential, and the security engine becomes the escalation path.

### 5.2 Transport and startup ordering

Startup is strictly ordered, and the ordering is a security property:

1. Read the token from the environment. **If absent or empty, exit non-zero immediately.**
2. Scrub the variable from the environment.
3. Install the authentication middleware.
4. **Only then** bind `127.0.0.1:0` (explicit IPv4 literal, never `localhost`, which may resolve to `::1` or dual-stack).
5. Emit `SAIVIO_READY port=<n>` on stdout.

No listening socket exists before authentication is configured. There is no window in which an unauthenticated request could be served, and no anonymous mode to fall back to.

### 5.3 Per-request checks

Four independent controls. Each has a distinct purpose; none is redundant.

| Control | What it actually defends | Failure mode it covers |
|---|---|---|
| **`Authorization: Bearer`** | **The only authenticator.** Constant-time comparison. | Any caller that does not possess the session token — local processes, and browsers, which cannot set `Authorization` cross-origin without a preflight we reject. |
| **`Host` allowlist** (`127.0.0.1:<port>` exactly) | DNS rebinding | A rebound page sends `Host: attacker.example` and fails here even though the packet arrived on loopback. |
| **`Origin` rejection** (any Origin present → reject) | **Our own future mistakes** | If an unauthenticated endpoint is ever added, this is what still stands between a browser and the sidecar. |
| **No CORS, ever** | Silent regression | `Access-Control-Allow-Origin` is never emitted on any response including errors; `OPTIONS` is rejected. A permissive CORS middleware added later would otherwise undo the browser defences invisibly. |

Requests carrying `X-Forwarded-*` or `Forwarded` are rejected; a legitimate caller never sets them.

All failures return a bare `401` with no diagnostic detail. Rejections are logged by **category and counter only** — never the supplied value (R8). Repeated rejections are the signal that something is probing.

**Correction from v1.** v1 claimed that absence of `Origin` is evidence of a native caller. **This is false.** Simple `<img>`, `<script>`, and `<link>` GETs carry no `Origin`. They also cannot set `Authorization`, so the token blocks them — which is the accurate statement of who defends what: *the token does the authentication; Host and Origin are hardening against future unauthenticated endpoints.* Anyone maintaining this boundary should rely on the token, not the headers.

### 5.4 Credential containment

The webview never receives the token. The shell brokers each operation over its own IPC and makes the HTTP call itself. The Tauri command allowlist is empty apart from explicitly brokered operations. The webview runs at reduced integrity where the platform supports it.

A compromised renderer therefore cannot call the sidecar directly, and cannot read the credential.

### 5.5 Lifecycle

**OS-enforced, not runtime-enforced.**

- **Windows:** the sidecar is assigned to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. When the shell's handle closes — including on crash or Task Manager termination — the OS terminates the child.
- **Portable fallback:** the sidecar watches stdin and exits on EOF, which occurs when the parent's pipe closes. This covers platforms without Job Objects and acts as a backstop if job assignment fails.
- **Both are active simultaneously.** Job assignment failure is logged and does not silently degrade to the weaker mechanism alone.

*Rationale (v2 addition).* "Kill-on-drop" is a courtesy of the parent's runtime, not a guarantee. A force-killed shell previously left a fully authenticated privileged process listening with no supervisor.

## 6. Threat Model

### 6.1 In scope

| Threat | Vector | Mitigation |
|---|---|---|
| **Token theft via child process** | Scanner subprocess inherits credential; hostile input achieves RCE inside it | Environment scrub + explicit subprocess environments (§5.1) |
| **Orphaned privileged process** | Shell force-killed; sidecar survives authenticated | Job Object + stdin-EOF watchdog (§5.5) |
| **Unauthenticated window** | Socket bound before auth configured | Strict startup ordering (§5.2) |
| **Spoofing** | Another local process calls the API | Bearer token it cannot read |
| **Elevation via browser** | DNS rebinding, CSRF, port probing | Token; Host allowlist; Origin rejection; no CORS |
| **Silent regression** | CORS middleware added later | Test-enforced prohibition (§5.3) |
| **Information disclosure** | Token in argv, log, crash dump, or synced file | Env-only, scrubbed, never logged |
| **Tampering in flight** | — | Loopback is not routable off-host |

### 6.2 Explicitly out of scope, with reasons

**A same-user attacker is game over, and this is accepted knowingly.**

An attacker already executing as the user can attach a debugger to our process, inject a DLL, or read our environment block via `NtQueryInformationProcess`. **No transport we could choose changes this** — a named pipe with a perfect DACL is defeated by injecting into the process that legitimately holds the handle. Defending it would add complexity without changing the outcome.

*Correction from v1.* v1 justified this by claiming a same-user attacker "can already read the database directly." That reasoning was wrong: it conflates **data at rest** with **live capability**. Reading a SQLite file is not equivalent to invoking mutating OS automation. The correct justification is the one above — undefendable at this integrity level, not unimportant.

Also out of scope: an attacker with administrator rights or `SeDebugPrivilege`; physical access; a compromised OS.

**Denial of service** is partially in scope: a token-bucket rate limit is required (§5.3 logging plus ADR-002 §8), but a local process can still consume resources. Accepted — such an attacker is already executing locally.

### 6.3 Privilege boundaries

- **Saivio never requires elevation.** The shell and sidecar run at the user's normal integrity level. Any capability that would need administrator rights is out of scope for this boundary and requires its own ADR — it does not get bolted onto this one.
- **Trust boundaries**, explicitly: user ↔ shell · shell ↔ webview · shell ↔ sidecar · **sidecar ↔ child processes** · sidecar ↔ external services. The fourth was missing in v1.
- Child processes are **untrusted** and receive: a constructed environment with no credential, the narrowest working directory that suffices, and no inherited handles beyond the pipes we require.

## 7. Security Benefits

- No secret at rest — relevant concretely, since this repository lives on OneDrive, which retains file history.
- Credential dies with the process; every launch independent.
- Credential unreachable from the two most likely compromise points: the renderer and any spawned scanner.
- Privileged process cannot outlive its supervisor, enforced by the OS.
- No window of anonymous service, by construction of the startup order.
- Browser attack surface closed by three independent controls.

## 8. Trade-offs

- **Loopback TCP is weaker than a named pipe** against the browser adversary — mitigation rather than elimination. Accepted for v1 on the reasoning in §4, with a trigger in §11.
- **The environment is readable by same-user processes** during the brief window before scrubbing. Unavoidable with env-passing; the window is microseconds and the same-user attacker is already out of scope.
- **Constant-time comparison is retained but is not load-bearing.** Remote timing attacks against a 256-bit token through an ASGI stack over loopback are not practically exploitable. It costs nothing; it should not be cited as a defence.
- **No replay resistance and no revocation.** The token is session-scoped and loopback is not observable off-host, so replay requires already holding the token. Stated rather than mitigated.
- **Header checks depend on browser behaviour.** Stable and specified, but behavioural — which is why the token remains the only authenticator.

## 9. Failure Scenarios

| Scenario | Behaviour |
|---|---|
| Token env var missing or empty | Exit non-zero **before binding**. No anonymous mode exists. |
| Token scrub fails | Treated as fatal; exit non-zero. |
| Job Object assignment fails | Logged; stdin watchdog remains active; startup continues. |
| Port bind fails | Exit non-zero; shell surfaces the error. |
| Ready line never emitted | Shell times out, kills the child, reports. No silent half-start. |
| Shell exits normally | Job closes; OS terminates sidecar. |
| Shell force-killed / crashes | Job closes; OS terminates sidecar. Watchdog as backstop. |
| Wrong or absent token | `401`, no detail, constant-time compare. |
| Rebound DNS with valid-looking request | Rejected on Host, then Origin. |
| Subprocess attempts to read credential | Absent from its environment. |
| Audit or rate-limit subsystem unavailable | See ADR-002 §8 — mutating operations refuse. |

## 10. Future Extension Points

- Named-pipe transport behind the same interface (§11 trigger).
- Token rotation for long-lived sessions.
- Structured audit of privileged invocations — specified in ADR-002.
- Risk-tier enforcement at this boundary — **specified in ADR-002 and implemented in the same milestone**, not deferred.

## 11. Decision Summary

Adopt **Option E**: loopback TCP on an OS-assigned ephemeral port, authenticated by a 32-byte per-launch token passed through the environment and scrubbed immediately, with mandatory Host allowlisting, Origin rejection, and a standing CORS prohibition. Subprocesses receive constructed environments. Lifecycle is OS-enforced via Job Object plus a stdin watchdog. The webview never holds the token. The sidecar fails closed when the token is absent, and never binds before authentication is configured.

### Migration trigger — binding

**The boundary migrates to a Windows named pipe with a DACL restricted to the current user SID when either of the following ships, whichever is first:**

1. **OS control tier 4** (arbitrary command execution or system mutation), or
2. **The plugin system.**

At that point the boundary guards arbitrary system mutation, the residual browser risk becomes unacceptable, and the migration cost is justified. This is a commitment, not an aspiration: implementing either capability on loopback TCP requires a superseding ADR that argues explicitly why the trigger should not fire.

---

## Change Log — v1 → v2

| # | Change | Origin | Type |
|---|---|---|---|
| 1 | Token scrubbed from environment after read; all subprocesses receive constructed environments (§5.1) | Review §10.1 | **New control — closes critical escalation path** |
| 2 | Sidecar↔child added as a named trust boundary; children classified untrusted (§6.3) | Review §3 | **New threat boundary** |
| 3 | Lifecycle changed from kill-on-drop to Job Object `KILL_ON_JOB_CLOSE` + stdin-EOF watchdog, both active (§5.5) | Review §10.2 | **New control — closes orphan survival** |
| 4 | Startup ordering made explicit and normative: validate → scrub → install middleware → bind (§5.2) | Review §10.3 | **Clarified into a testable property** |
| 5 | CORS prohibition made explicit and test-enforced; `OPTIONS` rejected (§5.3) | Review §10.4 | **New control** |
| 6 | Origin rationale corrected — absence of Origin is *not* evidence of a native caller; headers reframed as hardening against future unauthenticated endpoints (§5.3) | Review §10.5 | **Corrected reasoning** |
| 7 | Same-user justification replaced — undefendable at this integrity level, not "data readable anyway" (§6.2) | Review §10.6 | **Corrected reasoning** |
| 8 | "Saivio never requires elevation" added as a requirement and privilege boundary (§3.9, §6.3) | Review §10.7 | **New constraint** |
| 9 | `127.0.0.1` literal mandated over `localhost` (§5.2) | Review §11.8 | Hardening |
| 10 | `X-Forwarded-*` / `Forwarded` rejected (§5.3) | Review §11.9 | Hardening |
| 11 | Rejection logging by category and counter (§5.3) | Review §11.11 | Observability |
| 12 | Webview at reduced integrity; Tauri allowlist empty apart from brokered commands (§5.4) | Review §11.12 | Hardening |
| 13 | Constant-time comparison retained but explicitly demoted from load-bearing (§8) | Review §5 | Corrected emphasis |
| 14 | Named-pipe migration converted from "future work" to a **binding trigger** (§11) | Review §12.14 | **Commitment** |
| 15 | Risk tiering moved into Milestone 2 via ADR-002 rather than deferred (§10) | Review §12.15 | **Scope correction** |
| 16 | Scope split with ADR-002 stated at the head of the document | Review §13 | Clarity |
