# Saivio — Engineering Working Agreement

**Status:** **Ratified by Sai, 2026-08-05.** Derived from the Master Coding Prompt, reviewed in `docs/reviews/REVIEW-2026-08-05b.md`.
**Owner:** Sai
**Applies to:** all code written for Saivio, by human or model.

### Format precedence — ruled 2026-08-05

Four response formats were in circulation and partly contradictory. Sai's ruling:

| Work type | Format |
|---|---|
| **Code** | **This document.** Tier T0–T3 by blast radius (§1), sections per §2. |
| **Document / design review** | The 11-section board format (Executive Summary → Decision). Unchanged. |
| **T3 changes** | The full analysis is the T3 template — this is where the 15-section and 10-section prompts land. |
| **Feature proposals** | The 8-question decision framework in `docs/01_product/VISION.md` §6. |
| **Status / roadmap reporting** | The 9-section manager format (Request Summary → Next Recommended Task), added 2026-08-05. Used for status updates and release decisions, **not** for code changes. |

The 15-section and 10-section formats are **no longer universal requirements.** They are the shape of a T3 analysis. Applying them below T3 is a defect, not diligence.

---

## 0. Why this exists and what it replaces

The Master Coding Prompt asks for a fixed 15-section analysis on every request. The intent is right — think before coding — but a uniform format has a predictable failure mode, and this project has already lived it once.

When `run.ps1 -Check` printed "All gates green" while mypy was failing, the damage was not the type error. The damage was that a report which does not track reality **trains people to stop reading it.** A 15-section analysis attached to a two-line fix does the same thing from the other direction: it buries the one paragraph that mattered under fourteen sections of ceremony, and the reader learns to skim. Process that is always performed is process that is never read.

So rigor here is **tiered by what the change can break**, not applied flat. And gates are **executed, not asserted** — anything claimed as a quality gate lives in `run.ps1 -Check` or CI, where it can fail loudly, rather than in prose where it can only be claimed.

---

## 1. Change tiers

Every change declares its tier before work starts. When in doubt, go up a tier.

| Tier | What it covers | Required before code |
|---|---|---|
| **T0 — Trivial** | Typos, docstrings, log wording, test-only additions, dependency pin bumps | Nothing. Just do it and run the gates. |
| **T1 — Contained** | A change inside one module that adds no new boundary, no new external call, no new stored data, no new permission | One paragraph: what, why, how it fails. Then code. |
| **T2 — Structural** | New module, new route, new adapter, new stored field, new dependency, change to a public payload shape, anything touching concurrency | Sections 1, 2, 3, 6, 8 of §2 below. Algorithm/data-structure sections only if a real choice exists. |
| **T3 — Consequential** | Anything touching a **risk tier**, **consent**, **the evidence contract**, **voice privileges**, **a threshold that decides an outcome**, or the sidecar security boundary | Full analysis, **and an ADR**, **and Sai's ratification before merge.** No exceptions. |

T3 is not a formality. Every item in it is something that has either already caused a bug in this project or is protected by an enforced-by-test property.

## 2. The analysis sections

Used in full for T3, selectively for T2, not at all below. Sections are skipped when they have no content — a skipped section is stated as skipped and why. **An empty section filled with plausible text is worse than no section**, because it looks like analysis and isn't.

1. **Problem** — what is being built, why, inputs, outputs, constraints.
2. **Requirements** — functional, security, performance, reliability. Say which are actually binding; most aren't.
3. **Architecture** — module boundaries, interfaces, dependency direction, data/control/**error** flow. Error flow is not optional; it is where this project's bugs live.
4. **Algorithm evaluation** — *only where a real choice exists.* Complexity, failure conditions, security implications. Most Saivio work is adapters, routing, and policy, where there is no interesting algorithmic choice; forcing this section produces fiction.
5. **Data structures** — same rule. Justify the choice, don't enumerate the textbook.
6. **Risk analysis** — security, concurrency, resource, failure, and recovery. **Mandatory at T2 and above.**
7. **Implementation plan** — milestones small enough that each ends with green gates.
8. **Acceptance criteria** — what specifically must be true, stated so it can be checked rather than judged.

Then: code, tests, self-review, and the gates.

## 3. Saivio-specific rules

These are not generic good practice. Each was paid for with a real defect in this project, and none appear in a generic engineering prompt.

**R1 — Fail closed.** Failure is never safety. Unreached source, crashed sensor, timed-out lookup, unavailable permission all resolve to *inconclusive*, never *clean*. Enforced by test.

**R2 — Evidence or silence.** Every claim carries `evidence_refs`. The model explains and never decides. A confident verdict with no sources is a bug regardless of correctness.

**R3 — Success and failure payloads must share keys.** *Three separate bugs* have come from a success payload and its error payload having different shapes, each one invisible to unit tests that exercised only one branch. Every payload gets a test asserting both branches carry the same keys.

**R4 — Run it end to end before believing it.** Unit tests have missed the wire contract, the proxy-on-loopback failure, the SQLite threadpool error, and the stub-vs-engine routing. A live drive script has caught all four. Exploratory scripts are a *tool*, not prototype sloppiness — the prompt's "never write prototype code" is overruled on this specific point, and the record supports it.

**R5 — Never ship a threshold you haven't plotted.** Any constant that decides an outcome — confidence cutoff, similarity threshold, wake-word sensitivity — is measured against real input from a real machine before it ships. A passing test suite is not evidence a threshold is correct. See `feedback-thresholds-need-measurement`.

**R6 — Every gate checks its own exit code.** Any script reporting pass/fail checks every step, accumulates failures, names which failed, and exits non-zero. A gate that can lie is worse than no gate.

**R7 — Risk tier is declared at the interface.** Every tool and route declares `read_only` / `active_scan` / `mutating`. Mutating requires per-run confirmation. Blanket grants do not exist. A workflow can never exceed its granted tier and refuses partial runs rather than proceeding halfway.

**R8 — Secrets never travel.** Secret *values* never enter findings, logs, evidence, memory vectors, or error messages. Only their location and kind.

**R9 — Windows is the primary target and it is hostile.** WDAC blocks unsigned console shims (`python -m` always). SQLite cannot open a database on a OneDrive path. `ProactorEventLoop` closes before async fixture teardown. Proxy env vars capture loopback traffic. None of these reproduce on Linux CI. Anything touching filesystem, process spawning, or async lifecycle is verified on Sai's machine before it is called done.

## 4. Quality gates

Gates are commands, not claims. The complete set is whatever `.\run.ps1 -Check` runs; if something is not in there, it is not a gate.

Current: `pytest` · `ruff` · `mypy --strict` · eval gate.

Rules:
- Every step's exit code is checked (R6).
- No merge on a red gate. "Unrelated failure" is a hypothesis to prove, not an excuse.
- A gate that fails intermittently is a bug with priority over the feature that exposed it.
- **Coverage is a proxy, not a target.** 88% coverage did not catch three payload-contract bugs. Prefer one test that asserts a real invariant over five that raise the number.

## 5. Testing

Test what can actually break here, in priority order:

1. **Enforced properties** — failure ≠ safety, LLM never decides, voice cannot reach mutating tools, evidence append-only, no live links in reports. These are the product's security guarantees expressed as tests. They come first.
2. **Contract parity** — success and failure payloads share keys (R3).
3. **Boundary tests** — the sidecar token and Host validation, self-attacked.
4. **Failure paths** — timeout, unavailable, permission denied, corrupt input. Each asserts *inconclusive*, never *clean*.
5. **Platform-specific** — Windows paths, async teardown, process spawn.
6. Normal and edge cases.

A test that would still pass if the feature were deleted is not a test.

## 6. Documentation

Per module: purpose, public API, dependencies, configuration, known limitations, extension points.

Decisions go in ADRs, not in code comments. Comments explain *why*, never *what* — if the what isn't clear, fix the code instead of narrating it.

## 7. Release and roadmap

*Added 2026-08-05 from the Senior Engineering Manager prompt — folded in here rather than spawned as a fifth document, per that prompt's own rule against duplicate documentation.*

**Release gate.** No release ships with: a red gate, an unresolved critical defect, an unsigned installer on a platform that enforces signing, or a security review not yet done. Release notes are written before approval, not after.

**Roadmap upkeep.** `STATUS.md` is the living state and is updated when work completes, not in batches. It tracks: done, current milestone, next milestone, blocked, technical debt, known risks. A roadmap updated retroactively is fiction.

**Code review bar.** Work is rejected — not noted and merged — when it violates a module boundary, adds untested error paths, breaks a public payload shape, introduces duplicate logic, or trips any of R1–R9. "Fix in a follow-up" is how technical debt is created deliberately; it requires a named ticket or it doesn't happen.

## 8. Self-review before presenting

Not a recitation. Six questions, answered honestly:

1. What is the most likely way this is wrong?
2. What did I *not* test, and why is that acceptable?
3. Does this cross a module boundary it shouldn't?
4. If this fails in production, what does the user see — and is it *inconclusive* or falsely *clean*?
5. Which of R1–R9 does this touch, and did I honour them?
6. Would a maintainer six months from now understand why, not just what?

If any answer is uncomfortable, that discomfort is the finding. Report it rather than smoothing it over.
