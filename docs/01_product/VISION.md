# Saivio — Vision

**Status:** Standing north star. Constrains decisions; does not schedule them.
**Owner:** Sai
**Written:** 2026-08-05
**Supersedes:** nothing. Reconciled against ratified ADRs in `docs/reviews/REVIEW-2026-08-05.md`.

---

## 0. How to read this document

This is not a backlog. Nothing in here is committed work.

A vision document earns its place by **ruling things out**. When a feature proposal arrives, this document should be able to answer "does that belong in Saivio?" without a meeting. If it can only answer "yes, eventually, everything belongs" then it is decoration and should be deleted.

Scheduling lives in `EXECUTION_PLAN.md`. Reversible technical commitments live in `docs/adr/`. When this document and an ADR disagree, **the ADR wins** until a superseding ADR is argued and ratified (ADR-008). Aspiration does not outrank a ratified decision.

---

## 1. What Saivio is

Saivio is a **private, local-first AI operating layer** that lives on the user's computer and behaves like a trusted assistant rather than a tool.

It is not a chatbot. It is not a security dashboard. It is not a voice-command macro runner.

The nearest honest description: a competent colleague who happens to sit inside your machine, knows security cold, remembers what you were doing yesterday, and never phones anything home.

**The assistant is the product. Security is the differentiator. Voice is the interface.**

Those three clauses are ordered deliberately. Security is what makes Saivio worth choosing over a general assistant; it is not what Saivio *is*. Voice is how the user reaches the assistant; it is not the value. If a proposal improves security or voice but makes the assistant less capable or less trustworthy, it loses.

## 2. What Saivio is not

Stated explicitly, because each of these is a real gravitational pull:

- **Not a security product with a chat window bolted on.** If the roadmap starts reading like a SOC tool, the wedge has been lost.
- **Not a cloud service with a local skin.** Any design that requires a round trip to function is a design failure, not a tradeoff.
- **Not an autonomous agent that acts first and reports after.** Capability without a confirmation boundary is a liability the user did not ask to carry.
- **Not a command interface.** If the user has to remember phrasing, the natural-language layer has failed and should be fixed rather than documented.

## 3. Principles

These are ordered. When two conflict, the higher one wins.

1. **Fail closed.** Absence of evidence is never evidence of safety. An unreached source, a crashed sensor, and a timed-out lookup all produce *inconclusive* — never *clean*. This is enforced by test, not by intent.
2. **Privacy by construction, not by policy.** The correct answer to "what does Saivio send?" is "nothing, unless the user asked for a lookup that requires it, and it said so." Local inference is the default; the network is an explicit, disclosed step.
3. **The model explains, it never decides.** The LLM orchestrates, summarises, and translates into plain language. Verdicts come from evidence. Every claim carries `evidence_refs`. A confident model with no sources is the failure mode this principle exists to prevent.
4. **Capability is gated by consent, and consent is specific.** Per-sensor, per-risk-tier, expiring, revocable, and disclosed in words the user actually reads. Default deny. A capability that cannot be described honestly cannot be granted.
5. **Measure the threshold, never tune it by feel.** Any constant that decides something — wake-word sensitivity, confidence cutoffs, similarity thresholds — ships only after being plotted against real input from a real machine. A passing test suite is not evidence that a threshold is correct.
6. **The user is never surprised.** Mutating actions require confirmation at the moment of action, not blanket pre-approval. Saivio can be trusted with more over time; it starts by earning it.
7. **Modules are replaceable.** Voice, reasoning, security, control, and memory are separable. Any one should be swappable without a rewrite. If the STT engine choice leaks into the intent grammar, the boundary is wrong.
8. **Simplicity is a security property.** Every subsystem is attack surface. "Technically impressive" is not a justification.

## 4. The interaction model

Voice is primary. The target is conversation, not command:

> "Open VS Code."
> "Downloads lo unna latest PDF open chey."
> "Is this link safe?"
> "Continue yesterday's work."

Three things this demands, in order of difficulty:

- **Intent over keywords.** Incomplete sentences, follow-ups, pronouns referring to things three turns back.
- **Context as a first-class input.** Open apps, current project, clipboard, active document, recent cases. "Continue yesterday's work" is only answerable if Saivio already knows.
- **Multilingual and code-switched input** — English, Telugu, Hindi, and the natural mixing of them. This is the single largest unproven assumption in the vision. See §7.

Text remains a full peer, not a fallback. Voice is unusable in an open office, and a security verdict that can only be heard is a verdict that can't be forwarded.

## 5. Capability surface

Grouped by what each is *for*, not by what it touches. Inclusion here means "consistent with the vision" — **not** "approved," "scheduled," or "started."

**Understand** — conversation, memory, long-term context, reasoning, planning, retrieval over the user's own material, document and code comprehension, vision/OCR.

**Protect** — file and URL reputation, malware and phishing analysis, email analysis, CVE and installed-software audit, secret detection, USB and download monitoring, process and network observation, risk scoring, plain-English recommendations. Security is woven into the assistant, never a separate mode the user has to enter.

**Act** — application launch and window control, file operations, system settings, browser automation, developer workflows, office productivity. Every action carries a risk tier: read-only, active scan, or mutating. The tier determines the gate, and the gate is not optional.

**Automate** — scheduled monitors, recurring hygiene, auto-scan on download, daily summaries. Always visible, always interruptible, always revocable.

## 6. The decision framework

Before anything is proposed, it answers all eight. A "no" is not fatal, but it must be argued in writing.

1. Does this make the **assistant** better — not just the product bigger?
2. What does it send off the machine, and does the user know?
3. What is its risk tier, and what gate does that imply?
4. What is its failure mode, and does it fail closed?
5. Which module owns it, and does it leak across a boundary?
6. Can it be tested? Can its thresholds be measured against real input?
7. What is the simplest version that delivers most of the value?
8. What does it cost to maintain at 10 hours a week?

Question 8 is the one that gets skipped and shouldn't. This vision describes multiple person-years of product against a part-time build. The constraint is real and permanent, and it means **the vision's job is to say no often.**

## 7. Known unknowns

Honest list. Each is a measurement or a decision, not a task.

| Open item | Why it's unresolved | What settles it |
|---|---|---|
| Code-switched Telugu/Hindi STT | Whisper degrades sharply on intra-sentence code-switching; the intent grammar is English-verb-based | Measurement against Sai's own recorded speech, before any design |
| Wake word "Ev" | One syllable, embedded in *every/never/seven/whatever* | Ratified gate: ships only if false accepts < 1 per 24h on real ambient audio |
| TTS quality | SAPI voices rejected; Piper recommended, not chosen | Open decision |
| OS control beyond app launch | Ratified as deferred behind ADR + on-screen confirmation | Superseding ADR, if ever |
| Autonomy | Requires an approval-gate track record that does not yet exist | Evidence from real usage |
| Plugin system | Ships only when the WASM sandbox does | Sandbox delivery |

## 8. What "done" looks like

Not feature completeness — feature completeness is unreachable and chasing it is the failure mode.

Saivio is working when the user **stops evaluating it**. When a suspicious file arrives and they don't think about checking it, because it's already checked. When they ask a half-formed question and get the right answer. When they'd notice its absence more than its presence.

That is the bar. Every decision either moves toward it or is overhead.
