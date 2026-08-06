# ADR-003 — Audit Log Storage and Integrity

**Status:** **Ratified by Sai, 2026-08-05** (v2 — adds format versioning and `chain_id`)
**Date:** 2026-08-05
**Tier:** T3 (`docs/02_architecture/ENGINEERING.md` §1 — touches the evidence contract)
**Implements:** [ADR-002 §7](ADR-002-authorization-model.md) · **Related:** [ADR-001](ADR-001-security-sidecar-boundary.md)

---

## 1. Problem Statement

ADR-002 §7 requires an append-only audit record, written before and after every
privileged operation, with a failed write refusing the operation. It does not
say what the log *is* — where it lives, what format it takes, or what integrity
it offers.

Those are the decisions that are expensive to change once records exist.

## 2. Requirements

1. Append-only in practice, not merely by convention.
2. Detect corruption, truncation, and missing records.
3. Survive a crash: a record that gated an action must be durable before the
   action runs.
4. Never contain secrets, file contents, transcripts, or credentials.
5. Never leave the machine.
6. No SQLite (see §5).
7. Honest about what it does not protect against.

## 3. Options Considered

| Option | Assessment |
|---|---|
| **SQLite table** | Queryable, transactional. But SQLite has failed twice on this developer's machine on synced paths, and a database file is not append-only — an `UPDATE` is one statement away. Rejected. |
| **Plain append-only text log** | Simple, but silent corruption and truncation are undetectable. Rejected. |
| **JSON Lines + hash chain** | Append-only by construction, detects the failure modes that matter, no database, trivially auditable implementation. **Selected.** |
| **Signed records** | Stronger, but the signing key would live in the same process as the writer, so a local attacker holds both. Deferred to §8. |

## 4. Record Format

One JSON object per line, UTF-8, newline-terminated.

```json
{
  "format": "AUDITv1",
  "chain_id": "default",
  "sequence": 42,
  "timestamp": "2026-08-05T14:31:09.482913+00:00",
  "event": "intent",
  "caller": "ui",
  "capability": "sys.delete",
  "tier": "mutating",
  "egress": "none",
  "target_hash": "sha256:9f86d0…",
  "decision": "allowed",
  "reason": null,
  "confirmation_id": "kR3v…",
  "outcome": null,
  "previous_hash": "sha256:3b1f…",
  "record_hash": "sha256:c0e6…"
}
```

**Targets are hashed, never stored in clear.** A path is user data — an audit
trail that records every filename Saivio touched is itself a disclosure. The
hash supports "did this operation concern that file?" without the log becoming
an index of the user's disk.

**`confirmation_id` is the token *handle*, never the nonce** (ADR-002 §6). This
is why those two values were separated: a leaked audit log must not be a set of
forged confirmations.

## 5. Storage Location

`%LOCALAPPDATA%\Saivio\audit\` on Windows; the XDG data directory elsewhere.
**Never inside the repository, and never on a synced path.**

Two reasons, and the second is the important one:

- SQLite has already failed twice here on OneDrive paths, and while JSON Lines
  does not share SQLite's locking requirements, an append-only file that is
  `fsync`ed on every write is a poor fit for a sync client regardless.
- **An audit log on OneDrive leaves the machine by default.** It is a record of
  what the user did on their own computer, and syncing it to cloud storage
  contradicts VISION.md Principle 2 directly. This is not a performance concern;
  it is a privacy one.

## 6. Hashing and Canonical Serialisation

### 6.1 Hash domain

```
record_hash = SHA-256( format_tag || 0x00 || canonical_payload )
```

where `format_tag` is the ASCII bytes of the record's `format` field
(`AUDITv1` today) and `0x00` is an unambiguous separator, so that no choice of
tag and payload can be confused with another.

The tag is prepended so a future `AUDITv2` using SHA-512 or a different
encoding produces different digests for the same logical content, and both
versions can be verified by one reader. The cost now is eight bytes.

**`format` is also a field inside the hashed payload, not only in the hash
domain.** Two reasons, and the second is the security one:

- a verifier reading a record must know which rules to apply *before* it can
  check anything — a version that exists only in the hash domain is a version
  the reader has to guess;
- if `format` sat outside the payload, an attacker could rewrite `AUDITv2` to
  `AUDITv1` and force the verifier down a weaker path. Inside the payload, that
  edit breaks the record's own hash. Version fields are a classic downgrade
  vector precisely when they are treated as metadata rather than as content.

`chain_id` is inside the hashed payload for the same class of reason: a record
must not be movable between chains without detection.

### 6.2 Canonical payload

The payload is the record **excluding `record_hash`**, serialised canonically:

- keys in a fixed, declared order — not insertion order, not `sort_keys`, which
  would silently reorder if a key were renamed;
- UTF-8, no ASCII escaping;
- compact separators (`,` and `:`), no trailing whitespace;
- `null` rather than omission for absent fields, so a missing key and a null
  key cannot hash alike.

`previous_hash` **is inside** the hashed payload. If it were outside, records
could be reordered without breaking any hash.

The first record's `previous_hash` is a declared genesis constant, not null or
empty, so that "log begins here" is distinguishable from "log was truncated
from the front."

*Rationale.* Hashing whatever a serialiser happens to emit means a library
upgrade can silently invalidate every historical record. The canonical form is
declared here and pinned by test.

### 6.3 One serialiser, both directions

**Writer and verifier must call the same function to turn a record into bytes.**
Not two implementations agreed by review — one function, used by both.

Two independent code paths will eventually disagree, and the failure is
asymmetric in the worst way: the writer keeps producing records that only it
can verify, so the log looks healthy until something else reads it. A single
path cannot drift from itself; if it is wrong, every record is wrong the same
way and F1 catches it immediately.

This also makes F14 meaningful. A cross-platform check proves something only if
both sides ran identical serialisation logic — otherwise it tests two
implementations against each other rather than testing the format.

## 7. Durability and Concurrency

**Durability.** The guarantee holds only once `write()`, `flush()`, **and**
`fsync()` have each returned successfully — in that order. Execution may not
proceed until all three complete. Stating the sequence rather than "it is
persisted" keeps the requirement checkable and language-independent: a buffered
write that has not been synced is not a record, however much it looks like one
from inside the process.

The intent record is written, flushed, and synced before the operation
proceeds. Without that, a crash between write and execution leaves an
action that happened with no record of it — which is precisely the failure the
fail-closed rule exists to prevent. The cost is one sync per privileged
operation, which is acceptable at this volume.

**Concurrency.** Appends are serialised under a single lock. Each record's hash
depends on its predecessor, so two concurrent writers would produce a fork, not
a chain. Same discipline as `ConfirmationStore`.

**Write failure of any kind — disk full, permission denied, fsync error —
refuses the operation** for mutating capabilities (ADR-002 §7).

## 8. What This Does Not Protect Against

Stated plainly, because a mechanism people trust beyond its reach is worse than
none.

**A hash chain detects corruption and casual modification. It is not tamper
resistance.** An attacker who can write to the file can edit a record and
recompute every hash after it, and the result verifies cleanly. There is no
secret in the verification path.

That attacker is already out of scope by ADR-001 §6.2 — someone with local
write access as the user can also attach a debugger to the writing process, or
alter execution before a record is ever generated. The chain is not the weakest
link in that scenario.

**What it does give:** detection of truncation, of a deleted or missing record
(sequence gaps), of single-record corruption, and of a naive edit by someone who
did not know the chain existed. It is an integrity aid, and the verification is
simple enough to audit by reading it.

**Real tamper evidence needs trust anchored outside the process** — signed
checkpoints with a key the process cannot read, a remote witness, or OS-level
append-only storage. All three are deliberately out of scope, and two conflict
with local-first.

## 9. Reserved Fields

`chain_id` defaults to `"default"` and is the only chain today. It is reserved
now so that splitting audit streams later — execution, security, policy,
network — does not require a format change. A verifier verifies one chain per
`chain_id`; sequence numbers and `previous_hash` are scoped to a chain.

Reserving it costs one short string per record. Adding it later would mean
every historical record predates the field, and the verifier would need a
special case for records that have no chain at all.

## 10. Future Extension Points

The record format is chosen so these can be layered on without changing it:

- periodic signed checkpoints over chain segments;
- anchoring checkpoint hashes to a remote witness (opt-in, enterprise);
- OS append-only file modes where available;
- exportable signed audit bundles;
- rotation, once volume warrants it — each segment carrying the previous
  segment's terminal hash so the chain survives rotation.

## 11. Decision Summary

Append-only JSON Lines, one record per line, in `%LOCALAPPDATA%` and never on a
synced path. `SHA-256(format_tag || 0x00 || canonical_payload)`, where the
payload includes `format`, `chain_id`, and `previous_hash`, and excludes
`record_hash`. Declared key order, sequence numbers for gap detection, a
genesis constant, `write` + `flush` + `fsync` before the gated operation
proceeds, serialised appends, and write failure refusing mutating operations.

Documented as an integrity aid that detects corruption and casual modification,
**not** as tamper resistance against an attacker with local write access.

---

## Change Log — v1 → v2

| # | Change | Origin |
|---|---|---|
| 1 | Hash domain now prefixed with a format tag, so future versions produce distinct digests and one verifier can read both | Sai |
| 2 | `format` carried as a record field *inside* the hashed payload — a version outside it is a downgrade vector | Sai's recommendation, hardened |
| 3 | `chain_id` reserved, defaulting to `"default"`, inside the hashed payload so records cannot be moved between chains | Sai |
| 4 | Durability stated as `write` → `flush` → `fsync`, each returning successfully, rather than "persisted" | Sai |

---

## Proposed Change Log — v2 → v3 (NOT RATIFIED)

Raised by finding N2, discovered while wiring the first capability whose targets
are real filesystem paths. **Awaiting Sai's ratification; the implementation is in
place because the defect is a live correctness bug, but this ADR remains at v2
until the row below is accepted.**

| # | Change | Origin |
|---|---|---|
| 5 | `target_hash` is defined as `sha256` over the **NFC-normalised UTF-8 encoding of the decoded target**, and the transport is specified as percent-encoded UTF-8 in `X-Saivio-Target`, decoded exactly once at the boundary | N2, found by Step 9 |

### Why this needed stating

§4 said `target_hash` hashes "the normalised target" without pinning what bytes
that meant, and the transport in front of it decoded header bytes as latin-1.
Since every byte sequence decodes as *something* in latin-1, a non-ASCII path
produced a valid-looking digest over the wrong bytes, silently. Measured:

```
sent (utf-8)      b'C:/Users/sai/\xe0\xb2\x95\xe0\xb2\xa8...'
decoded (latin-1) 'C:/Users/sai/à²\x95à²¨...'
round trips?      False
```

The integrity consequence is not that the log became readable — it never contains
the path (§4) — but that **the same file produced different target hashes
depending on how it was named**, so records about one file could not be
correlated. For a log whose purpose is answering "what was done to this file", a
target hash that is not stable per target defeats the format.

This is the reason a hashed field still needs its input encoding specified:
"hash the target" is not a specification, and §6.3's one-serialiser rule applies
to the target's bytes for exactly the same reason it applies to the record's.

### Scope of the change

* No change to the hash domain, the chain construction, or `FIELD_ORDER`.
* No change to any existing digest: every target previously recorded was ASCII,
  and ASCII is unchanged under both NFC and UTF-8.
* Verification is unaffected — it never recomputes `target_hash`, only the record
  hash over the payload containing it.

Consequently v2 logs remain valid and verifiable, which is why this is a
clarification-plus-transport row rather than a format version bump.

---

## Proposed Change Log — v3 → v4 (NOT RATIFIED)

Raised while implementing correlation identifiers (D1). **Nothing has been
implemented.** Unlike the v2 → v3 row, there is no live correctness bug forcing
the change, so the code stays as it is until this is accepted or rejected.

**Ordering note:** this proposal sits on top of v3, which is itself unratified.
If v3 is rejected the row below is unaffected — they touch different things
(`target_hash`'s input encoding versus `FIELD_ORDER`'s membership) — but the
version numbers would need renaming.

| # | Change | Origin |
|---|---|---|
| 6 | `correlation_id` added to the canonical payload, with the record's `format` tag selecting which `FIELD_ORDER` a verifier applies | Sai, raised from the D1 correlation work |

### What problem this solves

An audit record answers *what was done*. The journal answers *what happened
during this request*. Today the only join between them is the timestamp, which is
ambiguous under concurrency — two requests inside the same microsecond are
indistinguishable, and that is precisely the situation an investigator is in when
something has gone wrong at load.

`correlation_id` is already carried on `ExecutionContext` and already reaches the
journal, the response and the vendor. The audit log is the one place it stops.

### The cost, measured rather than assumed

The naive migration is "append the field to `FIELD_ORDER`". Executed against the
real `canonical_payload`, which requires every declared field to be present
(§6.2 — a missing key and a null key must not hash alike):

```
v1 digest, v1 verifier:  sha256:ef59b05d9a9d99...
old record, v2 verifier: ValueError: Audit record is missing required field(s): ['correlation_id']
```

So the consequence is **not** that historical digests change. It is that every
historical record becomes *unverifiable* — the verifier refuses it before
reaching a hash comparison. A log whose older half cannot be checked at all is a
worse outcome than one whose older half hashes differently, because the failure
is indistinguishable from tampering.

This is the same reasoning §9 used to reserve `chain_id` up front, now confirmed
by execution rather than inference.

### The migration this requires

`format` already lives *inside* the hashed payload (§6.1, v1 → v2 row 2)
specifically so that one verifier can read two formats and a tag cannot be
rewritten to force a weaker path. That mechanism is what makes this affordable:

1. Introduce `FORMAT_V2 = "AUDITv2"` alongside `FORMAT_V1`.
2. The verifier selects the field order from the record's own `format` tag —
   `AUDITv1` keeps the fifteen-field order, `AUDITv2` uses the sixteen-field one.
3. The writer emits `AUDITv2` from the cutover forward. Records before it are
   never rewritten.
4. The chain is unbroken across the boundary: `previous_hash` links a v2 record
   to a v1 record's hash exactly as before, because the link is a digest, not a
   format.

Cost: the verifier carries two field orders permanently, and a test must assert
that a chain containing both formats verifies end to end. That is the honest
price, and it is the price the format tag was added to make payable.

### Open questions for ratification

1. **Is a caller-influenceable value acceptable inside the hash chain?**
   **Resolved by Sai, 2026-08-06: yes, on the condition that it is treated purely
   as a tracing identifier.** The inbound `X-Correlation-ID` is UUID-validated and
   replaced when unusable, so the field is structurally constrained — but its
   *value* is the caller's choice, and two records can deliberately be given the
   same id. It therefore must never be used as:

   - a unique security identifier,
   - an audit identity,
   - an authorization token,
   - a primary or deduplication key in storage or analytics.

   If uniqueness is ever required, an internal immutable event ID is generated
   separately and is never caller-influenced. `sequence` already serves that role
   within a chain. This constraint is recorded in `execution/correlation.py`,
   where a future reader will look before using the value for something it cannot
   support.
2. **Should it be nullable?** Not every audit record originates from a gateway
   request; a startup or shutdown record has no correlation. `null` is honest for
   those and hashes distinctly from any id.
3. **Is v2 the right moment?** Bumping the format once, for several changes at
   once, is cheaper than bumping it twice. If any other field is likely within
   the next few months, they should land together.

Recommendation: accept the intent, defer the cutover until either a second
format-affecting change is identified or the first real investigation makes the
timestamp join actually painful. The mechanism is proven; spending the version
bump on one field now forecloses batching it later.
