# Capability Decision Record — template

One page, written **before** implementation. Not an ADR: a CDR records how a
capability fits the frozen contracts, not a change to them. If answering these
questions requires changing `workflow/`, that is an ADR, and the burden of proof
is that the engine *cannot express* the capability.

Copy this file to `docs/02_architecture/CDR-<capability-id>.md`.

Keep it short. A section with no honest content should say "none" rather than be
padded — the tiered-rigour rule (ENGINEERING.md) exists because uniform formats
structurally induce filler.

---

## 1. Purpose
What question does this answer for a user? One sentence. If it only makes sense
inside one workflow, say so — reusable infrastructure and a helper are different
things, and the difference should be a decision, not an accident.

## 2. Consumes
Artifacts required, or "the target". Every consumed artifact must be produced by
a step **declared in the same workflow** — the engine will not find a producer.

## 3. Produces
Artifact names, structured. Names are the *concept*, not the vendor's mnemonic
(`dns.ipv4`, not `dns.a`).

## 4. Evidence
Scalars only — the CQS enforces this. Declared keys must exactly match what is
emitted, always, so a key that appears only sometimes needs a `None` default.

## 5. Assessment
**Facts, a provider verdict, or both?** A capability reporting facts has no
`verdict` key at all. One that reports an opinion uses the closed `Verdict`
vocabulary and attributes it to the provider. Saivio's own conclusions are never
called verdicts (provenance rule).

## 6. External dependencies
API, database, bootstrap data, licence, credentials, new runtime packages.
Classify: **Green** (start now) / **Yellow** (needs a credential — build the
interface and tests first) / **Red** (blocked on Sai).

## 7. Security
- **Scoping:** what input must be refused *before* the transport, and why. The
  Provider Standard requires unsafe-input cases; if none exist, the capability
  probably has no scoping and that is a finding.
- **Hostile response:** can a third party choose what comes back? Cap lengths and
  counts; refuse control characters rather than escaping them.
- **R8:** confirm no caller- or vendor-derived value reaches telemetry.

## 8. Operational
Refresh policy, staleness, failure modes. **The third outcome state applies here:**
a capability can fail, succeed with fresh evidence, or succeed with *stale*
evidence. R1 cannot catch the third — the step succeeds and is confidently
wrong — so any cached or downloaded data must carry its own age as a fact.

## 8b. What becomes stale?

> **Every capability must identify the timestamp that gives meaning to its answer.**

`dns.resolve` → the response TTL. `geoip` → the database build date.
`rdap.lookup` → the bootstrap map's retrieval time (routing) plus the registry's
own dates (content). Threat intel and file reputation → the vendor's
`last_analysis_date`. If a capability cannot name that timestamp, it does not yet
know what its answer means.

That framing beats "is it cached?" because it is grounded in the semantics of the
data rather than the shape of the transport.

List every value this capability depends on that was true when fetched and may
not be true now — cached data, downloaded databases, bootstrap maps, mirrored
lists — and for each, **how its age is exposed**.

"Nothing" is a valid and common answer: `file.hash` computes from the file in
front of it, and `dns.resolve` asks live every time. Saying so explicitly is the
point; a section that always has content invites filler.

Where the answer is not "nothing", the age is a **fact** the capability reports.
Any "stale" *label* is a threshold, therefore a Saivio inference, therefore
attributed and measured — never a constant picked by feel.

### A live API is not the same as a live answer

The tempting shortcut is "we query it every time, so nothing goes stale." That
confuses the **transport** with the **answer**. The real question is whether the
answer is *computed now* or *looked up from something the provider computed
earlier*.

| Capability | Transport | Answer | Stale? |
|---|---|---|---|
| `dns.resolve` | live | authoritative now, carries a TTL | no |
| `rdap.lookup` | live | registration dates — facts that do not decay | no (but its *bootstrap map* does) |
| `geoip` | local file | a snapshot someone shipped | **yes** |
| **threat intelligence** | live | **the vendor's stored scan result** | **yes** |

Threat intel is the trap. VirusTotal answers instantly and returns a verdict from
an analysis that may be months old — a "clean" from a scan performed before the
sample was weaponised is the confidently-wrong case in its purest form. Querying
live moved the staleness from our cache into the vendor's database; it did not
remove it, and it is now age we do not control and will not see unless we ask.

So any provider exposing an analysis timestamp (`last_analysis_date` and its
equivalents) must carry it into evidence. A verdict without a date is an
assertion without a time, and R1 cannot help — the lookup succeeded.

### Carrying a timestamp is capability work; acting on it is not

Preserving the provider's date in evidence needs no engine change and should
happen from the first threat-intel capability onward:

```json
{"provider": "VirusTotal", "verdict": "clean",
 "last_analysis_date": "2025-11-03T12:14:00Z"}
```

Teaching the **aggregator** to downgrade on that date is different. A new reason
such as `only_stale_analysis_available` is a change to `aggregate.py`, which is
frozen — and it needs a threshold nobody has measured. So the sequencing is:

1. **Now:** capabilities carry the timestamps. Provenance is preserved, policy
   stays open, nothing in the engine moves.
2. **Later, with evidence:** if real investigations show stale verdicts causing
   wrong answers, that is production evidence, and it clears the bar the freeze
   sets. The threshold gets measured against how often vendors actually re-scan.

Doing step 2 first would be the freeze's first breach, made for a good reason —
which is exactly how freezes end.

## 9. Tests
Provider Standard, CQS, workflow, timeline. Plus anything specific to this
capability's failure modes. State which are new versus inherited.

## 10. Open questions
Anything that needs Sai's ruling before code. Better here than discovered
mid-implementation, where a design decision becomes an accident.
