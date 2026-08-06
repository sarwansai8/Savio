# CDR — `rdap.lookup`

**Status: DRAFT.** Ships standalone first (§10.3, decided). Sections 1–5 and 7 are settled by decisions already ratified.
Section 6 and §10 carry the open questions. Written before implementation so
Sprint 1 opens on framed decisions rather than a blank page.

---

## 1. Purpose
Who registered this domain, when, and with whom. Registration *age* is the
single most useful signal in phishing triage — a domain registered four days ago
that looks like a bank is a different object from one registered in 2004 — but
this capability reports the dates and lets the aggregator and the user judge.

Reusable infrastructure, not a `url.safety` helper: domain investigation, email
analysis and IOC work all need the same record.

## 2. Consumes
The target (a domain). No artifact dependency, so it runs in **stage 1**,
concurrent with `dns.resolve` and `url.reputation.domain`.

## 3. Produces
```
rdap.registered_at      rdap.expires_at      rdap.updated_at
rdap.registrar          rdap.nameservers     rdap.statuses
```

## 4. Evidence
Scalars: `registered_at`, `expires_at`, `updated_at`, `registrar`,
`nameserver_count`, `age_days`. Every key always present, `None` when the
registry did not supply it.

`age_days` is a **fact** — derived arithmetic on a date the registry asserted,
not a judgement. Any "suspiciously new" label is a separate, attributed,
*measured* classification and is **not** in scope here.

## 5. Assessment
**Facts only. No verdict key.** Same shape as `dns.resolve`; the aggregator
already handles a step that completes without an opinion.

## 6. External dependencies — 🟢 Green, with one open decision
No licence, no credential, no new runtime package. HTTPS, so it inherits the
whole transport stack (breaker, retry, metrics, timeouts) exactly as DoH did.

**The open decision is bootstrap.** RDAP has no single endpoint: the
authoritative server is per-TLD, published by IANA at
`https://data.iana.org/rdap/dns.json`. Three options:

| | Approach | Cost |
|---|---|---|
| A | Fetch bootstrap on each lookup | Two round trips per query; IANA becomes a hard dependency of every lookup |
| B | **Cache the bootstrap map, refresh on a policy** *(recommended)* | One extra file to age and refresh — and a stale map is the third outcome state again |
| C | Vendor a static TLD map into the repo | No network for bootstrap, but it silently rots and new TLDs simply fail |

B is recommended, and it makes the cache's **age itself evidence** — a lookup
served from a three-month-old map should say so, because a TLD that has since
moved registrars will resolve to the wrong server and answer confidently.

## 7. Security
- **Scoping:** reuse `dns_resolve.resolvable()` — the same internal-hostname leak
  applies. Asking a public RDAP server about `payroll.corp` tells its operator
  that host exists.
- **Hostile response:** registrar names, statuses and nameservers are all
  attacker-chosen for a domain the attacker owns. Length-cap, count-cap, refuse
  control characters — same treatment as DNS TXT records.
- **Dates:** a registry can return a malformed or absurd date. Parse strictly and
  return `None` on failure; never let a bad date become a negative `age_days`.
- **R8:** no registrar string, no domain, no response body reaches telemetry.

## 8. Operational
Bootstrap cache refresh policy (weekly is the likely answer, but see §10 — it is
a tuned constant and gets measured against IANA's actual publication cadence, not
guessed). Cache lives beside other state, never on a synced path (R9).

Failure modes: IANA unreachable at first use with no cache (→ `UNAVAILABLE`,
never a silent empty result); TLD absent from the map (→ `UNAVAILABLE` with a
category, not a guess at a server); registry returns HTML (→ not JSON, therefore
a failure, not "no registration data").

## 8b. What becomes stale?

| Value | Exposed as |
|---|---|
| IANA bootstrap map | `bootstrap_retrieved_at`, `bootstrap_age_days` |
| Last successful refresh | `bootstrap_last_refresh_at` |
| Map publication version | `bootstrap_version` (IANA publishes one; carry it verbatim) |

All facts. No `bootstrap_freshness: "stale"` label until a threshold has been
measured against IANA's real publication cadence — and when it exists it is
attributed to Saivio, not presented as registry data.

The failure this makes visible: a TLD that has moved registrars since the map
was cached resolves to the wrong server, which answers **confidently**. Nothing
fails, so R1 cannot see it. The age is the only signal a reader gets.

## 9. Tests
New: bootstrap-map parsing, TLD→server resolution, stale-cache reporting, strict
date parsing, hostile-string caps. Inherited: Provider Standard (unsafe-input
cases reuse the DNS internal-name list), CQS, workflow, timeline.

## 10. Open questions for Sai
1. **Bootstrap strategy — A, B or C?** Recommendation: B.
2. **Refresh cadence.** Not to be picked by feel. IANA's real publication
   frequency gets measured first ([[feedback-thresholds-need-measurement]]).
3. ~~Does `rdap.lookup` join `url.safety` immediately?~~ **Decided 2026-08-06
   (Sai): no — ship standalone, validate independently, integrate once evidence
   quality is proven.** RDAP adds context, not another opinion, so the flagship
   workflow gains little by taking it early and loses the ability to isolate a
   problem to one new capability.
