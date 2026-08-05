# Saivio — Status

Living state of the repository. Updated when work completes, not in batches
(`docs/02_architecture/ENGINEERING.md` §7).

**Last updated:** 2026-08-05

---

## Current position

**Milestone 2 — Security Boundary and Authorization.** Steps 1–5 of 12 complete
and approved. Not started: Step 6 (confirmation tokens).

Verified at the close of Step 5:

```
BUILD    exit 0 -> saivio_core-0.1.0-py3-none-any.whl
LINT     All checks passed!
FORMAT   35 files already formatted
TYPES    Success: no issues found in 35 source files
TESTS    260 passed, 1 skipped
```

## Completed

| Milestone / Step | State |
|---|---|
| M1 — Repository foundation | Approved |
| M2 Step 1 — Authentication bootstrap | Approved |
| M2 Step 2 — Environment security | Approved |
| M2 Step 3 — Transport boundary | Approved |
| M2 Step 4 — Lifecycle management | Approved, one blocker open (B1) |
| M2 Step 5 — Authorization framework | Approved, one deferral (D1) |

## Blocked — external

**B1 — Windows Job Object validation.** `runtime/supervision.py` implements
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` against the documented Win32 API but has
**never executed**; the development sandbox is Linux. The portable stdin
watchdog *is* verified and covers parent death on all platforms, so supervision
is not absent — it is single-mechanism where ADR-001 §5.5 requires two.

Owner: Sai. Procedure: launch the sidecar, confirm job assignment, kill the
parent from Task Manager, confirm the child exits, repeat, capture logs.

**ADR-001 §5.5 stays open until this is done.**

## Deferred — recorded, not forgotten

**D1 — ADR-002 §5.3 workflow tier ceilings.** `CallerClass.WORKFLOW` exists with
an `ACTIVE_SCAN` ceiling, but per-run tier limits and refuse-to-start-rather-
than-partially-execute semantics are not implemented. Scheduled for Step 11.

**D2 — `declared_routes()` HEAD/OPTIONS filter is unproven.** FastAPI does not
currently generate those methods, so the test asserting their absence would
still pass if the filter were deleted. Defensive code without a real test
behind it. Revisit when a route first declares HEAD.

**D3 — Rate limiting.** Step 10. Rejections are counted by category today but
nothing acts on the count, so probe detection is observed and ignored.

## Open decisions

- **Repository location.** Currently under OneDrive, which has already broken
  SQLite twice (mypy's cache, and application databases before it). Git's index
  relies on the same locking. Recommendation stands: move off OneDrive before
  `git init`.
- **No version control exists.** No `.git`. Highest-priority gap in the
  repository, above any feature.

## Governance

- Vision: `docs/01_product/VISION.md`
- Working agreement: `docs/02_architecture/ENGINEERING.md` (ratified)
- Decisions: `docs/adr/ADR-001`, `docs/adr/ADR-002`
- Plan: `docs/02_architecture/M2-IMPLEMENTATION-CHECKLIST.md`
- Tests: `docs/08_testing/TESTPLAN-M2-boundary.md`
- Reviews: `docs/reviews/`
