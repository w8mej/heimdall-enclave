# Two-pass audit of the L1/L2/L3 Lean additions

Scope: documentation in [FEATURE_LEAN4_ADDITIONS.md](../FEATURE_LEAN4_ADDITIONS.md)
and its backlog/coverage/assurance links. This historical review audited the
implementation-ready proof backlog before code was added. No compiler or native
result is inferred from this documentation review. Coordinator `/root`
authors/fixes the document; reviewers are separately attributable below.
All LAT slices were PLANNED at that checkpoint. Six model subsets were later
implemented and compiled; their distinct implementation audits, actual results
and remaining objectives are in the
[implementation record](transport-lean-implementation.md).

Production baseline is `23c7cd83d67a9ddb86d09dcfce71530335d8dc2e`.
Integration `7892ba0df490861e4e9f140c30dcecae7bdfd333` changes only the
profile-floor test fixture's private path and diagnostic. No proof source changed.

## Pass 1 — source, profile and specification coverage

Reviewer `/root/transport`, independent of the documentation author.
Observed 20:42:12–20:44:58 UTC, 166 seconds. Read-only source/document review;
no native jobs or source edits. Reviewed cancellation/journal/IPC delivery,
keyring/sealed persistence, QUIC/OHTTP, L1 and existing model boundaries.

Findings and corrections are recorded below as they are reconciled. Pass 1
identified concrete check-to-journal and handler-to-FD-transfer schedules,
checkpoint commit-boundary qualifications, missing production OHTTP anchor,
Biscuit attenuation non-vacuity and L1 lifecycle/negative-path coverage.
The source races are proof/contract gaps; documenting them does not repair them.

| Finding | Final-document correction | Disposition |
|---|---|---|
| D1 final-check/journal/unsent-FD/platform races | LAT-01 names actual schedules, undefined universal fence boundary and bounded delivery-permit work | SOURCE/CONTRACT GAP retained; no prevention proof claimed |
| D2 state-ahead checkpoint crash | LAT-03 states checkpoint-relative theorem and partial-restoration counterexample | Stronger observed-state monotonicity OPEN |
| D3 actual OHTTP adapter | LAT-05 maps oblivious.rs, crypto ohttp.rs, pinned dependency and actual integration target | Corrected |
| D4 wrapping vs engineer offboarding, L1 unwrap | LAT-03/table distinguish wrapping floors, missing engineer policy and L1 rejection | Corrected; policy remains OPEN |
| D5 sealed-token non-vacuity | LAT-04 uses pre-seal construction, admitted sealed chains and positive parent-child witness | Corrected; full semantics PLANNED |
| D6 direct companions, empty payload | LAT-05 distinguishes direct closure vs recursive graph and empty-input refusal | Corrected; no nonexistent positive witness |
| D7 L1 lifecycle/TLS authority | LAT-05 adds named GC/TTL, dispatch/cache/manual tests, restricted entitlement exclusion and missing client-auth contract | Corrected; credential gap OPEN |
| D8 optional journal/process-local epochs | LAT-01 adds configured-journal premise, skipped-append behavior and boot identity | Corrected; no global counter claim |

Coordinator incorporated all eight findings. No production code was changed to
make a desired Lean statement true. These findings motivate the requested proof
implementation and explicit counterexamples, not a claim of source refinement.

## Pass 2 — independent adversarial reread after corrections

Reviewer `/root/release_startup`, independent of author and pass-1 reviewer.
Qualified documentation approval after corrections, observed20:49:14–20:51:47UTC,
153 seconds gross interleaved with broker-model editing/compilation; do not sum
these overlapping windows as separate labor. Reviewed the entire418-line feature
file at SHA256 `01f48135cd8b7113a87423546e9bbd555f432491374661aac7690121d2bf3bef`.
All eight D1–D8 corrections were verified against source, along with L1 factor/
namespace denial, L2 sealed/pre-seal semantics, L3 actual adapter, all14 relative
links and the ADR title/anchor. No new concrete documentation defect found.
Universal release, stronger observed-state monotonicity, crypto/native/hardware
and source refinement remain explicitly open. This is a documentation audit;
actual proof implementation and its audits have separate evidence.

## Mechanical review

Final relative-link/source-anchor/status checks are retained in
[`lean-doc-integrity.json`](../remediation/l2l3-20261112/lean-doc-integrity.json).
Git preservation is checked separately against committed blobs. The original
pass-2 document hash above remains historical; later status/link updates do not
claim a fresh semantic review of its full objectives. These are documentation
integrity checks, not behavioral or proof tests.
