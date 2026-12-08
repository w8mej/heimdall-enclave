# Feature Design & SRE Production Specification: Zero-PII OpenTelemetry Observability

* **Doc ID:** `DESIGN-ZERO-PII-OTEL-2026-012` (`FS-712`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..711`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** `ROADMAP.md` lists an OTLP exporter as future work; `FEATURE_PQC_MIGRATION_ROADMAP.md` names a "local 0600 monitoring socket" that **does not exist in code** (no metrics or Prometheus endpoint in `crates/*/src`, checked 2026-11-21). `scripts/aggregate-sli.py` is offline burn-rate aggregation only. Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Observability SRE, Privacy Engineering, Agent Runtime & IFC, Fleet Operations
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item 7.1 (rated **Nice**; owner selected for a spec).
* **Companion Specifications:** Journal Anchoring (`FS-709`), PROV-O Export (`FS-713`), ZK Compliance (`FS-705`), MDM Fleet (`FS-706`).

---

## Table of Contents

1. [Context, Motivation & Problem Statement](#1-context-motivation--problem-statement)
2. [Goals & Explicit Non-Goals](#2-goals--explicit-non-goals)
3. [Design](#3-design)
4. [Profile Behaviour](#4-profile-behaviour)
5. [Engineering Deep-Dive: Hard Problems](#5-engineering-deep-dive-hard-problems)
6. [Threat Model Delta & Standards Crosswalk](#6-threat-model-delta--standards-crosswalk)
7. [Production Readiness Review (PRR)](#7-production-readiness-review-prr)
8. [Formal Verification & Lean 4 Obligations](#8-formal-verification--lean-4-obligations)
9. [Acceptance Criteria & Test Plan](#9-acceptance-criteria--test-plan)
10. [Revision History](#10-revision-history)
11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

Fleet operators run OpenTelemetry. Without it, every SLO in this repository's specs (`FS-702 §7.1`, `FS-709 §7.1`, the deadline margins of `L2_BETA_ROADMAP` B7) is measured by hand from journals. The survey recommends the OpenTelemetry GenAI semantic conventions, which define attributes for prompts and completions (`gen_ai.prompt`, `gen_ai.completion`, message content events).

Those content attributes are **incompatible** with this project's core rule: no plaintext leaves custody's trust boundary, and receipts carry digests and factors only (`FS-703 §7.3`). Telemetry is also a classic side channel: high-cardinality attributes, exemplars and timing can reconstruct what logs carefully omit.

This specification defines telemetry that is useful to SREs and provably carries no secret- or PII-derived information beyond a declared, bounded leakage.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (OTLP-Compatible):** Export metrics and traces over OTLP (gRPC or HTTP/protobuf) to an operator-chosen collector.
* **G2 (Allowlist, Not Denylist):** Every exported attribute key is on a compiled-in allowlist with a declared value domain (§3.2). Unknown keys are dropped at the SDK boundary, before serialisation.
* **G3 (No Content, Ever):** No prompt, completion, tool argument, tool result, heap value, intent text, target name, SAS word or `d_JCS` is exportable. Model and tool identities are exported only as pinned identifiers from signed configuration.
* **G4 (Bounded Leakage):** Exported timing and counts are quantised (§3.4) so the information they carry about labelled data is bounded and accounted, in the same QIF framework the runtime uses.
* **G5 (Network Discipline):** Only `UID 702` sends telemetry off-host; other daemons write to a local, append-only UDS exporter.
* **G6 (Correlation With Anchors):** Spans carry the `FS-709` anchored journal head identity so a trace can be tied to tamper-evident evidence without carrying content.

### 2.2 Explicit Non-Goals

* **NG1:** GenAI content events. They are compiled out.
* **NG2:** Real-time user activity monitoring. This is service telemetry, not surveillance.
* **NG3:** Replacing journals. Journals remain the system of record.

### 2.3 Alternatives Considered & Rejected

| Candidate | Reason for Rejection |
|:---|:---|
| Full GenAI conventions with content redaction in the collector | Content leaves the host before redaction; one misconfigured collector leaks everything. |
| Unified Logging (`os_log`) only | Not exportable to fleet tooling without a separate shipper; no traces. |
| Prometheus pull endpoint | Requires a listener; `L3` forbids listeners and `L2` daemons other than `702` have no sockets. |

### 2.4 Dependencies & Invariant Deltas

| Item | Disposition |
|:---|:---|
| **Requires** | `tracing` instrumentation in all daemons; `UID 702` network principal; signed host config. |
| **New** | `telemetry_exporter` (in `UID 702`), local UDS ingest (`/var/run/enclave/telemetry.sock`, 0600, peer-UID checked), allowlist in `enclave-core::telemetry`. |
| **Amends `FS-706`** | Host config gains `telemetry { endpoint, protocol, profile_policy }`. |

---

## 3. Design

### 3.1 Pipeline

```text
daemon (tracing spans/metrics) ──► enclave-core::telemetry (allowlist filter + quantiser)
        ──► UDS framed records ──► UID 702 exporter ──► OTLP collector (mTLS)
```

The filter runs **in the emitting daemon**, so nothing outside the allowlist is ever serialised. The exporter in `UID 702` re-validates every record against the same allowlist (defence in depth) and batches.

### 3.2 Attribute allowlist (initial)

| Key | Value domain | Notes |
|:---|:---|:---|
| `service.name` | `{enclave-cas, enclave-custody, enclave-runner, enclave-ifc, enclave-zk}` | |
| `enclave.profile` | `{L1, L2, L3}` | |
| `enclave.action_class` | `{A1, A2, A3, A4}` | |
| `enclave.execution_class` | the five classes | |
| `enclave.model_id` | pinned TUF target name | never a path |
| `enclave.tool_id` | `server/tool` from the signed lock | never arguments |
| `enclave.outcome` | `{ok, refused, error, timeout, cancelled}` | |
| `enclave.reason` | stable reason codes (`[A-Z_]{1,64}`) | e.g. `PROMPT_RATE_LIMIT`; never `detail` text |
| `enclave.factors` | subset of `{SEP, TOUCH_ID, YUBIKEY_UP, OIDC}` | |
| `enclave.anchor_head` | BLAKE3-128 of the `FS-709` statement | correlation only |
| `gen_ai.operation.name` | `{generate, embed}` | GenAI convention, no content |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` | quantised integers (§3.4) | |

Reason **detail** strings (for example `site=revalidate:A2 before[...]` from `CUSTODY_METADATA_CHANGED`) are never exported; they can carry digests and times.

### 3.3 Metrics

| Metric | Type | Labels |
|:---|:---|:---|
| `enclave.ceremony.duration` | histogram (fixed buckets) | action_class, outcome |
| `enclave.ceremony.refusals` | counter | action_class, reason |
| `enclave.model.deadline_margin` | histogram | execution_class |
| `enclave.download.throughput` | histogram | profile |
| `enclave.anchor.age` | gauge (quantised) | profile |
| `enclave.daemon.phys_footprint` | gauge | service |

Exemplars are disabled. Histogram buckets are fixed at compile time.

### 3.4 Quantisation and leakage accounting

* Durations: rounded to the histogram bucket; spans carry bucket index, not raw nanoseconds, for any span whose input carries a label above `C1`.
* Token counts: rounded up to a power of two for `C3`+ turns.
* The leakage of an exported record about the underlying labelled data is bounded by $\log_2(\text{\#buckets})$ bits per record; per-turn telemetry bits are charged to the turn's QIF budget at a fixed price (`qif_mb_per_span`), so telemetry cannot become an unmetered channel.

### 3.5 Sampling

Head sampling at the exporter only (never content-dependent). Refusals and SEV-class reasons are always kept.

---

## 4. Profile Behaviour

| Profile | Export |
|:---|:---|
| `L1` | OTLP to the configured collector; full allowlist |
| `L2` | OTLP over mTLS to the enterprise collector; quantisation for `C3`+; spans with C4 inputs export metrics only |
| `L3` | **No direct export.** Aggregated metrics only, folded into `FS-705` cohort frames over OHTTP; no traces |

---

## 5. Engineering Deep-Dive: Hard Problems

* **Cardinality:** `tool_id` and `model_id` are bounded by the signed lock and TUF; `reason` by the compiled code list. No free-form label exists, so cardinality is a compile-time constant.
* **Side channels via timing:** a reveal's duration correlates with output length; quantisation and QIF charging bound it (§3.4).
* **Backpressure:** the UDS exporter drops oldest metrics (never blocks a daemon) and counts drops; journals remain complete.
* **Clock:** spans use the daemon's monotonic clock plus one wall-clock anchor per batch.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | STRIDE | Threat | Mitigation | Residual |
|:---|:---:|:---|:---|:---|
| `O-1` | I | Content leaks via telemetry attributes | Compiled allowlist, filter in emitter, re-check in exporter | Allowlist review errors |
| `O-2` | I | Timing/count side channel | Quantisation + QIF charge | Bounded bits per record |
| `O-3` | T | Compromised collector injects data | Collector is a sink; nothing reads back from it | — |
| `O-4` | D | Telemetry floods disk or network | Drop-oldest, fixed budgets | Lost metrics (journals intact) |

Standards: OpenTelemetry specification and GenAI semantic conventions (content attributes explicitly excluded); OTLP 1.x; W3C Trace Context.

---

## 7. Production Readiness Review (PRR)

| SLI | SLO |
|:---|:---|
| Export success (records delivered / produced) | ≥ 99% online |
| Non-allowlisted keys reaching the exporter | **0 (hard invariant)** |
| Daemon latency added by instrumentation, p99 | ≤ 50 µs per span |
| Exporter memory | ≤ 8 MiB within `UID 702` budget |

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `TraceNoninterference.lean` (register row 5) and `QifBound.lean` (row 14).

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-OTEL-01`** *Telemetry non-interference* | Exported records are a function of non-secret fields only | **Lean 4** | For two runs differing only in `C2`+ payloads with equal public projections, exported records are equal modulo quantised fields. |
| **`PROOF-OTEL-02`** *Allowlist closure* | Filter output ⊆ allowlist × declared domains | **Lean 4** | $\forall r,\ \mathrm{filter}(r) \in \mathrm{Allowed}$. |
| **`PROOF-OTEL-03`** *Leakage bound* | Per-turn telemetry leakage ≤ charged QIF | **Lean 4** (`QifBound`) | $\sum_{\text{spans}} \log_2|\mathrm{buckets}| \le \mathrm{charged}(\text{turn})$. |
| **`PROOF-OTEL-04`** *Rust/Lean filter agreement* | Differential (`FS-716`) | Lean-compiled oracle | Random records: Rust filter output equals Lean filter output. |

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | Fuzzed span attributes (random keys/values) never yield a non-allowlisted exported key |
| AC-2 | No exported record contains any byte sequence from a planted canary in prompts, tool args or outputs (canary scan, as `memory_scan.rs`) |
| AC-3 | `L3` emits no OTLP traffic (packet capture, `FS-715`) |
| AC-4 | QIF charge applied per span; turn refuses when telemetry would exceed budget |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: compiled attribute allowlist, emitter-side filtering, quantisation with QIF charging, `UID 702`-only export, `L3` cohort-only metrics. Notes the PQC roadmap's monitoring socket does not exist. Not implemented. |

## 11. Open Questions

1. **OQ-712-1:** Should `enclave.tool_id` be hashed at `L2` to hide which tools a fleet uses from the collector operator?
2. **OQ-712-2:** Correct `FEATURE_PQC_MIGRATION_ROADMAP.md`'s monitoring-socket claim now, or when this lands?
