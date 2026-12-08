# Feature Design & SRE Production Specification: Provenance Export (W3C PROV-O)

* **Doc ID:** `DESIGN-PROV-O-EXPORT-2026-013` (`FS-713`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..712`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** The source graph exists: `ContextDag` (`crates/enclave-agent-runtime/src/context_dag.rs`, GAP-61), `provenance_dag_blake3` in envelopes, `provenance_parents` in receipts. Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Compliance Engineering, Agent Runtime & IFC, Privacy Engineering
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item 7.3 (rated **Nice**; owner selected).
* **Companion Specifications:** Agent IFC (`FS-704` §11.2 Context DAG), Journal Anchoring (`FS-709`), Observability (`FS-712`), Artifact Review (`FS-717`).

---

## Table of Contents

1. [Context](#1-context-motivation--problem-statement) · 2. [Goals](#2-goals--explicit-non-goals) · 3. [Design](#3-design) · 4. [Profiles](#4-profile-behaviour) · 5. [Deep-Dive](#5-engineering-deep-dive-hard-problems) · 6. [Threats](#6-threat-model-delta--standards-crosswalk) · 7. [PRR](#7-production-readiness-review-prr) · 8. [Formal](#8-formal-verification--lean-4-obligations) · 9. [Acceptance](#9-acceptance-criteria--test-plan) · 10. [Revisions](#10-revision-history) · 11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

The runtime already tracks fine-grained provenance: every heap value is an SSA handle with labels, and the `ContextDag` records parent edges and taint joins; Lean proves parent existence, order and taint bounds over arbitrary construction histories (register row 15). Compliance teams, however, consume provenance in standard vocabularies, and today they would need bespoke tooling to read the DAG. W3C PROV-O is the standard vocabulary for "this output was derived from these inputs by this activity, associated with this agent".

The export must preserve what the DAG proves and nothing more: **structure and digests, no content**.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1:** Export a turn's provenance as PROV-O in JSON-LD, structurally isomorphic to the `ContextDag` (no node or edge added or dropped).
* **G2:** Content-free: entities are identified by BLAKE3 digests and labels; no payload, prompt, argument or output text.
* **G3:** Human approvals appear as `prov:Agent` with qualified association to the approved activity, identified by credential-ID hash and factor set, never by name or e-mail.
* **G4:** Each export is signed by `UID 705` and references the `FS-709` anchored journal head covering the turn, so the bundle is verifiable against tamper-evident evidence.
* **G5:** Exports are produced on demand by an authorised auditor, never streamed.

### 2.2 Explicit Non-Goals

* **NG1:** Importing PROV from outside. The DAG stays authoritative.
* **NG2:** Cross-turn provenance graphs (turns are isolated by design).

### 2.3 Alternatives Considered & Rejected

| Candidate | Reason |
|:---|:---|
| SLSA provenance only | Covers build artifacts, not agent turns; used in `FS-717` for artifacts. |
| OpenLineage | Data-pipeline oriented; weaker agent/activity model. |
| Bespoke JSON | Already exists implicitly; the goal is interoperability. |

---

## 3. Design

### 3.1 Mapping

| `ContextDag` / runtime concept | PROV-O |
|:---|:---|
| Value handle `$v_i` (payload digest, labels) | `prov:Entity` with `enclave:blake3`, `enclave:conf`, `enclave:integ` |
| Tool call (server/tool, class) | `prov:Activity` with `enclave:toolId`, `enclave:actionClass` |
| Model generation | `prov:Activity` with `enclave:modelId`, `enclave:executionClass` |
| Parent edge $p \to c$ | `c prov:wasDerivedFrom p` |
| Tool output | `out prov:wasGeneratedBy act`; inputs `act prov:used in` |
| Daemon | `prov:SoftwareAgent` with SPIFFE ID |
| Human approval (A2–A4) | `prov:Agent` (`enclave:credentialIdBlake3`), `prov:qualifiedAssociation` with `prov:hadRole enclave:Approver` and `enclave:factors`, `enclave:dJcs` |
| Declassification (`declassify_enum`) | `prov:Activity` typed `enclave:Declassify` with QIF charge |

### 3.2 Bundle

```json
{ "@context": ["https://www.w3.org/ns/prov.jsonld", {"enclave": "urn:depot:prov:v1#"}],
  "@id": "urn:depot:turn:<turn_id_blake3>",
  "enclave:anchorHead": "<FS-709 statement BLAKE3>",
  "@graph": [ … ],
  "enclave:signature": { "alg": "ed25519", "key": "<UID 705 key id>", "sig": "…" } }
```

Canonicalised with JCS before signing. `turn_id` is exported only as a digest.

### 3.3 Access

`mcp-enclave prov export --turn <digest>` requires an auditor capability (Biscuit, `FS-704`) and is itself journaled. `L3` exports stay on host unless moved by the operator through the existing compliance channel.

---

## 4. Profile Behaviour

| `L1` | `L2` | `L3` |
|:---|:---|:---|
| Export allowed to the local user | Auditor capability required | Auditor capability + on-host only; labels above `C2` exported as label class only (digest omitted) |

---

## 5. Engineering Deep-Dive: Hard Problems

* **Digest linkability:** a payload digest can confirm a guess of low-entropy content (dictionary attack on a short value). For `C3`+ entities, export a **keyed** digest (`BLAKE3-keyed`, per-export key held by the auditor) instead of the raw digest.
* **Graph size:** turns are bounded (64 calls, fuel limits), so graphs are bounded (≤ a few thousand nodes).
* **Partial turns:** cancelled turns export with `enclave:terminated` and the cancellation generation.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | Threat | Mitigation |
|:---|:---|:---|
| `P-1` | Content inference from digests | Keyed digests for `C3`+ |
| `P-2` | Forged export | `UID 705` signature + anchored head |
| `P-3` | Over-broad auditor access | Capability scoping per turn; journaled |

Standards: W3C PROV-O (2013), PROV-DM, JSON-LD 1.1, RFC 8785.

---

## 7. Production Readiness Review (PRR)

| SLI | SLO |
|:---|:---|
| Export structural equality with DAG (CI property test) | 100% |
| Export latency for a 64-call turn | ≤ 500 ms |
| Content canary hits in exports | **0** |

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `ContextDagProvenance.lean` and `DagProtocol.lean` (register row 15).

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-PROV-01`** *Isomorphism* | Export is a bijection on nodes and edges | **Lean 4** | $\mathrm{export}(G) = G'$ with $V' \cong V$, $E' \cong E$ under the §3.1 map. |
| **`PROOF-PROV-02`** *Acyclicity preserved* | `wasDerivedFrom` is acyclic | **Lean 4** | Follows from DAG order invariant (already proved) and `PROOF-PROV-01`. |
| **`PROOF-PROV-03`** *Label preservation* | Exported labels equal DAG labels; taint joins hold in the export | **Lean 4** | $\forall v,\ \mathrm{label}'(v) = \mathrm{label}(v)$. |
| **`PROOF-PROV-04`** *Content freedom* | Export is a function of digests, labels, IDs | **Lean 4** | Non-interference as `PROOF-OTEL-01`. |
| **`PROOF-PROV-05`** *Rust/Lean agreement* | Differential (`FS-716`) | Lean oracle | Random DAG histories: exported graphs equal. |

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | Exports validate against the PROV-O JSON-LD context (external validator) |
| AC-2 | Round trip: export → parse → rebuild DAG equals original structure |
| AC-3 | Planted canaries never appear |
| AC-4 | Signature and anchored-head check pass; a mutated export fails |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: content-free PROV-O JSON-LD export of the Context DAG, keyed digests for `C3`+, signed and anchored. Not implemented. |

## 11. Open Questions

1. **OQ-713-1:** Should approvals reference the `FS-710` `pick_digest`?
2. **OQ-713-2:** Keyed-digest key custody: per auditor or per export?
