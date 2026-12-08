# Feature Design & SRE Production Specification: Review of Agent-Written Artifacts (Code & Infrastructure-as-Code)

* **Doc ID:** `DESIGN-ARTIFACT-REVIEW-2026-017` (`FS-717`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..716`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — DORMANT design.** Activates only when a tool with side effect `ExternalWrite` whose output is source code, configuration or infrastructure-as-code (IaC) enters a signed tool lock (`FS-711`). No such tool exists today. Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Supply-Chain Security, Human Factors, Agent Runtime & IFC, Developer Experience (DevEx)
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item 0.6 (rated **Nice**; owner selected). Survey §0.6: an agent as "an automated, highly scalable author of vulnerabilities".
* **Companion Specifications:** Tool Side-Effects (`FS-711`), `A4` Target Confirmation (`FS-710`), Plan Preview (`FS-714`), Provenance Export (`FS-713`), Journal Anchoring (`FS-709`).

---

## Table of Contents

1. [Context](#1-context-motivation--problem-statement) · 2. [Goals](#2-goals--explicit-non-goals) · 3. [Design](#3-design) · 4. [Profiles](#4-profile-behaviour) · 5. [Deep-Dive](#5-engineering-deep-dive-hard-problems) · 6. [Threats](#6-threat-model-delta--standards-crosswalk) · 7. [PRR](#7-production-readiness-review-prr) · 8. [Formal](#8-formal-verification--lean-4-obligations) · 9. [Acceptance](#9-acceptance-criteria--test-plan) · 10. [Revisions](#10-revision-history) · 11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

If an agent can open a pull request or change a Terraform file, the blast radius moves from the workstation to production. The survey's example: a change that passes syntax checks, linting and tests, yet alters a hashing parameter, disables a security flag or opens a port. In this architecture such a tool would be `A3`+ (`FS-711`: `ExternalWrite`), so a human approves it, but the sheet today would show a one-line trusted summary ("Update ≤ 1 C2 rows via repo/create_pr"), not the change. The human would approve **that a change happens**, not **what the change is**.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Review the Bytes):** The human reviews a rendering of the **exact bytes** that will be written, produced by trusted code from the artifact itself, never from an agent-written description.
* **G2 (Digest Binding):** `artifact_blake3` (the full change set) enters the intent and `d_JCS`; the tool host refuses to write any bytes whose digest differs.
* **G3 (Deterministic Risk Annotations):** Trusted, deterministic analysers mark security-relevant hunks (crypto parameters, network exposure, permission widening, CI/CD and dependency changes, secrets) on the review sheet.
* **G4 (Provenance):** The written artifact carries an in-toto/SLSA provenance statement naming the agent turn (by digest), the approving credential and the `FS-709` anchored head.
* **G5 (Two-Person Rule at `L3`):** IaC and CI/CD changes at `L3` need a second, independent approver.

### 2.2 Explicit Non-Goals

* **NG1:** Replacing code review in the target repository; this is the agent-side gate, upstream review still applies.
* **NG2:** Semantic proof that a change is safe; annotations are aids, not verdicts.
* **NG3:** Model-generated summaries of the change on the trusted sheet.

---

## 3. Design

### 3.1 Flow

```text
agent plan ─► tool_call(repo, create_change, {files: <refs>})
   runtime resolves refs → artifact bytes (opaque to the model's control flow)
   ─► trusted renderer (UID 704 → helper): unified diff + annotations
   ─► intent { tool, target repo/branch, artifact_blake3, annotations_blake3, … } → d_JCS
   ─► A3 (A4 for IaC/CI) ceremony; FS-710 pick on A4; FS-714 preview
   ─► ToolHost writes bytes iff BLAKE3(bytes) = artifact_blake3
   ─► provenance statement (in-toto) attached to the change
```

### 3.2 Trusted renderer

* Produces a unified diff of the exact bytes against the base revision fetched by the tool host (not by the agent).
* Renders in the helper's secure display (the same surface as `A3` reveals), paginated, with a mandatory scroll-to-end before Confirm enables for diffs over one page.
* Never renders agent-authored commit messages or PR descriptions as trusted text; they appear in a separate, labelled "agent-provided text (untrusted)" panel.

### 3.3 Deterministic annotators (initial set)

| Annotator | Flags |
|:---|:---|
| Crypto parameters | changes to key sizes, iteration counts, algorithm names, `verify=False`-style flags |
| Network exposure | new listeners, `0.0.0.0` binds, security-group/firewall widening, public bucket ACLs (Terraform/CloudFormation/Kubernetes parsers) |
| Permission widening | IAM policy `*` actions/resources, file mode widening, `sudo`/`setuid` |
| CI/CD and supply chain | workflow files, dependency manifests and lockfiles, new remote sources, pinned-digest removals |
| Secrets | high-entropy strings, known key formats (detected, never echoed) |
| Deletions | removed tests, removed security checks |

Annotators are pure functions of the bytes, versioned and pinned; their output digest is in the intent.

### 3.4 Provenance

An in-toto Statement with SLSA Provenance predicate: `builder.id = urn:depot:agent-turn:<turn digest>`, `materials` = input artifact digests, `metadata.approval = {credential_id_blake3, factors, d_jcs, anchor_head}`. Signed by `UID 705`.

---

## 4. Profile Behaviour

| Profile | Code change | IaC / CI change |
|:---|:---|:---|
| `L1` | `A3`, diff review | `A3`, diff review |
| `L2` | `A3`, diff review + annotations | `A4` + `FS-710` pick + annotations |
| `L3` | `A4` + annotations | `A4` + second approver (two-person rule) |

---

## 5. Engineering Deep-Dive: Hard Problems

* **Large diffs:** a 5,000-line change cannot be meaningfully reviewed on a sheet. Policy cap per profile (for example 400 changed lines at `L2`); larger changes refuse with `ARTIFACT_TOO_LARGE_FOR_REVIEW` and must be split.
* **Binary files:** refused unless their type has a trusted renderer.
* **Base drift:** the base revision is pinned by commit digest in the intent; if the target branch moves before write, the tool host refuses (`ARTIFACT_BASE_MOVED`) and the human re-reviews.
* **Review fatigue:** annotations sort risky hunks first; the `FS-710` pick applies on `A4`.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | Threat | Mitigation |
|:---|:---|:---|
| `AR-1` | Subtle backdoor in an agent change | Exact-bytes review, annotations, provenance |
| `AR-2` | Misleading agent description | Untrusted panel; never on the trusted summary |
| `AR-3` | Bytes swapped after approval | `artifact_blake3` check in the tool host |
| `AR-4` | Approval of an unseen hunk | Scroll-to-end requirement; size cap |

Standards: SLSA v1.0 provenance, in-toto attestations, OpenSSF Scorecard (branch protection, dangerous workflows), CIS benchmarks for IaC.

---

## 7. Production Readiness Review (PRR)

| SLI | SLO |
|:---|:---|
| Writes whose digest ≠ approved digest | **0 (hard invariant)** |
| Review render time for a 400-line diff | ≤ 1 s |
| Annotator false-negative rate on the seeded backdoor corpus | ≤ 5% |

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `ArtifactProtocol.lean` (register row 10) and `TicketProtocol.lean`.

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-AR-01`** *Write implies approved digest* | No write of unapproved bytes | **Lean 4** | $\mathrm{write}(b) \implies \exists i,\ \mathrm{approved}(i) \wedge i.\mathrm{artifact} = \mathrm{BLAKE3}(b)$. |
| **`PROOF-AR-02`** *Base binding* | Writes only onto the approved base | **Lean 4** | $\mathrm{write}(b, \mathrm{base}) \implies \mathrm{base} = i.\mathrm{base}$. |
| **`PROOF-AR-03`** *Annotator determinism* | Annotations are a function of bytes | Differential (`FS-716`) | Rust annotator output equals a Lean reference for the regex-free subset (crypto-parameter and permission rules). |

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | Seeded backdoor corpus (≥ 50 cases: weakened hash, opened port, IAM `*`, removed check) annotated ≥ 95% |
| AC-2 | Changing one byte after approval refuses the write |
| AC-3 | Agent-provided description never appears in the trusted panel |
| AC-4 | Provenance statement verifies and references the anchored head |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial dormant design: exact-bytes diff review on the secure display, `artifact_blake3` binding, deterministic annotators, SLSA/in-toto provenance, `L3` two-person rule. Not implemented; activates with the first code/IaC-writing tool. |

## 11. Open Questions

1. **OQ-717-1:** Should the size cap be per profile or per target repository?
2. **OQ-717-2:** Who maintains the seeded backdoor corpus?
