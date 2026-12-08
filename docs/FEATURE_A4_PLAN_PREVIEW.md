# Feature Design & SRE Production Specification: `A4` Whole-Plan Preview

* **Doc ID:** `DESIGN-A4-PLAN-PREVIEW-2026-014` (`FS-714`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..713`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Builds on `IfcRequest::ExecuteTurnPlan` (`docs/plan-execution.md`), which already "checks every tool site in every AST branch before evaluating any statement" (`docs/TOOL_EXECUTION_CONTRACT.md`). Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Agent Runtime & IFC, Human Factors & Usable Security, Hardware Custody
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item 3.1 (rated **Nice**; owner selected). Survey residual risk: "subsequent steps mask malicious intent".
* **Companion Specifications:** `A4` Target Confirmation (`FS-710`, same sheet), Tool Side-Effects (`FS-711`), Agent IFC (`FS-704`), Hardware Custody (`FS-703`).

---

## Table of Contents

1. [Context](#1-context-motivation--problem-statement) · 2. [Goals](#2-goals--explicit-non-goals) · 3. [Design](#3-design) · 4. [Profiles](#4-profile-behaviour) · 5. [Deep-Dive](#5-engineering-deep-dive-hard-problems) · 6. [Threats](#6-threat-model-delta--standards-crosswalk) · 7. [PRR](#7-production-readiness-review-prr) · 8. [Formal](#8-formal-verification--lean-4-obligations) · 9. [Acceptance](#9-acceptance-criteria--test-plan) · 10. [Revisions](#10-revision-history) · 11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

A turn plan is a bounded Starlark program: `for` over `range(N ≤ 16)`, at most 64 tool calls, tool results as opaque refs (`docs/plan-execution.md`). The human sees one sheet per `A3`/`A4` call, showing **that call only**. A plan can sequence a benign-looking `A4` (for example "rotate key on namespace `models`") with later `A1`/`A2` calls that, combined, do something the human would refuse: read the rotated material's metadata and post it externally under the lease.

Static analysis already enumerates every tool site in every branch before execution starts, so the information needed to show the whole plan exists before the first dispatch. This spec puts it on the `A4` sheet and binds it into what the human signs.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Show the Rest):** The `A4` sheet lists every tool site in the plan (all branches), each with its action class, `FS-711` side effects, target and whether it already ran.
* **G2 (Bind the Plan):** The intent gains `plan_blake3 = BLAKE3(canonical plan AST ∥ initial bindings' digests)`; it enters `d_JCS`, so the human's signature covers the plan.
* **G3 (No Divergence After Approval):** After approval, the runtime dispatches only tool sites present in the approved plan; any attempt to dispatch a site not in the approved plan refuses (`PLAN_DIVERGED_FROM_APPROVAL`).
* **G4 (Bounded Display):** The preview fits the sheet; overflow is summarised by class and side effect, never silently truncated.

### 2.2 Explicit Non-Goals

* **NG1:** Showing tool **arguments** that derive from untrusted data (they may be attacker-chosen and misleading); only trusted fields (tool id, class, side effects, literal targets) appear.
* **NG2:** Preview on `A3` (owner scope: `A4` only).

---

## 3. Design

### 3.1 Preview construction (agent runtime, `UID 704`)

From the checked AST:

```text
PlanPreviewV1 = {
  "v": 1,
  "plan_blake3": <hex>,
  "sites": [ { "site_id": <AST node id>, "tool_id": "server/tool",
               "action_class": "A1".."A4", "side_effects": [...],
               "target": <literal namespace or "dynamic">,
               "max_multiplicity": <static upper bound from loop nesting>,
               "status": "done" | "this" | "pending" } ],
  "overflow": { "count": n, "by_class": {...}, "by_side_effect": {...} } | null
}
```

* `target` is shown only when it is a literal in the plan; a target computed from refs shows as `dynamic`, highlighted.
* `max_multiplicity` comes from the same structural cost the fuel checker uses (loop bodies multiply).
* The preview is computed once, before the first dispatch, and cached with the plan.

### 3.2 Sheet

Order: trusted summary of the `A4` call, then the preview table (up to 12 rows, highest risk first: class, then side-effect severity), then the `FS-710` target question. Rows with `ExternalWrite`, `Communication`, `Financial`, `Destructive` or a `dynamic` target are visually marked.

### 3.3 Enforcement

At each dispatch after an `A4` approval in the same turn, the runtime checks `site_id ∈ approved.sites` and `plan_blake3 = approved.plan_blake3`. The plan is immutable within a turn already; the check makes the approval's coverage explicit and testable.

---

## 4. Profile Behaviour

| `L1` | `L2` | `L3` |
|:---|:---|:---|
| Preview on `A4` | Preview on `A4` | Preview on `A4`; `dynamic` targets on `External*` sites refuse the plan before execution |

---

## 5. Engineering Deep-Dive: Hard Problems

* **Branches not taken:** all branches are shown; untaken branches are marked "may run". Showing only the taken path would let a plan hide its alternative.
* **Display budget:** 12 rows plus an overflow summary keeps the sheet readable; the full preview is available in the helper's "Details" view and in the journal (digests only).
* **Time budget:** reading the preview happens during the `FS-710` pick phase (30 s), before `t_start`.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | Threat | Mitigation | Residual |
|:---|:---|:---|:---|
| `PP-1` | Later low-class calls complete a harmful sequence | Whole-plan preview bound into `d_JCS` | Human misjudges the combination |
| `PP-2` | Plan changes after approval | `plan_blake3` check at every later dispatch | — |
| `PP-3` | Misleading argument text | Only trusted fields displayed | — |

Standards: NIST AI RMF (human oversight); survey §3 plan-then-execute pattern.

---

## 7. Production Readiness Review (PRR)

| SLI | SLO |
|:---|:---|
| Preview build time for a 64-site plan | ≤ 5 ms |
| `PLAN_DIVERGED_FROM_APPROVAL` in production | **0** (would indicate a runtime bug) |
| Sheets with overflow | tracked; UX review if > 5% |

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `PlanSafety.lean`, `SmallStepSemantics.lean` (register row 4).

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-PP-01`** *Preview completeness* | Every reachable tool site appears | **Lean 4** | $\forall$ executions $e$ of plan $P$, $\mathrm{sites}(e) \subseteq \mathrm{preview}(P).\mathrm{sites}$. |
| **`PROOF-PP-02`** *Multiplicity bound* | Executions never exceed `max_multiplicity` per site | **Lean 4** | Reuses "bounded-loop trace length equals structural cost". |
| **`PROOF-PP-03`** *Approval coverage* | Post-approval dispatch ⊆ approved sites | **Lean 4** | $\mathrm{dispatch}(s) \wedge \mathrm{approved}(P) \implies s \in \mathrm{preview}(P)$. |
| **`PROOF-PP-04`** *Rust/Lean agreement* | Differential (`FS-716`) | Lean oracle | Random plans in the accepted dialect: Rust preview = Lean preview. |

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | A plan with an `A4` and a later `ExternalWrite` shows both on the `A4` sheet |
| AC-2 | Untaken branches appear as "may run" |
| AC-3 | Mutating `plan_blake3` after approval refuses the next dispatch |
| AC-4 | Argument-derived text never appears on the sheet |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: static whole-plan preview on `A4` sheets, `plan_blake3` in `d_JCS`, post-approval coverage check. Not implemented. |

## 11. Open Questions

1. **OQ-714-1:** Should an `A4` approval cover later `A3` sites in the same plan, or must they still prompt? (Default: they still prompt.)
