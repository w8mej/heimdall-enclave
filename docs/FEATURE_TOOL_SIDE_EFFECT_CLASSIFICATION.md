# Feature Design & SRE Production Specification: Tool Side-Effect Classification & Risk-Class Audit

* **Doc ID:** `DESIGN-TOOL-SIDE-EFFECTS-2026-011` (`FS-711`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..710`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Must land **before** `A2` tool calls are routed through the session lease (`FS-704`; an open alpha limit, `docs/TRACK_C_LOCAL_CEREMONY.md` "What this is not"). Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Agent Runtime & IFC, Policy Engineering (Cedar), MCP Integration, Applied Security Research
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item 3.3 (rated **Need**): the survey's warning that a "read" API that writes is misclassified as low risk.
* **Companion Specifications:** Agent IFC (`FS-704`), Hardware Custody (`FS-703`), Agentic Frameworks Integration (`FS-708`), `A4` Plan Preview (`FS-714`), Artifact Review (`FS-717`).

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

Every MCP tool the agent can call is declared in the signed lock `enclave-mcp-lock.json` (`McpLockV1`, `crates/enclave-agent-runtime/src/registry.rs`). Each `ToolSpec` carries:

* `action_class` (`A1`..`A4`): what ceremony the call needs;
* `sink_clearance`, `output_conf`: the IFC labels;
* `mutates_root`: whether it touches TUF roots, `pf` or policy;
* `canonical_verb`, `slots`, `row_count_arg`, `max_rows`, `qif_mb_per_call`, `entity_key_fields`.

The lock also pins each server's `tools/list` response by `blake3(JCS(tools/list))`, so a server cannot silently add or change tools.

What the lock does **not** record is **what the tool actually does to the world**. `action_class` is assigned by the lock author. Nothing checks it against the tool's side effects, and the survey's central failure mode applies: a tool named `get_report` that also writes a cache, sends an email or charges an account, filed as `A1`, executes with no human in the loop.

Today the gap is bounded: no `A2` tool is routed through the session lease yet, and the curated alpha tool set is small. When `FS-704` routes `A2` tools through the 15-minute lease, a misclassified tool runs repeatedly with no prompt at all. This specification closes the gap before that happens.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Declared Side Effects):** Every tool in the lock declares a side-effect set from a closed vocabulary (§3.1). An undeclared tool is treated as maximal (default-conservative, as `ResolvedTool.annotated = false` already is for labels).
* **G2 (Class Floor):** A tool's `action_class` must be at least the floor its side effects imply (§3.2). The lock loader refuses a lock that violates the floor (`TOOL_CLASS_BELOW_SIDE_EFFECT_FLOOR`).
* **G3 (Lease Eligibility):** Only tools whose side effects are within `{None, LocalEphemeral}` may run under the `A2` lease without a prompt. Everything else prompts per call or needs `A3`+.
* **G4 (Cross-Check Server Hints):** MCP tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) from the pinned `tools/list` are compared with the declaration; any annotation **more dangerous** than the declaration refuses the lock load. Hints never *lower* a class.
* **G5 (Behavioural Evidence):** Each tool's declaration is backed by a recorded contract test against a recording fake of its server, showing the observed effects are a subset of the declared ones.
* **G6 (Two-Person Review):** Changing a tool's declaration or class requires two independent signers of the lock (the existing `k`-of-`n` signing, `ADR-013`).

### 2.2 Explicit Non-Goals

* **NG1:** Proving a remote server's behaviour. A server can lie; we bound what a lie can do (labels, egress, ceremony), and we test what we can observe.
* **NG2:** Automatic classification from tool descriptions by a model. Model output never sets security policy.
* **NG3:** Replacing Cedar policy. Side effects feed Cedar facts; Cedar remains the decision point.

### 2.3 Alternatives Considered & Rejected

| Candidate | Reason for Rejection |
|:---|:---|
| **Trust MCP annotations alone** | Annotations are untrusted hints by the MCP specification's own text. |
| **Classify by HTTP verb / tool name** | Names lie (`get_` tools that write are the motivating case). |
| **Runtime sandbox observation of every call** | Remote servers' effects are not observable locally; local observation covers only local tools (`ToolHost` Wasm modules), where it is used (§3.4). |
| **Everything `A3`** | Destroys the routine-productivity goal; operators would route around it. |

### 2.4 Dependencies & Invariant Deltas

| Item | Disposition |
|:---|:---|
| **Amends `McpLockV1` / `ToolSpec`** | Adds `side_effects: [SideEffect]` (required in lock `v: 2`), `idempotent: bool`, `reversible: bool`. `v: 1` locks load as "undeclared" (maximal). |
| **Amends Cedar schema** | `ToolResource` gains `side_effects` (set of enum) and `lease_eligible` (bool, derived, never authored). |
| **Amends `FS-704` lease routing** | Lease hit requires `lease_eligible = true`. |
| **New refusals** | `TOOL_CLASS_BELOW_SIDE_EFFECT_FLOOR`, `TOOL_ANNOTATION_CONFLICT`, `TOOL_SIDE_EFFECTS_UNDECLARED` (warning at `L1`, refusal at `L2`/`L3` for lease use). |

---

## 3. Design

### 3.1 Side-effect vocabulary (closed)

| `SideEffect` | Meaning | Examples |
|:---|:---|:---|
| `None` | Pure read of data the caller may already see; no state change anywhere | search an index, read a file the turn holds |
| `LocalEphemeral` | Writes local state that is discarded within the turn | scratch buffers inside `ToolHost` |
| `LocalPersistent` | Writes local state that outlives the turn | write a file, update a local cache |
| `ExternalRead` | Network read that **reveals the request to a third party** | web fetch, API query with arguments |
| `ExternalWrite` | Creates or changes state outside the host | create a ticket, post a message, open a PR |
| `Destructive` | Deletes or irreversibly overwrites state | drop a table, delete a branch |
| `Financial` | Moves money or incurs metered cost | payments, cloud resource creation |
| `IdentityOrPrivilege` | Changes who can do what | grant access, rotate a key, add a user |
| `Communication` | Sends to a human recipient | email, chat message |
| `RootMutation` | Touches TUF roots, `pf`, policy (today's `mutates_root`) | policy push |

`ExternalRead` is a side effect on purpose: a "read" with attacker-chosen arguments is an exfiltration channel (survey §0.2).

### 3.2 Class floor

$$\mathrm{floor}(S) = \max_{s \in S} f(s)$$

| `SideEffect` | `f(s)` | Lease-eligible |
|:---|:---:|:---:|
| `None`, `LocalEphemeral` | `A1` | yes |
| `LocalPersistent`, `ExternalRead` | `A2` | **no** (prompt per call) |
| `ExternalWrite`, `Communication` | `A3` | no |
| `Destructive`, `Financial`, `IdentityOrPrivilege` | `A4` | no |
| `RootMutation` | `A4` + org-root quorum | no |

Lock load: `action_class ≥ floor(side_effects)` or refuse. `lease_eligible = side_effects ⊆ {None, LocalEphemeral} ∧ action_class ≤ A2`.

### 3.3 Annotation cross-check

From the pinned `tools/list`:

| Annotation | Implied minimum |
|:---|:---|
| `readOnlyHint = false` | `side_effects` ⊄ `{None}` |
| `destructiveHint = true` | `Destructive ∈ side_effects` |
| `openWorldHint = true` | `ExternalRead` or `ExternalWrite ∈ side_effects` |
| `idempotentHint = false` | `idempotent = false` |

If an annotation implies more risk than declared, the lock load refuses `TOOL_ANNOTATION_CONFLICT`. If an annotation implies **less** risk, nothing changes (declaration wins, conservatively).

### 3.4 Behavioural contract tests

* **Remote tools:** a recording fake server (`crates/enclave-agent-runtime/tests/`) replays the tool's documented request/response and records every outbound request the tool's client library makes and every state change in the fake. Observed effects must be ⊆ declared.
* **Local `ToolHost` Wasm modules:** run under WASI with capability tracing; any capability beyond the declaration (file write, socket) fails the test.
* Test results are attached to the lock as `evidence_blake3` per tool; the signing tool refuses to sign a lock whose evidence is missing or stale (older than the tool's pin).

### 3.5 Audit of the current lock

A one-time audit (pre-implementation deliverable) lists every tool in every shipped lock with: current class, proposed side effects, floor, conflict, annotation values, and the reviewer pair. Output: `docs/remediation/tool-side-effects-audit-<date>/`.

---

## 4. Profile Behaviour

| Profile | Undeclared tool | Floor violation | Lease |
|:---|:---|:---|:---|
| `L1` | warning; treated as maximal for lease | refuse lock load | `A2` lease routing for eligible tools only |
| `L2` | refuse lease use; per-call prompt | refuse lock load | eligible tools only |
| `L3` | refuse lock load | refuse lock load | no lease routing for any `External*` tool, regardless of declaration |

---

## 5. Engineering Deep-Dive: Hard Problems

### 5.1 Challenge A: tools with argument-dependent effects

`run_query(sql)` is a read for `SELECT` and destructive for `DROP`. Rule: the declaration is the **union over all arguments**. Where finer control is wanted, split the tool into variants in the lock (`run_query_readonly`, guarded by the existing `SqlAstGuard` Lean-modelled checker) rather than letting arguments change the class at run time.

### 5.2 Challenge B: transitive effects

A tool that calls another service which writes inherits that write. Contract tests observe the first hop only; the declaration must cover documented downstream effects. Reviewers sign that they checked the server's documentation.

### 5.3 Challenge C: drift

A server update changes behaviour without changing `tools/list`. The `tools_list_blake3` pin catches schema changes, not behaviour. Mitigation: evidence expiry (re-run contract tests on every server version pin change) and the `FS-709` anchored journal of every call for after-the-fact review.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | STRIDE | Threat | Mitigation | Residual |
|:---|:---:|:---|:---|:---|
| `T-S1` | E | Writing tool filed as `A1` runs without a human | Class floor from declared side effects | Wrong declaration passing two reviewers and contract tests |
| `T-S2` | I | "Read" tool used as exfiltration channel | `ExternalRead` floor `A2`, never lease-eligible; egress via gateway only | Bits permitted per QIF budget |
| `T-S3` | T | Server annotations lowered to look safe | Hints can only raise | — |
| `T-S4` | E | Lease reused for a high-risk tool | `lease_eligible` derived, never authored | — |

| Standard | Relevance |
|:---|:---|
| OWASP Top 10 for LLM Applications (LLM06 Excessive Agency) | Over-privileged tools |
| MCP specification, tool annotations | Hint semantics (untrusted) |
| NIST AI RMF (GOVERN, MAP) | Risk taxonomy of exposed APIs |

---

## 7. Production Readiness Review (PRR)

| SLI | SLO | Action |
|:---|:---|:---|
| Tools with declared side effects in shipped locks | 100% at `L2`/`L3` | Block release |
| Lock loads refused for floor/annotation conflicts in production | 0 (caught in CI) | Investigate CI gap |
| Contract-test evidence age vs server pin | 0 stale | Block lock signing |
| Lease hits on non-eligible tools | **0 (hard invariant)** | SEV-1 |

FMEA: a refused lock load leaves the previous signed lock active (no partial load); a server whose annotations change refuses its new pin until the lock is re-reviewed.

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `proofs/lean4/Enclave/Lattice.lean`, `ConjunctiveAuth.lean` and `CedarSemantics.lean` (register row 6).

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-TSE-01`** *Floor monotonicity* | Adding a side effect never lowers the floor | **Lean 4** | $S \subseteq S' \implies \mathrm{floor}(S) \le \mathrm{floor}(S')$. |
| **`PROOF-TSE-02`** *Loaded-lock soundness* | Every loaded tool satisfies its floor | **Lean 4** | $\mathrm{load}(L) = \mathrm{ok} \implies \forall t \in L,\ t.\mathrm{class} \ge \mathrm{floor}(t.S)$. |
| **`PROOF-TSE-03`** *Lease safety* | A lease hit implies an eligible tool | **Lean 4** | $\mathrm{leaseHit}(c) \implies c.\mathrm{tool}.S \subseteq \{\mathrm{None}, \mathrm{LocalEphemeral}\}$. |
| **`PROOF-TSE-04`** *Hints only raise* | Annotation processing is monotone upward | **Lean 4** | $\mathrm{effective}(t, h) \ge \mathrm{declared}(t)$ for all hint sets $h$. |
| **`PROOF-TSE-05`** *Cedar correspondence* | The Cedar fact `lease_eligible` equals the Lean definition | **Lean 4** + Cedar symbolic compiler (reuse `CedarSemantics`) | Differential test over all side-effect subsets ($2^{10}$). |

Prerequisites: freeze the vocabulary (adding a member is a lock-version bump), freeze lock `v: 2` schema, publish the floor table as a signed host-config constant.

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion | Evidence |
|:---|:---|:---|
| AC-1 | A lock with a `Destructive` tool at `A2` refuses to load | Registry unit test |
| AC-2 | `readOnlyHint=false` on a tool declared `None` refuses | Registry unit test |
| AC-3 | Lease never covers an `ExternalRead` tool | Runtime test with lease active |
| AC-4 | All 2^10 side-effect subsets: Rust floor == Lean floor | Differential test |
| AC-5 | Audit of every currently shipped tool recorded | `docs/remediation/tool-side-effects-audit-*` |
| AC-6 | Contract-test evidence enforced at signing | Signing tool test |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: closed side-effect vocabulary, class floor, derived lease eligibility, MCP annotation cross-check (raise only), behavioural contract tests, two-person review. Not implemented. |

## 11. Open Questions

1. **OQ-711-1:** Should `ExternalRead` with only constant (non-agent-chosen) arguments be lease-eligible? It leaks no attacker-chosen bits.
2. **OQ-711-2:** Who are the default two reviewers for a fleet lock (security + tool owner)?
