# Feature Design & SRE Production Specification: `A4` Target Confirmation (Anti-Habituation Friction)

* **Doc ID:** `DESIGN-A4-TARGET-CONFIRM-2026-010` (`FS-710`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..709`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Gated on `L3` completion and `§8.2`. Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Human Factors & Usable Security, Endpoint Security Engineering, Applied Cryptography, Accessibility, Developer Experience (DevEx) SRE
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Target Hardware Baseline:** Apple Silicon `M1`+ with Touch ID, YubiKey 5 series (`L2`/`L3`), macOS 14.0+.
* **Origin:** Two-pass audit item 3.2 (rated **Need**), with field evidence: P2 on 2026-11-22 recorded two reflex approvals at a step instructing "press Cancel" (`docs/releases/track-c-l2-p2-2026-11-22/README.md`, cancel note; custody journal `REVEAL` with `YUBIKEY_UP` at 04:30:15 and 04:40:39).
* **Owner decision (2026-11-21):** **`A4` sheets require choosing the target shown in the intent before the sensor arms; `A3` keeps SAS words only.**
* **Companion Specifications:**
  * Hardware Custody & Chained Intent Signing (`FS-703`): [`FEATURE_HARDWARE_CUSTODY_PROFILES.md`](FEATURE_HARDWARE_CUSTODY_PROFILES.md) — ceremony order, 10 s cap, factor matrix
  * Agent IFC (`FS-704`): [`FEATURE_AGENT_IFC_AND_DELEGATION.md`](FEATURE_AGENT_IFC_AND_DELEGATION.md) — trusted intent summary (`synthesize_summary`)
  * `A4` Whole-Plan Preview (`FS-714`): [`FEATURE_A4_PLAN_PREVIEW.md`](FEATURE_A4_PLAN_PREVIEW.md) — shares the same sheet

---

## Table of Contents

1. [Context, Motivation & Problem Statement](#1-context-motivation--problem-statement)
2. [Goals & Explicit Non-Goals](#2-goals--explicit-non-goals)
3. [Design: the Two-Phase `A4` Ceremony](#3-design-the-two-phase-a4-ceremony)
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

`A4` is the highest action class: organization-scoped mutation, bulk `C4` release, namespace-key provisioning, rotation and backup migration (`FS-703`). Its ceremony is the strongest in the system: an OIDC sign-in bound to intent and nonce, then Touch ID signing `d_JCS ∥ nonce ∥ t_start`, then a YubiKey assertion whose `clientDataHash` binds the same intent and the Secure Enclave signature, all inside a 10 s chained window (`crates/enclave-custody-vaultd/src/ceremony.rs`).

Cryptography proves **the human's hardware approved this exact digest**. It cannot prove **the human read what they approved**. The sheet today shows the trusted summary from `IntentPayloadV1::localized_reason()` (`crates/enclave-custody-vaultd/src/intent.rs`):

```text
[A4] <tool> on <namespace> (<N> rows) | SAS: w-w-w-w
```

The SAS words let a careful human match the sheet to the requester. They do nothing against **habituation**: the motor pattern "finger on sensor, touch key" becomes automatic after repeated approvals. The human-factors literature calls this automation bias. This project observed it in its own hardware session: after eight approve-and-touch steps, the operator approved a sheet they were told to cancel, twice.

For `A3` (one-row reveal, scoped) the residual risk is acceptable with SAS words. For `A4` it is not: a single reflex approval can provision a namespace key or release a bulk `C4` set.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Read-Before-Arm):** On every `A4` sheet, the human must select the intent's target from $k = 4$ choices before Touch ID arms. A reflex sequence that never reads the sheet succeeds with probability at most $1/k$ per ceremony.
* **G2 (Refuse Before Factors):** A wrong pick refuses (`A4_TARGET_MISMATCH`) **before** Touch ID or the YubiKey is used, so a reflexive operator learns immediately and no factor is spent.
* **G3 (Cryptographic Binding):** The Secure Enclave signature covers the choice set and the picked index, so the journal proves which target the human confirmed.
* **G4 (Chain Budget Unchanged):** The pick happens before `t_start`. The 10 s Touch ID → YubiKey chain and its `HID_OWNER_DEADLINE` semantics stay exactly as today.
* **G5 (Trusted Choices):** Choices are generated by custody from signed configuration. Neither the agent, an MCP server, nor model output contributes any choice text.
* **G6 (Accessible):** Usable with VoiceOver and the keyboard, without any default selection that a single keypress could accept.

### 2.2 Explicit Non-Goals

* **NG1:** Friction on `A1`/`A2` (none) or `A3` (SAS words only, owner decision).
* **NG2:** Proving comprehension of the whole plan; that is `FS-714`.
* **NG3:** Defeating a coerced or malicious human. The control targets inattention, not intent.
* **NG4:** CAPTCHA-style puzzles. Friction must be about the action's real content.

### 2.3 Alternatives Considered & Rejected

| Candidate | Advantage | Reason for Rejection |
|:---|:---|:---|
| **Arming delay (e.g. 1.5 s)** | Trivial to build | Waiting is not reading; habituated users wait out delays reflexively. |
| **Type the target name** | Strongest evidence of reading | Too slow for the 60 s A4 sign-in budget plus pick; error-prone for long namespace names; bad accessibility. Kept as an `L3` option (§4.3). |
| **Choose target on `A3` too** | Uniform | Owner decision: `A3` volume is higher and its blast radius smaller; friction there would erode tolerance for `A4` friction. |
| **Randomised button position only** | Cheap | Defeats a fixed click position, not a non-reading user, who simply looks for "Approve". |
| **Semantic question ("which bucket becomes public?")** | Survey's pattern | Requires a per-tool question generator; target selection is the general case that covers every `A4`. |

### 2.4 Dependencies & Invariant Deltas

| Item | Disposition |
|:---|:---|
| **Requires** | `FS-703` chained ceremony; the pinned intent helper (`helpers/enclaveintent`, `IntentSheet.swift`); custody CSPRNG; signed host config and tool lock as choice sources. |
| **Amends `FS-703` ceremony order (A4 only)** | OIDC sign-in → **target pick** → `t_start` → Touch ID → YubiKey. |
| **Amends helper protocol** | New request `PickTarget` and response `TargetPicked` (§3.3); Touch ID prompt gains `pick_digest`. |
| **Amends the SEP-signed message** | `d_JCS ∥ nonce ∥ t_start ∥ pick_digest` for `A4` (unchanged for `A2`/`A3`). |
| **New refusals** | `A4_TARGET_MISMATCH`, `A4_PICK_TIMEOUT`, `A4_CHOICES_UNAVAILABLE`, `A4_PICK_LOCKOUT`. |

---

## 3. Design: the Two-Phase `A4` Ceremony

### 3.1 What counts as the "target"

The target descriptor is the most consequential identifying field of the intent, taken from the trusted summary fields (never from free text):

| `A4` kind | Target descriptor | Source field |
|:---|:---|:---|
| Tool action on a namespace | namespace | `IntentPayloadV1.target_namespace` |
| Bulk `C4` release | data class and row bound, e.g. `C4 · 2 rows` | `data_class`, `row_count_bound` |
| Namespace key provisioning / rotation / backup migration | namespace and operation, e.g. `models · provision` | `NamespaceCustodyOperation` |
| Organization-root mutation | root kind and target, e.g. `pf anchor · com.enterprise.cas.swarm` | `is_org_root_mutation()` inputs |

### 3.2 Choice set generation (custody, `UID 703`)

```text
TargetChoicesV1 = {
  "v": 1,
  "kind": "namespace" | "bulk" | "namespace_op" | "org_root",
  "choices": [c0, c1, c2, c3],        // display strings, ≤ 64 chars each
  "challenge_nonce": <32 bytes>
}
correct_index ∈ {0..3}                 // kept in custody, never sent
```

Algorithm:

1. Candidate distractors come from **signed** sources of the same kind: namespaces in the tool lock (`enclave-mcp-lock.json`) and host config; the other bulk row bounds the policy permits; the other namespace operations; other root kinds. Recently used targets of the same kind are preferred (they are the realistic confusions).
2. Remove any candidate whose **confusable skeleton** (Unicode UTS #39 skeleton, then case-fold, NFKC) equals the target's or another chosen distractor's. Distractors must be *different*, not *lookalike*; lookalikes would make the control a trick.
3. Pick 3 distractors uniformly from the remaining candidates using custody's CSPRNG. If fewer than 3 remain, fill from a pinned per-kind decoy list in the signed host config (`a4_decoys`). If still fewer than 3: refuse `A4_CHOICES_UNAVAILABLE` (fail closed, operator must add decoys; never reduce $k$).
4. Place the target at a uniformly random index.

### 3.3 Protocol

```text
custody ──PickTarget{d_jcs, summary, choices, challenge_nonce, deadline}──▶ helper
helper  ── shows sheet: trusted summary + 4 choices, no default ──▶ human
human   ── selects one choice, presses "Confirm target" ──▶ helper
helper  ──TargetPicked{picked_index, challenge_nonce}──▶ custody
custody: picked_index == correct_index ?  no → A4_TARGET_MISMATCH (refuse; no factor used)
                                           yes → t_start := now; pick_digest := SHA-256(
                                                   "depot-A4-Pick-v1" ∥ d_jcs ∥ challenge_nonce
                                                   ∥ JCS(choices) ∥ picked_index)
custody ──BiometricPrompt{…, pick_digest}──▶ helper → Touch ID signs d_jcs ∥ nonce ∥ t_start ∥ pick_digest
custody ──GetAssertion(clientDataHash = SHA-256(d_jcs ∥ σ_SEP ∥ t_start))──▶ YubiKey
```

Properties:

* The helper never learns `correct_index`. It renders and reports; custody decides.
* Phase 1 has its own budget, `PICK_BUDGET = 30 s` from sheet display. The 10 s chain starts only at `t_start` (G4). For `A4` the total human budget becomes: 60 s sign-in, then ≤ 30 s pick, then 10 s chain.
* The pick is journaled (`A4_TARGET_CONFIRMED` with `pick_digest`, or `A4_TARGET_MISMATCH` with the picked and correct *indices*, never strings) and covered by the SEP signature, so the approval record proves what was confirmed.

### 3.4 Sheet layout (helper, `IntentSheet.swift`)

```text
┌──────────────────────────────────────────────────────────────┐
│  [A4] Provision namespace key            SAS: lamp-ocean-…   │
│  Requested by: development model run (turn c0a8…)            │
│                                                              │
│  Which target does this request act on?                      │
│   ○ models · provision        ○ billing · provision          │
│   ○ models · rotate           ○ analytics · provision        │
│                                                              │
│  [ Cancel ]                [ Confirm target ] (disabled)     │
└──────────────────────────────────────────────────────────────┘
```

* No radio button is pre-selected; **Confirm target** stays disabled until a choice is made; Return and Space do nothing until then; there is no default button.
* Choice order and the two-column layout are fixed per ceremony from custody's order, so position carries no information.
* After a correct pick the sheet transitions to the existing Touch ID view; after a wrong pick it shows "That was not the target. Nothing was approved." and closes.
* VoiceOver reads the summary, then each choice; keyboard users tab to a choice and press Space, then tab to Confirm.

### 3.5 Lockout

Two `A4_TARGET_MISMATCH` refusals within 10 minutes set `A4_PICK_LOCKOUT` for 10 minutes (custody state, survives helper restart). This reuses the prompt cooldown machinery and costs no new state class. A mismatch also counts against the existing 3-per-60 s A3/A4 prompt limit.

---

## 4. Profile Behaviour

| Profile | Behaviour |
|:---|:---|
| `L1` | `A4` is OIDC step-up plus Touch ID (no key at `L1`); target pick applies identically, before Touch ID. |
| `L2` | As §3. |
| `L3` | As §3, plus optional signed host-config flag `a4_confirm_mode = "type"`: the human types the first 6 characters of the target instead of choosing. PIN entry already exists at `L3`, so typing does not add a new modality. |

---

## 5. Engineering Deep-Dive: Hard Problems

### 5.1 Challenge A: distractors that are realistic but fair

Too-easy distractors (obviously fake names) teach the user to pick "the real-looking one" without reading the intent. Too-hard distractors (lookalikes) punish honest users. Rule: same kind, drawn from real configuration, skeleton-distinct (§3.2 step 2). Evaluation (§9) measures both false-refusal rate for attentive users and success rate for simulated reflex users.

### 5.2 Challenge B: single-namespace deployments

A fleet with one namespace has no real distractors. The decoy list (`a4_decoys`) supplies stable, plausible decoys per kind. A compromised config cannot inject the *target*: decoys are never eligible as targets (custody refuses any intent whose target is in `a4_decoys`).

### 5.3 Challenge C: time budget

Adding a 30 s pick phase could push a full `A4` past users' patience. Measured in P2: sign-in ≈ 10–20 s, chain ≈ 3–5 s. The pick adds ≈ 3–6 s for an attentive user. The 30 s cap bounds the worst case; `A4_PICK_TIMEOUT` refuses with no factor used.

### 5.4 Challenge D: a compromised helper

The helper is in the TCB for display (pinned cdhash, reciprocal peer checks). A compromised helper could auto-submit a pick, but it does not know `correct_index`, so it succeeds with probability $1/4$, and every attempt is journaled and rate-limited. A compromised helper can already misrender intents today; this feature does not widen that.

### 5.5 Challenge E: interaction with `FS-714` plan preview

On `A4` turns from `ExecuteTurnPlan`, the sheet also lists the plan's other tool calls (`FS-714`). Order on the sheet: summary, plan preview, target question. The pick question always concerns the `A4` call itself.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | STRIDE | Threat | Mitigation | Residual |
|:---|:---:|:---|:---|:---|
| `H-A1` | E | Habituated operator approves an `A4` without reading | Read-before-arm target pick | $1/4$ per attempt; lockout after 2 misses |
| `H-A2` | T | Agent or MCP server influences choice text to make the wrong target look right | Choices only from signed config; skeleton-distinct | Signed config compromise (root quorum) |
| `H-A3` | S | Compromised helper auto-confirms | Helper never learns the answer; journaled; rate-limited | $1/4$ guess, then lockout |
| `H-A4` | D | Missing distractors block `A4` | Pinned decoys; explicit refusal | Configuration toil |
| `H-A5` | R | Human later denies having confirmed the target | `pick_digest` in the SEP-signed message and journal | None |

| Standard / source | Relevance |
|:---|:---|
| NIST AI RMF 1.0 (MAP/MANAGE human oversight) | Human-in-the-loop effectiveness |
| NIST SP 800-63B §5.1 (authenticator intent) | Explicit user intent at authentication |
| Unicode UTS #39 | Confusable skeletons |
| WCAG 2.2 (2.1.1 keyboard, 4.1.2 name/role/value) | Accessibility of the sheet |
| Parasuraman & Riley (1997), "Humans and Automation" | Automation bias and complacency |

---

## 7. Production Readiness Review (PRR)

### 7.1 SLIs & SLOs

| SLI | Measurement | SLO | Action |
|:---|:---|:---|:---|
| **Attentive false-refusal rate** | `A4_TARGET_MISMATCH` followed by a successful retry within 2 min, per 100 `A4` | ≤ 2% | Review distractor quality per kind |
| **Pick latency** | sheet shown → confirm, p95 | ≤ 8 s | UX review if exceeded |
| **Pick timeouts** | `A4_PICK_TIMEOUT` per 100 `A4` | ≤ 1% | UX review |
| **Lockouts** | `A4_PICK_LOCKOUT` per week per fleet | tracked, no SLO | Security review of clusters (possible attack) |
| **Choice availability** | `A4_CHOICES_UNAVAILABLE` | 0 in steady state | Add decoys |

### 7.2 FMEA

| Failure | Effect | Mitigation |
|:---|:---|:---|
| Helper crash during pick | Ceremony refuses; no factor used | Standard helper restart; retry |
| Custody RNG failure | Cannot place target | Fail closed (`A4_CHOICES_UNAVAILABLE`) |
| Localisation truncates choices | Ambiguous display | 64-char cap with middle ellipsis; skeleton check on displayed strings |
| Operator blocked by lockout during an incident | `A4` delayed 10 min | Break-glass is not offered; incidents use `k`-of-`n` root mutation paths |

### 7.3 Rollout

Shadow mode (generate and journal choice sets, show nothing) → opt-in per fleet → default at `L2`/`L3`. Human-factors drill in each physical session (§9) before default-on.

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `proofs/lean4/Enclave/HardwareCustody.lean` (register row 12: "ceremony order" open) and `CustodyProtocol.lean`.

### 8.1 Proof obligations

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-A4P-01`** *Release implies correct pick* | No `A4` release without a matching pick | **Lean 4** | $\mathrm{release}(i) \wedge i.\mathrm{class} = A4 \implies \exists p,\ \mathrm{picked}(i, p) \wedge p = \mathrm{correct}(i)$. |
| **`PROOF-A4P-02`** *Well-formed choice sets* | Exactly one target, $k = 4$, pairwise skeleton-distinct, decoys never targets | **Lean 4** | $|C| = 4 \wedge |\{c \in C : c = t\}| = 1 \wedge \forall c \ne c' \in C,\ \mathrm{skel}(c) \ne \mathrm{skel}(c')$. |
| **`PROOF-A4P-03`** *Reflex bound* | A pick strategy independent of the displayed choices succeeds with probability $1/4$ | **Lean 4** (finite probability, reuse `ProbabilisticQif.lean`) | For uniform target position and any choice-independent strategy $s$: $\Pr[s = \mathrm{correct}] = 1/4$. |
| **`PROOF-A4P-04`** *Ceremony ordering* | Pick precedes `t_start`; no factor before a verified pick; cancel anywhere refuses | **TLA+** (Apalache) | $\square(\mathrm{armed} \implies \mathrm{pickVerified})$, $\square(\mathrm{assertionSent} \implies \mathrm{armed} \wedge \mathrm{sepSigned})$, $\square(\mathrm{cancel} \implies \Diamond \mathrm{refused})$. |
| **`PROOF-A4P-05`** *Binding* | The SEP signature commits to choices and pick | **Lean 4** (`DpopBinding`-style) | `pick_digest` is injective in `(d_jcs, nonce, choices, index)` given SHA-256 collision resistance. |

### 8.2 Prerequisites

1. Freeze `TargetChoicesV1`, the `PickTarget`/`TargetPicked` messages and `pick_digest` domain string.
2. Fix the skeleton algorithm version (UTS #39 data version pinned).
3. Extend the helper self-test (`HelperProtocolSelfTest.swift`) with the new messages.

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion | Evidence |
|:---|:---|:---|
| AC-1 | A wrong pick refuses before Touch ID; no SEP signature, no CTAP traffic | Custody test with fake helper; HID transcript empty |
| AC-2 | Correct pick → existing chain unchanged, 10 s window intact | Chained-ceremony tests + P-session receipt |
| AC-3 | `pick_digest` appears in the SEP-signed message and journal | Custody test; journal schema test |
| AC-4 | Choice sets never contain agent/MCP/model-derived text | Property test over random intents with adversarial fields |
| AC-5 | Lookalike distractors are never produced | Property test with confusable corpora |
| AC-6 | Lockout after 2 misses in 10 min, survives helper restart | Custody test |
| AC-7 | **Human-factors drill (physical session):** 10 seeded `A4` trials with a mismatched instruction; reflex success ≤ 30% for a habituated operator, attentive success ≥ 95% | Session receipt with per-trial outcomes |
| AC-8 | VoiceOver and keyboard-only completion | Accessibility test script |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: two-phase `A4` ceremony with custody-generated target choices ($k = 4$), refusal before factors, `pick_digest` bound into the SEP signature, lockout; `A3` unchanged (owner decision). Not implemented. |

## 11. Open Questions

1. **OQ-710-1:** Should `A4_TARGET_MISMATCH` notify the fleet security channel (possible attack) or only journal?
2. **OQ-710-2:** Should `k` grow at `L3` (e.g. 6) instead of the typed mode?
3. **OQ-710-3:** Are recently-used targets an acceptable distractor source given they reveal recent activity on the sheet to shoulder-surfers?
