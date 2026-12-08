# Feature Design & SRE Production Specification: Journal Transparency Anchoring (`L2` / `L3`)

* **Doc ID:** `DESIGN-JOURNAL-ANCHOR-2026-009` (`FS-709`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..708`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Implementation is gated on `L3` completion and on the `§8.2` prerequisites. No statement here describes current behaviour unless it cites code. Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Applied Cryptography, Transparency & Supply-Chain Engineering, Endpoint Security Engineering, Privacy Engineering, Developer Experience (DevEx) SRE
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Target Hardware Baseline:** Apple Silicon `M1` (8 GB unified memory, `arm64e`, macOS 14.0+); publication path must fit inside the existing daemon resource envelope (`FS-702 §7.4`).
* **Origin:** Two-pass audit item 7.2 (rated **Need**); [Lean coverage register](../proofs/lean4/COVERAGE.md) row 9 ("trusted external anchor" open).
* **Owner decisions (2026-11-21):** a Sigstore/Rekor-style transparency log, **run privately by the enterprise by default, a public instance optional**; **required at `L2` and `L3`**, optional at `L1`; **must preserve airplane mode**; `L3` publishes **over OHTTP, folded into cohort-batched compliance frames**; when unreachable, heads **queue, then degrade** after a profile grace window.
* **Companion Specifications:**
  * Silicon `EMTE` & ZK Compliance (`FS-705`): [`FEATURE_SILICON_EMTE_AND_ZK_COMPLIANCE.md`](FEATURE_SILICON_EMTE_AND_ZK_COMPLIANCE.md) — cohort ledger, compliance frames, `UID 705`
  * Swarm Distribution (`FS-702`): [`FEATURE_SWARM_SECURITY_PROFILES.md`](FEATURE_SWARM_SECURITY_PROFILES.md) — `UID 702` as the only network principal, TUF, OHTTP
  * Hardware Custody (`FS-703`): [`FEATURE_HARDWARE_CUSTODY_PROFILES.md`](FEATURE_HARDWARE_CUSTODY_PROFILES.md) — Secure Enclave keys, A3/A4 release gates, airplane test (`G3`)
  * MDM Fleet Distribution (`FS-706`): [`FEATURE_MDM_FLEET_DISTRIBUTION.md`](FEATURE_MDM_FLEET_DISTRIBUTION.md) — enrolment, verify-install
  * Telemetry (`FS-712`) and Provenance Export (`FS-713`) reference anchored heads.

---

## Table of Contents

1. [Context, Motivation & Problem Statement](#1-context-motivation--problem-statement)
2. [Goals & Explicit Non-Goals](#2-goals--explicit-non-goals)
3. [Anchoring Design](#3-anchoring-design)
4. [Profile Behaviour (`L1`, `L2`, `L3`)](#4-profile-behaviour-l1-l2-l3)
5. [Engineering Deep-Dive: Hard Problems](#5-engineering-deep-dive-hard-problems)
6. [Threat Model Delta & Standards Crosswalk](#6-threat-model-delta--standards-crosswalk)
7. [Production Readiness Review (PRR)](#7-production-readiness-review-prr)
8. [Formal Verification & Lean 4 Obligations](#8-formal-verification--lean-4-obligations)
9. [Acceptance Criteria & Test Plan](#9-acceptance-criteria--test-plan)
10. [Revision History](#10-revision-history)
11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

Every daemon writes an `EnclaveAuditEnvelopeV1` journal (`crates/enclave-core/src/audit.rs`): one JSON line per event, opened `O_APPEND`, `fsync`ed per line, mode `0640`. Each line carries `prev_blake3` (and `prev_sha256`; `prev_poseidon2` reserved for the `FS-705` fold), `log_seq_u64`, `boot_epoch_id` and the daemon's SPIFFE ID (`schemas/enclave-audit-envelope-v1.schema.json`). Each boot starts a new epoch and records an `EPOCH_CHECKPOINT` naming the previous epoch.

That chain is **tamper-evident only to a verifier who already holds an earlier head**. An attacker with root on the workstation can:

1. **Rewrite**: replace any suffix of a journal and recompute every later hash. The result is internally consistent.
2. **Truncate**: drop the tail (for example the record of a reveal) and continue appending.
3. **Fork**: show one history to a local verifier and a different one to a fleet auditor.

`FS-705` rollups prove properties of accounted epochs but do not, today, bind the raw journal heads of every daemon to an external, append-only witness. The Lean register records the gap directly: row 9 proves durable-prefix preservation and "anchored truncation denial" **given** an anchor, and lists "trusted external anchor" as open.

The survey reviewed in the two-pass audit recommends the Certificate Transparency pattern (RFC 6962 / RFC 9162): append hashes to a Merkle log the host cannot rewrite, so tampering breaks a published cryptographic commitment. This specification adopts that pattern, adapted to three constraints this project has and most deployments do not:

* **No PII leaves the host.** Journals already avoid plaintext (`FS-703 §7.3`); the anchor must not add metadata that re-identifies activity beyond what the profile permits.
* **Airplane mode.** `L2` must keep zero-prompt `A1`/`A2` productivity with no network and no key (`FS-703 G3`, B6 evidence in `docs/releases/track-c-l2-p2-2026-11-22/`).
* **`L3` unlinkability.** `L3` has zero listeners, reaches the network only through OHTTP, and already batches compliance frames in cohorts of at least 32 so a collector cannot single out a workstation (`FS-705`, threat `X8`).

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Rewrite Detection):** Any rewrite, truncation or fork of an anchored journal prefix is detected by any verifier holding the log's checkpoint, with probability $1 - \mathrm{negl}(\lambda)$ under BLAKE3/SHA-256 collision resistance.
* **G2 (Bounded Unanchored Window):** At `L2`/`L3`, the unanchored suffix of every journal is bounded in time. Past the profile grace window ($W_{L2} = 72\text{ h}$, $W_{L3} = 24\text{ h}$, matching existing custody freshness bounds), new `A3`/`A4` releases refuse with `JOURNAL_ANCHOR_STALE` until anchoring catches up.
* **G3 (Airplane Mode Intact):** `A1` and `A2` never depend on anchoring, reachability or freshness. An offline laptop keeps full routine productivity indefinitely; only `A3`/`A4` degrade, and only after the grace window.
* **G4 (Zero Content, Bounded Metadata):** An anchored statement contains digests, sequence numbers and coarse time only. No payload byte, no intent, no `d_JCS`, no tool name.
* **G5 (`L3` Unlinkability):** At `L3` the log learns neither which workstation published a head nor exactly when; heads enter the log only inside cohort batches of $\ge 32$ (`FS-705`).
* **G6 (Enterprise Sovereignty):** The default log is operated by the enterprise (private Rekor v2 / tile-based log). A public instance is an explicit, signed host-config opt-in, never a default.
* **G7 (Split-View Resistance):** A log operator cannot show different histories to different verifiers without detection, via $k$-of-$n$ independent witness cosignatures on checkpoints.

### 2.2 Explicit Non-Goals

* **NG1:** Publishing journal **contents**. Contents stay on the host; verifiers fetch them only through existing authorized channels.
* **NG2:** Preventing a root attacker from **destroying** a journal. Anchoring makes destruction evident (a missing anchored prefix), not impossible.
* **NG3:** Real-time streaming of every event. Anchoring is periodic and batched by design.
* **NG4:** Replacing `FS-705` ZK rollups. Rollups prove properties; anchors prove existence and order. They compose (§3.6).
* **NG5:** A blockchain or consensus protocol. A single-operator Merkle log plus independent witnesses gives the required properties at a fraction of the cost.

### 2.3 Alternatives Considered & Rejected

| Candidate | Advantage | Reason for Rejection |
|:---|:---|:---|
| **Public Sigstore Rekor as default** | Strongest operator independence; no infrastructure to run. | Publishes per-workstation timing metadata to a third party; violates `G4`/`G5` and enterprise data-residency rules. Kept as opt-in (`G6`). |
| **Anchor in the TUF repository** | Reuses existing signed infrastructure. | Mixes audit evidence with distribution metadata. TUF targets are mutable by the repository owner, which is exactly the role whose actions the audit must witness. |
| **Fleet collector database (no Merkle log)** | Simplest. | A database row is rewritable by its operator. No inclusion/consistency proofs and no split-view detection. |
| **Notarise each event individually** | Finest granularity. | One network round trip per event breaks airplane mode and leaks activity timing; cost scales with events, not time. |
| **Hardware monotonic counter only (SEP)** | No network. | Detects rollback of a counter, not rewrite of content, and is visible only to the same host. |
| **Blockchain anchoring** | Public, decentralised. | Cost, latency, public metadata, and no enterprise control; consensus adds nothing over witnessed Merkle logs here. |

### 2.4 Core Specification Dependencies & Invariant Deltas

| Item | Disposition in `FS-709` |
|:---|:---|
| **Requires** | `EnclaveAuditEnvelopeV1` journals with BLAKE3 chaining (`crates/enclave-core/src/audit.rs`); `FS-702` `UID 702` as the only network principal; OHTTP for `L3`; TUF for pinning log and witness keys; `FS-703` Secure Enclave key generation; `FS-705` cohort compliance frames. |
| **Amends `FS-703` release gate** | Adds one precondition to `A3`/`A4` release at `L2`/`L3`: `anchored_age ≤ W_profile` (§3.5). `A1`/`A2` unchanged. |
| **Amends `FS-702 §7.4` audit schema** | Adds journal event types `ANCHOR_STATEMENT_QUEUED`, `ANCHOR_INCLUDED`, `ANCHOR_CONSISTENCY_FAILED`, `JOURNAL_FORK_DETECTED`. |
| **Amends `FS-706` verify-install** | `verify-install.sh` gains an anchor check: local chain ⊇ anchored prefix, and the latest checkpoint is consistent with the last one seen. |
| **New TUF targets** | `transparency-log-v1.json` (log origin, public key, URL per profile) and `transparency-witnesses-v1.json` (witness keys, quorum $k$). |
| **New Lean obligations** | Extends `proofs/lean4/Enclave/AuditChain.lean` and `MerkleProtocol.lean` (§8). |

---

## 3. Anchoring Design

### 3.1 What is anchored: the journal head statement

Each daemon $d$ periodically emits a **head statement** for its current journal:

```text
JournalHeadV1 = JCS({
  "v": 1,
  "host_anchor_id": <hex BLAKE3-128 of the host anchor public key>,   // L2 only; absent at L3
  "daemon_uid": 701..705,
  "boot_epoch_id": <uuid>,
  "log_seq_u64": n,                 // last record covered
  "head_blake3": <hex>,             // BLAKE3 chain value after record n
  "prev_statement_blake3": <hex>,   // previous head statement for this (daemon, epoch); genesis = 0^32
  "epoch_parent": {"boot_epoch_id": <uuid>, "log_seq_u64": m, "head_blake3": <hex>} | null,
  "time_bucket": <unix seconds, floor to profile bucket>   // L2: 15 min; L3: 1 h
})
```

Design rules:

* **No content.** The statement carries a hash of the chain, never a record. `head_blake3` is a commitment to every prior record; revealing it reveals nothing about record contents (preimage resistance).
* **Statements chain.** `prev_statement_blake3` makes the sequence of statements for one `(daemon, epoch)` itself a hash chain, so a missing statement is detectable without the journal.
* **Epochs link.** `epoch_parent` carries the previous epoch's final head, so a reboot cannot open a fresh, unanchored history (it extends the `EPOCH_CHECKPOINT` already journaled).
* **Coarse time.** `time_bucket` is the only timing data. Exact timestamps stay inside the journal.

A **host bundle** combines the five daemon statements of one cadence tick into one Merkle tree (RFC 9162 §2.1 hashing, domain-separated leaves `0x00 || JCS(statement)`), so the log receives one leaf per host per tick.

### 3.2 Who signs, who sends

* **Signing key (`L2`):** a per-host **anchor key**, P-256, generated non-exportable in the Secure Enclave by custody (`UID 703`) at enrolment, `kSecAccessControlPrivateKeyUsage` without user presence (it signs automatically; it authorizes nothing). Its public key is enrolled into the enterprise membership policy (`dev_enterprise` in development) so the log admits only enrolled hosts.
* **Assembler:** the ZK auditor (`UID 705`) collects daemon statements over existing authenticated IPC, builds the host bundle and asks custody to sign it. `UID 705` holds **zero sockets** (`FS-702 §2.4`), so it never talks to the network.
* **Sender:** `UID 702` (`_enclavecas`), the only enclave principal with network sockets, carries the signed bundle to the log over mTLS (`L2`) or OHTTP (`L3`). `UID 702` cannot forge a bundle (no signing key) and cannot read journals (no file access to other daemons' state).
* **Agent:** `UID 701` has no role and no access.

This separation means compromising any single daemon cannot both forge and publish a false head.

### 3.3 The log

* **Format:** a tile-based Merkle transparency log (C2SP `tlog-tiles`), with signed-note checkpoints (C2SP `signed-note`, `tlog-checkpoint`) and witness cosignatures (C2SP `tlog-cosignature`). Rekor v2 implements this shape; any conforming log is acceptable.
* **Origin and keys:** pinned in TUF target `transparency-log-v1.json`:

```json
{ "v": 1,
  "profiles": {
    "L2": { "origin": "audit.corp.example/enclave-l2", "url": "https://audit.corp.example/enclave-l2/",
            "log_key": "<signed-note verifier key>", "public_mirror": null },
    "L3": { "origin": "audit.corp.example/enclave-l3", "ohttp_gateway": "<gateway authority>",
            "log_key": "<signed-note verifier key>" } } }
```

* **Witnesses:** `transparency-witnesses-v1.json` pins $n$ witness keys and quorum $k$ (default $k = 2$, $n = 3$: one enterprise security team, one enterprise compliance team, one optional external). A checkpoint is **accepted** only with the log signature plus $\ge k$ witness cosignatures, each witness having verified consistency with its last cosigned checkpoint.
* **Admission control:** the log accepts a leaf only with a valid enrolled anchor-key signature (`L2`) or a valid cohort-aggregator signature (`L3`, §4.3). It rate-limits per anchor key.
* **Public mirror (opt-in):** when the signed host config sets `public_mirror`, the enterprise log's **checkpoints** (not leaves) are additionally logged to a public log. That gives public split-view resistance without publishing any host data.

### 3.4 Local outbox, publication and proofs

```text
           ┌────────────── UID 705 (no sockets) ──────────────┐
journals → │ collect heads → bundle → custody signs → outbox  │ → UID 702 → log
           └──────────────────────────────────────────────────┘
                                                  ↑ inclusion + consistency proofs
                                                  └─ stored beside the outbox
```

1. **Outbox:** signed bundles append to `anchor-outbox.jsonl` (`O_APPEND`, `fsync`, `0600`, owned by `UID 705`), **before** any send. A crash after append and before send loses nothing; a duplicate send is idempotent (the log deduplicates by leaf hash).
2. **Send:** `UID 702` reads the outbox head through a narrow IPC (`AnchorPull`) and submits pending bundles oldest-first.
3. **Proofs:** the log returns an inclusion proof against a checkpoint. `UID 702` hands proof and checkpoint back to `UID 705`, which verifies them before recording `ANCHOR_INCLUDED`. Nothing trusts `UID 702`'s word.
4. **Consistency:** every new accepted checkpoint must be consistent with the last accepted one (RFC 9162 §2.1.4). A failure records `ANCHOR_CONSISTENCY_FAILED` and is a SEV-1 (§7.2).

### 3.5 The freshness gate (queue, then degrade)

Define, per host, $t_{\text{anch}}$ as the `time_bucket` of the newest bundle with a verified inclusion proof under an accepted checkpoint, and $t_{\text{now}}$ as custody's trusted clock.

$$\text{anchored\_age} = t_{\text{now}} - t_{\text{anch}}$$

| Action | `L1` | `L2` | `L3` |
|:---|:---|:---|:---|
| `A1`, `A2` | never gated | never gated | never gated |
| `A3`, `A4` | not gated unless opted in | refuse `JOURNAL_ANCHOR_STALE` if `anchored_age > 72 h` | refuse `JOURNAL_ANCHOR_STALE` if `anchored_age > 24 h` |

* The gate runs in custody's release path beside the existing metadata and envelope freshness checks, so it inherits the same clock and refusal semantics.
* While queueing, journals keep growing and bundles keep accumulating; nothing is dropped. On reconnection the backlog publishes oldest-first, and the first verified inclusion restores `A3`/`A4` immediately.
* **Airplane mode:** an `L2` engineer on a 10-hour flight keeps every `A1`/`A2` capability and every `A3`/`A4` capability (the window is 72 h). Only a laptop offline for three days loses `A3`/`A4`, the same bound custody metadata freshness already imposes.
* **Why gate at all:** without a gate, an attacker who can block the network indefinitely keeps an unanchored window open indefinitely. The gate converts "offline" into "bounded unanchored exposure".

### 3.6 Composition with `FS-705` rollups

At `L3`, compliance rollups already commit epoch accounting. The rollup frame gains one field, `journal_heads_root`: the Merkle root of the host bundle for that epoch. The cohort aggregator then logs **one leaf per cohort**, the Merkle root over $\ge 32$ hosts' frames, and returns each host its inclusion path. A host proves "my heads are anchored" by presenting: host bundle → frame → cohort root → log inclusion → accepted checkpoint.

---

## 4. Profile Behaviour (`L1`, `L2`, `L3`)

### 4.1 `L1` (optional)

Disabled by default. When a signed host config enables it, behaviour equals `L2` but without the freshness gate (anchoring is advisory). Intended for teams that want rewrite evidence without operating infrastructure, using a public mirror or a shared team log.

### 4.2 `L2` (required)

* Cadence: one host bundle every **15 minutes**, **constant rate** (a bundle is produced even when no daemon wrote anything; its heads simply repeat). Constant rate prevents the log operator from inferring activity from publication timing.
* Transport: mTLS from `UID 702` with the host's SPIFFE identity; the log authenticates the anchor-key signature independently of TLS.
* Visibility: the enterprise log operator learns `host_anchor_id`, coarse 15-minute buckets, and nothing else (no daemon payloads, no user, no tool).
* Gate: 72 h.

### 4.3 `L3` (required, unlinkable)

* No per-host leaves. Hosts submit their signed bundle **inside the `FS-705` compliance frame**, sent over OHTTP (RFC 9458). The relay sees the client, not the content; the gateway sees the content, not the client.
* The cohort aggregator (the `FS-705` collector role) waits for $\ge 32$ frames per epoch (1 h buckets) and logs the cohort root. Hosts verify their inclusion path offline.
* `host_anchor_id` is omitted; inside the frame the bundle is signed with a **per-epoch unlinkable key** derived as in `FS-705` cohort membership (in-circuit Merkle membership of enrolled keys), so the aggregator learns "an enrolled host" without learning which.
* Gate: 24 h. A cohort that fails to reach 32 within the epoch carries over (frames wait); hosts never publish below the cohort floor.

---

## 5. Engineering Deep-Dive: Hard Problems

### 5.1 Challenge A: the gate must not become a denial-of-service lever

An attacker who blocks egress could push a host past the window and deny `A3`/`A4`. That is intended (fail closed), but it must be **visible and recoverable**:

* Custody exposes `anchored_age` in `daemon status`; the CLI warns at 50% and 90% of the window.
* The refusal message names the cause and the fix: reconnect, or run `mcp-enclave anchor flush`.
* A signed break-glass host-config field (`anchor_gate_override_until`, max 24 h, journaled, itself anchored on recovery) exists for incident response. It requires the same `k`-of-`n` signers as other root mutations (`ADR-013`).

### 5.2 Challenge B: clock trust

`time_bucket` and the gate both need time. Custody's trusted clock already enforces monotonic high-water marks for TUF and metadata freshness. The gate uses the same clock. The log checkpoint carries its own time; a host accepts a checkpoint only within skew $\le 5$ min of its clock (configurable), and records skew so fleet monitoring catches drifting hosts.

### 5.3 Challenge C: crash consistency between journal, outbox and proof store

A crash may leave: a journal record without a head statement (fine: the next tick covers it), a bundle in the outbox not yet sent (fine: resend), or a proof received but not recorded (fine: refetch by leaf hash). The only forbidden state is an `ANCHOR_INCLUDED` record without a verified proof on disk. The ordering rule is: **verify proof → write proof (fsync) → journal `ANCHOR_INCLUDED`**. TLA+ model (`PROOF-L2-ANCH-04`) checks it.

### 5.4 Challenge D: re-enrolment, host replacement and key loss

A new anchor key starts a new `host_anchor_id`. The final statement under the old key must reference the new key (`successor_anchor_id`) when the old key is still available; when it is not (lost laptop), the membership policy revokes the old key and the gap is explicit in the log. Verifiers treat "key revoked without successor" as an investigable event, not a failure.

### 5.5 Challenge E: storage and cost on an 8 GB M1

* Statement: ~300 bytes; host bundle: ~2 KB with signature; 96 bundles per day at `L2` → ~200 KB/day outbox, pruned after inclusion plus 30 days.
* Proofs: $O(\log N)$ hashes; at $N = 10^9$ leaves, 30 hashes ≈ 1 KB.
* CPU: one SEP signature and a few hundred BLAKE3 hashes per 15 minutes: negligible.
* `UID 705` memory budget (`≤ 48 MiB`) is unaffected.

### 5.6 Challenge F: detecting a rewrite on the host itself

`verify-install.sh` and the fleet auditor run `mcp-enclave anchor verify`:

1. For each daemon and epoch, replay the local journal and recompute `head_blake3` at each anchored `log_seq_u64`.
2. Compare against the anchored statements (proved included).
3. Any mismatch is `JOURNAL_FORK_DETECTED`; any anchored `log_seq_u64` beyond the local journal's end is truncation.

Because the anchored statements are outside the host's control, a root attacker can only make the local check fail or delete the tool; the fleet auditor, holding checkpoints, still detects it on the next pull.

---

## 6. Threat Model Delta & Standards Crosswalk

### 6.1 New and changed threats (to add to `THREAT_MODEL_STRIDE.md`)

| ID | STRIDE | Threat | Mitigation | Residual |
|:---|:---:|:---|:---|:---|
| `A-J1` | T | Root rewrites a journal suffix consistently | Anchored heads; `JOURNAL_FORK_DETECTED` | Unanchored window ≤ `W_profile` + cadence |
| `A-J2` | R | Root truncates the record of a reveal | Anchored `log_seq_u64` exceeds local end | Same window |
| `A-J3` | T | Log operator shows different histories to different verifiers | $k$-of-$n$ witness cosignatures; optional public checkpoint mirror | Collusion of $\ge k$ witnesses and the operator |
| `A-J4` | D | Attacker blocks egress to deny `A3`/`A4` | Visible countdown; break-glass override | Intended fail-closed |
| `A-J5` | I | Log operator infers activity from publication timing | Constant-rate cadence (`L2`); cohort batching over OHTTP (`L3`) | `L2` operator learns host enrolment and liveness |
| `A-J6` | S | Compromised `UID 702` submits forged bundles | Anchor key lives in SEP via custody; log verifies signature | Key-holder compromise (custody) |
| `A-J7` | E | Forged `ANCHOR_INCLUDED` without proof | `UID 705` verifies proof; ordering rule §5.3 | None within model |

### 6.2 Standards crosswalk (normative references, public)

| Standard | Use here |
|:---|:---|
| RFC 9162 (Certificate Transparency v2) | Merkle hashing, inclusion and consistency proofs |
| C2SP `tlog-tiles`, `signed-note`, `tlog-checkpoint`, `tlog-cosignature` | Log layout, checkpoint format, witness cosigning |
| Sigstore Rekor v2 | Reference implementation of a tile-based log |
| RFC 9458 (Oblivious HTTP) | `L3` transport |
| RFC 8785 (JCS) | Statement canonicalisation |
| SOC 2 CC7.2, NIST SP 800-92 | Log integrity and retention evidence |

---

## 7. Production Readiness Review (PRR)

### 7.1 SLIs & SLOs

| SLI | Measurement | SLO (`L2` / `L3`) | Error budget / action |
|:---|:---|:---|:---|
| **Anchored age, online hosts** | `anchored_age` p99 across online hosts | ≤ 30 min / ≤ 2 h | Page Transparency SRE at 2× SLO for 15 min |
| **Inclusion latency** | submit → verified inclusion, p95 | ≤ 60 s / ≤ 1 epoch + 10 min | Ticket at 2× |
| **Consistency failures** | `ANCHOR_CONSISTENCY_FAILED` count | **0** (hard invariant) | SEV-1, freeze log writes, witness review |
| **Fork detections** | `JOURNAL_FORK_DETECTED` count | **0** (hard invariant) | SEV-1 security incident, isolate host |
| **Gate refusals** | `JOURNAL_ANCHOR_STALE` per 1,000 `A3`/`A4` | ≤ 1 | Investigate offline cohorts; widen nothing without review |
| **Outbox depth** | pending bundles, p99 | ≤ 4 / ≤ 2 epochs | Alert on growth for 1 h with network up |
| **Witness coverage** | checkpoints with $\ge k$ cosignatures | 100% within 5 min | Page witness owner |

### 7.2 FMEA

| Failure | Blast radius | Mitigation |
|:---|:---|:---|
| Log unavailable (outage) | No new anchoring; `A3`/`A4` refuse after 72 h / 24 h | Outbox queues; multi-region log; status warnings; break-glass |
| Log key compromise | False checkpoints possible | Witnesses refuse inconsistent checkpoints; rotate via TUF `root` quorum; public mirror detects |
| Witness unavailable | Checkpoints lack quorum | $n > k$; alert; checkpoints accepted once quorum returns |
| Host clock skew | Gate misfires | Skew bound on checkpoints; custody high-water clock; fleet skew monitor |
| Outbox corruption (disk) | Pending bundles lost | Bundles are re-derivable from journals for the current epoch; earlier gaps become explicit statement-chain breaks |
| Anchor key lost (SEP reset) | New `host_anchor_id` | Successor statement when possible; revocation record otherwise (§5.4) |
| Cohort below 32 (`L3`) | Epoch frames wait | Carry-over; gate window covers several epochs |
| Fork detected | Possible compromise | SEV-1: isolate host via MDM, preserve disk image, compare against anchored heads |

### 7.3 Runbooks (`SRE_RUNBOOKS.md` additions)

* **RB-709-1 `JOURNAL_ANCHOR_STALE` reported by a user:** check `mcp-enclave daemon status` → `anchored_age`, `outbox_depth`, last error. Network down: reconnect and `mcp-enclave anchor flush`. Log down: follow RB-709-3. Never advise the break-glass override for convenience.
* **RB-709-2 `JOURNAL_FORK_DETECTED`:** treat as compromise. Isolate via MDM, image the disk, export journals and anchored statements, run `anchor verify --report`, open a SEV-1.
* **RB-709-3 log outage:** fail over to a standby region; confirm witnesses cosign the standby's first checkpoint as consistent; announce expected recovery time against the 72 h window.
* **RB-709-4 key rotation:** publish a new `transparency-log-v1.json` under `root` quorum with an overlap period during which both keys verify.

### 7.4 Rollout

1. Shadow mode: produce and log bundles, no gate (one release).
2. Gate in "warn" mode (journal and status only).
3. Gate enforced at `L2`, then `L3`.
4. Each step needs a week of SLOs within budget on the canary cohort.

---

## 8. Formal Verification & Lean 4 Obligations

> **[STATUS: PLANNED — after `§8.2` prerequisites]** Extends the existing [Lean coverage register](../proofs/lean4/COVERAGE.md) row 9 (audit/ledger recovery: "trusted external anchor" open) and row 18 (Merkle/cohorts).

### 8.1 Proof obligations

| Proof ID | Profile | Property | Toolchain | Statement |
|:---|:---:|:---|:---:|:---|
| **`PROOF-ANCH-01`** *Anchored prefix immutability* | `L2`, `L3` | A journal accepted by a verifier extends every anchored head | **Lean 4** (`AuditChain.lean`) | For journals $J, J'$ and anchored head $(n, h)$ with $\mathrm{head}(J, n) = h$: if $\mathrm{head}(J', n) \ne h$ then either $J'$ is rejected by `anchor verify` or a BLAKE3 collision is exhibited. |
| **`PROOF-ANCH-02`** *Truncation evidence* | `L2`, `L3` | An anchored sequence number beyond the local end is reported | **Lean 4** | $\forall (n,h) \in \mathrm{Anchored},\ \mathrm{len}(J) < n \implies \mathrm{verify}(J) = \mathrm{Truncated}$. |
| **`PROOF-ANCH-03`** *Gate soundness and airplane safety* | `L2`, `L3` | Release requires freshness for `A3`/`A4` only | **Lean 4** (`HardwareCustody.lean`) | (a) $\mathrm{release}(a) \wedge a \ge A3 \implies \mathrm{anchored\_age} \le W$; (b) $\forall a \le A2$, the release predicate is independent of anchoring state. |
| **`PROOF-ANCH-04`** *Outbox crash consistency* | all | No `ANCHOR_INCLUDED` without a durable verified proof | **TLA+** (Apalache), reuse `CrashConsistencyWal` model | $\square(\mathrm{journaled}(\mathrm{Included}(b)) \implies \mathrm{durable}(\mathrm{proof}(b)) \wedge \mathrm{verified}(\mathrm{proof}(b)))$ under arbitrary crash points. |
| **`PROOF-ANCH-05`** *Checkpoint consistency monotonicity* | all | Accepted checkpoints form a single consistent chain | **Lean 4** (`MerkleProtocol.lean`) | If $c_1$ then $c_2$ are accepted, $c_2.\mathrm{size} \ge c_1.\mathrm{size}$ and the RFC 9162 consistency proof verifies; otherwise acceptance fails. |
| **`PROOF-ANCH-06`** *`L3` cohort unlinkability* | `L3` | The log and aggregator cannot link a bundle to a host beyond $1/|C|$, $|C| \ge 32$ | **Tamarin** + QIF bound (reuse `PROOF-L3-04` model) | Observational equivalence of two hosts swapping bundles within a cohort. |
| **`PROOF-ANCH-07`** *Statement non-interference* | all | Statements reveal no record content | **Lean 4** (`TraceNoninterference.lean`) | The statement is a function of `(uid, epoch, seq, head_blake3, prev_statement, epoch_parent, bucket)` only. Hence two journals with equal chain values at every anchored point yield identical statements, whatever their payloads; payload information reaches a statement only through BLAKE3 preimages. |

### 8.2 Prerequisites before proofs

1. Freeze `JournalHeadV1` and the host-bundle leaf encoding (domain separation bytes).
2. Freeze the gate predicate and its clock source in custody.
3. Choose the concrete log implementation and pin its checkpoint grammar (C2SP signed-note).
4. Fix the `L3` per-epoch unlinkable key derivation in `FS-705`.

### 8.3 Correspondence plan

Each Lean model gets a Rust differential test in the style of row 1 (ticket vectors): generated journals, random rewrites and truncations, compared between `anchor verify` and the compiled Lean verifier. The TLA+ model's crash points map one-to-one to `fsync` sites in the outbox code.

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion | Evidence |
|:---|:---|:---|
| AC-1 | Rewriting any anchored record is reported as `JOURNAL_FORK_DETECTED` | Integration test: fixture log, rewrite record $k < n$, `anchor verify` fails |
| AC-2 | Truncating below an anchored head is reported | Integration test |
| AC-3 | `A1`/`A2` succeed with the log unreachable for 30 days (simulated clock) | Custody test with gate enabled |
| AC-4 | `A3`/`A4` refuse at 72 h + 1 s unanchored (`L2`), 24 h + 1 s (`L3`), and recover on first verified inclusion | Custody test |
| AC-5 | A forged inclusion proof never produces `ANCHOR_INCLUDED` | `UID 705` unit test with mutated proofs |
| AC-6 | Crash at every outbox `fsync` site loses no bundle and forges no inclusion | Fault-injection test mirroring `PROOF-ANCH-04` |
| AC-7 | Statements contain no payload-derived field other than chain hashes | Schema test + `PROOF-ANCH-07` |
| AC-8 | `L3` log entries contain only cohort roots of ≥ 32 frames | Fixture cohort test |
| AC-9 | Installed fleet: 7 days canary within §7.1 SLOs | Production evidence (post-`L3`) |
| AC-10 | Witness split-view: an inconsistent checkpoint is rejected by every host | Fixture with a malicious log |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design from the two-pass audit (item 7.2) and owner decisions: private Rekor-style log by default, public optional; required at `L2`/`L3`; airplane mode preserved; `L3` via OHTTP and cohort frames; queue-then-degrade with 72 h / 24 h windows. Not implemented. |

## 11. Open Questions

1. **OQ-709-1:** Is 15-minute constant-rate cadence acceptable for `L2` battery and network budgets, or should it pause on battery the way seeding does (`FS-702 §5.6`)? Pausing would lengthen anchoring delay on battery but stays inside the 72 h window.
2. **OQ-709-2:** Should the optional public mirror carry `L3` cohort checkpoints, or only `L2`?
3. **OQ-709-3:** Who operates the third witness by default (external auditor, or none)?
4. **OQ-709-4:** Retention: how long must the enterprise log retain leaves (regulatory regimes differ: SEC 17a-4, HIPAA)?
