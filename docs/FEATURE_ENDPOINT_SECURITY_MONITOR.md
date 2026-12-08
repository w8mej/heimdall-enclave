# Feature Design & SRE Production Specification: Endpoint Security Behavioural Monitor

* **Doc ID:** `DESIGN-ES-MONITOR-2026-018` (`FS-718`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..717`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Requires the `com.apple.developer.endpoint-security.client` entitlement, which Apple grants on request to Developer ID teams, and therefore requires Team ID signing (the installed-beta gate; ad-hoc pins cannot carry it). Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Darwin Systems, Endpoint Security Engineering, Fleet Operations, Privacy Engineering
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit items Q2 and the survey's eBPF deep-dive (rated **Nice**; owner selected). eBPF is Linux-only; Endpoint Security (ES) is the macOS analogue.
* **Companion Specifications:** Swarm (`FS-702`, daemon UIDs and Seatbelt), Hardware Custody (`FS-703`, tamper events), MDM Fleet (`FS-706`, packaging and system extensions), Journal Anchoring (`FS-709`).

---

## Table of Contents

1. [Context](#1-context-motivation--problem-statement) · 2. [Goals](#2-goals--explicit-non-goals) · 3. [Design](#3-design) · 4. [Profiles](#4-profile-behaviour) · 5. [Deep-Dive](#5-engineering-deep-dive-hard-problems) · 6. [Threats](#6-threat-model-delta--standards-crosswalk) · 7. [PRR](#7-production-readiness-review-prr) · 8. [Formal](#8-formal-verification--lean-4-obligations) · 9. [Acceptance](#9-acceptance-criteria--test-plan) · 10. [Revisions](#10-revision-history) · 11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

The enclave's process boundaries are static: distinct service UIDs (701–705), in-process Seatbelt profiles, SIP, hardened runtime, cdhash-pinned binaries with reciprocal peer checks, and `pf`. They prevent known-bad actions. They do not **observe** attempts. A root-level attacker probing the boundaries (opening another daemon's state, `task_for_pid` on custody, `exec` of an unpinned binary as `_llmagent`, mounting over `/opt/enterprise/enclave`) leaves no trace unless the attempt happens to fail inside enclave code.

Apple's Endpoint Security framework gives a system extension authoritative, kernel-sourced events (`exec`, `open`, `mmap`, `get_task`, `signal`, `mount`, `setuid`, …) and, for `AUTH_*` events, the ability to **allow or deny** them in-line. It is the macOS counterpart of the survey's eBPF and seccomp ideas.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Authoritative Exec Allowlist):** For processes running as enclave UIDs 701–705, `ES_EVENT_TYPE_AUTH_EXEC` is allowed only for binaries whose cdhash is in the root-owned pin file; anything else is denied.
* **G2 (Protect Enclave State):** `AUTH_OPEN`/`AUTH_UNLINK`/`AUTH_RENAME`/`AUTH_TRUNCATE` on enclave state paths are allowed only for the owning UID's pinned binary; other principals, including root, are denied and reported.
* **G3 (Detect Introspection):** `NOTIFY_GET_TASK`, `NOTIFY_GET_TASK_READ`, `AUTH_SIGNAL` and `NOTIFY_PTRACE`-class events targeting enclave processes raise a custody `Tamper` event (existing wipe path) and are journaled and anchored.
* **G4 (Minimal Trusted Extension):** The ES client is a small, separately pinned system extension with no network sockets, no model or user data access, and a fixed policy compiled in plus a signed policy delta from TUF.
* **G5 (Deadline Safety):** Every `AUTH` event is answered within the ES deadline. On internal failure the decision for **enclave-protected** objects is deny (fail closed) and for everything else allow (to avoid bricking the Mac).

### 2.2 Explicit Non-Goals

* **NG1:** General endpoint detection and response (EDR) for the whole Mac. Scope is enclave processes and paths only; all other events are muted.
* **NG2:** Content inspection of files.
* **NG3:** Running at `L1` by default (individual developer machines need not carry a system extension).

---

## 3. Design

### 3.1 Component

`EnclaveESMonitor.systemextension`, bundle `com.enterprise.enclave.esmonitor`, Team ID-signed, installed and approved by MDM (`FS-706`, system extension policy payload with ES full-disk-access approval). Runs as root (ES requirement), sandboxed to the minimum: no network, read-only access to the pin file and policy, write access only to its own journal.

### 3.2 Subscriptions and muting

* **Subscribe:** `AUTH_EXEC`, `AUTH_OPEN`, `AUTH_UNLINK`, `AUTH_RENAME`, `AUTH_TRUNCATE`, `AUTH_MOUNT`, `AUTH_SIGNAL`, `NOTIFY_GET_TASK`, `NOTIFY_GET_TASK_READ`, `NOTIFY_SETUID`, `NOTIFY_EXIT` (for liveness of enclave daemons).
* **Mute:** all processes except those whose audit token's effective or real UID is in 701–705, plus target-path muting so `AUTH_OPEN` is evaluated only for paths under enclave state roots (`/var/db/enclave`, `/opt/enterprise/enclave`, `/Library/Application Support/EnterpriseEnclave`). Inverse muting (`es_invert_muting`) keeps the event volume near zero for the rest of the system.

### 3.3 Decision function

$$\mathrm{decide}(e) = \begin{cases}
\mathrm{allow} & e = \mathrm{EXEC} \wedge \mathrm{cdhash}(e.\mathrm{target}) \in \mathrm{Pins}(e.\mathrm{uid})\\
\mathrm{deny} & e = \mathrm{EXEC} \wedge e.\mathrm{uid} \in [701,705] \wedge \text{otherwise}\\
\mathrm{allow} & e \in \{\mathrm{OPEN},\dots\} \wedge \mathrm{owner}(e.\mathrm{path}) = e.\mathrm{uid} \wedge \mathrm{pinned}(e.\mathrm{process})\\
\mathrm{deny} & e \in \{\mathrm{OPEN},\dots\} \wedge \mathrm{protected}(e.\mathrm{path}) \wedge \text{otherwise}\\
\mathrm{allow} & \text{otherwise}
\end{cases}$$

* The decision is a pure function of the event and the loaded policy; results are cached via `es_respond_auth_result(..., cache = true)` only for `allow` on immutable binaries.
* Every `deny` and every `NOTIFY_GET_TASK*` on an enclave process emits an `ES_VIOLATION` journal record and an IPC `Tamper(EsViolation)` to custody (new `TamperEvent` variant), which revokes leases and ceremonies through the existing path.

### 3.4 Liveness

The monitor sends a heartbeat to the ZK auditor; missing heartbeats for 60 s at `L3` make custody refuse `A3`/`A4` (`ES_MONITOR_UNAVAILABLE`), so an attacker cannot simply unload the extension.

---

## 4. Profile Behaviour

| Profile | Mode |
|:---|:---|
| `L1` | Not installed (optional opt-in, notify-only) |
| `L2` | Installed; `AUTH` enforcing for exec allowlist and state paths; introspection notify → Tamper |
| `L3` | As `L2`, plus liveness gate on `A3`/`A4`, plus `AUTH_MOUNT` deny over enclave roots |

---

## 5. Engineering Deep-Dive: Hard Problems

* **Deadlines:** ES gives a per-message deadline (`deadline` in `es_message_t`); a missed deadline kills the client. The decision function is O(1) lookups with a precomputed policy; the client answers from a dedicated queue and pre-responds `deny` for protected objects at deadline − 5 ms if the decision is not ready.
* **Self-protection vs recoverability:** denying root access to enclave paths could block legitimate administration (uninstall, upgrade). The signed policy delta can open a time-boxed maintenance window, requiring the `k`-of-`n` root signers, journaled and anchored.
* **Entitlement dependency:** without Team ID signing there is no ES. The spec cannot land before the installed beta's signing work; that dependency is the main schedule risk.
* **Performance:** inverse muting keeps volume to enclave processes; target budget < 0.1% CPU on an idle M1.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | STRIDE | Threat | Mitigation | Residual |
|:---|:---:|:---|:---|:---|
| `ES-1` | E | Unpinned binary executed as an enclave UID | `AUTH_EXEC` cdhash allowlist | Kernel compromise |
| `ES-2` | T | Root tampers with enclave state files | `AUTH_OPEN`/`UNLINK`/`RENAME` deny | Offline disk tampering (FileVault, `FS-709` anchors) |
| `ES-3` | I | Root inspects custody memory via task port | `NOTIFY_GET_TASK` → Tamper wipe | Window between port acquisition and wipe |
| `ES-4` | D | Attacker unloads the monitor | Liveness gate at `L3` | `L2` relies on detection only |
| `ES-5` | E | Monitor itself compromised | Minimal TCB, no network, pinned | Root on a SIP-disabled host |

Standards: Apple Endpoint Security framework documentation; MITRE ATT&CK for macOS (T1055 process injection, T1574 hijack execution flow); CIS macOS benchmark.

---

## 7. Production Readiness Review (PRR)

| SLI | SLO |
|:---|:---|
| Missed ES deadlines | **0** (a miss terminates the client; page) |
| CPU overhead, idle | < 0.1% |
| `ES_VIOLATION` false positives per host-week | ≤ 1 (tune policy) |
| Monitor uptime at `L3` | ≥ 99.99% |

FMEA: client crash → launchd restarts it; at `L3` the liveness gate refuses `A3`/`A4` meanwhile. Policy load failure → compiled-in baseline policy applies (never "allow all").

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `SeatbeltCapabilityMonotonicity.lean` and `UsbYankZeroization.lean` (tamper path).

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-ES-01`** *Exec allowlist soundness* | An enclave-UID exec is allowed only for a pinned cdhash | **Lean 4** | $\mathrm{decide}(e) = \mathrm{allow} \wedge e.\mathrm{uid} \in [701,705] \wedge e = \mathrm{EXEC} \implies \mathrm{cdhash} \in \mathrm{Pins}$. |
| **`PROOF-ES-02`** *Fail-closed on protected objects* | Timeout/error decisions on protected objects are deny | **Lean 4** | $\mathrm{protected}(e) \wedge \mathrm{fault} \implies \mathrm{decide}(e) = \mathrm{deny}$. |
| **`PROOF-ES-03`** *Policy monotonicity* | A signed delta can only add denials, except an explicitly signed maintenance window | **Lean 4** | $\mathrm{deny}_P \subseteq \mathrm{deny}_{P \oplus \delta}$ unless $\delta$ is a quorum-signed window. |
| **`PROOF-ES-04`** *Deadline safety* | Every AUTH message is answered before its deadline | **TLA+** | $\square(\mathrm{received}(m) \implies \Diamond_{< m.\mathrm{deadline}} \mathrm{responded}(m))$ under bounded queue and service times. |
| **`PROOF-ES-05`** *Tamper propagation* | A violation reaches custody's wipe path | **Lean 4** (reuse tamper model) | $\mathrm{violation}(e) \implies \Diamond\,\mathrm{custody.revoked}$. |
| **`PROOF-ES-06`** *Rust/Lean agreement of `decide`* | Differential (`FS-716`) | Lean oracle | Random events × policies: production decision = model decision. |

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | `exec` of an unpinned binary as `_llmagent` is denied and journaled |
| AC-2 | `root` `open` of custody state is denied; custody receives `Tamper` |
| AC-3 | `task_for_pid` on custody triggers a wipe (leases revoked) |
| AC-4 | Killing the monitor at `L3` makes `A3`/`A4` refuse within 60 s |
| AC-5 | 24 h idle soak: zero missed deadlines, CPU < 0.1% |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: minimal Team ID-signed ES system extension, exec cdhash allowlist, protected-path AUTH denials, introspection → custody Tamper, liveness gate at `L3`, deadline-safe fail-closed decisions. Not implemented; needs the ES entitlement. |

## 11. Open Questions

1. **OQ-718-1:** Should `L2` also apply the liveness gate, accepting the bricking risk during monitor upgrades?
2. **OQ-718-2:** Is the Apple ES entitlement request owned by the same team as Developer ID signing for the installed beta?
