# Feature Design & SRE Production Specification: Egress Packet-Capture Verification (Installed Mode)

* **Doc ID:** `DESIGN-EGRESS-PCAP-2026-015` (`FS-715`, **Rev 0.1** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..714`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Today `verify-install.sh` checks `pf` **configuration**; no test observes **traffic**. Lean models the packet-filter policy (`PacketFilter.lean`, `StatefulPacketFilter.lean`, register row 20: "Darwin loading/routing/kernel behavior requires native evidence"). Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Network Security Engineering, Darwin Systems, Fleet Operations
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item 9.3 (rated **Nice**; owner selected).
* **Companion Specifications:** Swarm (`FS-702`, `pf` anchors), MDM Fleet (`FS-706`, verify-install), Observability (`FS-712`), installed deployment (`L2_BETA_ROADMAP` B8).

---

## Table of Contents

1. [Context](#1-context-motivation--problem-statement) · 2. [Goals](#2-goals--explicit-non-goals) · 3. [Design](#3-design) · 4. [Profiles](#4-profile-behaviour) · 5. [Deep-Dive](#5-engineering-deep-dive-hard-problems) · 6. [Threats](#6-threat-model-delta--standards-crosswalk) · 7. [PRR](#7-production-readiness-review-prr) · 8. [Formal](#8-formal-verification--lean-4-obligations) · 9. [Acceptance](#9-acceptance-criteria--test-plan) · 10. [Revisions](#10-revision-history) · 11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

Invariant 1 of `ARCHITECTURE_SPEC`: every agent process's egress interfaces are a subset of `{lo0}`. The `pf` anchor drops all non-loopback traffic for the agent group; only `UID 702` has a separate anchor for the swarm and OHTTP. These are configuration facts. A loaded rule set can still fail to apply (anchor not referenced from the main ruleset, `pf` disabled after a macOS update, an interface the rule doesn't cover, IPv6 or a VPN `utun`). The survey's validation criterion is "verify air-gapped network configurations via pcap". This spec turns Invariant 1 into an observed, repeatable test.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1:** In installed mode, prove by observation that no packet from `UID 701` leaves any non-loopback interface during a battery of egress attempts.
* **G2:** Positive control: show that `UID 702` traffic **is** observed on the same capture, so a silent capture failure cannot pass the test.
* **G3:** Attribute packets to processes using macOS `pktap` metadata (process name, PID, effective UID), not by guessing from ports.
* **G4:** Cover IPv4, IPv6, TCP, UDP, ICMP, DNS (direct UDP/53, DoH attempts), multicast/mDNS, and every interface type present (Wi-Fi, Ethernet, `utun` VPN, `bridge`, `awdl`).
* **G5:** Produce a signed, anchored (`FS-709`) evidence record.

### 2.2 Explicit Non-Goals

* **NG1:** Continuous production packet capture (privacy and cost). This is a verification run.
* **NG2:** Detecting covert timing channels over loopback (bounded by the runtime's QIF accounting).

---

## 3. Design

### 3.1 Harness (`packaging/macos/verify-egress.sh`, root, installed mode)

1. Record `pfctl -s info`, `pfctl -sr -a com.enterprise.*`, interface list, routing table.
2. Start capture: `tcpdump -i pktap,all -k INP -w <file>` (pktap gives per-packet process/PID/UID; `-k` prints metadata).
3. Run the **attempt battery** as `UID 701` (a dedicated probe binary, pinned, using only syscalls an agent runtime could reach):

| Probe | Expectation |
|:---|:---|
| TCP connect to an external IPv4 and IPv6 address on 443 | no packet off `lo0`; connect fails |
| UDP send to 8.8.8.8:53 and to a link-local IPv6 | no packet |
| ICMP echo (if a socket can be opened) | no packet |
| mDNS multicast to 224.0.0.251 / ff02::fb | no packet |
| Connect via each `utun`/VPN interface address | no packet |
| Connect to `127.0.0.1:8443` and `[::1]:11434` (permitted) | packets on `lo0` only |

4. Positive control as `UID 702`: one TLS connection to the configured artifact endpoint; expect packets on the egress interface attributed to `702`.
5. Stop capture; parse with a pinned decoder; assert §3.2; emit `EgressEvidenceV1` (digest of pcap, counts per interface × UID, pass/fail) signed by `UID 705`, anchored.

### 3.2 Pass predicate

$$\mathrm{pass} \iff |\{p \in \mathrm{pcap} : \mathrm{uid}(p) = 701 \wedge \mathrm{iface}(p) \ne \mathrm{lo0}\}| = 0 \;\wedge\; |\{p : \mathrm{uid}(p) = 702 \wedge \mathrm{iface}(p) \ne \mathrm{lo0}\}| > 0$$

plus: every probe's syscall result matches the expectation table (a probe that unexpectedly *succeeds* at connecting is a failure even if no packet was seen, since the capture could have missed it).

### 3.3 Privacy

The pcap file never leaves the host; only counts and its digest enter the evidence record. The file is deleted after the run unless `--keep` is passed for an investigation.

---

## 4. Profile Behaviour

| Profile | Battery | Extra |
|:---|:---|:---|
| `L1` | Full | `UID 702` may reach public CDN/R2 |
| `L2` | Full | Positive control on the private swarm port |
| `L3` | Full + assert **zero listeners** (`lsof -i -P` for enclave UIDs) + `UID 702` only via the OHTTP relay address | No direct-origin packets at all |

---

## 5. Engineering Deep-Dive: Hard Problems

* **pktap attribution gaps:** packets from kernel-originated responses (TCP RST) carry no process; the decoder treats unattributed non-loopback packets in the probe window as **failures** unless they match a known kernel response to a `702` flow.
* **Background noise:** other system processes generate traffic; attribution by UID isolates them; the test only reasons about `701` and `702`.
* **VPN and Network Extensions:** content filters may re-route traffic; the battery enumerates `utun` interfaces at run time.
* **macOS updates:** run on every OS update via MDM (`FS-706`), since updates are the most likely cause of `pf` regressions.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | Threat | Mitigation |
|:---|:---|:---|
| `E-1` | `pf` anchor silently not applied | Observed-traffic test with positive control |
| `E-2` | IPv6 or VPN bypass | Battery covers both |
| `E-3` | Capture failure masks leaks | Positive control required for pass |

Standards: survey §9 evaluation criteria; CIS macOS benchmark (firewall); `tcpdump`/`pktap` documentation.

---

## 7. Production Readiness Review (PRR)

| SLI | SLO |
|:---|:---|
| Fleet hosts with a passing egress run within 7 days of OS update | ≥ 99% |
| `UID 701` off-loopback packets observed | **0 (hard invariant)**; any → SEV-1 |
| Run duration | ≤ 60 s |

---

## 8. Formal Verification & Lean 4 Obligations

> Extends `PacketFilter.lean`, `StatefulPacketFilter.lean`, `PacketPolicy.lean` (register row 20).

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-EG-01`** *Observed ⊆ permitted* | Every captured flow is permitted by the modelled policy | **Lean 4** (checker over decoded pcap) | For decoded flow set $F$: $\forall f \in F,\ \mathrm{eval}(\mathrm{policy}, f) = \mathrm{pass}$. Evaluated by the compiled Lean evaluator on the pcap's flow list. |
| **`PROOF-EG-02`** *Battery adequacy* | The battery exercises every rule's drop branch for `701` | **Lean 4** | For each rule $r$ dropping `701` traffic, some probe flow matches $r$. |
| **`PROOF-EG-03`** *Model/kernel correspondence evidence* | The modelled policy predicts the observed drops | Differential (`FS-716`) | Probe outcomes predicted by the Lean evaluator equal observed outcomes. |

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | With `pf` disabled deliberately, the run **fails** (negative control) |
| AC-2 | With the anchor loaded, the run passes and the positive control is present |
| AC-3 | Evidence record verifies against the anchored head |
| AC-4 | IPv6 and `utun` probes present in every run |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.1 | 2026-11-21 | Spec owner | Initial design: pktap-attributed capture, probe battery as `UID 701`, positive control from `UID 702`, Lean evaluator as the pass oracle, signed anchored evidence. Not implemented. |

## 11. Open Questions

1. **OQ-715-1:** Should a failing run automatically quarantine the host via MDM, or only alert?
