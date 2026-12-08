# Lean model assurance and implementation correspondence

The new twenty-area protocol extension is tracked separately in
[COVERAGE.md](COVERAGE.md). The new executable specifications do not inherit
implementation correspondence from the older similarly named models. Its
completion register records proved sub-results and open objectives explicitly.

The [L1/L2/L3 transport additions](../../docs/FEATURE_LEAN4_ADDITIONS.md)
include six executable model subsets described in the
[implementation record](../../docs/formal/transport-lean-implementation.md).
Full source correspondence and production acceptance remain open; the
documentation itself establishes no theorem or implementation assurance.

A [selected source-guard increment](../../docs/formal/transport-guard-source-contract.md)
now proves exact acceptance relations for nine bounded obligations through a
trusted shallow Python translation. It preserves all existing theorem types and
model/test files. Translation, surrounding name/type/macro/cfg binding, named
library primitives, representable native inputs and successful allocation remain
explicit trust boundaries. Source agreement and compiler mutations improve these
specific guard contracts without establishing universal Rust correspondence.

The remaining objectives now have [detailed future task contracts](../../docs/formal/lean4-crux-tasks/README.md),
including per-slice domains, production symbols, regressions, external evidence
and closure records. Their [two-pass content audit](../../docs/formal/lean4-crux-tasks/AUDIT.md)
audits documentation only; it does not close any implementation or proof gap.

The current slot and membership increment is documented in
[slot-and-membership-refinement.md](../../docs/formal/slot-and-membership-refinement.md).
It derives exact slot coverage and accounting from all actual AIR polynomials,
and composes Merkle position binding with size commitment. The epoch relation is
now `EpochAir-v5-full-span`; FRI soundness and auxiliary relations remain open.

The [Aeneas-extracted Lean 4 package](../lean4-extracted/README.md) (`leanprover/lean4:v4.36.0`) now extracts `crates/enclave-verified-core` (`label`, `flow_fsm`, `custody_fsm`, `profile`, and `qif`) directly from Rust MIR via Charon and Aeneas, and proves 35 theorems with zero opaque axioms (verified by `python3 scripts/check-lean-extracted.py`).

The compiler checks propositions about the definitions in this package. It does not verify MCPMac as a product. The current mandatory check is `PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$PATH" python3 scripts/check-lean.py` from the repository root; it compiles all model and test imports, checks kernel declaration kinds, standard logical axiom dependencies and reviewed theorem types. Build provenance records exact source hashes and compiler/revision in `reports/lean-build.json`. An executable name listing is not a fresh proof audit.

Run `python3 scripts/check-formal-correspondence.py` for the bounded comparisons below. Both programs evaluate the same complete finite input domain; one calls production Rust and the other compiled Lean definitions. This is translation validation at a revision, not a proof about Rust callers or arbitrary future code.

| Module | Evidence and assurance boundary |
| --- | --- |
| `AuditChain` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `BaoStreamVerification` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `BibaNoninterference` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `CedarSemantics` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `CompositionalNoninterference` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `ConjunctiveAuth` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `ConstantTimeSemantics` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `ContextDagProvenance` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `CrashConsistencyWal` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `CrashConsistentRecovery` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `DelegationTreeConservation` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `DpopBinding` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `EphemeralDelegation` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `ExtractionGapDefense` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `FixedPointQ16ArithSafety` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `FriProximitySoundness` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `HardwareCustody` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `HpkeAuthEncapSoundness` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `HybridKdfCombiner` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `Lattice` | All 256 pairs: product-label join and order compared to production Label. Core lattice/Biba/Bell-LaPadula properties are also proved directly on Aeneas-extracted Rust in `proofs/lean4-extracted/Proofs/LatticeProofs.lean`. No guarantee about runtime label propagation or admission callers. |
| `LeftoverLocalsDefense` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `MetalFence` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `MultiAgentQifTree` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `PacketFilter` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `PagedAttentionIsolation` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `PeerTokenPidReuseImmunity` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `ProbabilisticQif` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `QifBound` | Model only in `proofs/lean4` — core `pool_cap_mb` and overflow-safe `admit_qif_charge` arithmetic are proved directly on Aeneas-extracted Rust in `proofs/lean4-extracted/Proofs/QifProofs.lean`. |
| `RssMemoryCeilingAccounting` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `RustModelBridge` | All 117 state/event pairs: next state and return status compared to production FlowGate::on. Core `FlowGateCore::on_pure` totality, fail-closed quarantine, and wipe invariants are also proved directly on Aeneas-extracted Rust in `proofs/lean4-extracted/Proofs/FlowFsmProofs.lean`. Does not verify event delivery, callers, or memory wiping. |
| `SeatbeltCapabilityMonotonicity` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `SepAntiRollback` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `SmallStepSemantics` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `SpeculativeVerificationGate` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `SqlAstGuard` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `StarkAirSoundness` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `StatefulPacketFilter` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `TierThreeAssurance` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `TierTwoAssurance` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `TufAntiRollback` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `UsbYankZeroization` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `WasiCapabilitySandbox` | Model only — not linked to implementation; compiler checks its stated definitions only. |
| `ZkWitnessUniqueness` | Model only — not linked to implementation; compiler checks its stated definitions only. |

`ExtractionGapDefense` is a handwritten model record, not extracted Rust/MIR/LLVM. No extraction pipeline is present. Cryptographic, OS, memory, scheduling, channel, hardware and external policy inputs remain assumptions of the relevant models. Other declarations are model specifications even when a historical name or comment suggests a system guarantee. Changes to theorem statements require explicit regeneration and review of `theorem-types.json`; CI never regenerates it automatically.

F144 restatement: the data-dependent structural language has an executable checker that rejects T3 reads in targets and grammar arguments; the noninterference theorem derives its safety judgement from this check. The finite charging model enumerates complete transcripts from power-of-two alphabets and proves their count from whole-bit charges. A deterministic natural-weight channel computes joint/prior maxima from actual rows and derives the needed inequalities. The later `NormalizedQif`, `AdaptiveQif` and `FractionalQif` modules add normalized rational kernels, arbitrary-depth observation-dependent strategies and exact fractional budget reasoning; the fuller adaptive/rolling/delegated/fallible results and remaining objectives are recorded in row 14 of [COVERAGE.md](COVERAGE.md). The pinned continuation gate actually compiled these modules. Their existence does not establish clock/SEP behavior, production interpreter/caller refinement, physical observation equivalence or two-attestor composition. Those remain concrete implementation/correspondence gaps, not missing mathematical models or hidden hypotheses claiming system security.

F146 implementation comparison register:

| Source§30 row | Current interpretation and remaining blocker |
| --- | --- |
| PacketFilter / StatefulPacketFilter | Interface, group assumption and ports now compared in CI to the exact compiled production pf.rs renderer, including both IPv4/IPv6 rules and their order. Model projects outbound loopback-addressed packets; no proof about destination-address selection, kernel state windows, routing or installation. Run physical macOS pfctl/traffic checks separately. |
| SqlAstGuard | Standalone seven-constructor predicate; no production Rust SQL wrapper. F132 records the absent production path. |
| HardwareCustody | Boolean intended authorization conditions, not A0-A4 ceremony, Touch ID/signature binding or authenticators. Physical custody correspondence unavailable. |
| SepAntiRollback / CrashConsistentRecovery | Intended counter/recovery specification, not proof of hardware counter or file rollback defense. Crash-between-counter-and-flush has no verified production recovery relation. |
| LeftoverLocalsDefense / MetalFence / PagedAttentionIsolation | Model records only, not proof of GPU storage zeroization or a reachable production Metal path. Physical GPU tests and caller mapping required. |
| RssMemoryCeilingAccounting | Arithmetic conditional on per-daemon limits, not enforcement. No Mach-footprint equivalence. |
| SpeculativeVerificationGate | Intended token clearance/ECE flags; production path compares bytes and has no matching per-token flags. No equivalence claimed. |
| ContextDagProvenance | Conditional endorsement on a Boolean; no theorem about sanitizer validation. |
| CedarSemantics / ConjunctiveAuth | Predicate-level semantics only. Does not verify policies/tokens loaded by production. |
| TufAntiRollback | Version/expiry model, not threshold/key-separation validation. |
| UsbYankZeroization / TierTwoAssurance | Intended event outcomes, not event delivery/physical wipe/timing. Needs macOS and hardware. |

These gaps remain nonterminal where production assurance is a closure requirement. No model is silently changed to make an absent hardware or cryptographic control appear implemented.
