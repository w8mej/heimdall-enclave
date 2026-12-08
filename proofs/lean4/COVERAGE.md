# Twenty-area Lean extension: completion register

Started 2026-11-11 16:20:55 UTC on base revision
`9977bfe4eb93c15e70a677be707f43c95917d2cb`.
The user requires all twenty areas, tests and documentation, followed by two
audit passes and iteration on every incomplete item. This register preserves
that scope. Adding a theorem, passing a build or finding a counterexample does
not by itself close an area.

Transport follow-up: [L1/L2/L3 additions](../../docs/FEATURE_LEAN4_ADDITIONS.md)
records LAT-01–06, including newly reviewed cancellation, broker and keyring
obligations. Six model subsets now exist with a separate
[implementation record](../../docs/formal/transport-lean-implementation.md);
their full refinement objectives remain open. This changes no existing area
disposition or broader twenty-area completion claim.

The [selected main-source guard increment](../../docs/formal/transport-guard-source-contract.md)
adds nine bounded obligations against main `0832c2f2`, with a fail-closed trusted
shallow translation and independent kernel-checked relations. Existing model/test
sources and theorem types are preserved. This increment does not close any of the
57 full-source slices or twenty original areas; full frontend/caller/crypto/OS
refinement remains open. Actual checks and two independent reviews are recorded
in [the follow-up evidence](../../docs/remediation/lean4-source-guards-20261113/README.md).

## What the proofs establish

The new modules contain executable specifications and kernel-checked theorems.
`ProtocolTrace` proves induction over arbitrary finite histories, with rejected
operations leaving state unchanged. Each consumer must prove its own transition
preservation theorem; the invariant is not a state constructor field.

`AdaptiveQif` uses normalized rational probability kernels and observation-dependent
query strategies. `FieldRangeProofs` uses `ZMod 2130706433` with kernel-checked
primality. Mathlib and transitive revisions are locked in `lake-manifest.json`;
the top-level mathlib revision is `4bbdccd9c5f862bf90ff12f0a9e2c8be032b9a84`.
The Lean compiler remains 4.14.0.

The mandatory gate is `python3 scripts/check-lean.py`; it builds the root, tests
and executable, audits theorem kinds and transitive logical axioms, compares
reviewed theorem types, and records exact source hashes. No `sorry`, `admit`,
custom proof axiom, `native_decide` shortcut or assumed security conclusion is
an acceptable completion mechanism. Standard disclosed Lean logical principles
are permitted. `Test/ProtocolCoverageTest.lean` is imported by `Test.lean`.

## Register

All rows are **in progress** until both audit passes close the full objective.
The implemented sub-results below are not claims that the remaining work is done.

Future implementation slices, proof obligations, production regressions,
dependencies and closure criteria are specified in the
[Lean 4 crux-task backlog](../../docs/formal/lean4-crux-tasks/README.md).
Those specifications preserve all twenty objectives and do not close any row.

| # | Original area | Current formal results | Remaining closure work |
|---|---|---|---|
| 1 | Execution tickets and durable replay | Actual V2 length prefixes, domain, optional 32-byte module and row format; decoding round trip and signing-byte injectivity; replay recording, capacity, live-record preservation and rollback denial. | 12,288 production byte vectors and nine durable replay operations (including reopen) now agree with compiled Lean. Remaining: universal implementation/refinement and dispatch/persistence composition. |
| 2 | Delegation conservation | Arbitrary split/spend/merge/call traces conserve exclusive residual balances plus spent budget; 64-call invariant; signed-integer guard excludes negative slices and overflow. | Cumulative per-root production spending, exclusive child slices, stable transported-token identity and fail-closed call-65 handling are repaired and regression tested. A second operational model derives per-root conservation and depth bounds. Remaining: full authority/token semantics and implementation refinement, external attenuation registration and service composition. |
| 3 | Capability heap | Exact server-record resolution, epoch/turn binding, release invalidation, confidentiality joins and T3 inheritance. | Whole-heap resident-byte equality, cap and identifier bounds now hold over arbitrary allocation/failure/release/wipe histories. Remaining: MAC/turn/provenance implementation correspondence. |
| 4 | Accepted Starlark semantics | Independent checker/evaluator progress and type preservation for a closed arithmetic/conditional fragment; bounded-loop trace length equals structural cost. | Actual AST/evaluator correspondence, variables, functions, tool arguments and fuel/denial semantics. The model is explicitly a fragment. |
| 5 | Trace-level IFC | Two-run state/observation equivalence; unchecked language includes leaking operations; acceptance-to-semantics simulation derives security from checker acceptance. | Actual labels, endorsement/declassification, tool/IPC composition and trusted literal provenance. |
| 6 | Conjunctive authorization | Actual restriction-list intersection, per-block bounds, attenuation, forbid precedence and policy grace expiry. | Cedar/Biscuit semantics correspondence, verified cache facts and atomic policy-snapshot behavior. |
| 7 | DPoP | Exact binding after signature validation, overflow-free mathematical freshness, replay partition isolation. | URI parsing/normalization, expiry/capacity and production verifier correspondence. Cryptographic verification is an explicit external primitive. |
| 8 | TUF | Distinct authorized signature witnesses; anti-rollback/equivocation/expiry; root rotation requires old and new thresholds. | Four-role semantic views, references extracted from authenticated bodies, all-role version checks and arbitrary-refresh clock high-water monotonicity are implemented. Remaining: canonical JSON/signature/root-key/persistent-store bridges and rotation composition. |
| 9 | Audit/ledger recovery | Acknowledged durable prefix survives arbitrary append/sync/ack/crash traces; durable append-prefix preservation and anchored truncation denial. | Actual acknowledged record contents now remain a prefix over arbitrary histories, beyond the original length bound. Remaining: record sequence/hash semantics, filesystem/lock correspondence and trusted external anchor. |
| 10 | Artifact admission | Published bytes match signed target digest/length and required companions; profile floors; authenticated-ack deletion discipline. Authenticated companion byte/digest/length checks and visible-content authenticity across arbitrary staging/install/crash histories are modeled and proved. | Bridge the authenticated metadata, hash and atomic-publication primitives to actual storage/network operations; compose companion authenticity and profile floors over changing metadata/revocation state. Atomic visibility is a modeled primitive, not a filesystem theorem. |
| 11 | FlowGate/cancellation | Quarantine absorbs arbitrary FlowGate histories; generation numbers increase monotonically; old-generation publications remain invalid after arbitrary lifecycle events. | Production cancellation-generation/output gate and caller/wipe integration. FlowGate table correspondence already exists separately. |
| 12 | Custody | Released request has matching verified factor evidence bound to intent/session/key; single consumption; cancelled release denial. | Exact factor matrix (including the L1 A4 OIDC substitution), matrix-bound release, scoped leases, saturating expiry and lock/sleep/restart/revocation wipes are implemented. Remaining: ceremony order, nonce/durable replay, lease integration and hardware correspondence. |
| 13 | Egress/tombstones | Released slots remain ineligible for later tombstones. Local terminal-state proofs distinguish owner/non-owner issuance and reject conflicting restored logs. A separate composition theorem uses two independent registries: matching joint reservations exclude either local release across arbitrary interleavings. | Production persists a terminal T reservation before either attestor signs and refuses subsequent release. Native service/restart regressions pass. Remaining: stable-storage/signature assumptions, correct-attestor release mediation, old-signature migration boundary and universal caller/source refinement. Unknown slots are denied by the owner; the non-owner may attest its own nonrelease. |
| 14 | Adaptive QIF | Normalized rational kernels preserve probability mass; arbitrary-depth observation-dependent strategies satisfy the Bayes-vulnerability cardinality bound. Variable alphabet/depth strategies preserve mass and derive the 4,096 bound from every path's exact fractional budget. Rolling-charge histories independently preserve every entity cap and all-or-nothing debits. | Exact integer millibit price is universally safe and minimal. Production pricing and 4,251 oracle comparisons are implemented. Lazy prefix-pruning/eager-filter equivalence and arbitrary-history refinement are proved for chronological buckets; restored ledgers now enforce those invariants. Rolling/adaptive composition derives the within-window Bayes bound from checked settlement. Source repairs charge resolved entities and deny failed persistence before release. Key normalization and loop-debit equivalence are proved; delegated adaptive composition derives pricing from real reservations. Fallible classification reserves K+1 observations, coalesces errors, and persists/journals paid errors. Remaining: full machine/source/caller refinement, two-attestor composition and external backend/OS observation assumptions. Algorithm proofs and Rust regressions do not constitute a universal production proof. |
| 15 | Context DAG | Parent existence/order; computed parent-taint join bounds each parent; transitive ancestor theorem from edge invariants. | Whole-graph edge/taint/order invariants are derived from arbitrary construction histories; production ID overflow is repaired. Remaining: authenticated endorsement/content binding, sanitize-node mutation and implementation correspondence. |
| 16 | Scanners/automata | Independent path relation equals executable DFA run; streaming/batch equivalence; feasible language has an accepted witness; Luhn digit transform bounds. | Executable finite certificate checker validates every state and byte, with language correctness and a discharged cyclic zero-padding DFA. Remaining: production schema compiler certificates, trellis and complete PII/Unicode/span/redaction coverage. |
| 17 | IPC/resources | Accepted reservations obey byte/global/per-UID limits; release cannot increase charged bytes; partial reads preserve absolute deadline and declared length. | Global byte/connection and every-UID caps now hold over arbitrary acquire/drop/error histories; arbitrary partial reads retain the absolute deadline. Remaining: ownership, concurrency linearization, machine arithmetic, identity and framing correspondence. |
| 18 | Merkle/cohorts | Balanced-tree openings reconstruct roots; accepted nonmember, wrong-index value or changed-size claims yield explicit domain-specific collisions. Claimed-index binding composes with size commitment. The constructor preserves ordered leaves and padding cannot replace actual members. | Exact u32 key-pair framing roundtrip/injectivity and repeated-identity exclusion from unique digests are proved. Native wrong-enrolled-leaf/index, framing, duplicate and padding regressions pass. Remaining: production hash/loop/constructor refinement, admissible key-length correspondence and epoch-circuit integration. Physical-host uniqueness remains outside the claim. |
| 19 | Actual finite-field AIR | Actual KoalaBear bit/range and no-wrap integer accounting. All 62 production polynomials yield a nonempty active prefix, exclusive slot kinds, exactly one row per public/absolute slot, zero tombstone/padding charges and accounting summed over precisely the public slots. | Native degree limits imply the required height bound. Full-limb span encoding is proved and repaired in actual AIR v5; both provers reject overlarge spans without overflow. Native boundary roundtrips and negative witnesses pass. Remaining: probabilistic FRI/commitment soundness, universal source refinement and the actual auxiliary AIR relations; unconstrained roots remain open. |
| 20 | Stateful PF | Ordered quick/last-match evaluator; exact IPv4/IPv6 egress policy including destination address; state creation preserves policy; state lookup cannot bypass it. | Production-rule interpretation and flow-key/TCP/state-window semantics. Darwin loading/routing/kernel behavior requires native evidence. |

## Audit method and evidence

Pass 1 checks compilation, theorem kinds, transitive axiom dependencies, reviewed
types, test imports and reproducibility. Adversarial gate tests must demonstrate
that a fake theorem, axiom, admitted proof or weakened type is rejected.

Pass 2 reads each objective against its definitions, hypotheses, operational
coverage and implementation call sites. It rejects assumed conclusions, inert
Boolean assertions, impossible premises, toy cryptography, vacuous languages,
single-step proofs advertised as arbitrary histories, and model/implementation
conflation. Counterexamples become regression tests and repair work.

Audit outcomes, subsequent fixes and elapsed-time checkpoints are recorded in
`docs/formal/lean4-coverage-ticket.md`. Incremental two-pass reviews do not
constitute full twenty-area sign-off; that final review remains incomplete.

## Reproduction

From `proofs/lean4`, run `lake exe cache get` on first setup to fetch the locked
mathematics dependencies and their compiled cache, then build with the pinned toolchain.
From the repository root:

```sh
python3 scripts/check-lean.py
python3 -m unittest discover -s scripts/tests -p test_lean_gate.py
python3 scripts/check-formal-correspondence.py
python3 scripts/check-protocol-correspondence.py
python3 scripts/extract-epoch-air.py
cargo test --locked -p enclave-zk-auditor --test air_range --test budget_width
cargo test --locked -p enclave-core --lib egress::tests
```

The AIR width and verifier-key digest changed intentionally. Existing v3 proofs
and approved keys must not be silently relabeled. The current relation is
`EpochAir-v5-full-span`; its full-limb span repair also changes the key domain.
See `docs/formal/slot-and-membership-refinement.md` for exact evidence boundaries. Production key/metadata
approval is separate from this source repair.
