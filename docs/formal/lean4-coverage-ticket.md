# Lean 4 coverage extension: twenty-area assurance ticket

Status: IN PROGRESS. Full completion requires all twenty objectives and both
audit passes; no row is closed merely because a smaller model compiles.

Start: 2026-11-11 16:20:55 UTC. Base: `9977bfe4eb93c15e70a677be707f43c95917d2cb`.
Scope and per-area gaps: [completion register](../../proofs/lean4/COVERAGE.md).

Future task specifications: [Lean 4 crux-task backlog](lean4-crux-tasks/README.md).
It decomposes all twenty areas into bounded implementation slices and separate
source-refinement/final-audit work, with required proofs, production regressions,
documentation, assumptions and external evidence. This is planning assurance:
no implementation, proof, test pass or area closure is claimed by its creation.

The subsequent [two-pass documentation audit](lean4-crux-tasks/AUDIT.md) expands
all 57 slice contracts, corrects source-specific boundaries and dependencies,
adds the evidence schema, and records a fresh versioned snapshot and mechanical
checks. This is documentation assurance; Lean/Rust and native verification are
not represented as rerun by that audit. All twenty original areas remain open.

## Assurance requirement

Every remediation must update its source, meaningful regression tests and
supporting documentation. Its assurance must distinguish mathematical theorem,
implementation correspondence and native/hardware evidence. The historical
150-finding closeout describes its original revision and is not silently
reopened or rewritten by this new proof-extension task.

## Work and evidence

- Added twenty protocol areas plus shared trace, probability and field helpers;
  exported through `Enclave.lean` and tested through `Test.lean`.
- Added adversarial Lean regressions in `Test/ProtocolCoverageTest.lean`.
- Proved a counterexample to the epoch AIR's slack-only range claim:
  cap=12000, used=p-1, slack=12001. Added 14 USED bits and Boolean/decomposition
  constraints to actual `EpochAir`, populated the witness bits, checked public
  accounting bounds in both prover/verifier configurations, and changed the
  verifier-key shape/version digest. Eight focused Rust tests passed, including
  actual symbolic-polynomial evaluation against the forged witness.
- Added locked Lean-4.14-compatible mathlib for rational probability and the
  actual KoalaBear field. Primality and arithmetic are kernel checked.

## Two-pass audit

Pass 1: pending full mandatory gate and adversarial gate tests.

Pass 2: pending systematic semantic/implementation review. The current register
already exposes incomplete areas and prevents advertising twenty completed
production objectives. Continue implementation and rerun both passes after
findings are fixed.

## Timing

Wall-clock timing includes dependency setup, compilation, review, tests and
documentation. It is not a measurement of active proof-solving alone. Final
duration and per-check evidence will be recorded at actual completion.

## Iteration after the host disk failure

The workspace entered ext4 emergency read-only mode at approximately 16:49 UTC.
After the host storage issue was addressed, writes passed again at 18:04 UTC.
Temporary rescue copies failed integrity checks and are not used as evidence.
Every changed source file was re-read and checked nonempty before work resumed.
Two malformed cached Rust archives (Starlark and Cedar) were removed with
package-scoped Cargo clean and rebuilt. No source repair relies on those caches.

Additional source/test/documentation remediations:

- Delegation: checked signed slice addition rejects negatives and overflow before
  token attenuation or accounting mutation. Negative root budgets fail closed.
  Three delegation tests include 343 signed boundary cases checked against i128.
- Capability/DAG IDs: checked u64 advancement rejects exhaustion without wrapping,
  replacing a live object or mutating resident accounting. Both boundary/retry
  regressions passed. Heap proofs include rejected allocations consuming names,
  exact resident-byte accounting and wipe preserving the identifier high-water.
- QIF pricing: replaced floating-point logs with exact integer bit length of
  `k^1000-1`. The old calculation charged 63001 for `2^63-1` outcomes and 63000
  for `2^63`; the new rule is minimal and safe for every natural arity in Lean.
  All eight QIF tests passed. 4,251 prices agree with both compiled Lean and an
  independent Python integer oracle, including all arities through 4,096 and
  large power boundaries through u64::MAX. Num-bigint 0.4.8 was already in the
  lockfile and is now a pinned direct core dependency. Maximum integer size is
  64,000 bits (8 KiB); no floating-point error hypothesis enters the proof.
- EpochAir v4: all 86 ZK tests passed (one ignored). Updated trace/blinding layout
  checks to 52 columns and a stale size test to the already-existing normative
  320 KiB maximum. See the crate's `src/zk/ASSURANCE.md` for the exact range repair
  and the still-open auxiliary circuit limitations.

New arbitrary-history proofs cover DAG construction, heap accounting, all-UID
IPC caps, partial-read deadlines, exact acknowledged ledger contents, and TUF
clock high-water state. Merkle proofs now cover production bottom-up order and
size commitment collision extraction. The automata certificate checker is
executable over every finite state and every byte; only the padding compiler
instance is discharged so far. Custody includes the actual factor matrix and
lease lifecycle model; it does not certify hardware.

Validation checkpoints after recovery:

- Mandatory Lean gate: PASS before subsequent strengthening (1,587 audited kernel
  declarations; this is an inventory count, not a count of completed objectives).
- All seven adversarial gate tests: PASS (missing compiler, custom axiom,
  sorry/admit, invalid proof, definition replacement and weakened theorem type).
- FlowGate/labels/PF: PASS, 117 transitions and statuses, 256 lattice pairs and
  the exact actual IPv4/IPv6 renderer output.
- Protocol comparison: PASS, 12,288 V2 encodings, nine durable replay operations,
  324 DPoP arithmetic cases and 4,251 exact prices.
- AIR extraction: PASS, every one of the actual 62 field polynomials matches.
- Runtime unit/integration suite: 38 passed, one ignored.

All twenty full objectives remain open. These checkpoints do not replace the
final two-pass audit of the final source tree or close an absent implementation
bridge. The final gate/provenance must be regenerated after theorem review.

## Resumed compiler and semantic checkpoint

The current count remains **20 open, 0 fully closed**. The completion criterion
is the full original objective, its implementation links and both audit passes.

The resumed gate found real compilation errors in `AdaptiveBudget`: a missing
leaf inequality proof, an ambiguous supremum function, a missing power argument,
and insufficient arithmetic recursion settings. These are repaired without
weakening the statements. Variable-alphabet, variable-depth strategies now have
a probability-mass preservation proof as well as the exact fractional-budget
Bayes-vulnerability bound. All are mandatory gate declarations. New kernel
regressions reject an underfunded expensive branch, check the 24-hour boundary
and clock rollback, and check that multi-entity rejection never debits the first
entity. The artifact regressions independently exercise companion membership,
digest and length failures and include successful publication/install paths to
exclude an always-rejecting implementation.

The semantic review identified an unresolved refinement obligation:
`RollingQif` eagerly filters all buckets; Rust lazily removes expired prefixes
from visited buckets and stops at the first failed validation. The module and
completion register now state this difference. A cap-invariant theorem for the
model does not prove production rolling-window accounting. Artifact staging
likewise models atomic visibility as a primitive; native persistence and
authenticated metadata extraction still need a bridge.

Fresh evidence is preserved in [the checkpoint](evidence/resume-checkpoint.json):

- [Full Lean gate](evidence/resume-lean-after.log): PASS, 1,836 kernel declarations
  audited, including generated lemmas. All 588 previously reviewed explicit
  theorem types are unchanged; the reviewed inventory is now 624. The inventory
  count is not the number of completed objectives. Exact code hashes are in
  [build provenance](evidence/resume-lean-provenance.json).
- [Adversarial gate tests](evidence/resume-lean-negative.log): all seven passed.
- [Production correspondence](evidence/resume-formal-correspondence.log),
  [protocol/price comparisons](evidence/resume-protocol-correspondence.log), and
  [all 62 extracted AIR polynomials](evidence/resume-air-extraction.log): PASS.
- [Shared-core suite](evidence/resume-core-supported.log): 91 passed, with the
  cross-UID revocation test explicitly excluded. The
  [unfiltered run](evidence/resume-core-unfiltered.log) failed that test because
  no holders were visible. An independent open-FD probe received errno 13 on
  `/proc/<child>/fd/3`; this container lacks `CAP_SYS_PTRACE` even as UID 0.
  Cross-UID revocation is therefore unvalidated here, not a passing result.

This closes the resumed compiler checkpoint and the scoped review findings
above. The full twenty-area semantic audit and implementation/composition gaps
remain open; this is not final two-pass sign-off.

## Settlement and delegation composition iteration

The semantic audit produced failing-before production regressions, retained in
[evidence](evidence/): `settlement-service-proof-gap-before.log` (call 65 was
allowed), `settlement-service-qif-gap-before.log` (failed persistence returned
ALLOW), and `settlement-tree-spend-before.log` (third 1,000 mb call exceeded a
2,000 mb grant).

Source repairs in `enclave-agent-runtime` now reserve cumulative node spending
and a shared tree call counter before permission release. Child slices and own
spending are exclusive. Failed attenuation and failed counter reservations do
not mutate balances. Token identity hashes authenticated revocation identifiers
with domain separation and length prefixes, so seal/unseal preserves identity
and appended delegation changes it; duplicate IDs fail before mutation. The
service propagates decode/accounting failures, settles the resolved entities
and unstructured provenance, and fails the current call and latches future calls
when durable ledger saving fails. Conservative reservations are not refunded on
later errors. Unregistered external attenuations fail closed; this is a behavior
boundary requiring explicit client registration, not an interoperability claim.

Regressions cover real transported tokens, failed attenuation, exclusive slices,
cumulative calls and spending, resolved-entity charging and injected persistence
failure. The complete runtime suite passed (113 passed, two ignored), recorded
in `settlement-runtime-after-closure-iteration.log`. The ignored F66 literal
provenance regression remains an open defect.

`QifLedger` restoration now checks cap/key validity, chronological nonfuture
timestamps, nonnegative charges and checked bounded sums. Validation is mandatory
through generic serde deserialization as well as direct MAC-authenticated
`unseal`, protecting both agent and model-runner readers. Lowering a cap below
retained usage fails. Ten focused core QIF tests passed, including correctly
MAC-authenticated malformed snapshots and generic serde rejection, recorded in
`settlement-qif-restored-invariants.log`. Authentication alone is not used as
an accounting invariant.

New Lean results prove lazy oldest-first pruning/refusal observationally refines
eager rolling settlement over arbitrary histories; executable adaptive budget
monitoring and rolling settlement derive the Bayes bound from checked debits;
and delegation histories conserve cumulative spending separately for every
root. The rolling claim applies inside one 24-hour interval and does not assert
a lifetime bound after expiry. These are algorithm-level results. Key-loop,
caller, cryptographic, machine and persistence bridges remain explicit audit
obligations; they are not implied by importing the modules. Final source hashes,
theorem-type review and both audit passes must be refreshed after this iteration.


# Failure-channel and terminal-tombstone iteration

Status remains IN PROGRESS: 20 open, zero full two-pass sign-offs. This section retains the state at the second filesystem failure; resumed
checks and final results are recorded below. Earlier evidence is preserved.

New source/tests/documentation assurance is described in
[settlement-refinement.md](settlement-refinement.md). It covers key normalization,
rolling algorithm refinement, adaptive delegated composition, fallible channel
pricing and error normalization/persistence/journaling, and durable terminal
tombstone reservation. All new modules are exported through Enclave, regression
theorems are imported by Test, and required declarations are listed in the gate.

Pass 1: the new proof modules and protocol tests compiled. The direct kernel
recheck of the saved ProtocolCoverageTest source passed after the filesystem
failure, and EgressFinalization's source also rechecked. The final executable
build was interrupted while creating Main.olean; it is NOT a passing full gate.
The theorem-type manifest is stale and still requires reviewed regeneration.
Earlier reviewed manifests and provenance must not be represented as final.

Pass 2 found actual production counterexamples, not hypothetical warnings:
backend errors enlarged the output alphabet and their charges were refunded
across restart; and an already co-signed tombstone did not block later release.
Regression logs retain the failures. Source repairs and formal theorems address
these conditions; the final native service test for terminal reservations is
still pending because the host filesystem became unavailable during compilation.
No full semantic sign-off is issued for these changes or the other open areas.

The renewed failure is ext4 `emergency_ro` with EIO, at roughly 19:15 UTC on
2026-11-11, while about 745 GiB remained free. This is not a space-exhaustion
report. No fsck/remount or destructive host repair was attempted. A manifest
records readable copied bytes and all failed paths. The rescue is incomplete:
455 source/evidence files were initially copied and verified against two stable
reads; 541 paths could not be copied. Later documentation in this recovery
folder is explicitly a pending addendum until the original checkout is writable.

Before the failure: the runtime suite passed 115 tests with two ignored; the
model-runner suite passed 55 with none ignored; two core egress regressions and
the paid-error journal/restart regression passed. The final combined agent and
custody run did not finish, and planned egress vectors were not written. The
existing 1,620 rolling-ledger comparisons passed before the failure. None of
these bounded tests proves universal Rust semantics or native macOS behavior.

## Recovery at the next continuation

The host mount is writable again and no longer reports `emergency_ro`. Every
saved readable source file matches its recovery hash, and the previously
unreadable coverage register, ticket, vector example and audit source are now
readable. No source was restored over a differing working file. Saved supporting
documentation and evidence have been merged; interrupted checks are being rerun.
The historical interruption outcomes above remain historical, not fresh passes.


## Fresh post-recovery checks

The full Lean library/test/verifier build now passes. All 624 previously
reviewed theorem type hashes are unchanged; an inserted helper was moved below
the existing declarations to avoid incidental hygienic binder renumbering.
The current kernel inventory is 2,064 declarations, not 2,064 closed objectives.
New theorem types still require review and manifest regeneration after changes.

The native combined runtime/custody suite now passes after rebuilding a malformed
ZK-auditor archive and disabling a damaged incremental compiler cache. The log
`evidence/resumed-terminal-services-no-incremental.log` records every result,
including the formerly failing sign-before-release service regression. Two
runtime tests remain ignored; the F66 literal-provenance test is not validated.
Compiler/archive failures are retained separately as infrastructure evidence.

The production/compiled-Lean comparison passes all prior ticket/replay/DPoP/
price vectors, 1,620 rolling-ledger operations and all 1,296 four-operation
egress histories (5,184 transitions). The egress domain includes issue, release,
owner/non-owner signing and a second epoch. This establishes bounded behavioral
agreement, not a universal implementation proof. Earlier interrupted-check
notes above are superseded only for these explicitly rerun checks.

## Slot and membership continuation

All twenty full objectives remain open; this increment closes specific
mathematical gaps in rows 18 and 19, not their missing implementation/crypto
bridges. Detailed source, proof premises, tests and audit findings are recorded
in [slot-and-membership-refinement.md](slot-and-membership-refinement.md).

The resumed AIR module now derives exact active-prefix/sequence coverage from
all 62 extracted constraints, exclusive fold/tombstone flags, zero nonfold
charges and accounting over precisely the public slots. Absolute interval
coverage follows from checked span/encoding and supported degree bounds. The
24-bit library degree limit discharges the no-field-wrap height condition;
it is not a Lean proof of Plonky3/FRI soundness.

Semantic review reproduced two production failures: low-limb-only polynomial
52 rejected an honest u32 boundary crossing, and both provers could overflow
while rejecting a full-u64 span. Native code now uses both endpoint limbs and
bounds the span before adding one. A shared `EpochAir-v5-full-span` constant
versions the changed verifier digest and corrects stale v3 manifest metadata.
Only polynomial 52 changed in the regenerated 62-polynomial source. Kernel
lemmas prove reconstruction and consistency of the actual full-limb encoding.
No approved-key deployment or old-proof relabeling was performed.

Merkle proofs now bind the exact claimed index, compose that result with the
separate size commitment, preserve ordered leaves through construction/padding,
prove key-pair framing injectivity under a u32 length bound, and exclude
repeated key pairs from duplicate-free leaf digests. A false size, position or
pair-digest claim yields an explicit collision witness instead of assuming hash
injectivity. Physical-host uniqueness and in-circuit membership remain open.

Source, tests and supporting documentation are updated for each repair. Fresh
native evidence: eight AIR tests pass, including both actual proof configurations
at u32/u64 boundaries, malformed degrees and changed endpoints. The complete
ZK crate suite passes with one existing ignored test; exact totals and final
Lean gate/type-review evidence are appended after the final checks complete.

The theorem-statement review found and repaired a weak arithmetic assurance
helper: its former exactness conjunct only equated casts. It now proves actual
64-bit bit-vector addition, signed decoding and no wrap under accepted budget
bounds. A kernel overflow counterexample and a universal test consumer accompany
the strengthening; the declaration is mandatory in the gate. This does not
claim a verified Rust compiler or CPU instruction refinement.

The egress composition gap is also strengthened: `EgressAttestorComposition`
uses two independent daemon states and arbitrary interleavings. A matching
joint reservation persists and excludes release on either correct local path.
Kernel tests and a native two-registry regression distinguish partial signatures,
joint finalization and epoch mismatches. Registry header documentation now states
the necessary correct-attestor mediation assumption instead of implying that
the local registry alone proves a compromised-daemon system guarantee. Signature
authenticity, durable restoration and universal caller refinement remain open.

## Verified increment: final checks

Pass 1 of this increment is complete: the root, tests and executable compile;
the kernel audit checks 2,221 declarations with no forbidden proof axiom; all
seven adversarial gate tests pass; and 777 explicit theorem types are now in the
reviewed manifest. All original 624 type hashes remain unchanged. The additions
include work from previous interrupted continuations, not just this increment.
Declaration counts are inventories, not closed objectives. Evidence:

- `evidence/resumed-lean-gate-final.log`
- `evidence/resumed-lean-adversarial-final.log`
- `evidence/resumed-lean-final-provenance.json`
- `evidence/resumed-theorem-type-update.log`
- `evidence/resumed-reviewed-theorem-statements.log`

The final gate ran after the negative tests, so the saved provenance is fresh.
All 62 actual Rust polynomials match the reviewed Lean extraction. Only c52
differs from the recovered previous extraction. Native tests pass: 92 ZK tests,
one existing ignored ZK test, and all three focused core egress tests. Logs:
`resumed-air-boundaries-before.log` (the two expected failures),
`resumed-air-boundaries-after.log` (eight passing focused regressions),
`resumed-zk-v5-full.log`, `resumed-air-extraction-v5.log`, and
`resumed-two-attestors.log` in `evidence/`.

Pass 2 of this increment inspected actual constraints, theorem premises and
the relevant native verifier/service/registry paths. It found and repaired the
absolute-span bug, span-check overflow, stale manifest domain, weak cast-only
arithmetic helper and absent independent-attestor composition. Counterexamples,
nonvacuity witnesses and successful native roundtrips accompany the repairs.
The reviewed statements retain explicit crypto, storage, platform and compiler
boundaries. Neither the hash-collision alternatives nor valid-trace premises are
presented as a cryptographic soundness proof.

The actual auxiliary audit still produces equal-input/different-output
counterexamples for all five auxiliary AIRs; its exit code 1 is expected and
records unresolved findings, not a passing circuit audit. All four detection
harness tests pass. See `evidence/resumed-aux-air-audit.json`, its log and
`resumed-aux-air-tests.log`. These findings remain open in area 19.

This is a completed review of the named increment. Full twenty-area semantic
review and implementation closure remain incomplete: **20 open, 0 full
sign-offs** under the current register. No Harbor scaffold, commit, push,
approved-key migration or macOS/hardware test was performed in this continuation.
