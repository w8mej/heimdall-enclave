# Lean 4 coverage-gap task specifications

These specifications turn the remaining gaps in the [twenty-area register](../../../proofs/lean4/COVERAGE.md)
into future implementation assignments. They preserve the original scope: all
twenty areas, production links, tests, documentation and two audit passes.
**All 57 catalogued full-source slices are planned; these specifications close no proof or defect.**
The [assurance ticket](../lean4-coverage-ticket.md) remains authoritative for
executed work. This directory is a task-design backlog, not a validated Harbor
package, reference solution or record of completed verification.

The [L1/L2/L3 Lean additions](../../FEATURE_LEAN4_ADDITIONS.md) define six transport
objectives (LAT-01–06), including cancellation, broker ownership and
keyring persistence. Their six partial model implementations and gate/audit
results have a [separate record](../transport-lean-implementation.md). They
retain missing source, correspondence, native and hardware obligations; the
feature documentation itself is not proof evidence.

The detailed [contract](CONTRACT.md), [57 per-slice obligations](contracts.json)
and [closure-record schema](closure-record.schema.json) specify domains,
proposed declarations, actual source symbols, regression entry points and
evidence fields. Proposed theorem names are future outputs, not existing
kernel declarations. The [two-pass content audit](AUDIT.md) records the omissions
found and the source-based corrections made to this backlog.

The import was reconciled to current main, preserving current Rust and the later
transport proofs. The [transport map](transport-mapping.json) accounts for
L1/L2/L3, current source/tests, reviewed theorems and remaining gaps.
The later [selected guard increment](../transport-guard-source-contract.md)
adds nine bounded source-fragment obligations through a trusted shallow
translator, outside the 57 planned slices. The catalog selects a new versioned
source snapshot; the preceding integration snapshot and its results remain
historical and unchanged. Snapshot integrity itself establishes no proof closure.
[L4G-10C](10-artifact-admission.md#l4g-10c-bounded-exact-main-model-repair) is a
separate implemented bounded model repair, excluded from the 57 planned slices.
The consolidated open obligations are in [leangaps.md](../../../leangaps.md).

## How to use the specifications

Each numbered area has independently identifiable slices (`L4G-01A`, etc.). Select
one slice, freeze its source snapshot and public theorem contract, and package
that bounded objective. An area dossier is usually a sequence of tasks, not one
eight-hour assignment. The shared [implementation bridge](00-source-refinement.md)
and [closure audit](21-final-audit.md) are prerequisites for full-area sign-off.
No expert-duration estimate is asserted before a reference solution is measured.
Large cryptographic or language-semantics slices must be split further if needed.

The [catalog](catalog.json) records IDs, dependencies, execution environments and
planned status: **53 area slices and four shared infrastructure/audit slices**.
Dependencies are completion prerequisites, not requirements to run unrelated
work serially. Slice dependencies are explicit in the catalog; a later letter
alone imposes no prerequisite. The [original baseline](baseline.json) and
[original audit baseline](audit-baseline.json) preserve the fork's historical
working-tree hashes. The catalog now selects the
[integration snapshot](integration-baseline-20261113.json), captured against
main `c4a0f303` plus the recorded documentation changes. HEAD alone does not
identify uncommitted inputs. These inventories are not distributable archives;
package the actual hashed bytes. Historical PASS reports are not current results.

Run `python3 -B docs/formal/lean4-crux-tasks/check-backlog.py` and
`python3 -B -m unittest discover -s docs/formal/lean4-crux-tasks -p 'test_check_backlog.py'`
from the repository root. These check documentation/snapshot integrity and
mutation rejection only. The mandatory Lean gate below remains separate.

## Twenty-area map

| Area | Specification | Main remaining obligation |
|---|---|---|
| 1 | [Execution tickets and replay](01-tickets-replay.md) | Actual bytes, crash-safe dispatch and durable replay compose |
| 2 | [Delegation](02-delegation.md) | Authenticated authority, attenuation registration and service accounting |
| 3 | [Capability heap](03-capability-heap.md) | MAC, turn and provenance match real resolution |
| 4 | [Starlark](04-starlark.md) | Entire admitted AST, evaluator, fuel and tool calls |
| 5 | [IFC](05-ifc.md) | Literal provenance, real labels and authorized information release |
| 6 | [Authorization](06-authorization.md) | Real Cedar/Biscuit decisions, cache facts and policy snapshots |
| 7 | [DPoP](07-dpop.md) | URI semantics and bounded replay match the verifier |
| 8 | [TUF](08-tuf.md) | Signed byte parsing, key authority and crash-safe rotation |
| 9 | [Ledger recovery](09-ledger.md) | Authenticated contents, storage ordering, locks and external anchor |
| 10 | [Artifact admission](10-artifact-admission.md) | Authenticated publication under changing metadata and revocation |
| 11 | [Cancellation](11-cancellation.md) | Generation checks cover real output and wipe paths |
| 12 | [Custody](12-custody.md) | Ordered ceremonies, durable nonces, leases and authenticators |
| 13 | [Egress](13-egress.md) | Durable joint reservations mediate every governed release |
| 14 | [Adaptive QIF](14-adaptive-qif.md) | Machine operations and all observations compose with both attestors |
| 15 | [Context DAG](15-context-dag.md) | Authenticated content/endorsement and safe sanitization mutation |
| 16 | [Scanners](16-scanners.md) | Real schema certificates, trellis and defined PII/redaction semantics |
| 17 | [IPC/resources](17-ipc-resources.md) | Ownership, concurrent histories, arithmetic, peer identity and framing |
| 18 | [Merkle/cohorts](18-merkle-cohorts.md) | Native construction and enrolled membership reach the epoch relation |
| 19 | [AIR/STARK](19-air-stark.md) | Missing circuit relations, lookup protocol and probabilistic soundness |
| 20 | [Stateful PF](20-stateful-pf.md) | Actual rules, flow/TCP semantics and native Darwin behavior |

## Required result for every implementation task

1. Implement the production change, where the gap requires one, and kernel-check
   the claimed theorem over an independently defined semantics. Include successful
   executions and rejected executions; an implementation that always refuses is
   not a solution. Do not assume the invariant, correspondence or desired security
   conclusion in a constructor, Boolean, imported axiom or theorem premise.
2. Export new modules through `proofs/lean4/Enclave.lean`, import meaningful Lean
   regressions through `proofs/lean4/Test.lean`, and extend the mandatory theorem
   list in `scripts/check-lean.py`. Review exact expanded theorem types and their
   definitions, then update `proofs/lean4/theorem-types.json` explicitly. A hash
   update is a record of review, not the review itself.
3. Keep Lean 4.14.0 and the locked mathlib revision unless an explicitly scoped
   toolchain migration is part of the assignment. No `sorry`, `admit`, custom
   proof axiom, `native_decide` shortcut or replacement theorem-as-definition.
   Disclose standard logical principles and all cryptographic/OS assumptions.
   The workspace declares Rust 1.89 as a minimum, with no root compiler-pin file;
   freeze an exact compatible compiler in each future task image as well.
4. Add adversarial production regressions at the actual affected entry points.
   Reproduce a defect before repair when one exists; for a new proof obligation,
   use a concrete invalid witness and a valid witness. Keep existing regressions.
   Bounded vectors do not establish universal Rust correspondence.
5. Update supporting source/assurance documentation, the coverage-register row
   and the defect ticket. Record theorem names, exact hypotheses, production
   functions/callers, checked relation, test commands/results, ignored or blocked
   cases, remaining assumptions and evidence hashes for the tested tree.
6. Complete both audits below. Model results, source correspondence and native
   evidence must be reported separately. Closing a slice does not close an area
   with other slices or external obligations remaining.

## Proof and implementation evidence levels

| Level | Required evidence | What it permits claiming |
|---|---|---|
| Model | Kernel theorem over explicit operational definitions | The stated mathematical/model property |
| Correspondence | Derived source semantics or checked translation plus a proved simulation, with its trusted boundary disclosed | The property of the identified supported source path under stated primitives |
| Regression | Actual compiled entry points on fresh varied inputs | Those executions agreed; no universal implication |
| Native | Identified host/VM/hardware, actual actions, outputs and restoration | Observed OS/hardware behavior on that configuration |

Do not upgrade a model or regression result to implementation proof by renaming
it. If a verified translation is unavailable, that gap stays open. Hardware and
cryptographic primitives can be explicit assumptions of conditional results;
they must not be presented as proved implementations. External evidence does
not turn a conditional theorem into universal OS or hardware verification.

## Two-pass closure contract

Pass 1 rebuilds from source in a clean pinned environment, checks kernel theorem
kinds and transitive logical dependencies, reviews theorem contracts and records
source provenance. It must demonstrate that admitted proofs, custom axioms,
weakened statements, removed imports and fake build output cannot pass.

Pass 2 reviews each objective against definitions, valid witnesses, adversarial
traces, source semantics and all release/admission callers. Reject impossible
premises, assumed conclusions, omitted accepted constructs, unused constraints
and model/production conflation. Record who performed each pass; do not claim
independent review when the same implementer performed both. Fix findings and
repeat affected checks before closing. See [the final audit](21-final-audit.md).

The existing common commands, run from the repository root, are:

```sh
python3 scripts/check-lean.py
python3 -m unittest discover -s scripts/tests -p test_lean_gate.py
python3 scripts/check-formal-correspondence.py
python3 scripts/check-protocol-correspondence.py
python3 scripts/extract-epoch-air.py
```

Add the relevant package/entry-point tests listed in each dossier. The commands
above do not yet enforce every future acceptance criterion in this directory.
Per-area commands are existing regression entry points, not evidence that the
future task is solved. Verify test selection and nonzero actual case counts.
When Rust compilation is necessary, use the existing lockfile and prefer
`CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2` to limit build storage and concurrency.

## Suggested order and environment boundaries

Start with current literal-provenance refinement (05A), source-bridge pilot (00A), and
real cryptographic relation design (19A). Language semantics, parser/byte
bridges, scanner certificates and persistence contracts can then progress on
their own inputs. Integrate lifecycle, custody, delegation, admission, egress
and QIF only after their prerequisites. Complete epoch integration and the
final twenty-area audit last.

Pure Lean and portable Rust work can be packaged offline with the compiler,
locked mathlib cache, Cargo dependencies and trusted verifier preinstalled.
The verifier must rebuild submitted source in a fresh separate environment,
use its own immutable contracts and inputs, and ignore agent-provided binaries,
logs, reward files and prebuilt `.olean` objects. Test altered definitions as well
as altered theorem statements; a type hash alone does not protect semantics.

Native Darwin/hardware slices require the separately authorized Mac runner.
Container-only tasks must state their conditional boundary. A VM can test the
capabilities it actually exposes; SEP, biometric, HID and physical-host claims
require the corresponding real devices. Missing runner/materials means NOT RUN
or BLOCKED evidence, never a fabricated pass. No native test or deployment is
performed by creating this backlog.

Before converting any slice into a Harbor package, freeze its solver-visible
contract, exact input/output schema and supported semantics; supply a measured
reference solution; exercise valid, invalid and mutated submissions; and run
the toolkit's proposal, validation and review workflow. Keep hidden instances
within published requirements. These dossiers do not claim those steps passed.

For a repeatable check of this backlog's structure, links, contracts, source
symbols, test targets, dependency graph and current snapshot hashes, run:

```sh
python3 docs/formal/lean4-crux-tasks/check-backlog.py
```

That check does not compile Lean/Rust or perform the semantic review for you.
