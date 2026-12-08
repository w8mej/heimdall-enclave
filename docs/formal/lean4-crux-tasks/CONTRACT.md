# Detailed task and closure contract

This supplements every dossier. The per-slice [contracts](contracts.json) are
planned requirements, not existing Lean declarations or executed results. Their
proposed names may be changed before packaging, but their quantified obligations
and supported domains must not be weakened to match an easier implementation.

## Inputs, outputs and admissible changes

Repository paths in these design documents are relative to the depot root.
A packaged task must publish its actual absolute root, map every referenced
input there and include the relevant specification. Neither hidden fixtures nor
private reviewer notes may add a requirement. Pin the exact Lean compiler,
mathlib and transitive dependencies, Rust compiler, Cargo lockfile, feature
sets, target architecture and system-library dependencies. Inventory `unsafe`,
FFI, panic/abort, allocator, threading and OS primitives that affect the claim.

Publish the independent specification and required theorem types/definitions in
trusted verifier inputs. Identify editable production files and new proof/test
files. The solver may repair implementation and add auxiliary lemmas. Changes
to the security objective, independent semantics, accepted input domain or
primitive assumptions require a new reviewed contract; they are not an ordinary
way to complete the original task. No runtime network fetch is a dependency
installation strategy for an offline task.

A proof-bearing slice delivers source, declarations, imported Lean regressions,
production regressions where applicable, documentation and a closure record.
A design slice delivers reviewed schemas/equations and executable witnesses,
without claiming circuit implementation. Infrastructure slices deliver the
actual checker/translation and its positive and malicious controls. Native
slices deliver real host/device evidence and cleanup; audit slices deliver
review findings and disposition. Do not require a new theorem from a hardware
test or invent one merely to satisfy a universal checklist.

## Precise meaning of a proof obligation

For each proposed declaration in `contracts.json`, define its input/state/event
types, initial-state predicate, operational transition, observation projection,
error result and representation relation independently of the conclusion. The
published domain includes malformed values at the relevant parser boundary and
machine limits; internal well-formed values can be preconditions only if their
admission has a separate proved obligation. A source execution may take multiple
steps per model step; disclose stuttering and termination assumptions.

Universal safety quantifies over all finite admitted histories and all relevant
supported configurations. Two-run results quantify over both executions and the
stated adversarial strategy. Probabilistic claims define normalized distributions,
conditioning, challenge timing and the exact bound. A result conditional on a
crypto/OS primitive names that primitive and its independent contract; the
application's security conclusion cannot itself be that primitive's contract.

Soundness alone is insufficient when the implementation can reject everything.
Prove honest-witness completeness or successful behavior for the published
valid class where applicable. A single positive test detects some vacuity but
does not prove total correctness. Arbitrary-history safety is not liveness,
exactly-once external effects or eventual availability. Specify these only when
the task actually requires and proves them. Count conservative reservation
consumption after an error honestly; never assume every failure is a no-op.

## Verification and mutation requirements

Commands in the contracts are **existing entry points**, not executed evidence
or a complete future verifier. Before awarding a result, list discovered tests
and confirm the intended cases exist and actually ran; Cargo can exit zero with
zero matching tests. Record failed, ignored and environment-blocked cases.
Default/simulation and release configurations are separate evidence: custody
integration tests enable simulation through dev dependencies and cannot certify
a release binary or physical authenticator. Validate production feature guards
with the existing release procedures in addition to portable tests where relevant.

Use fresh hidden keys, byte strings, identities, clock boundaries, crash cuts and
interleavings from the published domain. Rebuild in a fresh verifier with trusted
compiler, specifications, dependencies and checker. Exclude submitted binaries,
`.olean` objects, logs and JSON verdicts from the trust base. Ensure the chosen
reference solution passes and the unchanged starting tree fails the *new*
objective; existing green tests alone cannot establish task discrimination.

Every slice has a semantic mutation in `contracts.json`. Run that mutation
through the real verifier and require rejection, while retaining the correct
solution's pass. Also challenge a weaker definition, impossible premise,
extra security axiom, missing test import and unrelated theorem of the same
name. A type hash or source grep does not replace these semantic checks.
If a mutation is not type-correct, it tests compilation only; include a
type-correct weakening or an actual production defect as a semantic control.

## Evidence schema and status meanings

Use [closure-record.schema.json](closure-record.schema.json) for future records.
An empty planned record is not evidence of implementation. A checked record is
still an agent/reviewer report: a trusted verifier must rerun and inspect its
claims rather than accept its `status` field as the verdict.

The record's task kind must match the catalog. Each command identifies whether
it is required for closure, its expected and observed exit, and actual case
counts where applicable. Required successful regression runs exit zero and have
no failing cases; deliberate rejected submissions belong in mutation evidence.
Negative or interrupted historical attempts remain separate evidence. A schema
validator checks structure; it cannot verify source hashes against real files,
recompute expected behavior or decide whether a stated primitive is justified.

| Status | Meaning |
|---|---|
| PLANNED | Specification exists; no completed-result claim |
| IN_PROGRESS | Work exists but one or more obligations remain |
| BLOCKED | A named required external input/environment prevents remaining work |
| CLOSED | This published slice's obligations and both audits are satisfied |

A parent area remains IN PROGRESS while any slice, source link or required
external evidence is missing. A conditional theorem can be CLOSED within its
explicit assumptions without certifying those external primitives. The full
twenty-area sign-off continues to require the original implementation/native
obligations. Do not use a bounded benchmark result to silently narrow that scope.

The closure record contains the task/contract/snapshot identities; supported
configurations; theorem names, statements and definitions; source symbols and
callers; primitive assumptions; test commands, exits and actual case counts;
mutations; native results; documentation paths; two review passes; remaining
gaps; and timing. Record UTC start/end plus active versus setup/build/review/wait
time where measured. Do not estimate active proof time from a multi-hour wall
clock interval or assign a zero count/time when it was not measured.

## Snapshot and review provenance

[baseline.json](baseline.json) and [authoring-checks.json](authoring-checks.json)
preserve the original authoring snapshot. Later edits can legitimately make
those historical hashes differ. The catalog identifies the current audited
snapshot separately; never rewrite an old successful report to match new bytes.
Source hashes identify inputs, not proof of their semantics. A task package must
carry the actual source/dependencies and be validated after extraction.

This documentation audit has its own [report](AUDIT.md) and mechanical evidence.
It is separate from the future implementation two-pass audit in
[L4G-21](21-final-audit.md).
