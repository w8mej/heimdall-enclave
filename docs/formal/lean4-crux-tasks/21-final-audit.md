# L4G-21: Final twenty-area closure audit

Status: PLANNED. Depends on every original-area slice and its recorded external
obligations. This is a closure task, not a substitute for missing implementation.

## L4G-21A: Reproducible mechanical audit

Freeze the final tree, toolchains, dependencies, source hashes, expanded theorem
types and their definitions. Build root, tests and verifier from fresh source.
Run the common gate and adversarial gate checks, all affected correspondence
checks, actual AIR extraction and relevant Rust suites. Preserve failed and
interrupted attempts separately from successful reruns. Inventory counts do not
measure objective completion. Review ignored tests individually. F66's original
regression is repaired and unignored on current main; its universal source/IFC
refinement and missing cryptographic relations still prevent full-area closure.

For each objective, require a real theorem of the promised type, no admitted or
custom-axiom dependencies, an imported test and at least one reachable successful
execution. Mutation controls must exercise the actual gate, not a copy of it.
No source edits may occur after the final provenance capture without refreshing
the affected evidence. Record exact commands, exits, test counts and hashes.

## L4G-21B: Semantic and end-to-end audit

Review all twenty objectives against the code and theorem definitions. Follow
every relevant dispatch, persistence, cancellation, endorsement and release
path. Confirm that the source relation is derived and not a desired conclusion
passed as an input. Inspect authentication authorities, primitive assumptions,
failure observations, concurrent operations and crash cuts. Check all AIR chips
are constrained **and used** by the verifier that makes the claim.

Require an objective matrix listing mathematical result, source-refinement
result, production callers, meaningful regressions, native evidence, remaining
assumptions and pass-1/pass-2 findings. Rerun counterexamples and successful
witnesses against the final source. Record reviewer identities/roles honestly;
two reads by one implementer are not independent specialist review.

## Required documentation and disposition

Update `proofs/lean4/COVERAGE.md`, `proofs/lean4/ASSURANCE.md`, affected component
assurance documents and `docs/formal/lean4-coverage-ticket.md` from the final
matrix. Do not overwrite historical evidence or old revision-specific claims.
Each original area is CLOSED only when all its slices, implementation links,
external obligations and both audit passes satisfy the preserved objective.
Otherwise retain IN PROGRESS with exact remaining work. Conditional theorem
closure must be distinguished from unconditional product assurance.

For future benchmarks, completing a bounded task earns only that published
slice's result. It cannot automatically mark its parent area CLOSED. Package
validation/trials, integration merges and production key approval are separate
records; none may be inferred from a passing Lean build.

Apply the shared acceptance and evidence requirements in [README.md](README.md).

## Source-derived details and boundary cases

Audit every original-area row, not only the 57 proposed slices (51 proposed
security theorem declarations). A design
or native slice may add no theorem, while a proof slice can require several.
Check actual test selection/counts and simulation/release/target distinctions.
Preserve previous failed and interrupted runs. A historical provenance hash
mismatch after a legitimate edit is a stale-evidence finding requiring a new
versioned snapshot, not license to rewrite the old report. This future product
audit is separate from the present documentation-content audit.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-21A acceptance contract

- **Kind:** audit.
- **Quantified domain:** Final pinned source/contracts/definitions, all original-area obligations, tests, immutable evidence and documented external dependencies.
- **Required result:** Rebuild and audit every required theorem/import/dependency, verify exact source provenance and run actual relevant suites with counts and mutation controls; unresolved obligations prevent parent closure.
- **Positive witness:** Final valid source and complete relevant tests reproduce from a clean environment.
- **Semantic mutation:** Accept stale .olean output, zero matched tests, a weakened definition or a changed source tree under old provenance.
- **Proof accounting:** no new security theorem is claimed merely by completing this audit slice.

### L4G-21B acceptance contract

- **Kind:** audit.
- **Quantified domain:** Every original objective, implementation caller, independent relation, primitive assumption and pass-1 artifact at the final source state.
- **Required result:** Perform and record the semantic/end-to-end review, resolve findings and populate the full closure matrix without treating model counts or conditional hardware contracts as product verification.
- **Positive witness:** Each claimed CLOSED row has all required distinct evidence levels and honest reviewer attribution.
- **Semantic mutation:** Close an area from a model-only theorem, unused circuit chip, absent native evidence or an assumed conclusion.
- **Proof accounting:** no new security theorem is claimed merely by completing this audit slice.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
python3 scripts/check-lean.py
python3 -m unittest discover -s scripts/tests -p test_lean_gate.py
python3 scripts/check-formal-correspondence.py
python3 scripts/check-protocol-correspondence.py
python3 scripts/extract-epoch-air.py
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
