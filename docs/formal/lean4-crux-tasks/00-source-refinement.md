# L4G-00: Source correspondence and theorem-contract infrastructure

Status: PLANNED. Shared prerequisite; not one of the original twenty areas.

The current register contains useful models and bounded Rust/Lean comparisons,
but no general Rust-to-Lean extraction pipeline. A copied function plus matching
vectors is not universal source verification. This task provides a bounded,
explicit route to deriving implementation claims without assuming simulation.

## Existing inputs

- `proofs/lean4/Enclave/ExtractionGapDefense.lean` is a handwritten model.
- `scripts/check-lean.py`, `scripts/update-lean-theorem-types.py` and
  `proofs/lean4/theorem-types.json` implement the current proof gate.
- `proofs/lean4/transport-contracts.json` protects the reviewed transport
  definitions and root/test imports; it is integrity evidence, not extraction.
- `scripts/check-formal-correspondence.py` and
  `scripts/check-protocol-correspondence.py` provide execution comparisons.
- `crates/enclave-tool-host/src/ticket.rs` supplies a small byte-encoding pilot.

## L4G-00A: One reviewed source-to-semantics pilot

Freeze a supported, loop/byte/integer subset around ticket signing-byte
construction. Define source syntax and operational semantics, including checked
integer operations, slices, branching and error returns. Provide a checked
translation/certificate binding the actual supported source to Lean terms and
prove its preservation theorem. State the parser/compiler/runtime trusted base.
Unsupported constructs and changed source must fail closed, not fall back to a
handwritten substitute. A generated Lean file alone is not a verified extractor.

Acceptance: for every supported input, a source execution maps to the modeled
output or error through a proved simulation; prove totality on the published
valid domain. Show one actual valid ticket and reject altered source literals,
endianness, a missing check, unsupported syntax and a changed dependency.
Any unverified front end remains an explicit implementation-assurance gap.

## L4G-00B: Reusable component contracts and trusted verification

Extend the pilot method component by component rather than claiming full Rust
semantics from one encoder. Define reusable contracts for finite machine
arithmetic, authenticated verification results, durable writes, atomic
publication and concurrency linearization. Each consumer must discharge its
local obligations; a generic `Simulation` parameter cannot close its task.

Bind frozen statements **and referenced definitions** to trusted task inputs.
Rebuild submitted sources with trusted Lean/tooling. Require a consumer theorem
that actually invokes the new result. Demonstrate rejection of an empty input
domain, always-reject implementation, weakened definition, swapped source
digest and a simulation axiom. Keep accepted positive executions.

## Closure and limits

The pilot can close independently of later consumers. An area earns a source
claim only for its supported translated paths and discharged primitives; all
other paths remain open. Neither a compiler version nor a source hash proves
compiler correctness. Record the exact trusted boundary instead of claiming a
universal verification of Rust, the OS or external libraries.

Apply every source/test/documentation and two-pass requirement in [README.md](README.md).

## Source-derived details and boundary cases

The pilot must publish the exact compiler-level or source-level semantics it
checks. UTF-8 string length is a byte length, and Rust casts, allocation failure,
panic/abort and dependency calls need explicit treatment. An unverified parser
or translator remains in the trusted boundary even if its output compiles in
Lean. Bind source text, generated terms and supported dependency versions in
one checked certificate; a digest alone is not the preservation proof.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-00A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All executions of the published supported source subset; byte strings are UTF-8 where Rust String is used and machine casts have explicit bounds.
- **Required result:** Derive source-to-model simulation and encoder totality on the valid domain; reject unsupported syntax and source/certificate mismatches.
- **Positive witness:** A valid V2 ticket with and without a module digest.
- **Semantic mutation:** Alter endianness or a domain byte while leaving the copied Lean encoder unchanged.
- **Proposed declaration:** `Enclave.Crux.source_execution_refines_ticket_encoding`.

### L4G-00B acceptance contract

- **Kind:** infrastructure.
- **Quantified domain:** The frozen specification, dependency closure, source certificate, compiler and verifier inputs for each supported component.
- **Required result:** Deliver a reusable checked contract interface, a real pilot consumer and trusted verification that protects definitions as well as theorem types; do not supply simulation as an unproved parameter.
- **Positive witness:** The pilot proof and production witness pass in a fresh verifier.
- **Semantic mutation:** Keep the theorem type but redefine its referenced safety predicate to True.
- **Proof accounting:** no new security theorem is claimed merely by completing this infrastructure slice.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
python3 scripts/check-lean.py
python3 -m unittest discover -s scripts/tests -p test_lean_gate.py
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.

## Implemented bounded guard pilot, not closure of L4G-00A/B/C

The [selected transport guard contract](../transport-guard-source-contract.md)
provides a strict shallow source translator, independent acceptance relations,
mandatory source agreement and actual regenerated-mutant compiler checks.
It is a trusted fragment frontend, not a verified Rust frontend, source-wide
stuttering simulation or proof of macro/type/cfg/caller resolution. The original
full-source contracts and their PLANNED dispositions remain unchanged.
