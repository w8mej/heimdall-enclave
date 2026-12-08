# L4G-04: Complete semantics of the admitted Starlark subset

Status: PLANNED. Original area 4 remains IN PROGRESS.

## Starting point and source anchors

`PlanSafety.lean` proves progress/preservation for a closed arithmetic/conditional
fragment. Production accepts substantially more syntax. Inspect
`crates/enclave-agent-runtime/src/plan/{ast_check,interpreter,frozen,ref_value}.rs`,
`crates/enclave-agent-runtime/tests/plan_interpreter.rs`,
`proofs/lean4/Enclave/{PlanSafety,SmallStepSemantics}.lean`.

Current main has distinct entry points. Standalone `EnclaveStarlarkV1::execute`
deliberately leaves tool dispatch unwired; authority-bearing `execute_live` uses
`live_check`, `PlanRuntime` and a narrower bounded syntax. Freeze each entry
point's accepted language independently. Preserving broad standalone syntax does
not authorize extending live execution to functions, recursion or callbacks
that its checker currently refuses. Include
`crates/enclave-agent-runtime/src/plan/live_check.rs` and
`crates/enclave-agent-runtime/tests/f65_execution.rs` in the source bridge.

## L4G-04A: An exhaustive acceptance/semantics contract

Inventory every statement/expression and profile-dependent branch of the actual
checker. Define environments, assignment/aliasing, scopes, functions/lambdas,
returns, collections/indexing, conditionals, loops, comprehensions and errors
for every construct admitted in its supported profiles. Match the actual reserved
names and tool-call argument restrictions. Prove accepted ASTs have defined
evaluation steps or specified runtime errors, with type/value invariants where
the language supports them. Do not claim that every well-formed program succeeds.

Prove the real checker-to-AST translation covers every admitted constructor.
Syntax outside a chosen task slice must be an explicit remaining gap; do not
silently remove previously accepted syntax merely to make the theorem smaller.
Successful functions, scopes and collections must accompany rejection tests for
rebinding, alias-based tool dispatch, loads and profile-specific loop violations.

## L4G-04B: Fuel, denial and mediated effects

Define evaluation fuel/cost and tool-call traces independently of acceptance.
Prove bounded execution or explicit fuel exhaustion, no effect after denial or
exhaustion, and that each tool effect uses the checked target and resolved
arguments. Relate real Starlark callbacks and exception handling to these
semantics using 00B. Prove actual loop/call cost bounds where claimed; a bounded
syntactic `for` does not by itself exclude recursion or expensive callbacks.

Test nested calls, recursion/resource exhaustion, exceptions around tool calls,
partial execution and valid permitted effects in the actual interpreter.
Mutation controls must detect an unchecked callback or swallowed denial.

## Closure and dependencies

04A uses 00B; 04B also uses 03A, 05B and the authorization/ticket contracts for
effects. The checker, language semantics and evaluator must be distinct enough
that acceptance does not simply contain the desired safety proposition. Apply
the shared source/tests/docs/two-pass contract in [README.md](README.md).

## Source-derived details and boundary cases

`PlanSafety.lean` has six expression constructors and a separate bounded-loop
trace model; it is not the production AST. The actual walker accepts assignments,
functions/lambdas, collections/indexes/slices, formatted strings and profile-
dependent comprehensions, and rejects load statements. Inventory parameter
bindings, defaults, shadowing and reserved builtins as well as statement kinds.
The public interpreter consumes source text: parser/AST admission and runtime
callback behavior need separate correspondence obligations. Frozen dialect and
execution-step limits must be attached to each supported profile.
The broad walker described here is not the live-execution checker. The live
subset admits bounded direct tool calls, literal containers, scalar comparisons
and booleans, and bounded literal ranges; derive its exact restrictions from
`live_check` and `execute_live`, retaining AST/work limits, cancellation/Wipe,
authority mediation and successful permitted dispatch.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-04A acceptance contract

- **Kind:** proof.
- **Quantified domain:** Every constructor admitted by the actual checker in each frozen profile, including environments, calls, bindings, collections and runtime errors.
- **Required result:** Translate all admitted constructs to independent evaluation semantics; prove defined progress or specified runtime error and preservation of applicable value invariants. No silent syntax restriction.
- **Positive witness:** Accepted function/scoping/collection programs with normal and specified error results.
- **Semantic mutation:** Omit an accepted AST constructor from translation or treat shadowed reserved calls as ordinary calls.
- **Proposed declaration:** `Enclave.Crux.admitted_native_ast_has_complete_operational_semantics`.

### L4G-04B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All accepted programs, actual fuel/call budgets, resolved arguments and callback outcomes including recursion and denial.
- **Required result:** Evaluation terminates within the published resource contract or reports exhaustion; no subsequent governed effect occurs after terminal denial/exhaustion and every tool callback is mediated by its checked target/arguments.
- **Positive witness:** A permitted tool call and a program that exhausts fuel without a later callback.
- **Semantic mutation:** Catch a tool-dispatch denial and continue with an unmediated callback.
- **Proposed declaration:** `Enclave.Crux.native_fuel_and_tool_trace_refines_checked_execution`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --test plan_interpreter
cargo test --locked -p enclave-agent-runtime --test f65_execution
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
