# LAT-05 bounded exact-main admission contract

Status: specification for a future portable Lean task; this is not a scaffolded
Harbor task or an executed task verifier. The task repairs the admission model
in `proofs/lean4/Enclave/TransportClosure.lean`, using the existing
`Enclave.Protocol` trace machinery. Its behavior refines
[FS-702 ADM-01–06](../FEATURE_SWARM_SECURITY_PROFILES.md#321-exact-requested-metadata-and-eager-bundle-admission)
and [FS-701 main/companion bindings](../FEATURE_POST_AR_MODEL_ADAPTERS.md#321-main-and-companion-bindings-at-admission).

## Scope and frozen interfaces

The namespace is `Enclave.TransportClosure`. `Target` has exactly these fields:
`root : Nat`, `length : Nat`, `eager : List Nat`, `revoked : Bool`. Full target
equality includes every field, including eager-list order. Roots are abstract
identifiers. The catalog represents already authenticated records; this task
does not implement authentication, JSON parsing or a cryptographic hash.

Preserve the source-level interfaces of `Profile`, `Transport`, `Plan`, `Staged`,
`Effect`, `Certificate`, `State`, `Limits`, `Event` and `Target`, including their
constructors, field types and meanings. Preserve `ProtocolTrace.lean` and every
existing definition other than `validSelection` and its dependent `Decidable`
instance. In particular, preserve `directRoots`, `requiredTransport`,
`completeArtifacts`, `currentPlan`, `certificateValid`, `VisibleValid`, resource
checks, event transitions and trace execution. Existing model theorem names and
expanded types remain unchanged; their proof bodies may be adapted to the repair.
Additional helper definitions and kernel-checked lemmas may be introduced without
shadowing/replacing protected declarations. This scope does not permit changing
the events, hash/check functions or visibility semantics to make a theorem true.

Future packaging must publish the exact editable file paths and baseline theorem
inventory with its instruction. Those task paths have not been created here.
This contract does not depend on an undisclosed schema or hidden solver requirement.

## Complete acceptance relation

For every `catalog : List Target`, `main : Target`, `targets : List Target` and
`profile : Profile`, `validSelection catalog main targets profile` holds **if and
only if all** the following conditions hold:

| ID | Condition |
| --- | --- |
| `SEL-01` | The exact `main` record is a member of `catalog` and `main.revoked = false`. |
| `SEL-02` | `main.eager.length ≤ 15`, measured before deduplication. |
| `SEL-03` | `targets.map Target.root = (main.eager ++ [main.root]).eraseDups`, with the exact Lean4.14.0 `List.eraseDups` semantics. The resulting root order is significant. |
| `SEL-04` | Every selected target is an exact catalog member, is not revoked, and has positive length for L2/L3. Zero length remains permitted for L1. |
| `SEL-05` | The exact `main` record occurs in `targets`. A root match with different `length`, `eager` or `revoked` fields does not satisfy this condition. |
| `SEL-06` | For all selected records `a` and `b`, `a.root = b.root` implies `a = b`. This condition concerns selected records, not every record in the catalog. |

These are both rejection and acceptance requirements: do not add an always-refuse
branch, require globally unique catalog roots, or impose extra restrictions on
otherwise valid selections. Preserve a valid main-only selection, valid direct
companions and supported duplicate/self eager references. An unrelated catalog
alias may remain unselected without preventing admission. Direct eager closure
does not recursively include a companion's own eager list. A selected root
sequence with missing, extra, duplicated or reordered entries fails `SEL-03`
unless it equals that pinned expression.

This internal root-list order is not a native descriptor-order guarantee. Full
four-field target equality is the bounded model's coherence rule; it does not
require distinct production role/namespace metadata to be identical merely
because they reference the same content bytes.

## General proof obligations

Provide these declarations in `Enclave.TransportClosure` with exactly the stated
types and kernel-checked proofs. The declarations below are signatures; proof
bodies are the solver's responsibility. No extra hypothesis may assume the
property being proved.

```lean
theorem selected_main_metadata_is_exact (catalog : List Target) (main : Target)
    (targets : List Target) (profile : Profile)
    (h : validSelection catalog main targets profile) : main ∈ targets

theorem selected_same_root_has_coherent_metadata (catalog : List Target) (main target : Target)
    (targets : List Target) (profile : Profile)
    (h : validSelection catalog main targets profile) (member : target ∈ targets)
    (sameRoot : target.root = main.root) : target = main

theorem visible_certificate_has_exact_main_metadata (catalog : List Target)
    (hash : List Nat → Nat) (s : State) (c : Certificate)
    (valid : VisibleValid catalog hash s) (member : c ∈ s.visible) :
    ∃ a ∈ c.artifacts, a.owner = c.plan.id ∧ a.target = c.plan.main ∧
      a.sealed = true ∧ a.bytes.length = c.plan.main.length ∧ hash a.bytes = c.plan.main.root
```

The last theorem must connect the repaired admission result to the existing
certificate semantics. Preserve the existing arbitrary-history resource and
visible-certificate theorems. Their conditional interpretation stays intact:
hash/check inputs, logical effects and successful cleanup are model interfaces.
Finite examples alone do not discharge the universally quantified declarations.

## Behavioral acceptance and preservation

The future verifier must rebuild source and check the complete SEL relation
independently, alongside the following public behavior families. Fresh roots,
lengths, list shapes and profiles may vary without changing these requirements.

| Checks | Required result |
| --- | --- |
| Catalog contains requested main and another same-root record with different length; selection uses the alias | Refuse selection/reservation; retain unchanged state. Accept the matching exact-main selection in the same catalog when SEL-01–06 hold. |
| Same-root alias differs in eager metadata; missing main; revoked main/companion; unsigned selected member | Refuse whenever a SEL condition fails. Authentication itself remains an input boundary. |
| Valid main alone; valid main plus direct companions; duplicate/self references within the 15-entry limit | Accept the selection under the pinned root-list semantics. Main→A→B does not require B unless B is also a direct main reference. |
| 15 repeated eager entries versus 16, missing/extra/reordered selected roots, L1 empty versus L2/L3 empty | Enforce the exact limits, order and profile-specific nonempty rule in SEL-02–04. |
| Complete valid staging, effects and commit using the preserved transitions | Reach a visible certificate containing a sealed owned artifact with the exact main metadata, length and modeled hash; release modeled retained stages/reservations. |
| Partial/corrupt/truncated content; stale snapshot; conflicting root reservation; per-artifact/retained-byte quota excess; L3 registry fallback | Preserve the existing refusal and state-transition behavior. Only valid complete current certificates become visible. |
| Failed cleanup; successful cleanup; cleanup of a different plan after one commits | Preserve failed-cleanup ownership, valid recovery, foreign effects and committed visibility. |

Do not require every arbitrary `Certificate.artifacts` list to be a bijection
with its selected target list: the frozen `completeArtifacts` contract states
required-member existence, not absence of additional members. A stronger
certificate/cardinality contract is separate work.

## Trusted verification and environment

Use Lean4.14.0 and its Std library, with all dependencies baked into offline
images. Python3 may orchestrate checks. This slice needs no Rust, mathlib, Mac,
root helper, native APFS operations, production credentials or runtime network.
The full repository gate has additional existing locked dependencies; it is a
different environment from this isolated task slice.

The verifier must own its compiler, import roots, protected definitions/types,
SEL reference and tests outside solver-controlled state. Rebuild in a clean
directory from declared source artifacts; ignore submitted `.olean` files,
binaries, test reports and rewards. Check definitions and theorem kinds/types
and audit transitive axioms. Allow only the standard `propext`, `Quot.sound` and
`Classical.choice`; reject custom axioms, admitted proofs, `sorry`, `admit`,
`native_decide` and unsafe proof dependencies. A correct equivalent repair must
not be rejected merely for differing from a solution-specific source hash.

Demonstrate detection of weakened theorem statements, replaced protected
definitions, invalid imported proofs, skipped imports, forged result files and
an always-refuse or alias-specific hard-coded predicate. These are verifier
authoring requirements, not a claim that this task verifier already exists.

Linux aarch64 model execution exists. Linux x86-64 execution, task images,
independent task verifier, oracle/nop validation, dedicated toolkit reviews,
spec/test cross-check and regular/cheat trials remain task-authoring work.
Full Rust/source correspondence, cryptographic integrity, physical delivery,
allocation/RSS guarantees and production acceptance remain outside this task.
