# L4G-19: Actual auxiliary AIR relations and STARK soundness

Status: PLANNED. Original area 19 remains IN PROGRESS. This dossier is a chain
of separate tasks; it is not a single bounded benchmark assignment.

## Starting point and source anchors

All 62 extracted `EpochAir` polynomials support real field/range, slot-coverage
and integer accounting results. The current domain is `EpochAir-v5-full-span`.
Those results do not constrain the journal/fleet/nullifier/QIF roots. Five
auxiliary AIRs have actual counterexamples and are not instantiated by the epoch
engine. Existing FRI degree/coefficient models do not prove probabilistic FRI
or commitment soundness.

Inspect `crates/enclave-zk-auditor/src/zk/{air,engine,manifest,poseidon2_air,merkle_air,sig_air,imt_air,lasso_dfa,lookup}.rs`,
its `ASSURANCE.md`, `crates/enclave-core/src/poseidon2.rs`,
`tools/zk-audit/audit_chips.py`, `tools/zk-audit/tests/`,
`scripts/extract-epoch-air.py`, `crates/enclave-zk-auditor/tests/` and
`proofs/lean4/Enclave/{EpochAirCorrespondence,EpochAirSlotCoverage,FriProximitySoundness,StarkAirSoundness}.lean`.

## L4G-19A: Freeze the full cryptographic relation

Specify public inputs, private authenticated witnesses, enrolled authorities,
event encodings, domain separation, range bounds and all cross-chip relations.
Inventory every claimed root and the constraints that must establish it. Fix
whether each event requires a public-key signature, a registered symmetric MAC,
or another project-authorized construction. A MAC-shaped chip cannot silently
substitute for public-key attestation. Derive statement semantics independently
of the circuit and publish a nontrivial valid witness plus each existing attack.

Close this design task only with precise schemas/equations and reviewed security
assumptions usable by the following tasks; design closure is not circuit closure.

## L4G-19B: Complete Poseidon2 permutation and absorption

Implement actual round constants, external/internal linear layers, S-box powers,
absorption, domain/length encoding, state schedule and output extraction for the
project's real field/parameters. Extract all actual constraints and prove that
any satisfying active trace computes the independently specified permutation/
hash, with explicit padding and boundary handling. Prove honest witness
generation satisfies them; an unsatisfiable circuit is not sound implementation.

Reject changed output, absorbed limb, round constant, linear layer and skipped
rounds using actual `Air::eval`; accept independently computed native vectors.
This proves the hash computation relation, not hash collision resistance.

## L4G-19C: Authenticated Merkle paths

Constrain left/right ordering, Boolean directions, leaf/node domains, height,
index/size and parent hashes through the completed hash chip. Prove an accepted
opening reconstructs its authenticated public root and composes with area 18's
position/size/collision theorem. All digest limbs and row boundaries must be bound.

Test altered parent/root/sibling/index, padding-as-member and valid paths. Evaluate
actual exported polynomials and use real final-proof tests once integrated.

## L4G-19D: Real signature/MAC and key registration relation

Implement the construction frozen in 19A, binding message, event domain, key,
tag/signature and authenticated enrolled authority. Prove satisfying traces
perform the specified verification and honest authorized witnesses satisfy it.
If a MAC is authorized, constrain key derivation/registration and the actual
PRF computation; a private unconstrained key does not prove issuer authority.

Test independently generated authorized messages, wrong keys, changed message/
tag, unregistered key and all old unconstrained-column witnesses. State
unforgeability as a cryptographic boundary, not as an axiom that directly asserts
the application authorization conclusion. Schema changes require a reviewed
version/key-domain transition.

## L4G-19E: Authenticated indexed-tree transitions

Constrain actual leaf contents, next pointers, ordered intervals, roots and
pre/post update paths using completed hashing/membership. Prove nonmembership
and insertion/update semantics preserve ordered uniqueness and bind the root
transition to the event/nullifier. Range and comparison equations must lift to
integers without field wrap.

Test forged interval, pointer/root substitution, duplicate insertion, changed
update path, field-wrap witnesses and valid insert/nonmember traces. A native
interval comparison without authenticated tree paths is not closure.

## L4G-19F: Complete byte-DFA relation

Constrain bytes to 0..255, actual character classes, every transition, reject
state and stream/chunk continuity, including carry and padding. Prove satisfying
traces recognize the independently specified published scanner language; connect
that language to the applicable 16C detector contract. Honest scanner traces
must satisfy the circuit.

Test forged digit/hyphen flags, a hidden reject state, cross-chunk pattern,
invalid byte/state and valid clean/rejected texts against actual constraints.
This cannot establish absence of PII outside the stated detector language.

## L4G-19G: Multi-phase lookup/permutation protocol

Implement the actual commit-primary/sample-extension-challenge/commit-auxiliary
schedule and verifier transcript. Define whether each argument establishes a
permutation, table membership or multiplicities; the present column-permutation
helper is not a general cross-table lookup. Prove all first/last/transition terms,
inverse/pole conditions, table consistency and multiplicity obligations. Derive
the conditional failure probability over the real extension field/challenge
distribution with explicit degree bounds, rather than assuming random challenges
sampled before commitment are safe.

Test duplicated/missing table entries, challenge reuse or precommit choice,
first/last row omission, forged inverse, multiplicity mismatch and honest shuffled
inputs. Match the actual engine phases; an unused helper cannot close this task.

## L4G-19H: End-to-end epoch relation and versioned verifier

Instantiate the completed chips and cross-table protocol in the proving and
verifying engines. Prove accepted constrained events build the claimed journal,
fleet, nullifier and QIF roots, with actual slot accounting and enrollment.
Compose all local results; binding a caller-supplied root in a transcript is not
evidence of its truth. Update constraint extraction, witness construction,
manifest and verifier-key domain, and document compatibility/migration.

Use valid final proofs and forged public roots/events, omitted chips, changed
lookup tables and mismatched old keys in both supported engine configurations.
Keep current v5 range/span/degree regressions. Production approved-key rollout is
a separate authorized operation; never silently relabel old proofs or keys.

## L4G-19I: Probabilistic FRI/commitment soundness

Formalize the pinned engine's actual field/extension, low-degree extension,
folding/query distribution, commitment openings and transcript schedule. Prove
the algebraic and probabilistic lemmas needed to bound acceptance of a false
relation, then compose FRI, lookup and commitment failure terms for the actual
parameters. State hash collision and Fiat-Shamir/random-oracle assumptions
precisely. Merely postulating `FriSound` or showing degree-field halving cannot
close the missing probabilistic result. Split into additional bounded tasks with
frozen statements as needed; retain the parent gap until composition is complete.

Cross-check real parameter rejection, malformed degrees, commitments/openings,
domain/key mismatches and valid proofs. Tests do not empirically establish the
claimed negligible probability; that bound must be kernel checked.

## Closure and dependencies

19A precedes B..I. B precedes C/D/E; E also needs C. F uses 16C. G needs the
reviewed cross-chip relation; 18B uses C/G. H uses B..G, 18B and the authenticated
journal/QIF contracts (09A/14C). I uses the actual G/H configuration plus 00B
for a source claim. No local proof may assume the full epoch-soundness conclusion.

Run the auxiliary audit with per-chip dispositions: every repaired witness must
be rejected while unrepaired chips remain reported as vulnerable. Do not turn
its expected exit 1 into an unconditional success or delete the harness's
vulnerable controls. Even an audit with no fixture counterexample proves only
those checks passed. Full closure requires extracted relation proofs, actual
integration, probabilistic composition and both audits under [README.md](README.md).

## Source-derived details and boundary cases

Freeze all 57 current public values: SPAN/CAP/USED_IN/USED_OUT; J_IN/J_OUT,
NULLIFIER_E, R_FLEET_PK, QIF_ROOT_PREV/QIF_ROOT_CURR; both u32 limbs of each
absolute endpoint; and COHORT_SIZE. The current relation has width 52 and 62
extracted polynomials. Those are accounting facts, not authentication of the
root groups. Every future layout change needs reviewed extraction, witness,
manifest and verifier-key updates. Define canonical byte-to-field encodings,
integer-limb ranges and admitted public-value conversions so modular reduction
cannot silently change the independent statement.

Record both ordinary and hiding PCS configurations, extension-field degree,
blowup, query count, final polynomial length, proof-of-work and challenge/commit
schedule from the actual pinned engine. Honest-witness completeness, algebraic
constraint implication and probabilistic proof-acceptance soundness are separate
results. L4G-19H consumes membership subrelation 18B; L4G-19I closes the later
probabilistic composition. Seeded hiding/blinding does not itself prove zero
knowledge; that is an explicitly separate claim unless added to the contract.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-19A acceptance contract

- **Kind:** design.
- **Quantified domain:** Every public/witness field in the proposed full epoch relation, all event encodings, authorities, domains, field representations and cross-chip interfaces.
- **Required result:** Deliver independent schemas/equations, accepted honest witnesses and rejected attack witnesses; map each claimed root to explicit constraints and freeze signature/MAC authority semantics.
- **Positive witness:** A nonempty valid full event relation with real bound inputs.
- **Semantic mutation:** Design a root as transcript-only data or allow an unconstrained private MAC key to establish enrollment.
- **Proof accounting:** no new security theorem is claimed merely by completing this design slice.

### L4G-19B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All active/padding rows, field inputs and message domains under the exact real Poseidon2 parameters and encoding.
- **Required result:** Extract actual constraints and prove satisfying traces compute the independent full permutation/absorption/output relation, and honest native witnesses satisfy them.
- **Positive witness:** Independent native sponge/permutation vectors with multiple absorption blocks.
- **Semantic mutation:** Alter an output limb, round constant, absorption equation or linear layer while preserving auxiliary squares.
- **Proposed declaration:** `Enclave.Crux.actual_poseidon_constraints_iff_native_hash_relation`.

### L4G-19C acceptance contract

- **Kind:** proof.
- **Quantified domain:** All actual Merkle rows, indices/heights/size encodings and hash-chip interfaces under 19B.
- **Required result:** Prove actual constraints and cross-chip equalities establish ordered domain-separated parent hashing to the authenticated root and compose exact size/index binding.
- **Positive witness:** Valid ordered member path including non-power-of-two padding rules.
- **Semantic mutation:** Leave one parent/root limb or direction/position relation unconstrained.
- **Proposed declaration:** `Enclave.Crux.actual_merkle_constraints_bind_authenticated_opening`.

### L4G-19D acceptance contract

- **Kind:** proof.
- **Quantified domain:** All message/key/tag/signature rows for the construction frozen by 19A and its registered authority relation.
- **Required result:** Satisfying traces implement the actual signature/MAC verification and registration relation, and authorized honest witnesses satisfy them; unforgeability is a separately disclosed primitive boundary.
- **Positive witness:** Independently generated authorized event/signature or approved registered MAC.
- **Semantic mutation:** Choose an arbitrary witness key or tag without constraining it to registered authority.
- **Proposed declaration:** `Enclave.Crux.actual_authentication_constraints_bind_registered_issuer`.

### L4G-19E acceptance contract

- **Kind:** proof.
- **Quantified domain:** All authenticated indexed-tree leaf/pointer/interval/root pre/post witnesses and bounded field/integer comparisons.
- **Required result:** Derive genuine nonmembership and ordered unique insertion/update from actual hash paths and no-wrap range proofs, with event/nullifier binding and honest witness completeness.
- **Positive witness:** A valid insert with authenticated interval neighbors and updated root.
- **Semantic mutation:** Forge neighbors/next pointers or satisfy a comparison through field wrap.
- **Proposed declaration:** `Enclave.Crux.actual_imt_constraints_refine_authenticated_update`.

### L4G-19F acceptance contract

- **Kind:** proof.
- **Quantified domain:** All byte/state/chunk/padding rows for the published DFA language and its detector-specific relation.
- **Required result:** Constrain byte ranges/classes, every transition, rejection and continuity; satisfying traces implement the stated scanner and honest admissible traces satisfy constraints.
- **Positive witness:** A clean multi-chunk stream plus a correctly rejected defined-language pattern.
- **Semantic mutation:** Set digit/reject flags independently of the byte/next-state relation.
- **Proposed declaration:** `Enclave.Crux.actual_dfa_constraints_match_stream_language`.

### L4G-19G acceptance contract

- **Kind:** proof.
- **Quantified domain:** All frozen primary trace/table inputs, multiplicities, postcommit extension challenges and auxiliary traces.
- **Required result:** Prove the intended permutation/lookup relation except a quantified bad-challenge event, with exact pole/degree/multiplicity bounds and actual transcript phase order; no precommit adaptive table choice.
- **Positive witness:** Honest shuffled multisets with duplicates of the correct multiplicities.
- **Semantic mutation:** Sample beta before committing primary columns or omit first/last terms.
- **Proposed declaration:** `Enclave.Crux.postcommit_lookup_failure_probability_is_bounded`.

### L4G-19H acceptance contract

- **Kind:** proof.
- **Quantified domain:** All actual prover/verifier public inputs, witness chips, lookups and both frozen engine configurations; syntactic byte-to-field admission is explicit.
- **Required result:** Derive the full independent event relation, actual accounting and authenticated journal/fleet/nullifier/QIF roots from extracted constraints and real integrated chip calls. This is constraint implication, not yet probabilistic proof acceptance soundness.
- **Positive witness:** An honest final proof plus a complete satisfying constrained event witness.
- **Semantic mutation:** Omit a chip or leave a root/byte-to-field encoding relation unbound while still absorbing it into the transcript.
- **Proposed declaration:** `Enclave.Crux.actual_epoch_constraints_imply_full_event_relation`.

### L4G-19I acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported frozen engine parameter sets, adversarial provers, verifier randomness/transcript and false independent event statements.
- **Required result:** Derive a kernel-checked quantitative acceptance bound by composing real FRI, lookup, commitment and Fiat-Shamir terms; conditions name real crypto assumptions instead of postulating the desired soundness.
- **Positive witness:** Honest proving/verifying completeness for the same frozen configurations.
- **Semantic mutation:** Replace probabilistic soundness with degree-field halving or omit one failure-probability term.
- **Proposed declaration:** `Enclave.Crux.actual_stark_false_relation_acceptance_bound`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
python3 scripts/extract-epoch-air.py
python3 tools/zk-audit/audit_chips.py --output /tmp/lean4-aux-air-audit.json
python3 -m unittest discover -s tools/zk-audit/tests -v
cargo test --locked -p enclave-zk-auditor --test air_range --test budget_width --test chips --test proof_scope
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
