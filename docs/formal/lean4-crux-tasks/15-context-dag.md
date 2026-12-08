# L4G-15: Authenticated context DAG and sanitization transitions

Status: PLANNED. Original area 15 remains IN PROGRESS.

## Starting point and source anchors

`DagProtocol.lean` derives parent existence/order and transitive taint monotonicity
over arbitrary construction histories. Actual ID overflow is repaired. Content
and endorsement authentication, sanitize-node mutation and source correspondence
remain. Inspect `crates/enclave-agent-runtime/src/context_dag.rs`,
`crates/enclave-agent-runtime/src/service.rs`,
`crates/enclave-swarm-syncd/src/sanitizer.rs` and
`proofs/lean4/Enclave/{DagProtocol,ContextDagProvenance}.lean`.

## L4G-15A: Content-bound authorized endorsements

Define node content identity, parent-edge identity, labels, endorsement authority
and the exact signed/authenticated statement. Prove an admitted endorsement
binds that node's actual contents and parents under the authorized policy and
cannot be transferred to changed bytes, another node or a different epoch.
Separate authenticity from sanitizer correctness and label-lowering authority.

Test swapped contents/parents, stale endorsement, unknown signer, content-digest
collision boundary, duplicate identity and valid bound endorsement through actual
construction/admission paths. A Boolean node field is not authenticated evidence.

## L4G-15B: Mutation and sanitizer refinement

Model the actual sanitize/mutate operation, including how descendants, IDs,
parent references and cached provenance are updated or invalidated. Prove it
preserves whole-graph acyclicity, parent validity and the policy-specific label
relation. Define the accepted sanitizer transformation independently and prove
its relevant property; do not infer arbitrary sanitizer safety from a signature.

Relate production construction/mutation histories to Lean. Test sanitizing a
node with descendants, rejected/failed sanitizer output, stale cached parent
labels, multiple parents and valid authorized lowering. Mutation of the node
update must invalidate an invariant or real entry-point regression.

## Closure and dependencies

15A uses 00B and 05B; 15B also uses the applicable 16C redaction/sanitizer
contract and 03B provenance rules. Full closure requires the actual mutation
and content-binding path, not only append-only DAG arithmetic. Apply source,
test, documentation and two-pass assurance rules in [README.md](README.md).

## Source-derived details and boundary cases

`ContextDag::sanitize_node` directly sets integrity to T1, marks sanitized and
replaces `content_hash`; its current signature supplies no authenticated
endorsement. `add_node` derives parent integrity but accepts confidentiality as
a separate argument. The future contract must explicitly choose whether that
argument is trusted or enforce the required parent confidentiality join. Preserve
the distinction between integrity endorsement and confidentiality release, and
specify descendant/cache invalidation when mutating an existing node.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-15A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All DAG nodes/parents/content hashes and authenticated endorsements scoped to node, epoch and sanitizer policy.
- **Required result:** Accepted endorsement identifies the exact content and parents under authorized integrity policy; it cannot be transferred to changed data or imply confidentiality declassification.
- **Positive witness:** A correctly bound endorsement changes only the authorized integrity property.
- **Semantic mutation:** Reuse endorsement after replacing content_hash or use a generic sanitized flag as authority.
- **Proposed declaration:** `Enclave.Crux.native_dag_endorsement_binds_content_and_authority`.

### L4G-15B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary actual add/sanitize/mutate histories with descendants, cached provenance, checked IDs and declared integrity/confidentiality rules.
- **Required result:** Derive graph acyclicity/parent validity and authorized taint behavior after mutation, and prove the relevant supported sanitizer property rather than assuming a signature makes all transforms safe.
- **Positive witness:** A valid sanitize operation with descendants preserves the specified provenance relation.
- **Semantic mutation:** Change a parent node label/content without invalidating cached descendant provenance.
- **Proposed declaration:** `Enclave.Crux.native_sanitize_mutation_preserves_graph_policy`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --lib context_dag::tests
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
