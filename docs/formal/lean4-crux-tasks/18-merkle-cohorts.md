# L4G-18: Native Merkle construction and enrolled epoch membership

Status: PLANNED. Original area 18 remains IN PROGRESS.

## Starting point and source anchors

`MerkleProtocol.lean` and `MerkleIndexBinding.lean` establish ordered/padded
construction, exact claimed index plus size binding or an explicit hash collision,
and u32-length-framed key-pair injectivity. Unique digests exclude repeated key
pairs. Native wrong-leaf/index, framing, duplicate and padding regressions exist.
Source refinement, key-length admission and epoch integration remain. Inspect
`crates/enclave-zk-auditor/src/cohort.rs`,
`crates/enclave-core/src/poseidon2.rs`,
`crates/enclave-zk-auditor/src/zk/{merkle_air,engine}.rs` and the Merkle Lean modules.

## L4G-18A: Actual constructor, hash inputs and length bounds

Relate real hash framing, ordered leaves, padding, root size and native loop/index
operations to the existing collision-extraction result. Derive that all admitted
SEP/key encodings fit the proved u32 framing domain, with checked conversions.
Keep leaf/node/size domains separate. Do not assume a finite digest is globally
injective or replace collision resistance with an equality oracle.

Test maximum supported key lengths without huge allocations, length-conversion
failure, non-power-of-two sizes, duplicate identities, wrong claimed index,
padding substitution and genuine enrolled leaves using actual constructors.

## L4G-18B: Authenticated enrollment reaches the epoch relation

Connect actual enrollment authority and cohort root/size to the verifier's public
statement. Prove the constrained opening binds the enrolled key pair and claimed
index used by the authenticated epoch event; do not merely absorb an unconstrained
root into the transcript. Compose the real Merkle chip with the epoch relation.

Test an unregistered key, root substitution, accepted leaf at a different index,
changed size and a satisfying enrolled witness for the composed membership
subrelation. Final verifier integration tests are required by dependent 19H.
Removing membership constraints or enrollment binding must make a negative case
pass and therefore fail the trusted regression gate.

## Closure and dependencies

18A uses 00B and the hash primitive contract. 18B uses 18A and 19C/19G; its
theorem is a prerequisite for final epoch integration 19H. Key-pair uniqueness
does not prove 32 distinct physical hosts: that requires a separate authenticated
enrollment/device claim and stays outside the current mathematical uniqueness
result. Apply source/tests/docs/ticket and both audits in [README.md](README.md).

## Source-derived details and boundary cases

Bind `FleetLeaf`, `FleetNode` and `FleetCohortRoot` domains separately, including
u32 key-length framing, actual ordered padding, size commitment and native index
bounds. The cohort constructor requires at least 32 enrolled leaves; this is a
key-pair enrollment/count condition, not physical-host uniqueness. L4G-18B proves
the reusable membership/event subrelation before final engine integration.
Run its local satisfying/forged witnesses there; final end-to-end proof/verifier
checks belong to dependent L4G-19H. This avoids making 18B depend on its own
consumer. Canonical digest encoding and large length rejection need checked
admission without allocating multi-gigabyte fixtures.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-18A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported key byte lengths, cohort sizes, ordered/padded trees, native index loops and canonical digest encodings.
- **Required result:** Actual construction and verification refine the existing domain-separated size/position theorem or expose the explicit corresponding hash collision; prove admissible u32 framing casts and checked width arithmetic.
- **Positive witness:** A real enrolled member in a non-power-of-two cohort and its exact index.
- **Semantic mutation:** Reduce an out-of-range claimed index modulo tree width or truncate a key length cast.
- **Proposed declaration:** `Enclave.Crux.native_cohort_opening_binds_size_and_position_or_collision`.

### L4G-18B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All authenticated cohort roots/sizes and constrained key-pair openings for the actual event identity, independent of final engine wiring.
- **Required result:** The composed membership subrelation binds an authorized enrolled pair, root, size and index to the same authenticated epoch event; expose this theorem for 19H integration.
- **Positive witness:** A valid enrolled event satisfies the composed subrelation.
- **Semantic mutation:** Accept a transcript-bound caller root without constraining the event membership path.
- **Proposed declaration:** `Enclave.Crux.enrolled_membership_composes_with_epoch_event`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-zk-auditor --lib cohort::tests
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
