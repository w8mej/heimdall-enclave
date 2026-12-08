# L4G-08: Authenticated TUF metadata and persistent root rotation

Status: PLANNED. Original area 8 remains IN PROGRESS.

## Starting point and source anchors

`TufProtocol.lean` proves distinct authorized thresholds, role/reference/version
checks, expiry, anti-equivocation and refresh clock high-water properties. It
does not derive those semantic views from real canonical JSON/signatures or
prove persistent rotation composition. Inspect
`crates/enclave-crypto/src/{tuf,canonical_json}.rs`,
`crates/enclave-crypto/tests/tuf_interop.rs`, its signed fixture directory and
`crates/enclave-swarm-syncd/src/snapshot.rs`.

## L4G-08A: Signed bytes to role semantics

Define canonical-byte, parser and signed-body extraction semantics for every
admitted role. Prove that accepted signatures certify exactly the role fields
and references consumed by the model, distinct key IDs count once, and the
appropriate authenticated root authorizes each role. Cover key parsing and
root-key identity. Canonicalization equality is not signature unforgeability;
state the actual cryptographic primitive boundary.

Use independently signed fixtures for duplicate signer IDs, key-ID confusion,
changed unsigned fields, noncanonical forms, conflicting versions, delegated
paths, reference digest/length mismatch and valid multi-key thresholds. Mutating
the authenticated-body extraction must invalidate a proof/test obligation.

## L4G-08B: Rotation/refresh/crash composition

Model old/new threshold checks, trusted root updates, all-role refresh and
persistent high-water state in their actual order. Prove arbitrary accepted
rotation/refresh/restart histories cannot roll back or mix unauthorized metadata
under the declared expiry/clock contract. Derive the relation between stored
bytes and the trusted state; a `storeValid` premise cannot hide crash cases.

Test multiple root rotations, old-only and new-only signatures, skipped versions,
crashes between writes, stale role replay, clock rollback and successful recovery
using real production paths. The storage/clock primitives come from 09B and
must remain disclosed if native behavior is not proved.

## Closure and dependencies

08A uses 00B and authenticated cryptographic primitive contracts; 08B uses 08A
and 09B. Use existing test signers locally; production signer provisioning and
approval are separate external records. Apply source/test/docs/assurance and
two-pass requirements in [README.md](README.md).

## Source-derived details and boundary cases

The byte bridge covers all four top-level roles plus admitted delegated targets,
role type, exact reference version/length/hash, duplicate key/signature handling
and canonicalization profile. Define duplicate JSON fields, unknown fields,
integer limits and timestamp parsing so verification and consumption cannot use
different meanings. `bootstrap`, `export`, `restore` and `update_root` are distinct
trust transitions: a self-consistent saved chain is not independently fresh
without a trusted bootstrap/rollback anchor. Production signer provisioning is
separate from portable tests using genuine test-key signatures.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-08A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All admitted signed root/timestamp/snapshot/targets/delegated metadata bytes and supported key/canonicalization encodings.
- **Required result:** Verified bytes determine exactly the semantic fields/references consumed by the model; thresholds count distinct authorized role keys and reject key-ID/role confusion or ambiguous parse interpretations.
- **Positive witness:** Valid old/new threshold fixtures and matching authenticated target references.
- **Semantic mutation:** Verify one parsed body while consuming duplicate/unknown fields from another interpretation.
- **Proposed declaration:** `Enclave.Crux.authenticated_tuf_bytes_determine_role_views`.

### L4G-08B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary root rotation, all-role refresh, export/store/restore/crash and clock high-water histories.
- **Required result:** Actual trusted roots, role versions, references and clock high-water evolve coherently without rollback/equivocation under the storage and bootstrap-anchor contracts.
- **Positive witness:** A multi-step root rotation followed by refresh, crash and valid restore.
- **Semantic mutation:** Restore a stale trusted state or adopt new-root metadata before both rotation thresholds hold.
- **Proposed declaration:** `Enclave.Crux.native_tuf_rotation_refresh_recovery_is_monotone`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-crypto --lib tuf::tests
cargo test --locked -p enclave-crypto --test tuf_interop
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
