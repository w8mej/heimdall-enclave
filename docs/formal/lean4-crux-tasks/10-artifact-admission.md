# L4G-10: Artifact authenticity through publication and revocation

Status: PLANNED. Original area 10 remains IN PROGRESS.

## Starting point and source anchors

`ArtifactProtocol.lean` proves authenticated main/companion bytes and visibility
over modeled staging/install/crash histories, plus profile and deletion rules.
Metadata/hash/atomic visibility are still modeled primitives. Inspect
`crates/enclave-swarm-syncd/src/{admission,service,cas,snapshot,revocation}.rs`,
`crates/enclave-swarm-syncd/tests/admission.rs` and
`proofs/lean4/Enclave/ArtifactProtocol.lean`.

## L4G-10A: Actual metadata, bytes and atomic publication

Derive target/companion requirements from authenticated TUF bodies, then prove
that the real streamed/staged bytes satisfy their named digest and exact length
before becoming visible. Relate file descriptor reads, cache hits, rename and
restart handling to the publication primitive. Inventory all resolve/install
paths, including cached acknowledgments and profile-floor checks.

Test signed valid bundles, wrong main/companion digest or length, absent
companion, file replacement during hashing, interrupted download, storage errors
and insufficient host profile on a cache hit. Verify actual visible bytes and
publication state, not just an expected-path name or acknowledgment object.

## L4G-10B: Changing metadata and revocation composition

Define the authorization/publication linearization point and what a concurrent
metadata update or revocation means for staged, published and installed bytes.
Prove every admitted publication/install uses a coherent authenticated snapshot,
all required companions and effective profile floors, and that authenticated
acknowledgment governs deletion. Specify recovery of interrupted multi-file
publication; do not infer bundle atomicity from one file's rename.

Exercise revocation before/after the declared point, stale staged companions,
mixed metadata versions, recovery and valid unchanged cached use. Removing a
cache-path profile check or snapshot binding must be detected.

## L4G-10C: Bounded exact-main model repair

Status: model repair and before/after regression implemented; Harbor authoring
and trials NOT RUN. This slice can be packaged independently of 10A/10B's full
source/cryptographic/platform objectives. The normative model behavior and
solver-facing proof obligations are in the
[exact-main contract](../lat05-exact-main-task-contract.md), linked reciprocally
from FS-702 `ADM-01`–`ADM-06`, FS-701 §3.2.1 and LAT-05.

| Authoring input | Frozen value / scope |
| --- | --- |
| Starting source | `8a0756ab91eb4e77804360e4088f8d89b8d168af`: `proofs/lean4/Enclave/{ProtocolTrace,TransportClosure}.lean` |
| Demonstrated solution | `18fc116f4bc4f13695ec5c656383a14dd256227a`; the unchanged production-source boundary remains explicit |
| Public contract | Four-field `Target`, exact requested main, selected-root order/duplicates, complete acceptance relation and three general theorem statements in the linked contract |
| Existing evidence | [Exact-source before/after](../../remediation/l2l3-lat05-before-after-20261112/README.md): alias accepted before/refused after; exact-main positive accepted on both; identical rejection theorem exit1/exit0 |
| Existing regression surface | `proofs/lean4/Test/TransportClosureTest.lean`; preserve all existing model theorem statements and legitimate positive traces |
| Environment | Lean4.14.0 + Std; Python3 only for orchestration; build dependencies into offline solver/verifier images. No Mac, privileged broker or hardware dependency |
| Remaining work | Task files, independent trusted verifier/contract enforcement, actual x86-64 execution, proposal/quality review, oracle1/nop0, spec/test cross-check, regular and cheat trials |

Keep starting/solution commit IDs and authoring evidence in the authoring dossier;
the solver-visible contract contains the desired behavior and proof interfaces.
The task must not require proving that real BLAKE3 collides or that inconsistent
signed metadata occurs in production. The catalog and hash/check interfaces are
explicit model inputs. A correct admission repair must retain valid executions,
preserve publication/rollback/resource semantics, and derive the exact-main
certificate result instead of introducing an assumption for it.

Repository `transport-contracts.json` pins the reviewed integrated implementation.
Its solution-specific definition hashes are not a general task verifier: allow
the declared predicate/proof edits while protecting all other definitions and
public theorem types with verifier-owned contracts. Test semantic equivalence
to the public acceptance relation; do not reject an equivalent repair solely
because its source hash differs from the recorded solution.

## Closure and dependencies

10A uses 00B, 08A and 09B; 10B also uses 08B and 06B's snapshot method. Production
network orchestration that is absent must be implemented or remain a named
gap, not represented by an always-successful transport fixture. Record actual
storage/network assumptions and apply [README.md](README.md).

## Source-derived details and boundary cases

The actual `lookup`/`admit`/`resolve` and service cache paths all matter. Bind the
hashed/opened bytes to the published descriptor/object, effective host profile,
companion names and one metadata/revocation snapshot. Publication of multiple
files needs a bundle-level visibility/recovery design. Specify the threat model
for filesystem replacement and already-open descriptors after revocation; an
unlink is not revocation of bytes already held by a process. Missing network
orchestration must remain an implementation task, not a simulated success.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-10A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All resolve/install/cache/stream/stage/publication paths with authenticated metadata, actual file descriptors and effective profile.
- **Required result:** Published bytes match exact signed digest/length and required companions before visibility; main and companion objects plus host profile all refine the publication semantics.
- **Positive witness:** A signed complete bundle installs and an authorized unchanged cache hit succeeds.
- **Semantic mutation:** Validate a pathname then publish a replaced file or skip effective profile checks on cache hit.
- **Proposed declaration:** `Enclave.Crux.native_visible_artifact_matches_authenticated_bundle`.

### L4G-10B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary staging/install/delete/crash histories interleaved with metadata changes, revocation and acknowledgments.
- **Required result:** Every publication/install has a single declared authorization point with coherent main/companion/profile state; stale revocation cannot authorize a later operation and deletion requires authenticated acknowledgment.
- **Positive witness:** Publication on an unchanged valid snapshot and crash recovery of a complete bundle.
- **Semantic mutation:** Publish companion files from mixed metadata generations or infer bundle atomicity from one rename.
- **Proposed declaration:** `Enclave.Crux.native_bundle_publication_uses_one_authorization_snapshot`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-swarm-syncd --test admission
cargo test --locked -p enclave-swarm-syncd --lib
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
