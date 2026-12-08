# L4G-13: Durable egress reservations and correct-attestor mediation

Status: PLANNED. Original area 13 remains IN PROGRESS.

## Starting point and source anchors

`EgressFinalization.lean` proves local terminal-state exclusion;
`EgressAttestorComposition.lean` proves matching reservations in two independent
registries survive arbitrary future interleavings without either local release.
Production reserves terminal T before signing and has service/restart regressions.
Storage/signature assumptions and universal caller/source refinement remain.
Inspect `crates/enclave-core/src/egress.rs`,
`crates/enclave-agent-runtime/src/service.rs`,
`crates/enclave-custody-vaultd/src/{service,egress_uds}.rs`,
`crates/enclave-core/src/audit.rs` and the three egress Lean modules.

## L4G-13A: Durable reservation and signature boundary

Relate actual registry log/recovery transitions and tombstone signing bytes to
the proved terminal states. Prove no signature escapes before its terminal
reservation meets the storage contract, and no restored signed slot can later
release. Bind slot, epoch, attestor identity and domain. Specify how legacy
signatures/logs cross the new reservation boundary; implement safe migration or
an explicit fail-closed epoch transition rather than silently trusting old state.

Test sync failure, crash before/after reservation/signature, conflicting restored
records, wrong epoch/domain, legacy input and successful fresh issuance. Preserve
the owner rule: unknown slots are denied; a non-owner's own nonrelease alone
does not certify the other daemon's behavior.

## L4G-13B: Every governed release traverses a correct attestor

Inventory actual release entry points in both daemons and callers. Prove every
governed release maps to the matching joint-reservation protocol and cannot
bypass an attestor that is assumed correct. Derive the composition over separate
states and real request identities. State compromise assumptions precisely:
local invariants do not constrain arbitrary actions of a compromised process.

Exercise two actual independent registries, interleaved release/reserve requests,
one missing/refusing peer, mismatched epochs, restart and every release entry
point. A one-registry test cannot discharge the two-attestor obligation.

## Closure and dependencies

13A uses 00B, 09B and signature/key authority contracts; 13B also uses 17B/17C
and the applicable custody-release contract. QIF composition remains an objective of 14C.
Document mediation assumptions and migration in source/docs/ticket and run both
audits under [README.md](README.md).

## Source-derived details and boundary cases

The real log uses per-epoch `I`, `R` and `T` records. Durable release/reservation
syncs file and directory, while issuance itself is initially unsynced. Prove
which later durable operation establishes issuance, and handle a partial append
or sync error before continuing with in-memory state. The production no-state/
ephemeral mode cannot satisfy restart durability. Owner and non-owner admission
rules remain different. Define duplicate signatures, signing-domain/key rotation
and old logs/signatures at the migration boundary without inventing a permissive
legacy fallback.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-13A acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary per-epoch I/R/T log and signature histories including partial writes, sync failures, reopen and the reviewed legacy boundary.
- **Required result:** A returned nonrelease signature has a durable terminal reservation and cannot coexist with later release in the corresponding correct registry; malformed/ambiguous recovery fails closed.
- **Positive witness:** A valid issued slot reserves, signs and remains terminal after reopen.
- **Semantic mutation:** Return a signature before its reservation is durably committed or continue after a failed partial append.
- **Proposed declaration:** `Enclave.Crux.native_durable_nonrelease_signature_is_terminal`.

### L4G-13B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary interleavings of two independent actual services with authenticated matching slot/epoch requests and stated compromise model.
- **Required result:** Every governed release traverses a covered correct attestor; matching joint terminal reservations exclude any release admitted by that service protocol. Do not constrain arbitrary compromised-process actions by local invariants.
- **Positive witness:** Two independent services authorize a valid governed release.
- **Semantic mutation:** Bypass either final release gate or combine equal slot numbers from different epochs.
- **Proposed declaration:** `Enclave.Crux.native_joint_attestors_mediate_each_governed_release`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-core --lib egress::tests
cargo test --locked -p enclave-agent-runtime --test service_boundary
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
