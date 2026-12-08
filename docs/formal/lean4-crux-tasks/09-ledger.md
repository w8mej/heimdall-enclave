# L4G-09: Authenticated ledger contents and crash-safe storage

Status: PLANNED. Original area 9 remains IN PROGRESS.

## Starting point and source anchors

`LedgerProtocol.lean` proves preservation of acknowledged contents through
modeled append/sync/ack/crash histories and anchored truncation denial. Actual
record sequence/hash semantics, file operations, process locking and anchor
authority remain open. Inspect `crates/enclave-core/src/{audit,fsutil}.rs`,
`crates/enclave-zk-auditor/src/witness.rs`,
`services/ledger-gateway/src/{ledger,lib}.rs`,
`services/ledger-gateway/tests/f92_replay_and_order.rs`,
`proofs/lean4/Enclave/{LedgerProtocol,CrashConsistencyWal}.lean` and native
journal regressions in the core audit implementation.

## L4G-09A: Authenticated record and external-anchor semantics

Define the actual record encoding, sequence/epoch rules, hash chaining and head
anchor. Prove accepted replay reconstructs precisely authenticated ordered
contents, or yields an explicit hash/authentication failure condition. An anchor
stored in the same attacker-rewritable directory cannot establish tail-deletion
resistance. Specify the independent authority and freshness of the external head.

Test reorder, duplicate sequence, interior mutation, torn record, suffix deletion,
old anchored head, substituted epoch and valid replay. Include collision-extraction
results or explicit cryptographic assumptions rather than globally injective hashes.
For the gateway, also bind accepted frame summaries to actual verified proofs
and per-chain ordering. Its local fixture verifier key is not a provisioned
production compliance authority.

## L4G-09B: Actual storage and exclusive-writer refinement

Define volatile writes, durable file data, metadata durability, rename/replace,
sync failures, locking and crash recovery. Relate actual write/sync/ack operations
to the existing prefix theorem. Prove acknowledgments imply the required durable
prefix and concurrent processes cannot create independent acknowledged forks
under the lock contract. State which filesystem guarantees are assumed and
which process behaviors are mechanically related to Lean.

Use fresh files and separate processes: crash at each write/sync/ack boundary,
short writes, failed sync/rename, lock contention, reopen and partial-tail recovery.
Fault injection verifies application ordering; it does not prove real power-loss
durability of the filesystem. Native filesystem tests retain that distinction.

## Closure and dependencies

09A uses 00B; 09B uses 09A and the OS lock/storage contracts. Other tasks may
consume these explicit contracts before native validation, but must retain the
conditional claim. Full closure also needs actual trusted-anchor provisioning
and native storage evidence; missing materials remain open. Apply [README.md](README.md).

## Source-derived details and boundary cases

Treat `AuditJournal`, the gateway's `Ledger` and redb replay consumers as distinct
implementations of a storage contract. A file write or sync can fail after some
bytes reached durable storage. Model ambiguous outcomes and poison/reload or
otherwise justify subsequent operations; assuming every failed call is an
unchanged state is unsound. Cover file data and newly created directory entries,
exclusive-lock lifetime and recovery from a torn final record. The gateway's
local fixture verifier key is not a production trust anchor.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-09A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All actual journal records and gateway frame summaries with sequence/epoch/hash encoding, plus an independent authenticated head anchor.
- **Required result:** Accepted replay identifies the authenticated ordered contents or exposes a declared hash/authentication failure; gateway summaries bind to verified frames and per-chain order.
- **Positive witness:** A valid anchored journal and an authenticated ordered gateway frame chain.
- **Semantic mutation:** Replace the independent anchor with a head saved beside the attacker-rewritable journal.
- **Proposed declaration:** `Enclave.Crux.native_authenticated_record_replay_binds_contents`.

### L4G-09B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary supported write/short-write/sync/rename/lock/ack/crash/reopen histories, including separate processes and storage errors.
- **Required result:** Derive acknowledged-prefix persistence and exclusive-writer ordering from actual calls and the explicit filesystem/lock contract, including failure states after partially successful I/O.
- **Positive witness:** Two process lock contention followed by successful reopen and append.
- **Semantic mutation:** Acknowledge before sync or continue using stale in-memory state after an ambiguous durable write failure.
- **Proposed declaration:** `Enclave.Crux.native_acknowledgment_implies_durable_prefix`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-core --lib audit::tests
cargo test --locked -p ledger-gateway --test f92_replay_and_order
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
