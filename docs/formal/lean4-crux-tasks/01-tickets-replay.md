# L4G-01: Execution tickets and durable replay

Status: PLANNED. Original area 1 remains IN PROGRESS.

## Starting point and source anchors

`TicketProtocol.lean` proves V2 signing-byte injectivity/round trips and replay
invariants. Existing comparisons cover 12,288 byte vectors and nine durable
replay operations. They do not universally relate dispatch and storage to Lean.
Inspect `crates/enclave-tool-host/src/{ticket,replay,host}.rs`,
`crates/enclave-tool-host/tests/durable_tickets.rs` and
`proofs/lean4/Enclave/TicketProtocol.lean`.

## L4G-01A: Actual ticket representation and acceptance

Extend the L4G-00A bridge to all production ticket fields, length bounds,
optional module digest, integer encodings and version/domain checks. Derive
that successful verification identifies exactly the authorized target, module,
rows and resource limits from authenticated bytes. Connect signature validation
to its actual key authority through an explicit primitive contract; a parsed
ticket or caller-supplied `verified = true` cannot establish authorization.

Tests must cover valid absent/present module tickets, empty and maximum-sized
fields, field-boundary ambiguities, version/domain substitution, invalid lengths,
changed module/target/rows and machine-integer extremes. Mutating one encoder
length or removing one admission check must fail the trusted contract.

## L4G-01B: Crash-safe authorization of dispatch

Model the actual verify/reserve/persist/dispatch ordering and concurrent requests.
Prove that every dispatched operation has a valid ticket and that the same
single-use ticket cannot authorize a second dispatch across admitted restarts.
Derive transition preservation; do not assume a replay-safe state at each step.
Use L4G-09 storage and lock contracts. State whether a crash after reservation
can lose work. Exactly-once external effects require an additional transactional
or idempotency protocol and must not be inferred from at-most-once dispatch.

Exercise real host entry points with two simultaneous uses, restart after each
durability boundary, truncated records, store-full and sync failures. Include a
successful first dispatch and a distinguishable rejected second dispatch.

## Closure and dependencies

01A depends on 00A; 01B depends on 01A, 09B and the relevant IPC linearization
contract. Full closure requires universal correspondence for ticket acceptance
and replay/dispatch composition, not only more oracle vectors. Update the ticket
and coverage row with exact storage assumptions and external-effect limits.
Apply the shared tests, documentation and two-pass rules in [README.md](README.md).

## Source-derived details and boundary cases

The current `ExecutionTicket::signing_bytes` signs four u64 big-endian length-
prefixed UTF-8 strings, three u64 words, an optional 32-byte module and the row
format tag. `verify` checks nonempty ticket ID of at most 256 bytes, server/tool
length at most 256, a 64-character hex argument digest, TTL at most
3,600,000,000,000 ns and issued <= now <= expires. Test equality at both time
boundaries. Arbitrary extra CPU/memory limits are not fields in this ticket;
`execute_cwasm` has separate input/resource guards whose caller contract must
be inventoried. Ticket identity/reuse after expiry needs an issuer policy;
replay exclusion is not a claim that an ID can never be issued again.

The durable replay implementation uses a redb write transaction and commit,
not the text journal's exact write sequence. Instantiate the storage theorem
for redb's actual durability/locking contract. A generic fsync theorem cannot
silently certify this database dependency.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-01A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All parsed tickets, independent dispatch targets, argument bytes and u64 clocks; admissible fields and TTL are checked, not presumed.
- **Required result:** Every accepted ticket binds the actual signed V2 fields, dispatcher target, argument digest, row format/bound and optional module; issuance expiry arithmetic refines saturating u64 semantics.
- **Positive witness:** Both output formats and valid tickets at issuance and exact expiry.
- **Semantic mutation:** Use ticket-provided target as the expected target, or alter row interpretation after verification.
- **Proposed declaration:** `Enclave.Crux.verified_ticket_binds_native_dispatch_fields`.

### L4G-01B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary finite concurrent verify/consume/commit/dispatch/crash/reopen histories, under explicit storage and issuer-ID contracts.
- **Required result:** Each dispatch has valid authorization and a ticket cannot dispatch twice while its signed validity interval remains live; derive replay state across restarts and clock high-water checks. Do not claim exactly-once external effects.
- **Positive witness:** One durable consumption followed by one actual tool callback.
- **Semantic mutation:** Move replay commit after the callback, or prune records at expiry equality.
- **Proposed declaration:** `Enclave.Crux.dispatch_history_has_live_single_use_authorization`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-tool-host --lib
cargo test --locked -p enclave-tool-host --test durable_tickets
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
