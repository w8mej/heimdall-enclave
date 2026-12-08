# L4G-17: IPC ownership, concurrency, arithmetic and peer identity

Status: PLANNED. Original area 17 remains IN PROGRESS.

## Starting point and source anchors

`IpcProtocol.lean` proves all-UID/global byte and connection caps over modeled
acquire/drop/error histories, and absolute deadlines for arbitrary partial reads.
Ownership, concurrent linearization, machine operations and real identity/framing
links are missing. Inspect `crates/enclave-core/src/{ipc,resource,codesign}.rs`,
real daemon IPC callers and `proofs/lean4/Enclave/IpcProtocol.lean`.

## L4G-17A: Ownership and finite arithmetic

Define the actual reservation token lifecycle, Rust ownership/drop/error paths
and machine-sized accounting. Prove each live reservation is charged exactly
once, released at most once, and cannot overflow/underflow counters or evade
per-UID/global caps. Cover early returns, partial construction, connection close
and handler failures. State panic/abort boundaries instead of assuming Drop
runs after process termination.

Test every failure position, boundary-sized reservations, repeated close/drop,
UID separation, successful reserve/release and integer extremes through actual
resource APIs. More capacity inequality examples do not prove ownership.

## L4G-17B: Concurrent histories refine resource transitions

Identify locks/atomics and each acquire/release linearization point. Prove the
real concurrent implementation admits a sequential history satisfying the proved
resource invariants, including failing operations. Derive this relation from
the implementation's synchronization; a `linearizable` premise is not closure.

Exercise deterministic acquire/drop races, simultaneous per-UID/global boundary
requests and close during handling. Keep successful interleavings and mutation
controls that remove one synchronization edge. Scheduling tests support but do
not replace the universal concurrent-history proof.

## L4G-17C: Real peer identity and message framing

Specify authenticated peer credentials/code identity and their attachment to a
single connection/request. Prove actual frame parsing retains declared bounds
and a fixed absolute deadline over reads, rejects malformed/truncated frames
and does not let caller-supplied identities replace OS evidence. Relate machine
clock/deadline conversions and ancillary descriptors to the model where used.

Test chunked/drip input, EOF, oversized lengths, descriptor confusion, UID/PID
reuse boundaries and valid framed requests. Darwin-specific credential/signing
checks need native evidence; Linux fixtures certify only their supported path.

## Closure and dependencies

17A uses 00B; 17B uses 17A; 17C uses 00B and actual OS identity/clock contracts.
Consume these local results in service composition without assuming service
security as a prerequisite. Apply [README.md](README.md), preserving blocked
cross-UID/native cases and the distinction between tests and refinement proofs.

## Source-derived details and boundary cases

The reservation implementation is `ServeStats::charge/release` and the
`Charged` RAII guard in ipc.rs, with SeqCst CAS for checked byte acquisition.
resource.rs measures process memory; it is not the IPC guard implementation.
Cover per-UID connection bookkeeping separately. Custody limits include 256 KiB
frames and 1 MiB inbound buffering; development same-UID mode intentionally
changes per-UID separation. Freeze architecture-dependent usize arithmetic and
real frame-prefix/endian handling. The whole-frame deadline is one Instant,
not a fresh per-read timeout. Abort/process termination has no universal Drop
execution guarantee.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-17A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All frame-buffer acquisition/partial-read/error/drop paths and machine usize counters under the published process termination boundary.
- **Required result:** Actual Charged ownership charges each live buffer once and releases exactly its charge at most once; checked acquisition cannot overflow and no path underflows or leaks accounting.
- **Positive witness:** A valid frame and an error after allocation both release exactly their own charge.
- **Semantic mutation:** Release a guard twice or forget accounting on an early return after charging.
- **Proposed declaration:** `Enclave.Crux.native_frame_guard_accounts_exactly_once`.

### L4G-17B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported interleavings of SeqCst CAS charge/release, connection and per-UID bookkeeping, including failed acquisitions.
- **Required result:** Derive a sequential resource history from actual synchronization with global/per-UID limits and exact live-buffer accounting; identify each linearization point.
- **Positive witness:** Concurrent accepted frames below the cap and a deterministic over-cap refusal.
- **Semantic mutation:** Replace checked CAS with load-plus-store or mutate per-UID counts outside the lock.
- **Proposed declaration:** `Enclave.Crux.native_ipc_concurrent_history_linearizes`.

### L4G-17C acceptance contract

- **Kind:** proof.
- **Quantified domain:** All admitted frame bytes/chunks/EOF/descriptors, authenticated peer credentials and supported machine Instant/deadline conversions.
- **Required result:** The admitted request retains peer/code identity, size and one absolute deadline through all reads; caller headers cannot replace OS credentials and malformed framing fails closed.
- **Positive witness:** A split valid frame and authenticated permitted peer.
- **Semantic mutation:** Reset timeout after each chunk or trust a caller-provided UID/channel binding.
- **Proposed declaration:** `Enclave.Crux.native_ipc_identity_and_absolute_frame_deadline_bind`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-core --lib ipc::tests
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
