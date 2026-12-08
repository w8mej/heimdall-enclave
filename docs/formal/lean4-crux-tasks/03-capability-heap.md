# L4G-03: Authenticated capability resolution and provenance

Status: PLANNED. Original area 3 remains IN PROGRESS.

## Starting point and source anchors

`CapabilityProtocol.lean` proves server-record resolution and epoch/turn rules;
`HeapAccounting.lean` proves resident-byte/identifier bounds over arbitrary
allocation, failure, release and wipe histories. Native ID overflow is repaired.
MAC verification and real turn/provenance correspondence are not established.
Inspect `crates/enclave-agent-runtime/src/{heap,service,turn}.rs`,
`crates/enclave-agent-runtime/src/plan/ref_value.rs` and
`crates/enclave-agent-runtime/tests/service_boundary.rs`.

## L4G-03A: Capability MAC and turn binding

Define the actual capability encoding, authenticated fields and server lookup.
Prove that accepted resolution uses the stored object and binds identity, epoch
and current turn; changing any bound field is rejected unless the declared MAC
security assumption fails. Prove byte framing/injectivity separately from MAC
unforgeability. Derive release/wipe invalidation through real service transitions.

Test wrong key, forged tag, substituted ID, old turn/epoch, released/reallocated
identifier, malformed encoding and successful resolution. Use a production MAC
verifier, not a deterministic fixture predicate, in the source-side regressions.

## L4G-03B: Returned data preserves provenance

Relate real heap labels, T3 inheritance and argument resolution to the IFC
provenance semantics. Prove every returned view/copy carries the confidentiality
join of its actual stored sources, with endorsement only through the authorized
transition. Couple accounting to actual success/failure/wipe transitions rather
than a separately maintained test heap.

Exercise copy/alias, mixed-label arguments, cross-turn access, failed allocations
and retries through the real service. Include the repaired literal-copy route
from 05A; a correct heap cannot compensate for an IPC path that drops provenance.

## Closure and dependencies

03A depends on 00B and authentic key/peer primitives; 03B also depends on 05A/05B
and 17C. Full closure needs actual MAC, turn and provenance correspondence.
Memory zeroization and physical side channels remain separately stated native
obligations, never conclusions of byte-accounting arithmetic. Apply the source,
test, documentation and audit requirements in [README.md](README.md).

## Source-derived details and boundary cases

`CapabilityHeap::get` verifies the stored MAC; `verify_presented` additionally
compares the presented envelope with the stored envelope. Neither function's
signature takes a current-turn parameter. The turn-binding proof must therefore
follow actual callers and add missing enforcement if needed; do not ascribe a
caller check to the MAC helper. Include boot epoch, payload digest, label,
entity keys, parent provenance and allowed declassifiers in the binding inventory.
Actual raw-byte returns and reingestion are part of the provenance boundary.
Current literals use a conservative shared exposure floor joining both
confidentiality and integrity. It survives release/Wipe and, when configured,
durable restart. This is an exposure-domain policy, not exact per-byte provenance
or a new public-origin bypass. Refine the existing policy and its positive cases.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-03A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All presented handles/envelopes and heap states reachable by allocation/release/wipe, including old epoch and turn values.
- **Required result:** Accepted resolution verifies the real MAC and exact stored envelope and binds content, epoch and current turn through the actual caller; framing and machine ID bounds are discharged separately.
- **Positive witness:** Current-turn stored capability resolves with unchanged authenticated metadata.
- **Semantic mutation:** Replay a correctly MACed old-turn envelope through a caller that omits the turn check.
- **Proposed declaration:** `Enclave.Crux.native_capability_resolution_binds_server_record`.

### L4G-03B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary ingestion/derive/join/copy/release/wipe histories with real confidentiality, integrity and entity provenance.
- **Required result:** Every returned view or argument carries the join of its authenticated sources except an explicitly authorized release; resident accounting equals actual retained objects after success and failure.
- **Positive witness:** Mixed-label joins preserve source labels. Public literals work before higher exposure; subsequent caller-authored arguments retain the exposure floor and require adequate sink clearance.
- **Semantic mutation:** Resolve raw bytes through a literal/copy route that drops source provenance.
- **Proposed declaration:** `Enclave.Crux.native_capability_views_preserve_source_labels`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --lib heap::tests
cargo test --locked -p enclave-agent-runtime --test service_boundary
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
