# L4G-11: Cancellation generations and real output/wipe integration

Status: PLANNED. Original area 11 remains IN PROGRESS.

## Starting point and source anchors

`LifecycleProtocol.lean` proves old-generation publication remains invalid through
arbitrary modeled lifecycle events. The finite FlowGate transition table already
has production correspondence; that does not verify event delivery or callers.
Inspect `crates/enclave-agent-runtime/src/{flow_fsm,service,entry,turn}.rs`,
`crates/enclave-model-runnerd/src/{service,entry}.rs`,
`crates/enclave-core/src/power.rs` and
`proofs/lean4/Enclave/{LifecycleProtocol,RustModelBridge}.lean`.

## L4G-11A: Production generation/output gate

Identify every asynchronous result, queued publication and tool/output callback.
Implement or relate the actual generation token to cancel/restart/quarantine
events. Prove a result from an invalidated generation cannot pass any governed
publication path, including a race after computation but before enqueue/send.
Define the linearization point and checked machine-counter exhaustion policy.

Exercise a valid current-generation output, stale queued output, cancel during
evaluation, repeated cancellation, restart, quarantine and generation exhaustion.
Use controlled concurrency barriers at real callbacks; sleeps alone are not a
reliable race regression. Removing one final output check must be detected.

## L4G-11B: Caller, lifecycle and wipe composition

Compose generation invalidation with actual cancel/error/power/wipe handlers.
Prove every received modeled event invalidates output and invokes the prescribed
logical cleanup, with no later callback restoring access. Define separately
event-delivery assumptions, physical zeroization, completion timing and any
already-released output that cannot be recalled.

Test lock/sleep/revocation delivery through real registered handlers, failed
cleanup, in-flight calls and subsequent valid fresh work. Native macOS evidence
must test real event delivery and observable cleanup; a modeled wipe flag cannot
prove memory was overwritten or an OS notification arrived.

## Closure and dependencies

11A uses 00B and 17B; 11B also uses 03A/03B where capability invalidation is part
of cleanup. The existing complete finite FlowGate comparison should be retained,
not counted again as caller coverage. Apply source/tests/docs/ticket and both
audit passes from [README.md](README.md); retain native obligations explicitly.

## Source-derived details and boundary cases

The existing finite `FlowGate::on` correspondence does not imply a production
asynchronous generation/output protocol exists. Name every output boundary and
add a final-generation check where missing. Define outputs already visible
before cancellation separately from buffered results cancelled before visibility.
At machine generation exhaustion, refusal/epoch replacement must prevent reuse;
wrapping to an old number invalidates the intended theorem. Power-event receipt,
logical invalidation and physical wiping are three separate evidence claims.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-11A acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary asynchronous output/cancel/restart/quarantine histories with finite machine generation counters and explicit publish linearization.
- **Required result:** Every governed output checks current valid generation at its final visibility point; stale callbacks/queues cannot publish and counter exhaustion fails closed.
- **Positive witness:** A current-generation result is published and a cancelled old result is refused.
- **Semantic mutation:** Check generation only before computation, leaving enqueue/send after cancellation unchecked.
- **Proposed declaration:** `Enclave.Crux.native_stale_generation_cannot_publish`.

### L4G-11B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All received supported lifecycle events and subsequent callbacks/heap/lease operations under explicit delivery/cleanup contracts.
- **Required result:** Actual registered handlers invalidate generations and access consistently; later callbacks cannot restore access. Logical cleanup is separate from OS delivery, physical wipe and wipe timing.
- **Positive witness:** Lock/sleep handler invalidation followed by successful fresh authorized work.
- **Semantic mutation:** Wipe data while leaving queued output or a reusable lease generation valid.
- **Proposed declaration:** `Enclave.Crux.received_lifecycle_event_invalidates_outputs_and_access`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --lib flow_fsm::tests
cargo test --locked -p enclave-agent-runtime --test service_boundary
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
