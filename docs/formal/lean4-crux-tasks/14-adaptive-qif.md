# L4G-14: Adaptive QIF through actual settlement and observations

Status: PLANNED. Original area 14 remains IN PROGRESS.

## Starting point and source anchors

The existing adaptive, fractional, rolling, delegated and fallible QIF modules
prove substantial probability and arbitrary-history results. Exact minimal
pricing, lazy/eager rolling refinement, normalized key loops and accepted u64
bit-vector addition are proved. Native pricing comparisons and persistence/error
repairs exist. They do not universally verify all machine operations and callers.
Inspect `crates/enclave-core/src/qif.rs`,
`crates/enclave-agent-runtime/src/{service,delegation}.rs`,
`crates/enclave-model-runnerd/src/{service,lib}.rs`,
`docs/formal/settlement-refinement.md` and the QIF/composition Lean modules.

## L4G-14A: Complete machine/source refinement

Inventory every integer, clock, bucket, entity-key, persistence and rollback
operation in actual settlement. Extend existing arithmetic lemmas to all used
machine operations, not just the accepted addition already proved. Derive that
each real accepted/rejected step refines normalized rolling/accounting semantics,
including errors and restored ledgers. Bind the pricing implementation to the
proved exact integer price without replacing it with a test oracle.

Test signed/unsigned extremes, duplicate/resolved entities, expiry boundaries,
restored order, failed persistence and partial loops. Preserve all-or-nothing
debits and successful permitted releases; mutation of one debit/overflow guard
must break the checked relation or an actual entry-point regression.

## L4G-14B: Actual observation alphabet and failure behavior

Define precisely what the adversary observes: values, coalesced failures,
retries, cancellation, protocol metadata and any timing/size channels included.
Prove each actual observable outcome maps into the charged alphabet, including
the existing K+1 failure accounting. Backend behavior, randomness and OS channels
must have explicit assumptions; do not assume an unmodeled error reveals nothing.

Test each classified/unclassified error and post-failure retry through actual
service paths, and exhibit a nontrivial permitted output distribution. A finite
output enumeration is not a probability/noninterference proof.

## L4G-14C: Two-attestor end-to-end Bayes bound

Compose source settlement, delegation and the two independent egress services.
Prove every counted observation is preceded by matching durable authorized
charges and releases, and derive the existing within-window Bayes-vulnerability
bound from actual enforced histories. Do not assume an admissible strategy or
paid trace as the end-to-end premise; derive it from the entry-point invariants.

Exercise joint service histories with retries, missing attestor, persistence
failure, delegated requests and cancellation. Use real independent registry
state. Keep the theorem conditional on disclosed backend/OS observation contracts.

## Closure and dependencies

14A uses 00B/09B; 14B uses 05C/11A; 14C also uses 02B and 13B. Avoid a dependency
cycle by proving local charging and local mediation before the final composition.
Update settlement documentation, register and ticket, and apply [README.md](README.md).

## Source-derived details and boundary cases

The service admits cardinalities 2..4096 and charges K+1 observations, so the
full-window 4096-observation bound permits at most 4095 successful values plus
the failure observation in that setting. The model bound is parameterized by
actual enforced caps: ordinary entity/global caps are 12000 millibits, while the
L3 C4 global pool is 4000. Do not apply the 12000 numeric theorem unchanged to
every configured pool. Account for normalized entity keys, paid errors, caller
retries and persistence before release. A failed public response may consume
budget; rejection is not universally a no-op. Backend/OS observation assumptions
must include any exclusions needed for the claimed Bayes bound.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-14A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported i64/u64 price, key, bucket, window, persistence and restore operations and profile-specific caps.
- **Required result:** Derive complete source-to-rolling/accounting simulation, all-entity atomicity and fail-closed output on persistence error; preserve the existing exact price and bit-vector results.
- **Positive witness:** Valid chronological restore and affordable charge across resolved entity keys.
- **Semantic mutation:** Use unchecked clock arithmetic or charge requested rather than resolved entity keys.
- **Proposed declaration:** `Enclave.Crux.native_qif_machine_trace_refines_exact_settlement`.

### L4G-14B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All visible classification values, paid/coalesced failures, retries, cancellations and metadata in the published backend/OS observation model.
- **Required result:** Every distinct observable outcome belongs to the actual charged K+1 alphabet, with no unpaid extra error/cancellation channel; define conditioning and adaptivity explicitly.
- **Positive witness:** A valid value and one coalesced paid failure share the declared finite alphabet.
- **Semantic mutation:** Return distinguishable backend exception text or a free error after a partially completed settlement.
- **Proposed declaration:** `Enclave.Crux.native_observation_alphabet_is_fully_charged`.

### L4G-14C acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary admitted adaptive/delegated two-service histories in every declared rolling window, with normalized distributions and explicit observations.
- **Required result:** Derive paid admissible traces from native mediation and settlement, then compose the model Bayes-vulnerability bound at the actual applicable cap; no premise assumes the desired paid history.
- **Positive witness:** Nontrivial adaptive outputs under joint reservations remain within their entity/window budget.
- **Semantic mutation:** Release after only one attestor reserves or retry an observable failure without a corresponding charge.
- **Proposed declaration:** `Enclave.Crux.native_two_attestor_trace_satisfies_adaptive_bayes_bound`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-core --lib qif::tests
cargo test --locked -p enclave-agent-runtime --test service_boundary
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
