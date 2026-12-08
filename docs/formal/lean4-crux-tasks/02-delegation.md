# L4G-02: Delegation authority and service conservation

Status: PLANNED. Original area 2 remains IN PROGRESS.

## Starting point and source anchors

`DelegationProtocol.lean` and `DelegationAccounting.lean` establish arbitrary
accounting-history conservation/depth bounds, with exclusive slices and signed
guards. `DelegatedAdaptiveComposition.lean` links modeled reservations to prices.
Actual cumulative spending and call-65 refusal have regression repairs. Remaining
gaps concern authenticated authority, transported tokens and service composition.
Inspect `crates/enclave-agent-runtime/src/{delegation,pdp,service}.rs`,
`crates/enclave-crypto/src/{pop_biscuit,pop_biscuit_facts}.rs` and
`crates/enclave-agent-runtime/tests/conjunctive_pdp.rs`.

## L4G-02A: Authenticated attenuation and registration

Define token authority, authenticated parent identity, every restriction block,
child identity and external attenuation registration using the real wire/token
semantics. Prove that registration and attenuation cannot increase authority,
change the charged root, reuse an exclusive slice or reset depth/call limits.
Connect stable token identity to authenticated contents rather than object
addresses or unverified parsed bytes. Handle received attenuations explicitly.

Use independent keys/roots in regressions: altered parent, duplicated child,
reencoded transported token, external valid attenuation, forged registration,
negative/overflow slice and depth/call boundaries. A genuine valid child must
retain permitted authority; rejecting every external token is not completeness.

## L4G-02B: Actual service trace refines conservation

Relate real manager/PDP/tool-call transitions to the conservation model over
arbitrary split, receive, spend, merge, reject and retry histories. Derive that
each authorized effect is charged once to its authenticated root, exclusive
residuals plus cumulative spending never exceed its budget, and restrictions
cannot be bypassed through service calls. Define restart handling if state is
persistent; otherwise prove the fail-closed epoch boundary and document it.

Run actual service tests interleaving siblings/roots, call 64/65, failures after
authorization and duplicate requests. Mutating the root lookup, child-slice debit
or failed-call handling must break an invariant or an entry-point regression.

## Closure and dependencies

02A uses 00B and 06A; 02B also uses the relevant 01B replay and 17B concurrency
contracts. Preserve existing accounting results. The original area closes only
when token authority, external registration and all spending call sites refine
the proved semantics. Update source, regressions, docs and assurance as required
by [README.md](README.md); no universal token/cryptographic claim follows from
the existing arithmetic proof alone.

## Source-derived details and boundary cases

The current manager hashes authenticated chain revocation identifiers under
`depot-Delegation-Chain-v1`, so sealing/transport does not intentionally create
a new accounting identity. `spawn` allocates an exclusive child slice;
`record_call_with_charge` consumes the reservation even if later settlement
fails. Test this non-rollback behavior explicitly. Depth <=4 and 64 calls apply
to the authenticated whole tree, not 64 separately for each child. No merge or
external-registration API should be described as implemented merely because a
Lean trace model has that event; list and implement missing service operations.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-02A acceptance contract

- **Kind:** proof.
- **Quantified domain:** Authenticated root/child chains including received attenuations, supported caveats, i64 slices, depth <=4 and whole-tree call limit 64.
- **Required result:** Registration preserves per-root identity, every authority restriction, exclusive slice ownership and depth/call limits, including sealed/transported token representations.
- **Positive witness:** A permitted external attenuation registers once and retains its permitted tool.
- **Semantic mutation:** Register the same child twice under different wire encodings or accept an unverified parent.
- **Proposed declaration:** `Enclave.Crux.registered_child_preserves_authenticated_authority`.

### L4G-02B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary service histories of mint/spawn/receive/reserve/spend/reject/retry, with separate roots and actual accepted machine charges.
- **Required result:** All descendants exclusive residuals plus cumulative spending are bounded by their authenticated root budget; every charged effect uses the correct root and calls never exceed 64. Conservative failed-call reservations remain consumed where production specifies.
- **Positive witness:** Two siblings spend disjoint slices and the 64th allowed call succeeds.
- **Semantic mutation:** Refund a reservation on an observable failure or charge the wrong root after token transport.
- **Proposed declaration:** `Enclave.Crux.native_delegation_service_trace_conserves`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --test conjunctive_pdp delegation
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
