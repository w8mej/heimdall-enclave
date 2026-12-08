# L4G-12: Custody ceremonies, durable replay and scoped leases

Status: PLANNED. Original area 12 remains IN PROGRESS.

## Starting point and source anchors

`CustodyProtocol.lean` and `CustodyLifecycle.lean` prove modeled bound-factor
release, exact factor matrix, scoped leases, saturating expiry and lifecycle
wipes. Actual ceremony sequencing, durable nonces, lease integration and hardware
correspondence remain open. Inspect
`crates/enclave-custody-vaultd/src/{ceremony,factors,intent,lease,service,lifecycle}.rs`,
its `ctap/` implementation, `sep.rs`, `darwin_sep.rs`,
`crates/enclave-custody-vaultd/tests/{chained_ceremony,factor_matrix,hw_intent,hw_sep,hw_yubikey}.rs`
and `scripts/validate-custody-hardware.sh`.

## L4G-12A: Ordered ceremony with durable single-use challenges

Define actual factor-verification transitions, their permitted order and bindings
to intent/session/key/profile. Prove release is reachable only after the exact
authorized factor matrix, including the documented L1 A4 substitution, and that
nonces cannot authorize a second ceremony across crash/restart. Derive evidence
from authenticated results; a factor name or Boolean supplied by a caller is
not verified evidence. Specify crash cuts and failure/retry transitions.

Test out-of-order factors, wrong intent/session/key, reused nonce after restart,
factor substitution, cancellation and valid ceremonies through the real service.
Use real cryptographic verification with test keys in portable tests.

## L4G-12B: Release/lease/lifecycle composition

Relate actual lease issuance/lookup/use to the ceremony result, scope and monotone
expiry policy. Prove no release uses an expired, differently scoped, revoked or
wiped lease; consuming factor evidence cannot be replayed to mint extra authority.
Compose lock/sleep/restart/revocation with pending and active leases and checked
machine clocks. Test each boundary and legitimate reuse only where policy permits.

## L4G-12C: Native authenticator evidence

On an authorized Mac and actual required devices, execute SEP, biometric/FIDO/HID
binding and lifecycle cases from the native procedures. Record OS/hardware IDs,
code identity, test actions, signatures/assertions, failures and restoration.
VM-only or emulator results close only their published software contract; they
cannot certify physical key custody, biometric presence or hardware wiping.

## Closure and dependencies

12A uses 00B, 09B and authentic factor primitives; 12B also uses 11B and 17C.
12C requires the native runner and provisioned devices/materials. Full-area
closure retains any unfulfilled hardware obligation. Update custody assurance,
defect ticket and tests as required by [README.md](README.md).

## Source-derived details and boundary cases

`CeremonyEngine`, the vault service's ceremony state and `LeaseTable` must be
connected rather than treated as one abstract object. Leases are scoped to
(caller SPIFFE identity, target namespace, Biscuit root), last 15 minutes using
saturating u64 arithmetic, and require now < expiry, so equality is expired.
Specify boot identity and monotonic-clock reset behavior. The real replay design
must either durably retain challenges or prove a nonreusable authenticated epoch.

Cargo integration tests enable custody simulation through dev dependencies.
Passing those tests does not establish release feature exclusion or physical
SEP/FIDO/CoreAuthUI behavior. Keep release configuration evidence separate from
simulated positive/negative protocol tests and the actual device matrix.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-12A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All profile/factor-matrix cases and actual evidence, nonce, intent/session/key bindings, retries, cancellation and restart histories.
- **Required result:** Release follows the required ceremony order and matrix; evidence is authenticated, bound to the exact request and single-use across the declared durable/epoch replay boundary.
- **Positive witness:** Each supported valid ceremony, including the explicit L1 A4 substitution.
- **Semantic mutation:** Reuse a completed nonce after restart or accept a correct factor for a different intent/key.
- **Proposed declaration:** `Enclave.Crux.native_ceremony_release_has_ordered_unique_evidence`.

### L4G-12B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Actual 15-minute saturating u64 leases scoped by caller SPIFFE identity, namespace and Biscuit root, with lifecycle/boot/clock histories.
- **Required result:** Only a valid scoped ceremony may grant a lease; use requires the exact scope and now<expiry, and lock/sleep/restart/revocation invalidate applicable leases. Derive actual caller behavior.
- **Positive witness:** Permitted A2 lease reuse before expiry in the same scope.
- **Semantic mutation:** Use a lease at exact expiry, under a different root, or after a lifecycle wipe.
- **Proposed declaration:** `Enclave.Crux.native_lease_use_is_scoped_unexpired_and_unrevoked`.

### L4G-12C acceptance contract

- **Kind:** native.
- **Quantified domain:** Authorized identified macOS host/devices, actual release feature configuration, provisioned credentials and documented lifecycle actions.
- **Required result:** Collect real SEP/biometric/FIDO/HID binding and lifecycle evidence with restoration; classify unsupported VM/device cases as blocked rather than passed.
- **Positive witness:** A real authorized factor ceremony succeeds on the identified device.
- **Semantic mutation:** Attempt wrong intent, unavailable required hardware or simulated authenticator on the production path.
- **Proof accounting:** no new security theorem is claimed merely by completing this native slice.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-custody-vaultd --lib lease::tests
cargo test --locked -p enclave-custody-vaultd --test factor_matrix --test chained_ceremony
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
