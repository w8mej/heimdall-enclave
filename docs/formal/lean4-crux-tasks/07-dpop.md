# L4G-07: DPoP normalization, replay and native verification

Status: PLANNED. Original area 7 remains IN PROGRESS.

## Starting point and source anchors

`DpopProtocol.lean` proves exact binding after signature validation, mathematical
freshness and replay-partition isolation. Existing 324 arithmetic comparisons
do not cover all URI or finite-cache behavior. Inspect
`crates/enclave-crypto/src/{dpop,replay,time}.rs`,
`crates/enclave-crypto/tests/{dpop_iat_overflow,dpop_replay_partition}.rs` and
`proofs/lean4/Enclave/{DpopProtocol,DpopBinding}.lean`.

## L4G-07A: Parsed URI and signed claim correspondence

Freeze the exact supported method/URI comparison and normalization contract from
the production verifier and applicable protocol requirements. Model scheme,
authority, default ports, path, percent encoding, query/fragment handling and
malformed-input rejection as applicable. Prove the parser/comparison path binds
the signed request to that contract without unauthorized URI equivalences.
Model signed timestamps in their machine domain with checked freshness math.

Test valid equivalent forms only where permitted, host/path substitutions,
Unicode/percent encodings, ambiguous separators, invalid ports, method changes
and signed integer extremes using actual signed proofs. Keep signature/key
validation as a named primitive with its real invocation, not a caller Boolean.

## L4G-07B: Bounded replay cache and verifier composition

Define expiry, capacity, partitions and eviction for the real cache. Prove that
an accepted proof cannot be accepted again during its freshness window within
either binding partition, and that exhaustion cannot evict a still-relevant
record to admit a replay. State process/restart scope explicitly; if durable
replay is required, implement it or define an authenticated epoch boundary.

Relate each verifier success/failure to normalization, signature, freshness and
cache transitions. Test capacity+1, both partition populations, exact expiry,
rollback, repeated proof after pressure, invalid-signature insertion and valid
fresh acceptance. Compare actual state after rejection, not just return codes.

## Closure and dependencies

07A uses 00B; 07B uses 07A, and 09B if persistence is claimed. Full closure needs
universal verifier correspondence, not arithmetic enumeration. Document the
signature primitive and replay lifetime in source/docs/ticket; apply all shared
test and two-pass requirements in [README.md](README.md).

## Source-derived details and boundary cases

The current normalizer lowercases scheme/authority, supplies `/` for an empty
path and drops query/fragment. It is a string splitter, not a complete validating
URI parser. The task must publish and check its supported grammar, malformed-
URI behavior, port/percent-encoding choices and token-bound versus self-signed
mode. `remember` checks a `(jkt,jti)` in both bound and unbound pools; the claim
is not limited to preventing replay inside only one partition.

Freshness uses |now-iat| <= skew, but current retention is based on arrival time
plus `replay_window_s`. A proof issued up to skew in the future can remain fresh
for up to twice the skew after its earliest admissible arrival. Derive sufficient
retention through its final admissible time, including saturated arithmetic and
clock rollback. This is a source-derived proof obligation, not a newly executed
runtime counterexample. Freeze restart scope explicitly before packaging.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-07A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All JWS/header/claim/URI inputs and signed i64 times in the published URI grammar; malformed URI behavior is explicit.
- **Required result:** Successful verification binds actual method/URI, ES256 key, optional authenticated cnf.jkt and ath and overflow-free freshness. Prove exact chosen normalization equivalences, not an unspecified URI standard.
- **Positive witness:** Supported case normalization and query/fragment handling with real signed proofs.
- **Semantic mutation:** Compare signed and requested URI using inconsistent parsing, or mistake a self-signed proof for token-bound authority.
- **Proposed declaration:** `Enclave.Crux.native_dpop_uri_and_claim_binding_refines`.

### L4G-07B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All bound/unbound cache histories, capacities, signed proof lifetimes and clock histories allowed by the frozen clock policy.
- **Required result:** A previously accepted jkt/jti cannot be readmitted while the same proof is still fresh, including future-issued proofs; expiry, saturation and cross-pool checks preserve this invariant. Enforce sufficient retention and rollback/restart policy.
- **Positive witness:** Fresh distinct bound and unbound proofs succeed within their own capacities.
- **Semantic mutation:** Expire by arrival time before iat+skew, or allow rollback after pruning to resurrect a proof.
- **Proposed declaration:** `Enclave.Crux.native_dpop_cache_blocks_all_still_fresh_replays`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-crypto --lib dpop::tests
cargo test --locked -p enclave-crypto --test dpop_iat_overflow --test dpop_replay_partition
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
