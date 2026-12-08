# L4G-06: Cedar/Biscuit authorization and policy snapshots

Status: PLANNED. Original area 6 remains IN PROGRESS.

## Starting point and source anchors

`AuthorizationProtocol.lean` proves restriction intersection, attenuation,
forbid precedence and grace expiry in its model. Real parser/evaluator, cache
facts and policy-snapshot correspondence are missing. Inspect
`crates/enclave-agent-runtime/src/{pdp,cedar_engine}.rs`,
`crates/enclave-agent-runtime/policies/`,
`crates/enclave-crypto/src/{pop_biscuit,pop_biscuit_facts}.rs` and
`crates/enclave-agent-runtime/tests/{conjunctive_pdp,cedar_hot_swap}.rs`.

## L4G-06A: Actual decision semantics and authority

Specify the supported Cedar policies, entities/context and Biscuit authority,
attenuation/check/fact semantics. Prove that actual admitted policy/token
representations denote those semantics and that an accepted request satisfies
both systems, every restriction block and forbid precedence. Facts identifying
peer, tool, audience, labels and budget must come from their authenticated
sources. Parsing an unverified Biscuit does not establish issuer authority.

Test independently signed tokens, unknown issuers, appended restrictions,
contradictory checks, absent/malformed facts, forbid-over-permit and genuinely
authorized requests. Do not replace Cedar with a predicate that is defined as
the desired decision or exclude real admitted policy constructs silently.

## L4G-06B: Cache validity and atomic hot swap

Define what a verified-token cache entry certifies and its dependencies on
keys, expiry, revocation and policy versions. Prove cache hits preserve current
authorization facts, with request-specific facts recomputed as needed. Model
policy publication so each decision uses one coherent snapshot, and prove grace
expiry against the actual clock representation and rollback policy.

Exercise hot swaps concurrent with calls, mixed-version facts, revoked keys,
expiry boundaries, reused token bytes under new request context, cache eviction
and valid old-policy use within the specified grace interval. Mutation controls
must detect retaining stale authority or mixing two snapshots in one decision.

## Closure and dependencies

06A uses 00B and authenticated peer/key primitives; 06B uses 06A and 17B's
linearization method. Full closure covers loaded policies and tokens, not merely
intersection arithmetic. Record supported external language versions and every
unverified dependency in the assurance ticket. Apply [README.md](README.md).

## Source-derived details and boundary cases

`Pdp::authorize` obtains the active bundle hash and later clones the Cedar engine
through separate reads. The snapshot proof must cover this actual ordering and
the swap-history lock, rather than assuming one atomic policy record already
exists. `saturating_sub` in the grace check needs an explicit monotone clock/
rollback contract. Cache entries certify token-intrinsic facts, not fresh
request context; test the same cached token under changed arguments, channel,
clock and policy. Use the actual verified Biscuit API, root key and typed block
facts; do not transfer the unrelated A2A trust claim to the PDP.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-06A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All admitted Cedar policy/entity/context values and authenticated Biscuit chains with actual typed facts and request context.
- **Required result:** Each allow satisfies real Cedar and every Biscuit restriction under the correct authority; forbid dominates permit and ambient/caller facts cannot replace authenticated facts.
- **Positive witness:** An independently signed permitted request plus a conjunctive deny control.
- **Semantic mutation:** Keep a valid Cedar allow while skipping one Biscuit block or using an unknown issuer.
- **Proposed declaration:** `Enclave.Crux.native_conjunctive_decision_obeys_authenticated_semantics`.

### L4G-06B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All authorization/cache/hot-swap histories and machine clock values, including grace equality and rollback.
- **Required result:** Each decision uses one coherent policy snapshot and matching token/cache dependencies; request-specific facts remain fresh and old-bundle grace follows the declared monotone clock policy.
- **Positive witness:** A valid decision before swap and valid explicitly permitted use within grace.
- **Semantic mutation:** Read bundle hash from one policy generation and evaluate Cedar from another.
- **Proposed declaration:** `Enclave.Crux.native_cache_and_policy_snapshot_are_coherent`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --test conjunctive_pdp
cargo test --locked -p enclave-agent-runtime --test cedar_hot_swap
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
