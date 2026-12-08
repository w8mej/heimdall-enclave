# L4G-16: Production schema, trellis, PII and redaction coverage

Status: PLANNED. Original area 16 remains IN PROGRESS.

## Starting point and source anchors

`AutomataProtocol.lean` proves path/run and streaming/batch equivalence;
`SchemaAutomata.lean` has a finite certificate checker and a discharged padding
DFA instance. That is not a certificate for the actual schema compiler or all
PII processing. Inspect `crates/enclave-model-runnerd/src/dfa.rs`,
`crates/enclave-core/src/pii.rs`,
`crates/enclave-swarm-syncd/src/sanitizer.rs`,
`crates/enclave-zk-auditor/src/zk/redact.rs` and the automata Lean modules.

## L4G-16A: Certificates for the production schema compiler

Define the exact canonical padded JSON language of admitted `ArgSchema` values:
fixed-order objects, string enums, booleans and bounded-digit unsigned integers,
with the actual depth/state limits and error cases. Make the real compiler emit
certificates consumed by the verified checker, or prove the compiler construction
directly. Prove language soundness/completeness for every admitted schema; a
finite collection of generated certificates cannot stand in for that quantifier.
Bind emitted transition/accept tables to those checked at runtime.

Test nesting/state bounds, escaped enum/key bytes, ambiguous prefixes, empty
objects, integer leading zeros, padding and genuine accepted documents. Reject
altered transition/accept tables and a certificate for another schema.

## L4G-16B: Actual partially masked trellis

Define feasible completions independently of forward/backward reachability.
Prove the production trellis admits exactly bytes lying on some accepted
completion and that its construction/sampling cannot leave that feasible set.
Cover arbitrary mask positions, empty feasible sets and incremental updates.

Use actual trellis entry points with impossible masks, singleton completions,
partially fixed prefixes/suffixes, accepted samples and corrupted reachability
tables. Do not equate feasibility with the algorithm's own output by definition.

## L4G-16C: Defined PII spans, Unicode and redaction

Inventory every project-required detector and its actual specification. Define
byte/codepoint boundaries, normalization, streaming carry, overlapping matches,
span merging and output redaction semantics. Prove detection/redaction correctness
for that published language and relate real scanner/sanitizer operations to it.
Do not advertise detection of all human-identifying data from a finite regex/DFA
specification. Unsupported required detectors remain named coverage gaps.

Test every detector, chunk splits at every position of representative patterns,
multibyte boundaries, invalid encodings, overlaps, false-positive controls and
real redacted outputs. State any probabilistic detector boundary explicitly.

## Closure and dependencies

16A uses 00B; 16B depends on 16A; 16C uses 00B and explicit scanner policy.
These independent subcontracts feed 15B and 19F. Schema certificates alone do
not establish PII absence. Update all applicable source/tests/docs/ticket and
apply the shared two-pass rules in [README.md](README.md).

## Source-derived details and boundary cases

Cover all seven `PiiKind` cases: Pan, Credential, Ssn, Phi, Email, Phone and Name.
Phi and Name are schema-declared classifications, not universal text detectors.
The current free-text scan covers credentials/PAN/SSN/email/phone, uses byte spans
and severity precedence, and relies on ASCII/checksum preconditions in helpers.
Derive these preconditions from callers or add rejection; do not assume arbitrary
byte arrays contain digits. Distinguish irreversible C4 erasure from authorized
C3 tokenization. Zero padding, empty objects/enums, JSON escaping, 1..19-digit
UInt syntax, trellis commit updates and 4096-state/depth-4 compiler limits all
need their actual certificate/semantics obligations.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-16A acceptance contract

- **Kind:** proof.
- **Quantified domain:** Every admitted ArgSchema with depth<=4 and <=4096 DFA states, canonical fixed-order JSON, enum escapes, booleans and 1..19-digit unsigned values.
- **Required result:** Every admitted compiled automaton is bound to a checked certificate or proved compiler construction and recognizes exactly its published schema language including zero padding.
- **Positive witness:** Nested objects, escaped enum values, booleans, bounded UInt and valid zero padding.
- **Semantic mutation:** Check a certificate for a different transition table or silently drop an ambiguous enum/schema branch.
- **Proposed declaration:** `Enclave.Crux.native_schema_certificate_matches_all_admitted_schemas`.

### L4G-16B acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported DFAs, partially masked byte arrays and trellis build/commit/update states, including empty feasible sets and budget limits.
- **Required result:** A byte is allowed exactly when some accepted completion extends the fixed mask and chooses that byte; actual updates/sampling preserve feasibility and the checked budget.
- **Positive witness:** A singleton feasible completion and a mask allowing several real completions.
- **Semantic mutation:** Use only forward reachability or stale backward reachability after a committed byte.
- **Proposed declaration:** `Enclave.Crux.native_trellis_allowed_iff_accepted_completion`.

### L4G-16C acceptance contract

- **Kind:** proof.
- **Quantified domain:** All supported Unicode strings/byte chunkings and all seven PiiKind cases; Phi and Name require authenticated schema declarations, not nonexistent universal detectors.
- **Required result:** Prove the declared regex/checksum/span/precedence/streaming and redaction properties for actual detectors; distinguish C4 erasure from C3 reversible tokenization and define unsupported invalid-byte behavior.
- **Positive witness:** Each detector and schema-declared Phi/Name, multibyte surroundings and non-PII controls.
- **Semantic mutation:** Shift a byte span into a UTF-8 continuation or leave part of an overlapping confidential span unredacted.
- **Proposed declaration:** `Enclave.Crux.native_pii_spans_and_redaction_match_published_detectors`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-model-runnerd --lib dfa::tests
cargo test --locked -p enclave-core --lib pii::tests
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
