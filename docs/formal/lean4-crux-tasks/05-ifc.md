# L4G-05: Real IFC and literal provenance

Status: PLANNED. Original area 5 remains IN PROGRESS. Main has repaired the
original F66 regression; 05A now targets source refinement of that implementation.

## Starting point and source anchors

`TraceNoninterference.lean` proves checker-derived two-run observation equivalence
for its modeled language. Actual labels, endorsement and IPC/tool composition
remain open. In `crates/enclave-agent-runtime/tests/service_boundary.rs`,
`f66_literal_copy_must_not_drop_the_recorded_confidentiality` runs in the ordinary
suite. Current `IfcService` and heap track monotone exposure, persist it separately
from payload lifetime and recover a conservative crash floor. Preserve those
repairs and their nested/transformed/public-positive regressions. Inspect
`crates/enclave-agent-runtime/src/{service,heap}.rs`,
`crates/enclave-agent-runtime/src/plan/{interpreter,ref_value}.rs`,
`crates/enclave-core/src/{label,ifc_envelope}.rs` and
`proofs/lean4/Enclave/{Lattice,TraceNoninterference}.lean`.

## L4G-05A: Refine the repaired F66 literal-copy path

Represent and authenticate provenance across the actual caller/IPC boundary.
Untrusted callers cannot lower the label by copying confidential bytes into a
literal or submitting a forged label. Derive the retained label from a trusted
origin, mediated evaluation or an explicit conservative admission rule. Define
the current conservative shared exposure policy: the floor joins confidentiality
and integrity, survives release/Wipe and persists across configured durable
restart. Public literals work before higher exposure; later caller-authored
arguments retain that floor and require adequate sink clearance. Content equality
does not establish provenance. Do not add a public-origin bypass or blacklist.

Prove the provenance transfer theorem over real labels and the authenticated
request representation. Keep the existing F66 regression unignored without
weakening its confidentiality assertion. Cover fresh secret values, copied/aliased
and transformed values, forged provenance, mixed arguments and legitimate public
literals through the production service. A trusted test-only label is insufficient.

## L4G-05B: Authorized endorsement and declassification

Define real label order/join and explicit endorsement/declassification authority,
scope, content binding and audit event. Prove ordinary steps preserve the
information-flow relation and that authorized release follows precisely its
policy. State a two-run theorem with an explicit permitted-release observation
relation; unrestricted noninterference is incompatible with intentional release.

Test unauthorized downgrade, stale or differently bound endorsements, label joins
and valid authorized releases. A Boolean `endorsed` premise cannot be the proof.

## L4G-05C: Tool and IPC trace composition

Prove that all observable tool/IPC outputs, including errors and cancellation
results within the published observation model, refine the IFC semantics.
Compose 05A/05B with the interpreter and service transition proofs. Inventory
every output caller; define timing/size/OS side channels included or excluded.
Show that dropping an envelope, bypassing a label join or adding an unmediated
error path is detected by a proof obligation or production regression.

## Closure and dependencies

05A may begin immediately with an explicit source bridge still open. Universal
closure of 05B/05C uses 00B, 04A and 17C; effect composition uses 04B. These are
component-level obligations, not a circular assumption that IFC already holds.
Update the F66 defect assurance, register and supporting documentation. Apply
all shared acceptance/audit rules in [README.md](README.md).

## Source-derived details and boundary cases

The F66 proof contract retains a provenance boundary: an arbitrary IPC caller can send
raw bytes with no declared handle provenance. Equality to previously ingested
bytes is neither necessary nor sufficient to reconstruct their information
flow. Publish which evaluator/ingress is trusted, which origin evidence it
produces, and the current conservative rule for untrusted raw inputs. Derive the
relation to `prepare_literal_ingress`, `persist_literal_exposure` and actual
`literal_exposure` joins; do not replace those controls with a historical defect.
Include transformed
secrets and callers that omit provenance entirely. Preserve public positives
within the current exposure domain; no new public-origin route is required.

Integrity endorsement and confidentiality declassification are separate powers.
A sanitizer's integrity attestation does not authorize disclosure of C4 data.
The two-run claim must include permitted releases and paid failures in its
observation relation; explicitly record timing, length and termination channels.

## Detailed slice contracts

These proposed obligations supplement the scope above. Apply [CONTRACT.md](CONTRACT.md);
the declaration names below are future outputs, not existing proof claims.

### L4G-05A acceptance contract

- **Kind:** proof.
- **Quantified domain:** All admitted literal/capability requests crossing the declared trusted evaluator or conservative admission boundary; arbitrary malicious caller bytes are included.
- **Required result:** Derive confidentiality from authenticated origin or enforced conservative policy; an untrusted caller cannot relabel obtained confidential data as a public literal. The threat model does not infer provenance from content equality.
- **Positive witness:** Public literals work before higher exposure; later arguments retain both exposure-label axes and work only with adequate sink clearance. Copied/transformed confidential data remains governed.
- **Semantic mutation:** Accept a caller label or an untracked literal when the same caller has access to confidential input.
- **Proposed declaration:** `Enclave.Crux.authenticated_literal_provenance_cannot_be_lowered`.

### L4G-05B acceptance contract

- **Kind:** proof.
- **Quantified domain:** Pairs of executions with equivalent public inputs and equal permitted-release observations, under explicit endorsement/declassification authority and scope.
- **Required result:** Ordinary steps preserve real label flow; authorized endorsement changes integrity and authorized declassification changes confidentiality only under their separate content-bound policies. Derive the two-run relation.
- **Positive witness:** A valid authorized release and an unrelated public computation.
- **Semantic mutation:** Use one generic endorsed flag to permit either integrity upgrade or confidentiality downgrade.
- **Proposed declaration:** `Enclave.Crux.native_authorized_release_preserves_relational_policy`.

### L4G-05C acceptance contract

- **Kind:** proof.
- **Quantified domain:** Arbitrary paired interpreter/service/IPC histories and the published adversarial observation projection, including errors/cancel results.
- **Required result:** Every observable output maps to the proved IFC/release semantics; derive the composition from local results and actual output callers, with timing/size exclusions explicit.
- **Positive witness:** Equivalent public observations for two different secrets under the permitted-release relation.
- **Semantic mutation:** Add an error message or direct IPC output containing a secret outside the mediated observation path.
- **Proposed declaration:** `Enclave.Crux.native_tool_ipc_observations_refine_ifc`.

### Existing regression entry points

These commands were identified from source; they were not executed by this documentation
audit and do not yet test every future objective. Confirm nonzero matching cases.

```sh
cargo test --locked -p enclave-agent-runtime --test service_boundary f66_literal_copy_must_not_drop_the_recorded_confidentiality -- --exact
```

The [machine-readable contracts](contracts.json) include source symbols, per-slice
command expectations and packaging status. Record future results using the
[closure schema](closure-record.schema.json), and update the parent assurance ticket.
