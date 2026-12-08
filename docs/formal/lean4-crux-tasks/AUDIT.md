# Two-pass audit of the Lean 4 task documentation

Scope: the twenty-area backlog, all 57 slice contracts and the supporting Lean
README/assurance links. This is a **documentation-content audit**, not the
future implementation audit in L4G-21. All implementation tasks remain PLANNED;
all twenty original coverage objectives remain open.

Reviewer for both passes: the coordinating Codex agent that authored the edits.
These are two distinct checks by the same agent, not independent specialist
review. No additional agents were used. A server restart interrupted authoring;
the surviving JSON and all 22 expanded dossiers were checked before resuming.

## Pass 1: completeness, contracts and consistency

Read the original area register against each dossier and catalog entry. Check
that every remaining obligation maps to a future slice, that proposed results
have an explicit quantified domain and positive/negative controls, and that
dependencies and environment requirements agree. Inspect the evidence schema
and original authoring hashes rather than treating their old PASS as current.

| Finding | Omission or ambiguity | Correction and disposition |
|---|---|---|
| D01 | The first draft described goals without per-slice domains/declarations. | Added detailed contracts to all 22 dossiers and `contracts.json` for all 57 slices; proposed declarations are explicitly future outputs. FIXED. |
| D02 | Proof, design, infrastructure, native and audit work had one broad deliverable checklist. | Added task kinds and kind-specific outputs; native/design/audit work does not invent a theorem merely to count as complete. FIXED. |
| D03 | Test files were named without runnable commands or a zero-matched-test rule. | Added existing regression entry points, static package/target checks and actual case-count requirements. Existing green tests do not constitute a new task's verifier. FIXED. |
| D04 | Closure records had no precise evidence format or state semantics. | Added the structured record schema and shared contract: theorem/definition manifests, callers, assumptions, commands/counts, mutations, native evidence, two audits, timing and remaining gaps. FIXED. |
| D05 | Later documentation changes would stale the original source/hash report. | Preserve the original baseline/report and point the catalog to a fresh versioned audited snapshot. A hash inventory is not a source archive. FIXED. |
| D06 | Some source/caller and native-environment dependencies were implicit. | Added 17C as a capability-binding prerequisite and 11A for IFC cancellation composition; classify 17C with native obligations. Recheck the full and conditional dependency graph. FIXED. |
| D07 | The source-bridge pilot could be mistaken for general Rust extraction. | Spell out supported syntax, casts, UTF-8 bytes, parser/compiler/unsafe/FFI/allocator/panic trusted boundaries and component-specific simulation. Unsupported code and unverified front ends remain explicit gaps. FIXED. |
| D08 | Parent README contained a stale module count and historical guarantees beside current claims. | Remove the stale count, label historical catalogues/descriptions and link the current register, per-slice contracts and this audit. Preserve history without presenting it as current product proof. FIXED. |

## Pass 2: source-based semantic review

Compare the specified objectives with the actual public helpers, service callers,
representation boundaries and current model definitions. Read the ticket/replay,
heap/envelope, AST/checker/model, PDP, DPoP, TUF, journal/gateway, admission,
FlowGate/lifecycle, custody/leases, egress, QIF, DAG, scanner, IPC, cohort, AIR and
PF boundaries. Review the important concrete implementation signatures and
guards, not just whether filenames exist. Track conditional claims and separate
local proof obligations from their downstream integration tests.

| Finding | Source-grounded omission | Correction and disposition |
|---|---|---|
| D09 | Tickets were described as binding unspecified resource fields; replay was not clearly scoped by validity or storage backend. | Record the actual V2 fields, length/time bounds, expiry equality, external module guards, issuer-ID scope and redb transaction contract. Preserve at-most-once versus exactly-once distinction. FIXED. |
| D10 | MAC verification could be confused with current-turn enforcement; F66 lacked a precise trusted ingress boundary. | Identify `get`/`verify_presented` versus caller turn checks, authenticated envelope fields and the mandatory provenance/conservative-ingress policy. Include copied and transformed secrets; no content blacklist. FIXED. |
| D11 | DPoP omitted cross-pool replay, retention-versus-freshness and malformed URI semantics. | Specify the actual string normalization and optional bound mode, both-pool jkt/jti check, future-issued proof horizon, saturation and rollback/restart contract. These are future proof/repair obligations; no new runtime exploit result is claimed. FIXED. |
| D12 | Authorization/TUF publication was described without exact snapshot and bootstrap authority boundaries. | Document separate PDP bundle/engine reads and grace-clock behavior; require parser/canonical-body agreement, all-role/delegated semantics and a fresh trusted bootstrap/restore anchor. FIXED. |
| D13 | Failure histories could assume no state change even after partially durable I/O. | Add ambiguous write/sync outcomes, poisoned/reloaded state, directory durability, database versus text-log contracts, bundle visibility and already-open descriptor revocation. FIXED. |
| D14 | Cancellation/custody claims could equate an FSM event or simulated ceremony with native enforcement. | Require final visibility-generation checks, finite-counter exhaustion, actual lease scope/expiry equality, authenticated nonce/epoch policy and separate release/simulation/device evidence. FIXED. |
| D15 | QIF/DAG/scanner domains were underspecified. | Add actual pool caps and K+1 failure accounting; distinguish DAG integrity endorsement from confidentiality joins; inventory all seven PII kinds including schema-declared Phi/Name, digit preconditions, Unicode spans and trellis/compiler limits. FIXED. |
| D16 | The IPC implementation anchor and Merkle integration ordering were misleading. | Point to `ServeStats`/`Charged` in ipc.rs and distinguish process RSS helpers; put local membership/event proof in 18B and final verifier tests in dependent 19H, removing the prose-level dependency cycle. FIXED. |
| D17 | AIR obligations omitted complete public-field encoding and could conflate algebraic implication, honest completeness, probabilistic soundness and hiding. | List all 57 public fields/groups, current width/constraint count, canonical byte/field admission and both engine configurations; separate 19H from 19I and keep zero knowledge outside the claim unless separately contracted. FIXED. |
| D18 | PF coverage could stop at the LLM anchor or assume reload revokes existing state. | Include CAS/FUSE rules and both parent anchors, exact group/UID/destination cases, explicit TCP/state retention policy and authorized native observation/restoration. FIXED. |

### Per-area disposition

All rows below mean the **documentation gap description was reviewed and
expanded**, not that the implementation objective passed.

| Area | Reviewed contract/boundary | Remaining implementation disposition |
|---|---|---|
| 1 | Actual V2/time/row/module fields; redb replay and dispatch ordering | OPEN: source refinement and crash-safe composition |
| 2 | Authenticated identity, exclusive slices, external registration, depth/calls | OPEN: authority and service refinement |
| 3 | Real MAC/stored equality versus caller turn/provenance checks | OPEN: caller/source binding |
| 4 | Fragment model versus full admitted syntax, parser, fuel and callbacks | OPEN: accepted-language and evaluator coverage |
| 5 | Trusted literal ingress, distinct endorsement/release powers, observations | OPEN: F66 repair and full IFC composition |
| 6 | Real decision facts/cache and separately read policy snapshot | OPEN: semantic and concurrent snapshot correspondence |
| 7 | URI grammar, optional binding and full replay freshness lifetime | OPEN: normalization/cache/verifier correspondence |
| 8 | Canonical role bytes, thresholds, bootstrap/restore and durable rotation | OPEN: byte/authority/storage bridges |
| 9 | Hash/sequence/anchor and backend-specific ambiguous I/O/locking | OPEN: source and native storage/anchor evidence |
| 10 | Actual cached/descriptor bytes, companions, profile and revocation point | OPEN: storage/network and changing-state composition |
| 11 | Actual final output generation and event/wipe boundaries | OPEN: implementation, caller and native delivery evidence |
| 12 | Ordered factors, durable nonce/epoch, exact scoped lease and release features | OPEN: service integration and physical authenticators |
| 13 | Real I/R/T logs, both independent services and migration/mediation | OPEN: source/storage/signature and correct-attestor composition |
| 14 | Machine/pool/window arithmetic and all values/failures across both services | OPEN: native caller and observation refinement |
| 15 | Real mutation, content endorsement and separate confidentiality parameter | OPEN: authenticated sanitizer and graph/caller refinement |
| 16 | All actual schema/trellis/detector kinds and Unicode/redaction boundaries | OPEN: compiler certificates and full scanner correspondence |
| 17 | Actual guard/CAS/UID bookkeeping and identity/framing/deadline | OPEN: ownership, linearization and native identity evidence |
| 18 | Domain/size/index/key framing and local membership before engine wiring | OPEN: native constructor refinement and integration |
| 19 | Actual chip gaps, public encodings, protocol phases and probability bound | OPEN: full relation implementation and probabilistic composition |
| 20 | Both PF anchors, parent load, exact flow/state/reload and host evidence | OPEN: rule/kernel refinement and native testing |

## Verification and limits

The [reproducible checker](check-backlog.py) verifies the 20/57 inventory,
contract kinds and proposed names, source anchors/symbols, existing command
targets, dependencies including conditional edges, links, JSON references and
current source hashes. The [mechanical report](audit-checks.json) records its
actual counts and schema/negative-control results. It checks that references and
structure are consistent; it cannot establish the semantic validity of these
future proofs. The semantic review above supplies the content audit.

Both documentation passes are complete after the listed corrections. No Lean
or Rust implementation suite, native test, Harbor reference solution, package
validation, benchmark calibration, deployment, commit or push is claimed by this
work. Future tasks still need independently frozen public statements/definitions,
supported input/configuration schemas, measured reference solutions and actual
trusted-verifier/mutation/native evidence. A full Rust verification pipeline and
physical/cryptographic assumptions remain project work, not documentation fixes.
