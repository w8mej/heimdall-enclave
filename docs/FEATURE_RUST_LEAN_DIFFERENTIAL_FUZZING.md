# Feature Design & SRE Production Specification: Rust–Lean Differential Fuzzing

* **Doc ID:** `DESIGN-RUST-LEAN-DIFF-FUZZ-2026-016` (`FS-716`, **Rev 0.2** — initial design from the two-pass audit, 2026-11-21; see `§10 Revision History`)
* **Generation:** `v3.1-Target` (post-`L3`) · **Precedence:** highest tier (with `FS-701..715`, `ADR-006+`) per [`README.md §1.2`](../README.md#12-normative-precedence--architectural-lineage)
* **Implementation Status:** **NOT IMPLEMENTED — design for audit.** Precedent in the repository: `scripts/check-formal-correspondence.py` runs `lake exe correspondence` and production Rust over **exhaustive finite tables** (117 FlowGate transitions, 256 label join/order pairs) and requires set equality; the Lean register reports 12,288 ticket byte vectors (row 1) and 4,251 QIF oracle comparisons (row 14) agreeing. No coverage-guided or infinite-domain differential harness exists. Evidence-bound status rules (`YKD-15`) apply.
* **Author:** Principal Security & SRE Architecture Fellow (Google Distinguished Engineer Standard)
* **Reviewers:** Formal Methods, Applied Security Research (fuzzing), Agent Runtime & IFC, Custody, Swarm
* **Status:** `DRAFT — DESIGN COLLABORATION`
* **Origin:** Two-pass audit item Q3 (FSM compiler robustness, rated **Nice**), broadened at the owner's direction (2026-11-21) from "fuzz the DFA compiler" to **fuzz Rust and its Lean model with the same inputs and treat divergence as a finding**, with Lean as the source of truth.
* **Companion Specifications:** every spec with a Lean model; directly `FS-709`–`FS-715` (each names a `PROOF-*-XX` differential obligation), [`FEATURE_LEAN4_ADDITIONS.md`](FEATURE_LEAN4_ADDITIONS.md), [`proofs/lean4/COVERAGE.md`](../proofs/lean4/COVERAGE.md).

---

## Table of Contents

1. [Context, Motivation & Problem Statement](#1-context-motivation--problem-statement)
2. [Goals & Explicit Non-Goals](#2-goals--explicit-non-goals)
3. [Design: One Harness, Two Executors, One Verdict](#3-design-one-harness-two-executors-one-verdict)
4. [Targets (Initial Set)](#4-targets-initial-set)
5. [Engineering Deep-Dive: Hard Problems](#5-engineering-deep-dive-hard-problems)
6. [Threat Model Delta & Standards Crosswalk](#6-threat-model-delta--standards-crosswalk)
7. [Production Readiness Review (PRR)](#7-production-readiness-review-prr)
8. [Formal Verification & Lean 4 Obligations](#8-formal-verification--lean-4-obligations)
9. [Acceptance Criteria & Test Plan](#9-acceptance-criteria--test-plan)
10. [Revision History](#10-revision-history)
11. [Open Questions](#11-open-questions)

---

## 1. Context, Motivation & Problem Statement

The Lean models prove properties of **models**. Production runs **Rust**. The register is explicit that most rows lack "universal implementation/refinement": a theorem about `TufAntiRollback.lean` says nothing about `crates/enclave-swarm-syncd`'s TUF client unless the two compute the same function.

Full refinement proofs are expensive and remain future work. There is a cheaper, complementary instrument: **run both on the same inputs and compare**. When the Rust code and its model are meant to be the same function on a declared domain, any disagreement is a finding:

* the Rust forgot a condition the model has ("oh, I forgot that case");
* the model proves the wrong thing (it omits a condition the Rust correctly checks);
* the specification never decided (both are defensible);
* the two were not actually given the same input (harness bug).

Exhaustive tables cover finite domains (FlowGate, label pairs). Most interesting functions (DFA acceptance over byte strings, TUF metadata sequences, QIF histories, packet flows, journal rewrites) have infinite domains. **Coverage-guided fuzzing** explores those domains efficiently; using the compiled Lean model as the oracle turns every fuzz input into a correspondence check, not merely a crash check. This finds semantic bugs that sanitizers and Valgrind-style tools cannot see, because the Rust neither crashes nor leaks: it simply returns the wrong answer.

The critical subtlety is that "they should behave the same" holds only **inside the model's abstraction**. Lean typically uses unbounded `Nat`, total functions and no allocation failure; Rust has `u64` overflow, `Result` error paths, deadlines, UTF-8 validation and memory limits. Without an explicit **abstraction map**, expected divergences drown real ones. This specification makes that map a first-class, reviewed artifact.

---

## 2. Goals & Explicit Non-Goals

### 2.1 Goals

* **G1 (Same Input, Both Sides):** Every fuzz input is executed by the production Rust function and by the compiled Lean model through one harness that serialises the input **once** (canonical encoding) and hands identical bytes to both.
* **G2 (Declared Abstraction Map):** Each target declares (§3.3) the input domain on which agreement is **required**, a projection from Rust outputs to model outputs, and the list of known, intended gaps. Divergence outside the map is triaged, never auto-accepted.
* **G3 (Lean Is the Oracle):** On the required domain, the Lean output is the expected result. A divergence is a Rust defect until triage shows otherwise (§3.5).
* **G4 (Coverage on Both Sides):** Rust coverage guides the fuzzer (libFuzzer/`cargo-fuzz` edge coverage). Lean **decision coverage** is measured by instrumented model branches (§3.4) so the campaign also reports which model cases were never exercised.
* **G5 (Divergences Become Regressions):** Every triaged divergence is minimised and stored in a corpus that runs in CI forever, alongside the existing exhaustive tables.
* **G6 (Harness Self-Test):** Seeded mutants in both the Rust and the model (§3.6) must be caught; a harness that cannot detect a planted bug cannot certify agreement.

### 2.2 Explicit Non-Goals

* **NG1:** Proving refinement. Differential agreement on sampled inputs is evidence, not proof; the register's refinement rows stay open until proved.
* **NG2:** Fuzzing native or hardware boundaries (IOKit, Secure Enclave, `pf` kernel) through Lean; those have native evidence paths (for example `FS-715`).
* **NG3:** Replacing property-based tests or sanitizers; they still run.

### 2.3 Alternatives Considered & Rejected

| Candidate | Reason for Rejection |
|:---|:---|
| Fuzz Rust only (crash/sanitizer oracle) | Finds memory and panic bugs; blind to wrong-but-plausible answers, which are this project's dominant risk. |
| Extract Rust from Lean | Production performance, ecosystem and existing code make wholesale extraction unrealistic; extraction also moves, not removes, the trust gap. |
| Property tests with hand-written oracles | The oracle is a second, unverified implementation; Lean models are already reviewed and partly proved. |
| Exhaustive enumeration only | Impossible for infinite domains; kept where finite (existing tables). |

### 2.4 Dependencies & Invariant Deltas

| Item | Disposition |
|:---|:---|
| **Requires** | `proofs/lean4` `lean_exe` targets (existing pattern: `correspondence`, `protocol_vectors`, `authorization_vectors`); `cargo-fuzz`; Rust example/fuzz binaries calling production functions (existing pattern: `--example formal-correspondence`). |
| **New** | `lean_exe «oracle»` (streaming, §3.2); `fuzz/` crate with one target per row in §4; `formal/abstraction-maps/*.toml`; `formal/divergence-corpus/`; `scripts/diff-fuzz.py` (campaign runner and triage report). |
| **Amends CI** | `check-formal-ci.py` gains a short differential smoke (fixed seed, 60 s per target) and replays the full divergence corpus on every change touching a target's Rust or Lean files. |

### 2.5 Prior Art & Positioning

This is not a new technique. It sits in a well-documented lineage; the closest precedent is the project this repository already depends on for policy (Cedar). Citations were checked on 2026-11-21.

| Work | What it does | Relation to this spec |
|:---|:---|:---|
| **Cedar, "verification-guided development"** — Disselkoen et al., *How We Built Cedar: A Verification-Guided Approach*, FSE Companion 2024 ([arXiv:2407.01688](https://arxiv.org/abs/2407.01688)); AWS Open Source Blog, [*Lean into verified software development*](https://aws.amazon.com/blogs/opensource/lean-into-verified-software-development/) | Lean models with proofs; Rust production code; **differential random testing**: `cargo-fuzz` generates millions of inputs sent to both the Lean model and the Rust implementation, and any disagreement is a bug. Proofs found 4 validator bugs; DRT and property-based testing found 21 more. Releases are gated on model, proofs and differential tests being current. | **Direct precedent**, same languages (Lean, Rust), same oracle direction. This spec adopts the method and adds §3.3–§3.6. |
| **ShardStore (Amazon S3)** — Bornholt et al., *Using Lightweight Formal Methods to Validate a Key-Value Storage Node in Amazon S3*, SOSP 2021 ([PDF](https://www.cs.utexas.edu/%7Ebornholt/papers/shardstore-sosp21.pdf), [doi:10.1145/3477132.3483540](https://doi.org/10.1145/3477132.3483540)) | Executable reference models as the specification; randomized conformance testing of the Rust implementation against them; stateless model checking for concurrency. Prevented 16 issues from reaching production. | Precedent for stateful, operation-sequence conformance (§5.4). |
| **Differential testing** — McKeeman, *Differential Testing for Software*, Digital Technical Journal 10(1), 1998 (cited via [Wikipedia](https://en.wikipedia.org/wiki/Differential_testing)) | Same input to several implementations; differing outputs indicate a bug. | The parent technique. Here one "implementation" is a formal model with proofs. |
| **NEZHA** — Petsios, Tang, Stolfo, Keromytis, Jana, IEEE S&P 2017 ([PDF](https://www.ieee-security.org/TC/SP2017/papers/390.pdf), [doi:10.1109/SP.2017.27](https://doi.org/10.1109/SP.2017.27)) | Guides differential-testing input generation by **δ-diversity**, behavioural asymmetry across programs. | Precedent for coverage that looks at more than one side; §3.4 instead measures decision coverage inside the formal model. |
| **Csmith** — Yang, Chen, Eide, Regehr, *Finding and Understanding Bugs in C Compilers*, PLDI 2011 ([preprint](https://www-old.cs.utah.edu/~regehr/papers/pldi11-preprint.pdf), [doi:10.1145/1993316.1993532](https://doi.org/10.1145/1993316.1993532)) | Randomized differential testing of C compilers; found 325+ bugs, including bugs in the **unproved** parts of the verified CompCert, and no middle-end wrong-code bugs in its proved parts. | Evidence for the D2/D4 classes: proofs cover what they cover, and divergence testing finds the edges. |
| **TestRIG** — Joannou et al., *Randomized Testing of RISC-V CPUs using Direct Instruction Injection*, IEEE Design & Test 2023 ([repository](https://www.repository.cam.ac.uk/handle/1810/347706), [code](https://github.com/lowRISC/TestRIG)) | Random instruction streams run on the Sail formal ISA model and on CPU implementations; execution traces compared; QuickCheck-based engine. | Hardware analogue: formal model as golden reference, trace comparison per step. |
| **KEVM** — Hildenbrandt et al., *KEVM: A Complete Formal Semantics of the Ethereum Virtual Machine*, CSF 2018 ([page](https://fsl.cs.illinois.edu/publications/hildenbrandt-saxena-zhu-rodrigues-daian-guth-moore-zhang-park-rosu-2018-csf.html)) | Executable K-framework semantics validated against the official Ethereum test suite. | Executable formal semantics as a conformance oracle. |
| **QuickCheck state-machine testing (AUTOSAR)** — Arts, Hughes, Norell, Svensson, *Testing AUTOSAR software with QuickCheck*, ICSTW 2015 ([record](https://research.chalmers.se/en/publication/219899)) | 3,000+ pages of specification turned into QuickCheck models for Volvo Cars; generated tests against many vendor implementations exposed 200+ issues. | Model-based property testing of safety-relevant automotive software. |
| **Cryptofuzz** — G. Vranken ([fork](https://github.com/MozillaSecurity/cryptofuzz), [Quarkslab review](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)) | Coverage-guided libFuzzer differential fuzzing across many cryptographic libraries, run continuously on OSS-Fuzz. | Industrial precedent for coverage-guided differential fuzzing in security-critical code. |
| **Diverse programming / comparison testing (safety engineering)** — IEC 61508-7 describes diverse programming; the Project on Diverse Software (PODS) tested three independently developed versions back-to-back ([Adelard chapter](https://www.adelard.com/media/vfngprxq/divchap.pdf)) | Comparison testing of diverse versions, or against a "golden" program, to detect residual faults. | Safety-engineering name for the idea. Exact IEC clause wording not verified here. |

**What this spec adds beyond the precedents** (combination not found as a named method):

1. **Lean-side decision coverage** fed back into the corpus, so fuzzing is guided by coverage of the formal model as well as the code (§3.4).
2. **A reviewed abstraction map** per target: required domain, error projection and dated gap entries, reviewed like policy (§3.3).
3. **A divergence taxonomy D1–D5** that separates model defects from implementation defects and links D2 findings to the theorems that cite the changed definition (§3.5).
4. **Mutation self-test on both sides** before a campaign's results count (§3.6).

---

## 3. Design: One Harness, Two Executors, One Verdict

### 3.1 Data flow

```text
                 ┌──────────────── fuzz input (bytes) ───────────────┐
                 │                                                    │
        target-specific decoder (Rust, shared) → canonical value V    │
                 │                                                    │
                 ├──► Rust production fn(V) ──► R  ──► project(R) ─┐  │
                 │                                                 ├─► compare ─► agree / DIVERGE(V, R, L)
                 └──► encode(V) ─► Lean oracle (stdin/stdout) ─► L ┘
```

* **One decoder.** The fuzzer's raw bytes become a structured value `V` in Rust (using `arbitrary`), and `V` is encoded canonically (JCS for structured data, raw bytes for byte-level targets) for Lean. Both sides consume the **same** canonical encoding, which removes the most common harness bug (each side parsing differently). The decoder is round-trip tested (`decode(encode(V)) = V`).
* **Domain filter.** Before execution, `in_domain(V)` from the abstraction map decides whether agreement is required (§3.3). Out-of-domain inputs still run both sides; their outcomes are recorded as **gap observations**, not failures.

### 3.2 The streaming Lean oracle

Process start-up per input would dominate fuzzing throughput. The oracle is a long-lived `lean_exe` that reads newline-delimited requests and writes one response per line:

```text
→ {"target":"schema_dfa","v":1,"input":"<base64>"}
← {"ok":true,"output":{"accepts":false,"state_path_len":17},"cov":[3,11,12]}
```

* `cov` lists the model's decision-point IDs touched (§3.4).
* The oracle is deterministic and pure; a request cannot affect a later one (fresh state per request, enforced by construction).
* Throughput target: ≥ 2,000 small requests/s per oracle process on an M1; the runner shards across cores.

### 3.3 The abstraction map (per target, reviewed)

```toml
# formal/abstraction-maps/schema_dfa.toml
target       = "schema_dfa"
rust_fn      = "enclave_model_runnerd::dfa::Dfa::accepts"
lean_fn      = "Enclave.SchemaAutomata.accepts"
domain       = "schema.depth <= 4 && dfa.states <= 4096 && input.len <= 65536"
projection   = "accepts: bool; error -> None"
[[gap]]
id     = "GAP-DFA-OOM"
when   = "allocation failure"
rust   = "Err(E2BIG)"
lean   = "total (no allocation model)"
status = "intended"
[[gap]]
id     = "GAP-DFA-ZERO-PAD"
when   = "input empty and expected length 0"
rust   = "accepts"
lean   = "requires positive length"
status = "open-spec-question"   # mirrors FEATURE_LEAN4_ADDITIONS: main's helper accepts zero/zero
```

Rules:

* `domain` is an executable predicate over `V`. Agreement is required for every in-domain input.
* `projection` maps Rust outputs (including `Err` reason codes) to model outputs; unmapped Rust error codes on in-domain inputs are divergences.
* Every `gap` names its trigger, both behaviours and a status: `intended` (documented abstraction), `open-spec-question` (owner decision pending), or `defect` (must be fixed; the gap entry is temporary and dated).
* A map change requires a formal-methods reviewer; widening a gap is reviewed like a policy change.

### 3.4 Coverage on both sides

* **Rust:** standard libFuzzer edge coverage guides mutation.
* **Lean:** each model function is annotated with decision IDs at every `match` arm and `if` branch through a small macro (`decision! n`) that records `n` into a per-request set returned as `cov`. The runner merges Lean coverage across the campaign and reports **model branches never reached**. Because libFuzzer only sees Rust coverage, the runner feeds Lean-novel inputs (inputs that reached a new Lean decision) back into the corpus, so the campaign is guided by **both** coverage maps.
* **Joint report:** a table of model decisions × whether reached × whether the Rust side agreed there. A reached-but-diverging decision is the single most useful line in the report: it names the exact model case the Rust handles differently.

### 3.5 Triage and the divergence taxonomy

Every divergence is minimised (libFuzzer `-minimize_crash` style, with the comparison as the "crash" condition) and classified:

| Class | Meaning | Resolution |
|:---|:---|:---|
| **D1 Implementation defect** | Rust wrong, model right (the expected common case) | Fix Rust; add the minimised input to the corpus |
| **D2 Model defect** | Model wrong or too weak; Rust right | Fix the model; re-check every theorem depending on it |
| **D3 Specification gap** | Both defensible; spec silent | Owner decision; record as `open-spec-question` until decided |
| **D4 Abstraction gap** | Known modelling limit (overflow, OOM, deadline) | Add or confirm an `intended` gap entry; never silently |
| **D5 Harness defect** | Encoding, projection or domain filter wrong | Fix harness; re-run the campaign |

D2 findings are the most valuable for assurance: a theorem about a model the code does not implement is a false sense of security. The triage report links each D2 to the theorems that cite the changed definition.

### 3.6 Harness self-test (mutation)

Before a campaign's results count, the runner:

1. Applies a fixed set of **Rust mutants** (flip a comparison, drop a condition, off-by-one on a bound, swap two match arms) to the target function in a scratch build; each mutant must produce at least one divergence within the time budget.
2. Applies the analogous **Lean mutants** to the model; each must also be detected.
3. Reports the **mutation score**. Below 100% for the seeded set, the campaign fails: the harness or domain is too weak to certify agreement.

---

## 4. Targets (Initial Set)

Ordered by risk × readiness. Each row names the Rust function, the Lean model, and the register row it strengthens.

| # | Target | Rust | Lean | Register row | Input generator |
|:---|:---|:---|:---|:---:|:---|
| T1 | Schema DFA acceptance | `enclave-model-runnerd/src/dfa.rs` | `SchemaAutomata.lean`, `AutomataProtocol.lean` | 16 | schemas (depth ≤ 4) × byte strings near the accepted language (mutate accepted witnesses) |
| T2 | DINGO trellis reachability | `dfa.rs` trellis | `AutomataProtocol.lean` | 16 | partially masked sequences |
| T3 | Execution-ticket encoding and replay | ticket codec + replay filter | `TicketProtocol.lean` | 1 | extends the existing 12,288 vectors to random lengths and operation sequences |
| T4 | TUF anti-rollback over metadata sequences | `enclave-swarm-syncd` TUF client | `TufAntiRollback.lean`, `TufProtocol.lean` | 8 | sequences of signed role metadata with version/expiry/threshold mutations |
| T5 | QIF pricing and rolling ledger | runtime QIF ledger | `QifBound`, `RollingQif*`, `FallibleQif` | 14 | random charge/settle/expire histories |
| T6 | Audit chain + anchor verify (`FS-709`) | `enclave-core/src/audit.rs` + `anchor verify` | `AuditChain.lean` | 9 | journals with random rewrites, truncations, epoch splits |
| T7 | Packet-filter evaluation (`FS-715`) | rendered `pf` rules interpreter | `PacketFilter`, `StatefulPacketFilter` | 20 | flow tuples incl. IPv6, multicast, `utun` |
| T8 | Label join/order and Context DAG | `enclave-core::label`, `context_dag.rs` | `Lattice.lean`, `ContextDagProvenance.lean` | 5, 15 | DAG construction histories |
| T9 | Side-effect floor and lease eligibility (`FS-711`) | registry loader | `Lattice`/`CedarSemantics` extension | 6 | all $2^{10}$ subsets (exhaustive) + random locks |
| T10 | Telemetry allowlist filter (`FS-712`) | `enclave-core::telemetry` | new `TelemetryFilter.lean` | 5 | random spans with adversarial keys |
| T11 | Plan preview (`FS-714`) | runtime preview builder | `PlanSafety.lean` | 4 | random plans in the accepted dialect |
| T12 | Namespace keyring persistence | `cas_keyring.rs` | `NamespaceKeyringProtocol.lean` | — (LAT-03) | rotation/import/migration sequences |

T1 is the pilot: it has an executable certificate checker in Lean already (register row 16: "executable finite certificate checker validates every state and byte"), and the open spec question about zero-length padding is a ready-made D3 example.

---

## 5. Engineering Deep-Dive: Hard Problems

### 5.1 Challenge A: making "same input" true

The dominant false-positive source in differential testing is the two sides interpreting the input differently (endianness, UTF-8 normalisation, JSON number precision, map ordering). Rules: one canonical encoding (§3.1); integers as decimal strings in JCS for anything above $2^{53}$; byte targets pass raw bytes; round-trip test the codec as its own target (T0) before any campaign.

### 5.2 Challenge B: partiality and errors

Rust returns `Result`; many Lean models are total. The projection maps each Rust error reason to either a model outcome (for example `Err(TUF_ROLLBACK)` ↔ `rejected rollback`) or to a declared gap. An unmapped error on an in-domain input is a D1 or D5, never ignored.

### 5.3 Challenge C: performance asymmetry

Lean's compiled code is typically slower than Rust and uses arbitrary-precision numbers. The runner batches requests, shards oracles across cores, and caps per-request work by the domain predicate (input size bounds). Throughput is reported per target; a target below 200 checks/s gets a smaller domain or a faster model path.

### 5.4 Challenge D: stateful targets

T4–T6 and T12 are sequences of operations. The fuzz input is an operation list; both sides replay it from the same initial state and the comparison happens **after every step** (not just at the end), so the first diverging step is reported directly.

### 5.5 Challenge E: model coverage instrumentation must not change semantics

`decision! n` is a side-effect-free annotation compiled to a counter in the oracle build only; proof builds compile it away. A CI check confirms the proof build and the oracle build define identical functions modulo the annotation (same elaborated term after erasing `decision!`).

### 5.6 Challenge F: nondeterminism

Targets depending on time or randomness take them as explicit inputs (clock values, RNG seeds) so both sides see the same values. Any target that cannot be made deterministic is out of scope.

---

## 6. Threat Model Delta & Standards Crosswalk

| ID | Threat addressed | How |
|:---|:---|:---|
| `F-1` | Implementation silently diverges from a proved model, voiding the proof's value | Continuous differential checking on the declared domain |
| `F-2` | A model proves a weaker property than the code needs (D2) | Divergences reveal model omissions; linked theorems re-reviewed |
| `F-3` | Edge-case bugs invisible to sanitizers (wrong answers, not crashes) | Model-as-oracle comparison |
| `F-4` | Regressions reintroduce fixed divergences | Permanent divergence corpus in CI |

| Practice / reference | Relevance |
|:---|:---|
| Differential testing (McKeeman, 1998) | Core technique |
| Coverage-guided fuzzing (libFuzzer, AFL++) | Input generation |
| Mutation testing | Harness self-test |
| Translation validation | Precedent in `check-formal-correspondence.py` |
| IEC 61508-7 (diverse programming); PODS back-to-back testing | Safety-engineering lineage of comparison testing (see §2.5) |

---

## 7. Production Readiness Review (PRR)

### 7.1 SLIs & SLOs (campaign operations)

| SLI | SLO | Action |
|:---|:---|:---|
| Open D1 divergences older than 7 days | 0 | Escalate to target owner |
| Open D2 divergences (any age) | 0 at release | Block release; theorems citing the model are marked "under review" |
| Seeded-mutant detection score per target | 100% | Campaign invalid until fixed |
| Lean decision coverage per target after a 24 h campaign | ≥ 95% of decisions reached | Add generators or document unreachable decisions |
| Divergence corpus replay in CI | 100% pass, ≤ 5 min | — |
| Nightly campaign time per target | 1 h (M1 baseline), 8 h weekly | — |

### 7.2 FMEA

| Failure | Effect | Mitigation |
|:---|:---|:---|
| Oracle crash | Inputs unchecked | Runner restarts oracle, re-sends the batch, counts crashes as D2/D5 findings |
| Domain predicate too narrow | False confidence | Mutation score + coverage report expose it |
| Gap list grows silently | Agreement erodes | Gap changes need formal reviewer; report lists gap count trend |
| Slow model | Low throughput | §5.3 |

### 7.3 Reporting

Each campaign writes `formal/diff-fuzz-reports/<target>/<date>.md`: inputs checked, in-domain fraction, divergences by class, Rust and Lean coverage, mutation score, and the "reached-but-diverging decisions" table. Reports are evidence for the register's refinement rows, labelled as sampled evidence, not proof.

---

## 8. Formal Verification & Lean 4 Obligations

> This spec adds infrastructure to the Lean package and obligations about the harness itself.

| Proof ID | Property | Toolchain | Statement |
|:---|:---|:---:|:---|
| **`PROOF-DF-01`** *Codec round trip* | The shared encoding is injective and round-trips | **Lean 4** + Rust property test | $\mathrm{decode}(\mathrm{encode}(v)) = v$ for every target value type. |
| **`PROOF-DF-02`** *Annotation erasure* | `decision!` does not change model semantics | **Lean 4** (meta-level check) | The oracle-build definition with `decision!` erased is definitionally equal to the proof-build definition. |
| **`PROOF-DF-03`** *Oracle purity* | A request's output depends only on its input | **Lean 4** | The oracle loop is `List.map f` over requests for a pure `f`. |
| **`PROOF-DF-04`** *Projection totality* | Every Rust outcome on the domain maps to a model outcome or a declared gap | Checked mechanically from the abstraction map against the Rust error enum | — |

Target-specific agreement obligations are the `PROOF-*-XX` "Rust/Lean agreement" rows in `FS-709`–`FS-715`.

---

## 9. Acceptance Criteria & Test Plan

| # | Criterion |
|:---|:---|
| AC-1 | T1 (schema DFA) pilot: 24 h campaign, mutation score 100%, Lean decision coverage ≥ 95%, report published |
| AC-2 | The zero-length padding question is recorded as a D3 with an owner decision |
| AC-3 | Every pre-existing exhaustive table is also replayed through the new runner with identical verdicts |
| AC-4 | CI replays the divergence corpus on every change to a target's Rust or Lean file |
| AC-5 | At least one D1 or D2 found and fixed during the pilot is written up as a worked example in the report (or the report states none was found after the full budget) |

---

## 10. Revision History

| Rev | Date | Author | Changes |
|:---|:---|:---|:---|
| 0.2 | 2026-11-21 | Spec owner | §2.5 Prior Art & Positioning added with checked citations (Cedar VGD as direct precedent; ShardStore, McKeeman, NEZHA, Csmith, TestRIG, KEVM, QuickCheck/AUTOSAR, Cryptofuzz, PODS); IEC crosswalk row corrected (the earlier 61508-3 table reference was not verifiable). |
| 0.1 | 2026-11-21 | Spec owner | Initial design, broadened at the owner's direction from DFA fuzzing to Rust–Lean differential fuzzing: shared canonical input, streaming Lean oracle, reviewed abstraction maps, dual coverage, divergence taxonomy D1–D5, mutation self-test, twelve initial targets. Not implemented. |

## 11. Open Questions

1. **OQ-716-1:** Should campaigns run on every PR (short budget) or nightly only?
2. **OQ-716-2:** Lean decision instrumentation: macro-based (§3.4) or a compiler-level coverage pass if one becomes available?
3. **OQ-716-3:** Which targets get weekly 8 h campaigns versus nightly 1 h?
